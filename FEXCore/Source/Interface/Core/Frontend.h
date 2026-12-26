// SPDX-License-Identifier: MIT
#pragma once

#include "Interface/Core/X86Tables/X86Tables.h"
#include "Interface/IR/IR.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/CodeCache.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/Utils/ThreadPoolAllocator.h>
#include "Interface/Core/JIT/DebugData.h"
#include <FEXCore/fextl/set.h>
#include <FEXCore/fextl/vector.h>
#include <FEXCore/fextl/robin_map.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>

namespace FEXCore::Context {
class ContextImpl;
}

namespace FEXCore::Frontend {
class Decoder final {
public:
  enum class DecodedBlockStatus {
    SUCCESS,
    INVALID_INST,
    NOEXEC_INST,
    PARTIAL_DECODE_INST,
    BAD_RELOCATION,
    UNIMPLEMENTED_INST,
    BREAKPOINT_0,
    BREAKPOINT_1,
    BREAKPOINT_2,
    BREAKPOINT_3,
  };

  enum class DataMaskType : uint8_t { NONE, MOV, BRANCH, DISP, NOP };

  struct DataMask final {
    uint64_t FieldAddress;
    DataMaskType Type;
    uint8_t ValueSize;
  };

  // New Frontend decoding
  struct DecodedBlocks final {
    uint64_t Entry {};
    uint64_t Size {};
    uint64_t NumInstructions {};
    FEXCore::X86Tables::DecodedInst* DecodedInstructions;
    DecodedBlockStatus BlockStatus;
    bool IsEntryPoint {};
    bool ForceFullSMCDetection {};
    fextl::vector<DataMask> DataMasks;
  };

  // Reusable flat sorted set backed by a vector (zero per-node heap allocations for small block sets).
  struct FlatSortedSet final {
    fextl::vector<uint64_t> Data;

    auto begin() {
      return Data.begin();
    }
    auto end() {
      return Data.end();
    }
    auto begin() const {
      return Data.begin();
    }
    auto end() const {
      return Data.end();
    }
    size_t size() const {
      return Data.size();
    }
    bool empty() const {
      return Data.empty();
    }
    void clear() {
      Data.clear();
    }
    void reset_single(uint64_t V) {
      Data.clear();
      Data.push_back(V);
    }
    void insert(uint64_t V) {
      if (Data.empty() || V > Data.back()) {
        Data.push_back(V);
        return;
      }
      auto It = std::lower_bound(Data.begin(), Data.end(), V);
      if (It == Data.end() || *It != V) {
        Data.insert(It, V);
      }
    }
    void emplace(uint64_t V) {
      insert(V);
    }
    bool contains(uint64_t V) const {
      return std::binary_search(Data.begin(), Data.end(), V);
    }
  };

  // Descending-sorted vector for O(1) pop_min / peek_min of BlocksToDecode.
  struct FlatMinSet final {
    fextl::vector<uint64_t> Data;

    bool empty() const {
      return Data.empty();
    }
    void clear() {
      Data.clear();
    }
    void reset_single(uint64_t V) {
      Data.clear();
      Data.push_back(V);
    }
    uint64_t peek_min() const {
      return Data.back();
    }
    uint64_t pop_min() {
      const uint64_t V = Data.back();
      Data.pop_back();
      return V;
    }
    void insert(uint64_t V) {
      if (Data.empty() || V < Data.back()) {
        Data.push_back(V);
        return;
      }
      auto It = std::lower_bound(Data.begin(), Data.end(), V, std::greater<uint64_t> {});
      if (It == Data.end() || *It != V) {
        Data.insert(It, V);
      }
    }
    void merge_from(const FlatSortedSet& Other) {
      for (uint64_t V : Other) {
        insert(V);
      }
    }
  };

  struct DecodedBlockInformation final {
    uint64_t TotalInstructionCount;
    bool Is64BitMode {};
    fextl::vector<DecodedBlocks> Blocks;
    FlatSortedSet EntryPoints;
    FlatSortedSet CodePages; // Start addresses of all pages touching the block
  };

  Decoder(FEXCore::Core::InternalThreadState* Thread);
  bool CheckIfCacheable(FEXCore::Core::InternalThreadState&, const uint8_t* InstStream, uint64_t PC, uint64_t MaxInst);

  void SetupDecodeInstructionsAtEntry(FEXCore::Core::InternalThreadState* Thread, uint64_t PC, uint64_t MaxInst);
  void DecodeLoop(const uint8_t* InstStream, uint64_t GuestPause = 0);

  const DecodedBlockInformation* GetDecodedBlockInfo() const {
    return &BlockInfo;
  }

  // Whether the guest memory still holds the bytes the instructions were decoded from (self-modifying code check)
  bool DecodedCodeUnchanged() const;

  // Highball: whether an instruction of the unit could not be decoded (InstSize 0)
  bool HasFailedDecode() const {
    return FailedDecode;
  }

  // Highball: remember the blocks of the unit that was just compiled
  void MarkKnownBlocks() const;

  uint64_t DecodedMinAddress {};
  uint64_t DecodedMaxAddress {~0ULL};

  void SetExternalBranches(fextl::set<uint64_t>* v) {
    ExternalBranches = v;
  }

  void DelayedDisownBuffer() {
    PoolObject.DelayedDisownBuffer();
  }

  void ValidateDisownedOrFree() const {
    PoolObject.ValidateDisownedOrFree();
  }

  void ResetExecutableRangeCache() {
    ExecutableRangeBase = ExecutableRangeEnd = 0;
  }

  // Highball: cache QueryGuestExecutableRange across FastUD and SetupDecodeInstructionsAtEntry.
  FEXCore::HLE::ExecutableRangeInfo QueryExecutableRangeSlow(FEXCore::Core::InternalThreadState* Thread, uint64_t Address);
  FEXCore::HLE::ExecutableRangeInfo QueryExecutableRangeCached(FEXCore::Core::InternalThreadState* Thread, uint64_t Address) {
    if (Address >= ExecutableRangeBase && Address < ExecutableRangeEnd) [[likely]] {
      return {ExecutableRangeBase, ExecutableRangeEnd - ExecutableRangeBase, ExecutableRangeWritable};
    }
    return QueryExecutableRangeSlow(Thread, Address);
  }

  FEXCore::Core::DebugData ReusableDebugData;
  fextl::vector<uint64_t> ReusableCodePages;
  fextl::vector<std::pair<uint64_t, uint64_t>> ReusableCodeRanges;

  // Highball: whether the current compile's entry point lies in read-write-execute memory
  bool IsEntryWritable() const {
    return EntryWritable;
  }
  bool IsEntryHot() const {
    return EntryHot;
  }

private:
  // To pass any information from instruction prefixes
  // down into the actual instruction handling machinery.
  struct DecodedHeader {
    uint8_t vvvv; // Encoded operand in a VEX prefix.
    bool w;       // VEX.W bit.
    bool L;       // VEX.L bit (if set then 256 bit operation, if unset then scalar or 128-bit operation)
  };

  FEXCore::Core::InternalThreadState* Thread;
  FEXCore::Context::ContextImpl* CTX;

  FEX_CONFIG_OPT(EnableCodeCacheValidation, ENABLECODECACHEVALIDATION);

  DecodedBlockStatus DecodeInstructionImpl(uint64_t PC);
  DecodedBlockStatus DecodeInstruction(uint64_t PC);

  void BranchTargetInMultiblockRange();
  bool IsBranchMonoTailcall(uint64_t NumInstructions) const;
  bool InstCanContinue() const;

  void AddBranchTarget(uint64_t Target);

  // Highball: whether this unit should leave at Target because it was translated before (KnownBlocks)
  bool EndAtKnownBlock(uint64_t Target);
  bool UseKnownBlocks {};
  bool EntryKnown {};

  void DetectDataMasks(uint64_t OpAddress, DecodedBlocks& Block);
  void PruneInlinedBranchDataMasks();

  // Check for the number of bytes that are able to be decoded as executable
  // Size: Returns Size if able to decode all bytes.
  // Negative: Number of bytes that failed to decode.
  int32_t CheckRangeExecutable(uint64_t Address, uint64_t Size);

  uint8_t ReadByte();
  std::optional<uint8_t> PeekByte(uint8_t Offset);
  std::pair<uint64_t, bool> ReadData(uint8_t Size);

  void SkipBytes(uint8_t Size) {
    InstructionSize += Size;
  }

  DecodedBlockStatus NormalOp(const FEXCore::X86Tables::X86InstInfo* Info, uint16_t Op, DecodedHeader Options = {});
  DecodedBlockStatus NormalOpHeader(const FEXCore::X86Tables::X86InstInfo* Info, uint16_t Op);

  void DecodeREXIfValid(int8_t ExpectedOffset = -1);

  static constexpr size_t DefaultDecodedBufferSize = 0x10000;
  FEXCore::X86Tables::DecodedInst* DecodedBuffer {};
  Utils::PoolBufferWithTimedRetirement<FEXCore::X86Tables::DecodedInst*, 5000, 500> PoolObject;
  size_t DecodedSize {};
  uint64_t TotalInstructions {};
  uint64_t CurrentCodePage {};
  bool EntryBlock {};
  bool FinalInstruction {};
  uint64_t MaxInst {};
  bool Paused {};
  int64_t BlockResume = -1;
  uint64_t PCOffset {};
  uint64_t BlockStartOffset {};
  bool EraseBlock {};

  uint8_t LastFieldReadOffset;
  uint8_t LastFieldReadSize;

  uint64_t ExecutableRangeBase {};
  uint64_t ExecutableRangeEnd {};
  bool ExecutableRangeWritable {};
  bool FastDecodeInRange {};
  bool EntryWritable {};
  bool EntryHot {};
  bool HitNonExecutableRange {};
  bool HitBadRelocation {};
  uint32_t HitBreakpoint {~0U};

  struct DecodeStream {
    // Original instruction stream RIP location.
    const uint8_t* InstStream;

    // Adjusted location for FEX actually decodes from.
    const uint8_t* AdjustedInstStream;

    DecodeStream& operator-=(size_t offset) noexcept {
      InstStream -= offset;
      AdjustedInstStream -= offset;
      return *this;
    }

    DecodeStream& operator+=(size_t offset) noexcept {
      InstStream += offset;
      AdjustedInstStream += offset;
      return *this;
    }
  };

  DecodeStream InstStream;
  IR::OpSize GetGPROpSize() const {
    return BlockInfo.Is64BitMode ? IR::OpSize::i64Bit : IR::OpSize::i32Bit;
  }

  static constexpr size_t MAX_INST_SIZE = 15;
  uint8_t InstructionSize {};
  // Contains the full decoded instruction, unless it is a `Thunk` instruction.
  std::array<uint8_t, MAX_INST_SIZE> Instruction;

  // Where each decoded instruction was read from and its bytes as they were read, in decode order
  fextl::vector<std::pair<const uint8_t*, size_t>> DecodedCode; // Consecutive instructions are one entry
  bool FailedDecode {};
  fextl::vector<uint8_t> DecodedCodeBytes;
  uint8_t LastEscapePrefix {};
  FEXCore::X86Tables::DecodedInst* DecodeInst;

  // This is for multiblock data tracking
  uint64_t EntryPoint {};
  uint64_t MaxCondBranchForward {};
  uint64_t MaxCondBranchBackwards {~0ULL};
  uint64_t SectionMaxAddress {~0ULL};
  uint64_t SectionMinAddress {};
  uint64_t NextBlockStartAddress {~0ULL};

  DecodedBlockInformation BlockInfo;
  FlatSortedSet CurrentBlockTargets;
  FlatMinSet BlocksToDecode;
  FlatSortedSet VisitedBlocks;
  fextl::set<uint64_t>* ExternalBranches {nullptr};

  const fextl::robin_map<uint32_t, GuestRelocationType>* Relocations {nullptr};

  // ModRM rm decoding
  using DecodeModRMPtr = void (FEXCore::Frontend::Decoder::*)(X86Tables::DecodedOperand* Operand, X86Tables::ModRMDecoded ModRM);
  void DecodeModRM_16(X86Tables::DecodedOperand* Operand, X86Tables::ModRMDecoded ModRM);
  void DecodeModRM_64(X86Tables::DecodedOperand* Operand, X86Tables::ModRMDecoded ModRM);

  static constexpr std::array<DecodeModRMPtr, 2> DecodeModRMs_Disp {
    &FEXCore::Frontend::Decoder::DecodeModRM_64,
    &FEXCore::Frontend::Decoder::DecodeModRM_16,
  };

  const std::array<X86Tables::X86InstInfo, X86Tables::MAX_X87_TABLE_SIZE>* X87Table;

  const std::array<X86Tables::X86InstInfo, X86Tables::MAX_VEX_TABLE_SIZE>* VEXTable {};
  const std::array<X86Tables::X86InstInfo, X86Tables::MAX_VEX_GROUP_TABLE_SIZE>* VEXTableGroup {};

  const DecodeStream AdjustAddrForSpecialRegion(const uint8_t* _InstStream, uint64_t EntryPoint, uint64_t RIP);
};
} // namespace FEXCore::Frontend
