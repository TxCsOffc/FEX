// SPDX-License-Identifier: MIT
/*
$info$
category: glue ~ Logic that binds various parts together
meta: glue|driver ~ Emulation mainloop related glue logic
tags: glue|driver
desc: Glues Frontend, OpDispatcher and IR Opts & Compilation, LookupCache, Dispatcher and provides the Execution loop entrypoint
$end_info$
*/

#include <cstdint>
#ifdef ZYDIS_DISASSEMBLER
#include <Zydis/Zydis.h>
#endif
#include "Interface/Core/ArchHelpers/Arm64Emitter.h"
#include "Interface/Core/LookupCache.h"
#include "Interface/Core/CPUBackend.h"
#include "Interface/Core/CPUID.h"
#include "Interface/Core/Frontend.h"
#include "Interface/Core/OpcodeDispatcher.h"
#include "Interface/Core/JIT/JITClass.h"
#include "Interface/Core/Dispatcher/Dispatcher.h"
#include "Interface/Core/X86Tables/X86Tables.h"
#include <Interface/GDBJIT/GDBJIT.h>
#include "Interface/IR/IR.h"
#include "Interface/IR/IREmitter.h"
#include "Interface/IR/Passes/RegisterAllocationPass.h"
#include "Interface/IR/Passes.h"
#include "Interface/IR/PassManager.h"
#include "Interface/IR/RegisterAllocationData.h"
#include "Utils/Allocator.h"
#include "Utils/Allocator/HostAllocator.h"
#include "Utils/crc32.h"
#include <FEXCore/Utils/SpinWaitLock.h>
#include "Utils/variable_length_integer.h"

#include <FEXCore/Config/Config.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/CoreState.h>
#include <FEXCore/Core/SignalDelegator.h>
#include <FEXCore/Core/Thunks.h>
#include <FEXCore/Core/X86Enums.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/HLE/SourcecodeResolver.h>
#include <FEXCore/Utils/Allocator.h>
#include <FEXCore/Utils/Event.h>
#include <FEXCore/Utils/File.h>
#include <FEXCore/Utils/LogManager.h>
#include "FEXCore/Utils/SignalScopeGuards.h"
#include <FEXCore/Utils/Threads.h>
#include <FEXCore/Utils/Profiler.h>
#include <FEXCore/Utils/SHMStats.h>
#include <FEXCore/fextl/fmt.h>
#include <FEXCore/fextl/memory.h>
#include <FEXCore/fextl/set.h>
#include <FEXCore/fextl/sstream.h>
#include <FEXCore/fextl/vector.h>
#include <FEXHeaderUtils/Syscalls.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <fcntl.h>
#include <functional>
#include <mutex>
#include <queue>
#include <shared_mutex>
#include <signal.h>
#include <stdio.h>
#include <string_view>
#include <sys/stat.h>
#include <type_traits>
#include <unistd.h>
#include <unordered_map>
#include <cstring>
#include <utility>
#include <xxhash.h>
#include <cstdlib>

// x87 instructions that execute without checking for a pending unmasked exception (the FN* forms and FNOP);
// every other x87 instruction and FWAIT delivers a pending #MF first
static bool IsWaitingX87Instruction(const FEXCore::X86Tables::X86InstInfo* Info) {
  using namespace FEXCore::X86Tables;
  const bool InX87Table = (Info >= X87F80Ops.data() && Info < X87F80Ops.data() + X87F80Ops.size()) ||
                          (Info >= X87F64Ops.data() && Info < X87F64Ops.data() + X87F64Ops.size());
  if (!InX87Table || !Info->Name) {
    return false;
  }
  static constexpr const char* NoWait[] = {"FNSTENV", "FNSTCW", "FNCLEX", "FNINIT", "FNSAVE", "FNSTSW", "FNOP"};
  for (auto Name : NoWait) {
    if (!strcmp(Info->Name, Name)) {
      return false;
    }
  }
  return true;
}

#ifdef _WIN32
namespace FEXCore::CPU {
bool SeedHostRNG();
}
#endif

namespace FEXCore::Context {
void (*HbJitWriteFn)(bool Enable) = nullptr;
bool HbLazyAFP = false;

#ifdef ARCHITECTURE_arm64ec
// Private profiling data, separate from the versioned shared statistics layout.
// Rows retain their first thread owner; collisions discard diagnostics only.
alignas(64) std::array<std::atomic<uint64_t>, 272> FastLegacyUDStats[256] {};
std::atomic<uint64_t> FastLegacyUDStatsCollisions {};
#endif
ContextImpl::ContextImpl(const FEXCore::HostFeatures& Features)
  : HostFeatures {Features}
  , CPUID {this}
  , CodeCache {*this} {
  if (!Config.Is64BitMode()) {
    // When operating in 32-bit mode, the virtual memory we care about is only the lower 32-bits.
    Config.VirtualMemSize = 1ULL << 32;
  }

  if (Config.BlockJITNaming() || Config.GlobalJITNaming() || Config.LibraryJITNaming()) {
    // Only initialize symbols file if enabled. Ensures we don't pollute /tmp with empty files.
    Symbols.InitFile(Features.ProcessPID);
  }

  uint64_t FrequencyCounter = FEXCore::GetCycleCounterFrequency();
  if (FrequencyCounter && FrequencyCounter < FEXCore::Context::TSC_SCALE_MAXIMUM && Config.SmallTSCScale()) {
    // Scale TSC until it is at the minimum required.
    while (FrequencyCounter < FEXCore::Context::TSC_SCALE_MAXIMUM) {
      FrequencyCounter <<= 1;
      ++Config.TSCScale;
    }
  }

  // Track atomic TSO emulation configuration.
  UpdateAtomicTSOEmulationConfig();

#ifndef _WIN32
  // Check if the kernel supports getrandom().
  uint64_t Probe {};
  HostRNGAvailable = FHU::Syscalls::getrandom(&Probe, sizeof(Probe), 0) == sizeof(Probe);
#else
  HostRNGAvailable = FEXCore::CPU::SeedHostRNG();
#endif

  DiskCache.Init(this);

  // Highball (diagnosis): the repeat-compile table, only when the profile counters are on
  if (const char* Stats = getenv("FEX_PROFILESTATS"); Stats && Stats[0] == '1') {
    HbCompiledRips.resize(size_t {1} << 22);
    HbCompiledMaps.resize(size_t {1} << 22);
    HbCompiledHashes.resize(size_t {1} << 22);
  }
}

struct GetFrameBlockInfoResult {
  const CPU::CPUBackend::JITCodeHeader* InlineHeader;
  const CPU::CPUBackend::JITCodeTail* InlineTail;
};
static GetFrameBlockInfoResult GetFrameBlockInfo(FEXCore::Core::CpuStateFrame* Frame) {
  const uint64_t BlockBegin = Frame->State.InlineJITBlockHeader;
  auto InlineHeader = reinterpret_cast<const CPU::CPUBackend::JITCodeHeader*>(BlockBegin);

  if (InlineHeader) {
    auto InlineTail = reinterpret_cast<const CPU::CPUBackend::JITCodeTail*>(Frame->State.InlineJITBlockHeader + InlineHeader->OffsetToBlockTail);
    return {InlineHeader, InlineTail};
  }

  return {InlineHeader, nullptr};
}

bool ContextImpl::IsAddressInCurrentBlock(FEXCore::Core::InternalThreadState* Thread, uint64_t Address, uint64_t Size) {
  auto [_, InlineTail] = GetFrameBlockInfo(Thread->CurrentFrame);
  return InlineTail && (Address + Size > InlineTail->RIP && Address < InlineTail->RIP + InlineTail->GuestSize);
}

bool ContextImpl::IsCurrentBlockSingleInst(FEXCore::Core::InternalThreadState* Thread) {
  auto [_, InlineTail] = GetFrameBlockInfo(Thread->CurrentFrame);
  return InlineTail && InlineTail->SingleInst;
}

uint64_t ContextImpl::GetGuestBlockEntry(FEXCore::Core::InternalThreadState* Thread) {
  auto [_, InlineTail] = GetFrameBlockInfo(Thread->CurrentFrame);
  return InlineTail ? InlineTail->RIP : 0;
}

uint64_t ContextImpl::RestoreRIPFromHostPC(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPC) {
  const auto Frame = Thread->CurrentFrame;
  const uint64_t BlockBegin = Frame->State.InlineJITBlockHeader;
  auto [InlineHeader, InlineTail] = GetFrameBlockInfo(Thread->CurrentFrame);

  if (InlineHeader) {
    // Check if the host PC is currently within a code block.
    // If it is then RIP can be reconstructed from the beginning of the code block.
    // This is currently as close as FEX can get RIP reconstructions.
    if (HostPC >= reinterpret_cast<uint64_t>(BlockBegin) && HostPC < reinterpret_cast<uint64_t>(BlockBegin + InlineTail->Size)) {

      auto RIPEntry =
        reinterpret_cast<const uint8_t*>(Frame->State.InlineJITBlockHeader + InlineHeader->OffsetToBlockTail + InlineTail->OffsetToRIPEntries);

      // Reconstruct RIP from JIT entries for this block.
      uint64_t StartingHostPC = BlockBegin;
      uint64_t StartingGuestRIP = InlineTail->RIP;

      for (uint32_t i = 0; i < InlineTail->NumberOfRIPEntries; ++i) {
        auto Offset = FEXCore::Utils::vl64pair::Decode(RIPEntry);
        RIPEntry += Offset.Size;
        if (HostPC >= (StartingHostPC + Offset.IntegerARMPC)) {
          // We are beyond this entry, keep going forward.
          StartingHostPC += Offset.IntegerARMPC;
          StartingGuestRIP += Offset.IntegerX86RIP;
        } else {
          // Passed where the Host PC is at. Break now.
          break;
        }
      }
      return StartingGuestRIP;
    }
  }

  // Fallback to what is stored in the RIP currently.
  return Frame->State.rip;
}

bool ContextImpl::RestoreStringOpProgressFromHostPC(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPC, const uint64_t* HostGPRs) {
  // REP MOVS/STOS run as one loop over copies of RCX/RSI/RDI, which only change once it ends, so a fault part way
  // through finds them at the first iteration. x86 reports the iteration that faulted and continues from there; a
  // restart from the first one would redo an overlapping copy (memmove) from source bytes it already overwrote. The
  // loop's destination pointer gives the iteration it reached: the faulting element, or the start of the faulting
  // 32-byte block, which the continued instruction redoes (the block loops only run when |dst - src| >= 32).
  const auto Frame = Thread->CurrentFrame;
  auto [InlineHeader, InlineTail] = GetFrameBlockInfo(Frame);
  const uint64_t BlockBegin = Frame->State.InlineJITBlockHeader;
  if (!InlineHeader || HostPC < BlockBegin || HostPC >= BlockBegin + InlineTail->Size || (HostPC & 3)) {
    return false;
  }

  const auto Access = CPU::DecodeStringLoopAccess(reinterpret_cast<const uint32_t*>(HostPC));
  if (!Access) {
    return false;
  }

  // The guest instruction: legacy prefixes (REP/REPNE required, no address size override), REX, then MOVS or STOS
  auto& State = Frame->State;
  const auto* Code = reinterpret_cast<const uint8_t*>(State.rip);
  bool Rep = false, OpSize16 = false, RexW = false;
  size_t i = 0;
  for (; i < 14; ++i) {
    const uint8_t Byte = Code[i];
    if (Byte == 0xf2 || Byte == 0xf3) {
      Rep = true;
    } else if (Byte == 0x66) {
      OpSize16 = true;
    } else if (Byte != 0x26 && Byte != 0x2e && Byte != 0x36 && Byte != 0x3e && Byte != 0x64 && Byte != 0x65) {
      break;
    }
  }
  if ((Code[i] & 0xf0) == 0x40) {
    RexW = Code[i] & 8;
    ++i;
  }
  const uint8_t Opcode = Code[i];
  if (!Rep || (Opcode != 0xa4 && Opcode != 0xa5 && Opcode != 0xaa && Opcode != 0xab)) {
    return false;
  }
  const bool Movs = Opcode == 0xa4 || Opcode == 0xa5;
  const uint64_t ElementSize = (Opcode & 1) ? (RexW ? 8 : OpSize16 ? 2 : 4) : 1;
  if ((!Movs && !Access->Store) || (!Access->Block && Access->AccessSize != ElementSize)) {
    return false;
  }

  const uint64_t Dst = HostGPRs[CPU::TMP2.Idx()];
  const uint64_t Current = Access->Block && Access->Direction < 0 ? Dst + 32 - ElementSize : Dst;
  auto& RCX = State.gregs[X86State::REG_RCX];
  auto& RSI = State.gregs[X86State::REG_RSI];
  auto& RDI = State.gregs[X86State::REG_RDI];
  const uint64_t Done = Access->Direction > 0 ? Current - RDI : RDI - Current;
  if (Done % ElementSize || Done / ElementSize > RCX) {
    return false;
  }

  RCX -= Done / ElementSize;
  RDI = Access->Direction > 0 ? RDI + Done : RDI - Done;
  if (Movs) {
    RSI = Access->Direction > 0 ? RSI + Done : RSI - Done;
  }
  return true;
}

void ContextImpl::SetDebugRegisters(FEXCore::Core::InternalThreadState* Thread, const uint64_t* DR, uint64_t DR7) {
  auto& State = Thread->CurrentFrame->State;
  // The bits Windows keeps: local enables, LE, R/W and LEN
  DR7 &= X86State::DR7_LEGAL_MASK;
  memcpy(State.dr, DR, sizeof(State.dr));
  State.dr7 = DR7;

  const auto Breakpoints = X86State::DebugBreakpoints::FromRegisters(State.dr, DR7);
  if (Breakpoints == Thread->DebugBreakpoints) {
    return;
  }
  const bool WasActive = Thread->DebugBreakpoints.Active();
  Thread->DebugBreakpoints = Breakpoints;
  Thread->CurrentFrame->DebugWatchHit = 0;

  // Blocks compiled with the previous breakpoints are stale. Compiled code is shared between threads, so a thread
  // with breakpoints moves to a code buffer of its own: no other thread runs its instrumented blocks and it runs
  // no block compiled without them. It keeps that buffer afterwards (going back would start a new shared
  // generation and flush every thread's cache).
  if (Breakpoints.Active() && !WasActive) {
    Thread->CPUBackend->SetPrivateCodeBuffer(true);
    ClearCodeCache(Thread, true);
  } else {
    ClearCodeCache(Thread, false);
  }
}

uint32_t ContextImpl::ReconstructCompactedEFLAGS(FEXCore::Core::InternalThreadState* Thread, bool WasInJIT, const uint64_t* HostGPRs,
                                                 uint64_t PSTATE) {
  const auto Frame = Thread->CurrentFrame;
  uint32_t EFLAGS {};

  // Currently these flags just map 1:1 inside of the resulting value.
  for (size_t i = 0; i < FEXCore::Core::CPUState::NUM_EFLAG_BITS; ++i) {
    switch (i) {
    case X86State::RFLAG_CF_RAW_LOC:
    case X86State::RFLAG_PF_RAW_LOC:
    case X86State::RFLAG_AF_RAW_LOC:
    case X86State::RFLAG_TF_RAW_LOC:
    case X86State::RFLAG_ZF_RAW_LOC:
    case X86State::RFLAG_SF_RAW_LOC:
    case X86State::RFLAG_OF_RAW_LOC:
    case X86State::RFLAG_DF_RAW_LOC:
      // Intentionally do nothing.
      // These contain multiple bits which can corrupt other members when compacted.
      break;
    default: EFLAGS |= uint32_t {Frame->State.flags[i]} << i; break;
    }
  }

  uint32_t Packed_NZCV {};
  if (WasInJIT) {
    // If we were in the JIT then NZCV is in the CPU's PSTATE object.
    // Packed in to the same bit locations as RFLAG_NZCV_LOC.
    Packed_NZCV = PSTATE;

    // If we were in the JIT then PF and AF are in registers.
    // Move them to the CPUState frame now.
    Frame->State.pf_raw = HostGPRs[CPU::REG_PF.Idx()];
    Frame->State.af_raw = HostGPRs[CPU::REG_AF.Idx()];
  } else {
    // If we were not in the JIT then the NZCV state is stored in the CPUState RFLAG_NZCV_LOC.
    // SF/ZF/CF/OF are packed in a 32-bit value in RFLAG_NZCV_LOC.
    memcpy(&Packed_NZCV, &Frame->State.flags[X86State::RFLAG_NZCV_LOC], sizeof(Packed_NZCV));
  }

  uint32_t OF = (Packed_NZCV >> IR::OpDispatchBuilder::IndexNZCV(X86State::RFLAG_OF_RAW_LOC)) & 1;
  uint32_t CF = (Packed_NZCV >> IR::OpDispatchBuilder::IndexNZCV(X86State::RFLAG_CF_RAW_LOC)) & 1;
  uint32_t ZF = (Packed_NZCV >> IR::OpDispatchBuilder::IndexNZCV(X86State::RFLAG_ZF_RAW_LOC)) & 1;
  uint32_t SF = (Packed_NZCV >> IR::OpDispatchBuilder::IndexNZCV(X86State::RFLAG_SF_RAW_LOC)) & 1;

  // CF is inverted in our representation, undo the invert here.
  CF ^= 1;

  // Pack in to EFLAGS
  EFLAGS |= OF << X86State::RFLAG_OF_RAW_LOC;
  EFLAGS |= CF << X86State::RFLAG_CF_RAW_LOC;
  EFLAGS |= ZF << X86State::RFLAG_ZF_RAW_LOC;
  EFLAGS |= SF << X86State::RFLAG_SF_RAW_LOC;

  // PF calculation is deferred, calculate it now.
  // Popcount the 8-bit flag and then extract the lower bit.
  uint32_t PFByte = Frame->State.pf_raw & 0xff;
  uint32_t PF = std::popcount(PFByte ^ 1) & 1;
  EFLAGS |= PF << X86State::RFLAG_PF_RAW_LOC;

  // AF calculation is deferred, calculate it now.
  // XOR with PF byte and extract bit 4.
  uint32_t AF = ((Frame->State.af_raw ^ PFByte) & (1 << 4)) ? 1 : 0;
  EFLAGS |= AF << X86State::RFLAG_AF_RAW_LOC;

  uint8_t TFByte = Frame->State.flags[X86State::RFLAG_TF_RAW_LOC];
  EFLAGS |= (TFByte & 1) << X86State::RFLAG_TF_RAW_LOC;

  // DF is pretransformed, undo the transform from 1/-1 back to 0/1
  uint8_t DFByte = Frame->State.flags[X86State::RFLAG_DF_RAW_LOC];
  if (DFByte & 0x80) {
    EFLAGS |= 1 << X86State::RFLAG_DF_RAW_LOC;
  }

  // Only the architectural bits: flags[] also stores the packed NZCV at bytes 24-27, which the loop above shifted in.
  // Bits 3, 5, 15 and 22-31 read as 0 on x86.
  return EFLAGS & 0x003F7FD7;
}

void ContextImpl::ReconstructXMMRegisters(const FEXCore::Core::InternalThreadState* Thread, __uint128_t* XMM_Low, __uint128_t* YMM_High) {
  const size_t MaximumRegisters = Config.Is64BitMode ? FEXCore::Core::CPUState::NUM_XMMS : 8;

  if (YMM_High != nullptr && HostFeatures.SupportsAVX()) {
    const bool SupportsConvergedRegisters = HostFeatures.SupportsSVE256();

    if (SupportsConvergedRegisters) {
      ///< Output wants to de-interleave
      for (size_t i = 0; i < MaximumRegisters; ++i) {
        memcpy(&XMM_Low[i], &Thread->CurrentFrame->State.xmm.avx.data[i][0], sizeof(__uint128_t));
        memcpy(&YMM_High[i], &Thread->CurrentFrame->State.xmm.avx.data[i][2], sizeof(__uint128_t));
      }
    } else {
      ///< Matches what FEX wants with non-converged registers
      for (size_t i = 0; i < MaximumRegisters; ++i) {
        memcpy(&XMM_Low[i], &Thread->CurrentFrame->State.xmm.sse.data[i][0], sizeof(__uint128_t));
        memcpy(&YMM_High[i], &Thread->CurrentFrame->State.avx_high[i][0], sizeof(__uint128_t));
      }
    }
  } else {
    // Only support SSE, no AVX here, even if requested.
    memcpy(XMM_Low, Thread->CurrentFrame->State.xmm.sse.data, MaximumRegisters * sizeof(__uint128_t));
  }
}

void ContextImpl::SetXMMRegistersFromState(FEXCore::Core::InternalThreadState* Thread, const __uint128_t* XMM_Low, const __uint128_t* YMM_High) {
  const size_t MaximumRegisters = Config.Is64BitMode ? FEXCore::Core::CPUState::NUM_XMMS : 8;
  if (YMM_High != nullptr && HostFeatures.SupportsAVX()) {
    const bool SupportsConvergedRegisters = HostFeatures.SupportsSVE256();

    if (SupportsConvergedRegisters) {
      ///< Output wants to de-interleave
      for (size_t i = 0; i < MaximumRegisters; ++i) {
        memcpy(&Thread->CurrentFrame->State.xmm.avx.data[i][0], &XMM_Low[i], sizeof(__uint128_t));
        memcpy(&Thread->CurrentFrame->State.xmm.avx.data[i][2], &YMM_High[i], sizeof(__uint128_t));
      }
    } else {
      ///< Matches what FEX wants with non-converged registers
      for (size_t i = 0; i < MaximumRegisters; ++i) {
        memcpy(&Thread->CurrentFrame->State.xmm.sse.data[i][0], &XMM_Low[i], sizeof(__uint128_t));
        memcpy(&Thread->CurrentFrame->State.avx_high[i][0], &YMM_High[i], sizeof(__uint128_t));
      }
    }
  } else {
    // Only support SSE, no AVX here, even if requested.
    memcpy(Thread->CurrentFrame->State.xmm.sse.data, XMM_Low, MaximumRegisters * sizeof(__uint128_t));
  }
}

void ContextImpl::SetFlagsFromCompactedEFLAGS(FEXCore::Core::InternalThreadState* Thread, uint32_t EFLAGS) {
  const auto Frame = Thread->CurrentFrame;
  for (size_t i = 0; i < FEXCore::Core::CPUState::NUM_EFLAG_BITS; ++i) {
    switch (i) {
    case X86State::RFLAG_OF_RAW_LOC:
    case X86State::RFLAG_CF_RAW_LOC:
    case X86State::RFLAG_ZF_RAW_LOC:
    case X86State::RFLAG_SF_RAW_LOC:
      // Intentionally do nothing.
      break;
    case X86State::RFLAG_AF_RAW_LOC:
      // AF stored in bit 4 in our internal representation. It is also
      // XORed with byte 4 of the PF byte, but we write that as zero here so
      // we don't need any special handling for that.
      Frame->State.af_raw = (EFLAGS & (1U << i)) ? (1 << 4) : 0;
      break;
    case X86State::RFLAG_PF_RAW_LOC:
      // PF is inverted in our internal representation.
      Frame->State.pf_raw = (EFLAGS & (1U << i)) ? 0 : 1;
      break;
    case X86State::RFLAG_DF_RAW_LOC:
      // DF is encoded as 1/-1
      Frame->State.flags[i] = (EFLAGS & (1U << i)) ? 0xff : 1;
      break;
    default: Frame->State.flags[i] = (EFLAGS & (1U << i)) ? 1 : 0; break;
    }
  }

  // Calculate packed NZCV. Note CF is inverted.
  uint32_t Packed_NZCV {};
  Packed_NZCV |= (EFLAGS & (1U << X86State::RFLAG_OF_RAW_LOC)) ? 1U << IR::OpDispatchBuilder::IndexNZCV(X86State::RFLAG_OF_RAW_LOC) : 0;
  Packed_NZCV |= (EFLAGS & (1U << X86State::RFLAG_CF_RAW_LOC)) ? 0 : 1U << IR::OpDispatchBuilder::IndexNZCV(X86State::RFLAG_CF_RAW_LOC);
  Packed_NZCV |= (EFLAGS & (1U << X86State::RFLAG_ZF_RAW_LOC)) ? 1U << IR::OpDispatchBuilder::IndexNZCV(X86State::RFLAG_ZF_RAW_LOC) : 0;
  Packed_NZCV |= (EFLAGS & (1U << X86State::RFLAG_SF_RAW_LOC)) ? 1U << IR::OpDispatchBuilder::IndexNZCV(X86State::RFLAG_SF_RAW_LOC) : 0;
  memcpy(&Frame->State.flags[X86State::RFLAG_NZCV_LOC], &Packed_NZCV, sizeof(Packed_NZCV));

  // Reserved, Read-As-1, Write-as-1
  Frame->State.flags[X86State::RFLAG_RESERVED_LOC] = 1;
  // Interrupt Flag. Can't be written by CPL-3 userland.
  Frame->State.flags[X86State::RFLAG_IF_LOC] = 1;
}

bool ContextImpl::InitCore() {
  if (CodeCache.IsGeneratingCache || FEXCore::Config::Get_ENABLECODECACHINGWIP()) {
    // Start with a larger code buffer to avoid resizes that would discard code
    StartMaximalCodeBuffer();
  }

  // Initialize the CPU core signal handlers & DispatcherConfig
  Dispatcher = FEXCore::CPU::Dispatcher::Create(this);

  // Set up the SignalDelegator config since core is initialized.
  SignalDelegation->SetConfig(Dispatcher->MakeSignalDelegatorConfig());

  if (Config.GdbServer) {
    // If gdbserver is enabled then this needs to be enabled.
    Config.NeedsPendingInterruptFaultCheck = true;
  }

  if constexpr (BLOCK_DEBUGGING) {
    // If the developer wants to do any single-stepping points or watch points.
    // Add them here.
    //
    // eg:
    // BlockDebuggerTracker.AllTargetSingleStep();
    // BlockDebuggerTracker.AddSingleStepTarget(0x14000'0000ULL);
    // BlockDebuggerTracker.AddWriteWatchPoint(0x420BA5ED);
  }

  return true;
}

void ContextImpl::HandleCallback(FEXCore::Core::InternalThreadState* Thread, uint64_t RIP) {
  static_cast<ContextImpl*>(Thread->CTX)->Dispatcher->ExecuteJITCallback(Thread->CurrentFrame, RIP);
}

void ContextImpl::ExecuteThread(FEXCore::Core::InternalThreadState* Thread) {
  // Update the thread pointer for Thunk return to the latest.
  Thread->CurrentFrame->Pointers.ThunkCallbackRet = SignalDelegation->GetThunkCallbackRET();

  Dispatcher->ExecuteDispatch(Thread->CurrentFrame);

  // If it is the parent thread that died then just leave
  // TODO: This doesn't make sense when the parent thread doesn't outlive its children
}

void ContextImpl::InitializeCompiler(FEXCore::Core::InternalThreadState* Thread) {
  Thread->OpDispatcher = fextl::make_unique<FEXCore::IR::OpDispatchBuilder>(this, Thread);
  Thread->OpDispatcher->SetMultiblock(Config.Multiblock);
  Thread->LookupCache = fextl::make_unique<FEXCore::LookupCache>(this);
  Thread->FrontendDecoder = fextl::make_unique<FEXCore::Frontend::Decoder>(Thread);
  Thread->PassManager = fextl::make_unique<FEXCore::IR::PassManager>(this);

  Thread->CurrentFrame->State.L1Pointer = Thread->LookupCache->GetL1Pointer();
  Thread->CurrentFrame->State.L1Mask = Thread->LookupCache->GetScaledL1PointerMask();

  Thread->CurrentFrame->Pointers.L2Pointer = Thread->LookupCache->GetPagePointer();

  Dispatcher->InitThreadPointers(Thread);

  // Create CPU backend
  Thread->CPUBackend = FEXCore::CPU::CreateArm64JITCore(this, Thread);

  // We finalize *after* the CPU backend is initialized, as the CPU backend will
  // provide necessary register information to the register allocation pass.
  Thread->PassManager->Finalize();
}

FEXCore::Core::InternalThreadState* ContextImpl::CreateThread(const FEXCore::Core::CPUState* NewThreadState) {
  FEXCore::Core::InternalThreadState* Thread = new FEXCore::Core::InternalThreadState {
    .CTX = this,
  };
  FEXCore::Allocator::VirtualName("FEXMem_ThreadState", Thread, sizeof(*Thread));

  // Copy over the new thread state to the new object
  if (NewThreadState) {
    memcpy(&Thread->CurrentFrame->State, NewThreadState, sizeof(FEXCore::Core::CPUState));
  }

  // Set up the thread manager state
  Thread->CurrentFrame->Thread = Thread;

  InitializeCompiler(Thread);

  Thread->CurrentFrame->State.DeferredSignalRefCount.Store(0);

  if (Config.BlockJITNaming() || Config.GlobalJITNaming() || Config.LibraryJITNaming()) {
    // Allocate a JIT symbol buffer only if enabled.
    Thread->SymbolBuffer = JITSymbols::AllocateBuffer();
  }

  return Thread;
}

void ContextImpl::DestroyThread(FEXCore::Core::InternalThreadState* Thread) {
  FEXCore::Allocator::VirtualProtect(&Thread->InterruptFaultPage, sizeof(Thread->InterruptFaultPage),
                                     Allocator::ProtectOptions::Read | Allocator::ProtectOptions::Write);
  delete Thread;
}

#ifndef _WIN32
void ContextImpl::UnlockAfterFork(FEXCore::Core::InternalThreadState* LiveThread, bool Child) {
  DiskCache.UnlockAfterFork(LiveThread, Child);
  Allocator::UnlockAfterFork(LiveThread, Child);

  Profiler::PostForkAction(Child);
  if (Child) {
    if (CodeMapWriter) {
      CodeMapWriter->ResetAfterFork();
    }

    CodeInvalidationMutex.StealAndDropActiveLocks();
    if (Config.StrictInProcessSplitLocks) {
      StrictSplitLockMutex = 0;
    }
  } else {
    CodeInvalidationMutex.unlock();
    if (Config.StrictInProcessSplitLocks) {
      FEXCore::Utils::SpinWaitLock::unlock(&StrictSplitLockMutex);
    }
  }
}

void ContextImpl::LockBeforeFork(FEXCore::Core::InternalThreadState* Thread) {
  CodeInvalidationMutex.lock();
  Allocator::LockBeforeFork(Thread);
  if (Config.StrictInProcessSplitLocks) {
    FEXCore::Utils::SpinWaitLock::lock(&StrictSplitLockMutex);
  }

  DiskCache.LockBeforeFork(Thread);
}
#endif

void ContextImpl::OnCodeBufferAllocated(const fextl::shared_ptr<CPU::CodeBuffer>& Buffer) {
  if (Config.GlobalJITNaming()) {
    Symbols.RegisterJITSpace(Buffer->GetBufferBase(), Buffer->TotalAllocationSize());
  }

  {
    std::scoped_lock lk {CodeBufferListLock};
    CodeBufferList.emplace_back(Buffer);
  }
}

void ContextImpl::ClearCodeCache(FEXCore::Core::InternalThreadState* Thread, bool NewCodeBuffer) {
  FEXCORE_PROFILE_INSTANT("ClearCodeCache");
  // Highball (diagnosis): code cache clears, in the native-undecodable slot (unused without the store replay)
  if (Thread->ThreadStats) {
    Thread->ThreadStats->AccumulatedSMCNativeUndec++;
  }

  if (NewCodeBuffer) {
    // Allocate new CodeBuffer + L3 LookupCache and clear L1+L2 caches
    Thread->CPUBackend->ClearCache();
  } else {
    // Clear L1+L2 cache of this thread, and clear L3 cache across any threads using it
    auto lk = Thread->LookupCache->AcquireWriteLock();
    Thread->LookupCache->ClearCache(lk);
  }
  Allocator::VirtualDontNeed(Thread->CallRetStackBase, FEXCore::Core::InternalThreadState::CALLRET_STACK_SIZE);
}

static void IRDumper(FEXCore::Core::InternalThreadState* Thread, IR::IREmitter* IREmitter, uint64_t GuestRIP) {
  FEXCore::File::File FD = FEXCore::File::File::GetStdERR();
  fextl::ostringstream out;
  auto NewIR = IREmitter->ViewIR();
  FEXCore::IR::Dump(&out, &NewIR);
  fextl::fmt::print(FD, "IR-ShouldDump-{} 0x{:x}:\n{}\n@@@@@\n", NewIR.PostRA() ? "post" : "pre", GuestRIP, out.str());
}

bool ContextImpl::CheckIfBlockIsCacheable(FEXCore::Core::InternalThreadState& Thread, uint64_t GuestRIP, uint64_t MaxInst) {
  return Thread.FrontendDecoder->CheckIfCacheable(Thread, reinterpret_cast<const uint8_t*>(GuestRIP), GuestRIP, MaxInst);
}

// Highball HB_FEX_SMC_INLINE: how many bytes an instruction that failed to decode is checked over when it starts a block on
// an inline page: its legacy and REX prefixes, the opcode with its 0F, 0F 38 or 0F 3A escape, and one byte more (a
// ModRM can make an opcode valid), kept within x86's 15 bytes and within the page (the next one may not be readable).
uint64_t ContextImpl::HbInvalidInstLength(uint64_t Address) {
  const uint64_t Available = std::min<uint64_t>(15, FEXCore::Utils::FEX_PAGE_SIZE - (Address & (FEXCore::Utils::FEX_PAGE_SIZE - 1)));
  const auto* Bytes = reinterpret_cast<const uint8_t*>(Address);
  uint64_t Length = 0;
  while (Length < Available) {
    const uint8_t Byte = Bytes[Length];
    const bool Prefix = Byte == 0x66 || Byte == 0x67 || Byte == 0xF0 || Byte == 0xF2 || Byte == 0xF3 || Byte == 0x2E || Byte == 0x36 ||
                        Byte == 0x3E || Byte == 0x26 || Byte == 0x64 || Byte == 0x65 || (Config.Is64BitMode && (Byte & 0xF0) == 0x40);
    if (!Prefix) {
      break;
    }
    Length++;
  }
  if (Length < Available) {
    const uint8_t Opcode = Bytes[Length++];
    if (Opcode == 0x0F && Length < Available) {
      const uint8_t Escape = Bytes[Length++];
      if ((Escape == 0x38 || Escape == 0x3A) && Length < Available) {
        Length++;
      }
    }
  }
  return std::min(Available, Length + 1);
}

ContextImpl::GenerateIRResult
ContextImpl::GenerateIR(FEXCore::Core::InternalThreadState* Thread, uint64_t GuestRIP, bool ExtendedDebugInfo, uint64_t MaxInst) {
  FEXCORE_PROFILE_SCOPED("GenerateIR");

  Thread->OpDispatcher->ResetWorkingList();

  uint64_t TotalInstructions {0};
  uint64_t TotalInstructionsLength {0};

  bool HasCustomIR {};

  bool WantsDiskCachePatching = DiskCache.IsReadingDiskCache() || DiskCache.IsWritingDiskCache();

  if (HasCustomIRHandlers.load(std::memory_order_relaxed)) {
    std::shared_lock lk(CustomIRMutex);
    auto Handler = CustomIRHandlers.find(GuestRIP);
    if (Handler != CustomIRHandlers.end()) {
      TotalInstructions = 1;
      TotalInstructionsLength = 1;
      Handler->second.Handler(GuestRIP, Thread->OpDispatcher.get());
      HasCustomIR = true;
    }
  }

  if (!HasCustomIR) {
    const auto* GuestCode = reinterpret_cast<const uint8_t*>(GuestRIP);

    Thread->FrontendDecoder->DecodeLoop(GuestCode);

    const auto* BlockInfo = Thread->FrontendDecoder->GetDecodedBlockInfo();
    const auto& CodeBlocks = BlockInfo->Blocks;
    // Highball HB_FEX_SMC_INLINE: a unit touching a page that is not write-protected checks its bytes as it runs
    const bool HbInlineUnit = SMCInlineEnabled() && HbTouchesInlinePage(BlockInfo->CodePages);

    Thread->OpDispatcher->BeginFunction(GuestRIP, &CodeBlocks, BlockInfo->TotalInstructionCount, BlockInfo->Is64BitMode,
                                        AreMonoHacksActive() && MonoBackpatcherBlock.load(std::memory_order_relaxed) == GuestRIP);

    const auto GPRSize = Thread->OpDispatcher->GetGPROpSize();

#ifdef ZYDIS_DISASSEMBLER
    const auto ZydisMachineMode = Config.Is64BitMode ? ZYDIS_MACHINE_MODE_LONG_64 : ZYDIS_MACHINE_MODE_LEGACY_32;
    if (FEXCore::Config::Get_X86DISASSEMBLE()) {
      const uint64_t DecodedMin = Thread->FrontendDecoder->DecodedMinAddress;
      const uint64_t DecodedMax = Thread->FrontendDecoder->DecodedMaxAddress;
      LogMan::Msg::IFmt("Guest x86 Begin (RIP={:#x}, {:#x}-{:#x})", GuestRIP, DecodedMin, DecodedMax);
    }
#endif

    for (size_t j = 0; j < CodeBlocks.size(); ++j) {
      const auto& Block = CodeBlocks[j];

      // Dispatch failures and invalid instructions terminate only the decoded
      // block that contains them. Other block targets in the same multiblock
      // compilation unit are independent entry paths.
      bool HadDispatchError {false};
      bool HadInvalidInst {false};

#ifdef ZYDIS_DISASSEMBLER
      if (FEXCore::Config::Get_X86DISASSEMBLE() && CodeBlocks.size() > 1) {
        LogMan::Msg::IFmt("  Block {} Entry={:#x} NumInsts={}", j, Block.Entry, Block.NumInstructions);
      }
#endif

      bool BlockInForceTSOValidRange = false;
      auto InstForceTSOIt = ForceTSOInstructions.end();
      if (ForceTSOValidRanges.Contains({Block.Entry, Block.Entry + Block.Size})) {
        if (auto It = ForceTSOInstructions.lower_bound(Block.Entry); It != ForceTSOInstructions.end() && *It < Block.Entry + Block.Size) {
          InstForceTSOIt = It;
          BlockInForceTSOValidRange = true;
        }
      }

      // Set the block entry point
      Thread->OpDispatcher->SetNewBlockIfChanged(Block.Entry);

      // Reset any block-specific state
      Thread->OpDispatcher->StartNewBlock();

      const uint64_t InstsInBlock = Block.NumInstructions;
      if (InstsInBlock == 0) {
        // Special case for an empty instruction block.
        Thread->OpDispatcher->ExitFunction(Thread->OpDispatcher->_InlineEntrypointOffset(GPRSize, Block.Entry - GuestRIP));
      }

      uint64_t BlockInstructionsLength {};
      // Highball HB_FEX_SMC_INLINE: the previous instruction wrote guest memory, so the rest of the block is checked
      bool HbCheckAfterWrite = false;
      for (size_t i = 0; i < InstsInBlock; ++i) {
        uint64_t InstAddress = Block.Entry + BlockInstructionsLength;
        const FEXCore::X86Tables::X86InstInfo* TableInfo {nullptr};
        const FEXCore::X86Tables::DecodedInst* DecodedInfo {nullptr};

        TableInfo = Block.DecodedInstructions[i].TableInfo;
        DecodedInfo = &Block.DecodedInstructions[i];

#ifdef ZYDIS_DISASSEMBLER
        if (FEXCore::Config::Get_X86DISASSEMBLE()) {
          const uint8_t* InstBytes = reinterpret_cast<const uint8_t*>(InstAddress);
          ZydisDisassembledInstruction ZydisInst;
          if (ZYAN_SUCCESS(ZydisDisassembleIntel(ZydisMachineMode, InstAddress, InstBytes, DecodedInfo->InstSize, &ZydisInst))) {
            LogMan::Msg::IFmt("    {:#x}: {}", InstAddress, ZydisInst.text);
          } else {
            LogMan::Msg::IFmt("    {:#x}: (decode failed, {} bytes)", InstAddress, DecodedInfo->InstSize);
          }
        }
#endif

        bool IsLocked = DecodedInfo->Flags & FEXCore::X86Tables::DecodeFlags::FLAG_LOCK;

        // Do a partial register cache flush before every instruction. This
        // prevents cross-instruction static register caching, while allowing
        // context load/stores to be optimized within a block. Theoretically,
        // this flush is not required for correctness, all mandatory flushes are
        // included in instruction-specific handlers. Instead, this is a blunt
        // heuristic to make the register cache less aggressive, as the current
        // RA generates bad code in common cases with tied registers otherwise.
        //
        // However, it makes our exception handling behaviour more predictable.
        // It is potentially correctness bearing in that sense, but that is a
        // side effect here and (if that behaviour is required) we should handle
        // that more explicitly later.
        Thread->OpDispatcher->FlushRegisterCache(true);

        // An unmasked SSE/AVX exception traps on the host in the middle of the instruction's code and the fault's RIP
        // is reconstructed from these markers, so every XMM instruction gets one when the traps can be armed
        const bool MayTrapFP = HostFeatures.SupportsFloatExceptions && TableInfo && (TableInfo->Flags & X86Tables::InstFlags::FLAGS_XMM_FLAGS);
        if (ExtendedDebugInfo || MayTrapFP || Thread->OpDispatcher->CanHaveSideEffects(TableInfo, DecodedInfo)) {
          Thread->OpDispatcher->_GuestOpcode(InstAddress - GuestRIP);
        }

        // An instruction breakpoint (Thread->DebugBreakpoints) faults before the instruction runs, unless the context
        // the thread resumed with had RF set for it (CPUState::resume_flag_rip). It is checked where a block starts and
        // the guest state is all in CPUState: a block that reaches a breakpoint instruction ends before it.
        if (const uint8_t Mask = Thread->DebugBreakpoints.ExecMaskAt(InstAddress)) {
          if (i == 0) {
            Thread->OpDispatcher->DebugBreakpointCheck(DecodedInfo, Mask);
          } else {
            Thread->OpDispatcher->ExitFunction(Thread->OpDispatcher->_InlineEntrypointOffset(GPRSize, InstAddress - GuestRIP));
            break;
          }
        }

        // Emits a check that the CheckLength guest bytes at CheckAddress still match what was decoded; on a mismatch the
        // unit's entry is removed and the thread resumes at ResumeAddress through the dispatcher.
        auto EmitCodeCheck = [&](uint64_t CheckAddress, uint64_t CheckLength, uint64_t ResumeAddress) {
          auto ExistingCodePtr = reinterpret_cast<uint8_t*>(CheckAddress);
          auto CheckAddressReg = Thread->OpDispatcher->_EntrypointOffset(GPRSize, CheckAddress - GuestRIP);

          auto Value = FEXCore::Utils::crc32(ExistingCodePtr, CheckLength);
          auto CRC = WantsDiskCachePatching ?
                       Thread->OpDispatcher->_PatchableGuestCRC(IR::OpSize::i64Bit, Value, (int64_t)ExistingCodePtr, CheckLength) :
                       Thread->OpDispatcher->Constant(Value);
          auto CodeChanged = Thread->OpDispatcher->_ValidateCode(CRC, CheckAddressReg, CheckLength);

          auto InvalidateCodeCond = Thread->OpDispatcher->CondJump(CodeChanged);

          auto CurrentBlock = Thread->OpDispatcher->GetCurrentBlock();
          auto CodeWasChangedBlock = Thread->OpDispatcher->CreateNewCodeBlockAtEnd();
          Thread->OpDispatcher->SetTrueJumpTarget(InvalidateCodeCond, CodeWasChangedBlock);

          Thread->OpDispatcher->SetCurrentCodeBlock(CodeWasChangedBlock);
          Thread->OpDispatcher->StartNewBlock();

          // Generate a relocatable entry for invalidation purposes.
          auto EntryToInvalidate = Thread->OpDispatcher->_EntrypointOffset(GPRSize, 0);
          auto NewRIP = Thread->OpDispatcher->_EntrypointOffset(GPRSize, ResumeAddress - GuestRIP);
          // Invalidate and exit the function
          Thread->OpDispatcher->_ThreadRemoveCodeEntry(EntryToInvalidate, NewRIP);

          auto NextOpBlock = Thread->OpDispatcher->CreateNewCodeBlockAfter(CurrentBlock);

          Thread->OpDispatcher->SetFalseJumpTarget(InvalidateCodeCond, NextOpBlock);
          Thread->OpDispatcher->SetCurrentCodeBlock(NextOpBlock);
          Thread->OpDispatcher->StartNewBlock();
        };

        if (Config.SMCChecks == FEXCore::Config::CONFIG_SMC_FULL || Block.ForceFullSMCDetection) {
          EmitCodeCheck(InstAddress, DecodedInfo->InstSize, InstAddress);
        } else if (HbInlineUnit && i == 0) {
          // Highball HB_FEX_SMC_INLINE: an inline unit checks each of its blocks once, where the block starts, over
          // every byte the block runs. Checking every instruction, as SMCChecks=full does, made units on hot game code
          // too large to compile quickly (FH6 menu, 2026-10-30: about 3.1 s of compile-lock waits per second in the
          // hitch windows). A failed decode that starts a block is checked over HbInvalidInstLength; one after other
          // instructions is not run by this block (it ends before it). A store that rewrites a later instruction of
          // the running block is seen when the block next starts, as with write protection, whose fault also lets the
          // running block finish.
          uint64_t BlockBytes = 0;
          for (uint64_t k = 0; k < InstsInBlock && Block.DecodedInstructions[k].InstSize; ++k) {
            BlockBytes += Block.DecodedInstructions[k].InstSize;
          }
          if (!BlockBytes) {
            BlockBytes = HbInvalidInstLength(Block.Entry);
          }
          for (uint64_t Offset = 0; Offset < BlockBytes; Offset += 255) {
            EmitCodeCheck(Block.Entry + Offset, std::min<uint64_t>(255, BlockBytes - Offset), Block.Entry);
          }
        } else if (HbInlineUnit && HbCheckAfterWrite) {
          // The instruction before wrote guest memory, maybe into this block's next instructions (code that patches
          // the instruction it runs next): write protection catches that with a fault inside the block, so here the
          // bytes still to run are checked again before the next instruction, resuming there if they changed.
          uint64_t RestBytes = 0;
          for (uint64_t k = i; k < InstsInBlock && Block.DecodedInstructions[k].InstSize; ++k) {
            RestBytes += Block.DecodedInstructions[k].InstSize;
          }
          for (uint64_t Offset = 0; Offset < RestBytes; Offset += 255) {
            EmitCodeCheck(InstAddress + Offset, std::min<uint64_t>(255, RestBytes - Offset), InstAddress);
          }
        }
        HbCheckAfterWrite = false;

        if (TableInfo && TableInfo->OpcodeDispatcher.OpDispatch) {
          auto Fn = TableInfo->OpcodeDispatcher.OpDispatch;
          Thread->OpDispatcher->ResetHandledLock();
          Thread->OpDispatcher->ResetDecodeFailure();
          IR::ForceTSOMode ForceTSO = IR::ForceTSOMode::NoOverride;
          if (BlockInForceTSOValidRange) {
            if (InstForceTSOIt != ForceTSOInstructions.end() && *InstForceTSOIt == InstAddress) {
              ForceTSO = IR::ForceTSOMode::ForceEnabled;
            } else {
              ForceTSO = IR::ForceTSOMode::ForceDisabled;
            }
          } else if (DecodedInfo->Flags & X86Tables::DecodeFlags::FLAG_FORCE_TSO) {
            ForceTSO = IR::ForceTSOMode::ForceEnabled;
          }

          Thread->OpDispatcher->SetForceTSO(ForceTSO);
          if (IsWaitingX87Instruction(TableInfo)) {
            Thread->OpDispatcher->X87CheckPendingException(DecodedInfo);
          }
          const uint64_t HbWritesBefore = Thread->OpDispatcher->GuestMemoryWrites;
          std::invoke(Fn, Thread->OpDispatcher, DecodedInfo);
          HbCheckAfterWrite = HbInlineUnit && Thread->OpDispatcher->GuestMemoryWrites != HbWritesBefore;
          if (Thread->OpDispatcher->HadDecodeFailure()) {
            HadDispatchError = true;
          } else {
            if (Thread->OpDispatcher->HasHandledLock() != IsLocked) {
              HadDispatchError = true;
              LogMan::Msg::EFmt("Missing LOCK HANDLER at 0x{:x}{{'{}'}}", InstAddress, TableInfo->Name ?: "UND");
            }
            BlockInstructionsLength += DecodedInfo->InstSize;
            TotalInstructionsLength += DecodedInfo->InstSize;
            ++TotalInstructions;

            // Walk InstForceTSOIt forward past the handled instruction
            InstForceTSOIt =
              std::find_if(InstForceTSOIt, ForceTSOInstructions.end(), [&](auto Val) { return Val >= Block.Entry + BlockInstructionsLength; });
          }
        } else {
          // Invalid instruction
          if (!BlockInstructionsLength) {
            // SMC can modify block contents and patch invalid instructions to valid ones inline.
            // End blocks upon encountering them and only emit an invalid opcode exception if there are no prior instructions in the block (that could have modified it to be valid).

            if (TableInfo) {
              LogMan::Msg::EFmt("Invalid or Unknown instruction: {} 0x{:x}", TableInfo->Name ?: "UND", Block.Entry - GuestRIP);
            }

            if (Block.BlockStatus == Frontend::Decoder::DecodedBlockStatus::BREAKPOINT_0 ||
                Block.BlockStatus == Frontend::Decoder::DecodedBlockStatus::BREAKPOINT_1 ||
                Block.BlockStatus == Frontend::Decoder::DecodedBlockStatus::BREAKPOINT_2 ||
                Block.BlockStatus == Frontend::Decoder::DecodedBlockStatus::BREAKPOINT_3) {
              Thread->OpDispatcher->BreakpointOp(DecodedInfo, FEXCore::ToUnderlying(Block.BlockStatus) -
                                                                FEXCore::ToUnderlying(Frontend::Decoder::DecodedBlockStatus::BREAKPOINT_0));
            } else if (Block.BlockStatus == Frontend::Decoder::DecodedBlockStatus::INVALID_INST ||
                       Block.BlockStatus == Frontend::Decoder::DecodedBlockStatus::BAD_RELOCATION) {
              Thread->OpDispatcher->InvalidOp(DecodedInfo);
            } else if (Block.BlockStatus == Frontend::Decoder::DecodedBlockStatus::UNIMPLEMENTED_INST) {
              Thread->OpDispatcher->UnimplementedOp(DecodedInfo);
            } else {
              Thread->OpDispatcher->NoExecOrPartialOp(DecodedInfo);
            }
          }

          HadInvalidInst = true;
        }

        const bool NeedsBlockEnd = (HadDispatchError && TotalInstructions > 0) ||
                                   (Thread->OpDispatcher->NeedsBlockEnder() && i + 1 == InstsInBlock) || HadInvalidInst;

        // If we had a dispatch error then leave early
        if (HadDispatchError && TotalInstructions == 0) {
          // Couldn't handle any instruction in op dispatcher
          Thread->OpDispatcher->DelayedDisownBuffer();
          return {std::nullopt, 0, 0, 0, 0};
        }

        if (NeedsBlockEnd) {
          // We had some instructions. Early exit
          Thread->OpDispatcher->ExitFunction(
            Thread->OpDispatcher->_InlineEntrypointOffset(GPRSize, Block.Entry + BlockInstructionsLength - GuestRIP));
          break;
        }


        if (Thread->OpDispatcher->FinishOp(DecodedInfo->PC + DecodedInfo->InstSize, i + 1 == InstsInBlock)) {
          break;
        }
      }
    }

#ifdef ZYDIS_DISASSEMBLER
    if (FEXCore::Config::Get_X86DISASSEMBLE()) {
      LogMan::Msg::IFmt("Guest x86 End");
    }
#endif

    Thread->OpDispatcher->Finalize();
  }

  Thread->FrontendDecoder->DelayedDisownBuffer();

  IR::IREmitter* IREmitter = Thread->OpDispatcher.get();

  auto ShouldDump = Thread->OpDispatcher->ShouldDumpIR();
  // Debug
  if (ShouldDump) {
    IRDumper(Thread, IREmitter, GuestRIP);
  }

  // Run the passmanager over the IR from the dispatcher
  Thread->PassManager->Run(IREmitter);

  // Debug
  if (ShouldDump) {
    IRDumper(Thread, IREmitter, GuestRIP);
  }

  return {
    .IRView = IREmitter->ViewIR(),
    .TotalInstructions = TotalInstructions,
    .TotalInstructionsLength = TotalInstructionsLength,
    .StartAddr = Thread->FrontendDecoder->DecodedMinAddress,
    .Length = Thread->FrontendDecoder->DecodedMaxAddress - Thread->FrontendDecoder->DecodedMinAddress,
    .NeedsAddGuestCodeRanges = !HasCustomIR,
  };
}

ContextImpl::CompileCodeResult ContextImpl::CompileCode(FEXCore::Core::InternalThreadState* Thread, uint64_t GuestRIP, uint64_t MaxInst) {
  if (SourcecodeResolver && Config.GDBSymbols()) {
    auto MappedSection = SyscallHandler->LookupExecutableFileSection(Thread, GuestRIP);
    if (MappedSection) {
      MappedSection->FileInfo.SourcecodeMap =
        SourcecodeResolver->GenerateMap(MappedSection->FileInfo.Filename, CodeMap::GetBaseFilename(MappedSection->FileInfo, false));
    }
  }

  // Generate IR + Meta Info
  auto [IRView, TotalInstructions, TotalInstructionsLength, StartAddr, Length, NeedsAddGuestCodeRanges] =
    GenerateIR(Thread, GuestRIP, Config.GDBSymbols(), MaxInst);
  FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedJITInstructions, TotalInstructions);
  if (Thread->FrontendDecoder->IsEntryWritable()) {
    FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedJITWritableInstructions, TotalInstructions);
  }
  if (Thread->FrontendDecoder->IsEntryHot()) {
    FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedJITHotCount, 1);
    FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedJITHotInstructions, TotalInstructions);
  }
  // Highball HB_FEX_SMC_INLINE: units compiled with code checks, in the hot-unit count (HB_FEX_SMC_HOT_MAXINST is unused
  // with it); ThreadRemoveCodeEntryFromJit counts the failed checks in the hot-instruction slot
  if (SMCInlineEnabled() && IRView && HbTouchesInlinePage(Thread->FrontendDecoder->GetDecodedBlockInfo()->CodePages)) {
    FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedJITHotCount, 1);
  }
  if (!IRView) {
    Thread->FrontendDecoder->ValidateDisownedOrFree();
    Thread->OpDispatcher->ValidateDisownedOrFree();
    // OpDispatcher IR already released in this case.
    return {{}, nullptr, 0, 0, false};
  }

  // Attempt to get the CPU backend to compile this code
  // Re-check if another thread raced us in compiling this block.
  // We could lock CodeBufferWriteMutex earlier to prevent this from happening,
  // but this would increase lock contention. Redundant frontend runs aren't
  // as expensive and are easily reverted.
  if (MaxInst != 1) {
    if (auto Block = Thread->LookupCache->FindBlock(Thread, GuestRIP)) {
      // Raced to compile, release the OpDispatcher IR.
      Thread->OpDispatcher->DelayedDisownBuffer();
      Thread->FrontendDecoder->ValidateDisownedOrFree();
      Thread->OpDispatcher->ValidateDisownedOrFree();
      CPU::CPUBackend::CompiledCode RacedCode {.BlockBegin = reinterpret_cast<uint8_t*>(Block)};
      RacedCode.EntryPoints.emplace(GuestRIP, reinterpret_cast<uint8_t*>(Block));
      return {.CompiledCode = std::move(RacedCode),
              .DebugData = nullptr,
              .StartAddr = 0,
              .Length = 0,
              .NeedsAddGuestCodeRanges = false};
    }
  }

  auto* DebugData = &Thread->FrontendDecoder->ReusableDebugData;
  DebugData->HostCodeSize = 0;
  DebugData->Relocations = nullptr;

  // If the trap flag is set we generate single instruction blocks that each check to generate a single step exception.
  bool TFSet = Thread->CurrentFrame->State.flags[X86State::RFLAG_TF_RAW_LOC];

  auto CompiledCode = Thread->CPUBackend->EmitJITCode(GuestRIP, Length, TotalInstructions == 1, &*IRView, DebugData, TFSet);

  // Release the IR
  Thread->OpDispatcher->DelayedDisownBuffer();

  Thread->FrontendDecoder->ValidateDisownedOrFree();
  Thread->OpDispatcher->ValidateDisownedOrFree();
  return {
    .CompiledCode = std::move(CompiledCode),
    .DebugData = DebugData,
    .StartAddr = StartAddr,
    .Length = Length,
    .NeedsAddGuestCodeRanges = NeedsAddGuestCodeRanges,
  };
}

uintptr_t ContextImpl::CompileBlock(FEXCore::Core::CpuStateFrame* Frame, uint64_t GuestRIP, uint64_t MaxInst) {
  if constexpr (BLOCK_DEBUGGING) {
    // Block debugging logic is hand-written and needs to be handled with care.
    // Force MaxInst to only be one in this case.
    MaxInst = 1;

    // If the entrypoint is part of the single step targets then single step it.
    if (BlockDebuggerTracker.IsSingleStepTarget(GuestRIP)) {
      return CompileSingleStep(Frame, GuestRIP);
    }
  }

  auto Thread = Frame->Thread;
  FEXCORE_PROFILE_SCOPED("CompileBlock");
  FEXCORE_PROFILE_ACCUMULATION(Thread, AccumulatedJITTime);

  // A thread with data breakpoints runs one instruction per block: the check at every block start raises the trap of
  // an access right after the instruction that made it, with the guest state exact (as for the trap flag)
  if (Thread->DebugBreakpoints.NumWatch) {
    MaxInst = 1;
  }

  static_cast<ContextImpl*>(Thread->CTX)->SyscallHandler->PreCompile();

  // Invalidate might take a unique lock on this, to guarantee that during invalidation no code gets compiled
  const uint64_t LockBegin = Thread->ThreadStats ? FEXCore::SHMStats::GetCycleCounter() : 0;
  auto lk = GuardSignalDeferringSection<std::shared_lock>(CodeInvalidationMutex, Thread);
  if (Thread->ThreadStats) {
    Thread->ThreadStats->AccumulatedJITLockWaitTime += FEXCore::SHMStats::GetCycleCounter() - LockBegin;
  }

  // Highball HB_FEX_PRIVATE_CHURN (2026-10-30): a thread that keeps translating code in writable memory (FH6's copy
  // protection rebuilds and reruns its code a few times a second, ~16,000 translations a second) moves to code buffers
  // of its own once it passed the threshold. Its translations then fill and clear only its buffer, which it would
  // translate again anyway, instead of filling the shared buffer every ~20 s and making every thread retranslate at
  // once (170-460 ms stalls in FH6). Counted in the SIGBUS slot, unused on this path.
  if (const uint64_t Threshold = HbPrivateChurnThreshold();
      Threshold && Thread->CPUBackend->HbWritableCompiles >= Threshold && !Thread->CPUBackend->IsPrivateCodeBuffer()) {
    Thread->CPUBackend->SetPrivateCodeBuffer(true);
    ClearCodeCache(Thread, true);
    if (Thread->ThreadStats) {
      Thread->ThreadStats->AccumulatedSIGBUSCount++;
    }
  }

  // Is the code in the cache?
  // The backends only check L1 and L2, not L3
  if (auto HostCode = Thread->LookupCache->FindBlock(Thread, GuestRIP)) {
    return HostCode;
  }

#ifdef ARCHITECTURE_arm64ec
  const bool FastUDEnabled = FastLegacyUDEnabled();
  std::atomic<uint64_t>* FastUDStats = nullptr;
  if (FastUDEnabled && Thread->ThreadStats) {
    const uint64_t TID = Thread->ThreadStats->TID.load(std::memory_order_relaxed);
    if (TID) {
      auto& Row = FastLegacyUDStats[(TID >> 2) & 255];
      uint64_t Owner = 0;
      if (Row[0].compare_exchange_strong(Owner, TID, std::memory_order_relaxed) || Owner == TID) {
        FastUDStats = Row.data();
      } else {
        FastLegacyUDStatsCollisions.fetch_add(1, std::memory_order_relaxed);
      }
    }
  }
  const auto CountFastUD = [FastUDStats](size_t Slot) {
    if (FastUDStats) {
      FastUDStats[Slot].fetch_add(1, std::memory_order_relaxed);
    }
  };
  if (FastUDStats) {
    CountFastUD(1);
    if (MaxInst != 0) CountFastUD(2);
    if (Thread->DebugBreakpoints.Active()) CountFastUD(3);
    if (Frame->State.flags[X86State::RFLAG_TF_RAW_LOC]) CountFastUD(4);
    if (HasCustomIRHandlers.load(std::memory_order_relaxed)) CountFastUD(5);
  }
  if (FastUDEnabled && MaxInst == 0 && !Thread->DebugBreakpoints.Active() &&
      !Frame->State.flags[X86State::RFLAG_TF_RAW_LOC] && !CodeCache.IsGeneratingCache &&
      !HasCustomIRHandlers.load(std::memory_order_relaxed)) {
    const auto Range = Thread->FrontendDecoder->QueryExecutableRangeCached(Thread, GuestRIP);
    if (Range.Size && GuestRIP >= Range.Base && GuestRIP - Range.Base < Range.Size) {
      const uint8_t Opcode = *reinterpret_cast<const uint8_t*>(GuestRIP);
      CountFastUD(16 + Opcode);
      const auto IsLegacyUD = [](uint8_t Byte) {
        switch (Byte) {
        case 0x06: case 0x07: case 0x0E:
        case 0x16: case 0x17: case 0x1E: case 0x1F:
        case 0x27: case 0x2F: case 0x37: case 0x3F:
        case 0x60: case 0x61:
          return true;
        default:
          return false;
        }
      };
      const bool PrefixEnabled = FastPrefixUDEnabled();
      bool PrefixedUD = false;
      if (PrefixEnabled || FastUDStats) {
        const uint64_t Available = Range.Size - (GuestRIP - Range.Base);
        // Read only executable bytes and never exceed x86's 15-byte limit.
        // Incomplete and overlong prefixes fall back to the ordinary decoder.
        for (uint64_t Offset = 0; Offset < 15 && Offset < Available; ++Offset) {
          const uint8_t Byte = *reinterpret_cast<const uint8_t*>(GuestRIP + Offset);
          if ((Byte >= 0x40 && Byte <= 0x4F) || Byte == 0x26 || Byte == 0x2E ||
              Byte == 0x36 || Byte == 0x3E || Byte == 0x64 || Byte == 0x65 ||
              Byte == 0x66 || Byte == 0x67 || Byte == 0xF0 || Byte == 0xF2 || Byte == 0xF3) {
            continue;
          }
          PrefixedUD = Offset != 0 && IsLegacyUD(Byte);
          break;
        }
      }
      if (PrefixedUD) CountFastUD(13);
      if (IsLegacyUD(Opcode) || (PrefixEnabled && PrefixedUD)) {
        CountFastUD(8);
        if (PrefixedUD) CountFastUD(14);
        // These legacy opcodes always fault in long mode, including with legacy
        // or REX prefixes. Return through the ordinary dispatcher exception
        // entry after this function releases its locks. Nothing is cached, so
        // a handler which rewrites the instruction is decoded on its next use.
        Frame->State.rip = GuestRIP;
        // v18 (diagnosis): sdefer_t = guest #UD raised here without a translation
        if (Thread->ThreadStats) {
          Thread->ThreadStats->AccumulatedSMCDeferredResetTime++;
        }
        Frame->SynchronousFaultData = {
          .FaultToTopAndGeneratedException = 1,
          .Signal = Core::FAULT_SIGILL,
          .TrapNo = 0,
          .si_code = 0,
          .err_code = 0,
        };
        return Frame->Pointers.GuestSignal_SynchronousFault;
      } else {
        CountFastUD(9);
      }
    } else {
      CountFastUD(7);
    }
  }
#endif

  // Highball smc-retire: blocks compiled for single steps, breakpoints or an instruction limit are neither kept nor
  // reinstated. Otherwise a block a write fault retired comes back untranslated when the guest wrote the same
  // instruction bytes back (copy protections decrypt a function, run it and encrypt it again).
  const bool Reinstatable =
    MaxInst == 0 && !Thread->DebugBreakpoints.Active() && !Thread->CurrentFrame->State.flags[X86State::RFLAG_TF_RAW_LOC];
  if (Reinstatable) {
    if (auto HostCode = ReinstateRetired(Thread, GuestRIP)) {
      // Highball (diagnosis v13): oncode = reinstated
      FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedSMCStoresOnCode, 1);
#ifdef ARCHITECTURE_arm64ec
      CountFastUD(11);
#endif
      return HostCode;
    }
  }

  Thread->FrontendDecoder->SetupDecodeInstructionsAtEntry(Thread, GuestRIP, MaxInst);
#ifdef ARCHITECTURE_arm64ec
  const auto* Decoded = Thread->FrontendDecoder->GetDecodedBlockInfo();
  if (!Decoded->Blocks.empty() && Decoded->Blocks.front().NumInstructions &&
      !Decoded->Blocks.front().DecodedInstructions[0].InstSize) {
    CountFastUD(15);
  }
#endif

  std::optional<ExecutableFileSectionInfo> Region =
    (DiskCache.IsReadingDiskCache() || DiskCache.IsWritingDiskCache() || CodeMapWriter) ?
      SyscallHandler->LookupExecutableFileSection(Thread, GuestRIP) :
      std::nullopt;
  std::optional<DiskCache::CodeHitData> Hit;
  std::optional<uint64_t> DiskCacheGuestCodeKey;
  if (DiskCache.IsReadingDiskCache() || DiskCache.IsWritingDiskCache()) {
    FEXCORE_PROFILE_ACCUMULATION(Thread, AccumulatedDiskCacheLookupTime);
    // Code carrying a thread's debug breakpoints is neither loaded from nor stored to the disk cache
    if (!Thread->DebugBreakpoints.Active()) {
      Hit = DiskCache.Lookup(Thread, Region, GuestRIP, DiskCacheGuestCodeKey);
    }
    if (Hit && !DiskCache.IsValidating()) {
      auto LoadedCode = Thread->CPUBackend->LoadCachedCode(Hit->HostCode);
      if (LoadedCode.BlockBegin) {
        for (auto& CodePage : Hit->GuestPages) {
          if (Thread->LookupCache->AddBlockExecutableRange(Thread, Hit->EntryPointRIPs, CodePage, FEXCore::Utils::FEX_PAGE_SIZE)) {
            SyscallHandler->MarkGuestExecutableRange(Thread, CodePage, FEXCore::Utils::FEX_PAGE_SIZE);
          }
        }

        LOGMAN_THROW_A_FMT(Hit->EntryPointRIPs.size() == Hit->EntryPointHostOffsets.size(), "Mismatched Disk Cache entrypoint pairs!");

        uintptr_t CachedHostCode = 0;
        for (size_t i = 0; i < Hit->EntryPointRIPs.size(); i++) {
          void* HostAddr = LoadedCode.BlockBegin + Hit->EntryPointHostOffsets[i];
          Thread->LookupCache->AddBlockMapping(Thread, Hit->EntryPointRIPs[i], Hit->GuestPages, HostAddr);
          if (Hit->EntryPointRIPs[i] == GuestRIP) {
            CachedHostCode = reinterpret_cast<uintptr_t>(HostAddr);
          }
        }

        LOGMAN_THROW_A_FMT(CachedHostCode != 0, "Couldn't find GuestRIP in Disk Cache entrypoints!");

        FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedDiskCacheHitCount, 1);
        Thread->FrontendDecoder->DelayedDisownBuffer();

        Thread->FrontendDecoder->ValidateDisownedOrFree();
        Thread->OpDispatcher->ValidateDisownedOrFree();
        return CachedHostCode;
      }
    }
    FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedDiskCacheMissCount, 1);
  }

  // See the SMC check below
  bool SMCRecompiled = false;

RecompileForSMC:
#ifdef ARCHITECTURE_arm64ec
  CountFastUD(10);
#endif
  // Accumulate a JIT count now, as even if another thread raced us, it should count as a compile.
  FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedJITCount, 1);
  // Highball (diagnosis): a translation of an entry point compiled before (nsame) or a first one (ndiff). The table is
  // written racily on purpose: a lost or torn slot only miscounts one compile.
  // v18: HbSeen = this entry point was compiled before (by any thread); its bytes are compared below (undec/emu/float)
  bool HbSeen = false;
  size_t HbIndex = 0;
  if (Thread->ThreadStats && !HbCompiledRips.empty()) {
    HbIndex = (GuestRIP * 0x9E3779B97F4A7C15ULL) >> 42;
    auto& Slot = HbCompiledRips[HbIndex];
    if (Slot == GuestRIP) {
      Thread->ThreadStats->AccumulatedSMCNativeSame++;
      HbSeen = true;
    } else {
      Thread->ThreadStats->AccumulatedSMCNativeDiff++;
      Slot = GuestRIP;
    }
    // v17: lastnpc = the address being compiled (absolute), pad = the map's size (absolute)
    Thread->ThreadStats->SMCLastNativePc = GuestRIP;
    Thread->ThreadStats->Padding = Thread->LookupCache->Shared->HbSize();
  }

  const uint64_t CompileBegin = Thread->ThreadStats ? FEXCore::SHMStats::GetCycleCounter() : 0;
  auto [CompiledCode, DebugData, StartAddr, Length, NeedsAddGuestCodeRanges] = CompileCode(Thread, GuestRIP, MaxInst);
  // v18 (diagnosis): the shape of the unit just compiled, absolute. dmiss = bytes decoded (16 bits) | instructions (8) |
  // the first block's status (4) | blocks (4) | the last instruction's first two bytes (16) | the entry's first two bytes
  // (16); dlookup = the entry's first eight bytes.
  if (Thread->ThreadStats && Length) {
    const auto* Info = Thread->FrontendDecoder->GetDecodedBlockInfo();
    uint64_t LastPC = 0;
    for (const auto& B : Info->Blocks) {
      for (uint64_t i = 0; i < B.NumInstructions; i++) {
        if (B.DecodedInstructions[i].InstSize && B.DecodedInstructions[i].PC >= LastPC) {
          LastPC = B.DecodedInstructions[i].PC;
        }
      }
    }
    // v19: the reads stay inside the entry's page (the decoder read these bytes, the next page may be unmapped)
    uint16_t First2 = 0, Last2 = 0;
    uint64_t First8 = 0;
    const uint64_t EntryRoom = FEXCore::Utils::FEX_PAGE_SIZE - (GuestRIP & (FEXCore::Utils::FEX_PAGE_SIZE - 1));
    memcpy(&First8, reinterpret_cast<const void*>(GuestRIP), std::min<uint64_t>(EntryRoom, sizeof(First8)));
    First2 = static_cast<uint16_t>(First8);
    if (LastPC && (LastPC & (FEXCore::Utils::FEX_PAGE_SIZE - 1)) < FEXCore::Utils::FEX_PAGE_SIZE - 1) {
      memcpy(&Last2, reinterpret_cast<const void*>(LastPC), sizeof(Last2));
    }
    const uint64_t Status = Info->Blocks.empty() ? 0xF : static_cast<uint64_t>(Info->Blocks.front().BlockStatus) & 0xF;
    Thread->ThreadStats->AccumulatedDiskCacheMissCount = (std::min<uint64_t>(Length, 0xFFFF) << 48) |
                                                         (std::min<uint64_t>(Info->TotalInstructionCount, 0xFF) << 40) |
                                                         (Status << 36) | (std::min<uint64_t>(Info->Blocks.size(), 0xF) << 32) |
                                                         (static_cast<uint64_t>(Last2) << 16) | First2;
    Thread->ThreadStats->AccumulatedDiskCacheLookupTime = First8;
  }
  if (Thread->FrontendDecoder->IsEntryWritable()) {
    Thread->CPUBackend->HbWritableCompiles++;
  }
  if (Thread->ThreadStats) {
    const uint64_t Took = FEXCore::SHMStats::GetCycleCounter() - CompileBegin;
    Thread->ThreadStats->AccumulatedJITCompileTime += Took;
    if (Thread->FrontendDecoder->IsEntryWritable()) {
      Thread->ThreadStats->AccumulatedJITWritableCount++;
      Thread->ThreadStats->AccumulatedJITWritableTime += Took;
    }
  }
  auto CodePtr = CompiledCode.EntryPoints[GuestRIP];
  if (CodePtr == nullptr) {
    return 0;
  } else if (!DebugData) {
    // DebugData wasn't populated, indicating another thread raced us for compiling this block
    return reinterpret_cast<uintptr_t>(CodePtr);
  }

  if (DiskCacheGuestCodeKey && Hit && DiskCache.IsValidating()) {
    DiskCache.Validate(*DiskCacheGuestCodeKey, *Hit, CompiledCode, Region);
  }

  // if this ever fires, we need to serialize the offset into disk cache
  LOGMAN_THROW_A_FMT(StartAddr == GuestRIP, "StartAddr offset from GuestRIP");

  // The core managed to compile the code.
  if (Config.BlockJITNaming()) {
    auto FragmentBasePtr = CompiledCode.BlockBegin;

    auto GuestRIPLookup = SyscallHandler->LookupExecutableFileSection(Thread, GuestRIP);

    if (DebugData->Subblocks.size()) {
      for (auto& Subblock : DebugData->Subblocks) {
        auto BlockBasePtr = FragmentBasePtr + Subblock.HostCodeOffset;
        if (GuestRIPLookup) {
          Symbols.Register(Thread->SymbolBuffer.get(), BlockBasePtr, CompiledCode.Size, GuestRIPLookup->FileInfo.Filename,
                           GuestRIP - GuestRIPLookup->FileStartVA);
        } else {
          Symbols.Register(Thread->SymbolBuffer.get(), BlockBasePtr, GuestRIP, Subblock.HostCodeSize);
        }
      }
    } else {
      if (GuestRIPLookup) {
        Symbols.Register(Thread->SymbolBuffer.get(), FragmentBasePtr, CompiledCode.Size, GuestRIPLookup->FileInfo.Filename,
                         GuestRIP - GuestRIPLookup->FileStartVA);
      } else {
        Symbols.Register(Thread->SymbolBuffer.get(), FragmentBasePtr, GuestRIP, CompiledCode.Size);
      }
    }
  }

  if (Config.LibraryJITNaming() || Config.GDBSymbols()) {
    auto MappedSection = SyscallHandler->LookupExecutableFileSection(Thread, GuestRIP);
    if (MappedSection) {
      if (Config.LibraryJITNaming()) {
        Symbols.RegisterNamedRegion(Thread->SymbolBuffer.get(), CodePtr, DebugData->HostCodeSize, MappedSection->FileInfo.Filename);
      }

      if (Config.GDBSymbols()) {
        GDBJITRegister(MappedSection->FileInfo, MappedSection->FileStartVA, GuestRIP, (uintptr_t)CodePtr, *DebugData);
      }
    }
  }

  auto& CodePages = Thread->FrontendDecoder->ReusableCodePages;
  CodePages.clear();

  if (NeedsAddGuestCodeRanges) {
    // Track in the guest to host map all entrypoints for all pages the compiled block touches, if any page didn't previously
    // contain code, inform the frontend so it can setup SMC detection.
    auto BlockInfo = Thread->FrontendDecoder->GetDecodedBlockInfo();
    CodePages.reserve(BlockInfo->CodePages.size());
    CodePages.insert(CodePages.end(), BlockInfo->CodePages.begin(), BlockInfo->CodePages.end());
    bool ProtectedNow = false;
    // Highball HB_FEX_SMC_INLINE: GenerateIR made the same decision under the same shared lock, so the set is unchanged
    const bool HbInlineUnit = SMCInlineEnabled() && HbTouchesInlinePage(BlockInfo->CodePages);
    for (auto CodePage : BlockInfo->CodePages) {
      if (Thread->LookupCache->AddBlockExecutableRange(Thread, BlockInfo->EntryPoints, CodePage, FEXCore::Utils::FEX_PAGE_SIZE)) {
        if (HbInlineUnit && HbIsInlinePage(CodePage)) {
          // Not write-protected: every block on it checks its own bytes
          continue;
        }
        const uint64_t ProtectBegin = Thread->ThreadStats ? FEXCore::SHMStats::GetCycleCounter() : 0;
        SyscallHandler->MarkGuestExecutableRange(Thread, CodePage, FEXCore::Utils::FEX_PAGE_SIZE);
        if (Thread->ThreadStats) {
          Thread->ThreadStats->AccumulatedJITProtectTime += FEXCore::SHMStats::GetCycleCounter() - ProtectBegin;
        }
        ProtectedNow = true;
      }
    }

    // A page whose SMC protection was put in place just now was decoded unprotected: another thread's writes could
    // land between the decode and the protection without faulting, and the old instructions would stay compiled with
    // nothing left to invalidate them. If the guest code changed, compile again: the protection is in place now, so a
    // write either happened before the decode or faults and waits for this compilation to finish. Protecting before
    // decoding would close the window too, but the writer then faults again on every recompile and can livelock.
    bool RecheckFailedDecode = false;
    if (RetireFaultBlocksEnabled() && Thread->FrontendDecoder->HasFailedDecode()) {
      for (const auto& Block : BlockInfo->Blocks) {
        for (uint64_t i = 0; i < Block.NumInstructions; ++i) {
          RecheckFailedDecode |= Block.DecodedInstructions[i].InstSize == 0;
        }
      }
    }
    // Failed decodes have no byte snapshot. Decode again after protection before
    // permitting their instruction window to be hashed for reuse.
    // An inline unit's checks were computed from memory after the decode: if the bytes moved in between, decode again
    // so the checks and the translation describe the same bytes.
    if (!SMCRecompiled && ((ProtectedNow && (RecheckFailedDecode || !Thread->FrontendDecoder->DecodedCodeUnchanged())) ||
                           (HbInlineUnit && !Thread->FrontendDecoder->DecodedCodeUnchanged()))) {
      SMCRecompiled = true;
      // Highball (diagnosis v13): float = second passes (bytes moved during the compile)
      FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedFloatFallbackCount, 1);
      Thread->CPUBackend->ClearRelocations();
      Thread->FrontendDecoder->SetupDecodeInstructionsAtEntry(Thread, GuestRIP, MaxInst);
      goto RecompileForSMC;
    }
  }

  // Disk Cache
  if (!CodeCache.IsGeneratingCache && !Thread->DebugBreakpoints.Active()) {
    if (DiskCacheGuestCodeKey) {
      std::span<const FEXCore::CPU::Relocation> Relocations;
      if (DebugData && DebugData->Relocations) {
        Relocations = *DebugData->Relocations;
      }
      std::span<const uint8_t> GuestCode = {reinterpret_cast<const uint8_t*>(StartAddr), Length};
      const Frontend::Decoder::DecodedBlockInformation* BlockInfo =
        NeedsAddGuestCodeRanges ? Thread->FrontendDecoder->GetDecodedBlockInfo() : nullptr;
      DiskCache.Store(Thread, Region, GuestRIP, *DiskCacheGuestCodeKey, GuestCode, CompiledCode, Relocations, BlockInfo);
    }

    if (CodeMapWriter && Region && Region->FileStartVA != 0) {
      CodeMapWriter->AppendBlock(*Region, GuestRIP);
    }
  }

  // Highball smc-precise: the instruction bytes this compilation decoded (consecutive instructions merged into ranges), so
  // a write fault on one of its pages can tell a store into data from a store into code
  auto& CodeRanges = Thread->FrontendDecoder->ReusableCodeRanges;
  CodeRanges.clear();
  // Highball smc-retire: and their hash, which lets a retired copy of this block come back (0: it may not)
  uint64_t CodeHash = 0;
  if (NeedsAddGuestCodeRanges) {
    bool FailedInstruction = false;
    for (const auto& B : Thread->FrontendDecoder->GetDecodedBlockInfo()->Blocks) {
      if (!Thread->FrontendDecoder->HasFailedDecode()) {
        // A block's instructions follow each other
        if (!CodeRanges.empty() && CodeRanges.back().first + CodeRanges.back().second == B.Entry) {
          CodeRanges.back().second += B.Size;
        } else if (B.Size) {
          CodeRanges.emplace_back(B.Entry, B.Size);
        }
        continue;
      }
      bool HasDecodedInstruction = false;
      for (uint64_t i = 0; i < B.NumInstructions; i++) {
        const auto& I = B.DecodedInstructions[i];
        if (!I.InstSize) {
          if (CompiledRangesEnabled() && HasDecodedInstruction) {
            // GenerateIR exits before a failed decode following valid instructions.
            // The next dispatcher lookup handles that PC, so those bytes are not a
            // dependency of this prefix. CodePages still retains all decoded pages.
#ifdef ARCHITECTURE_arm64ec
            CountFastUD(12);
#endif
            break;
          }
          // Failed decodes normally cannot be reinstated because their byte window may be unreadable.
          // The optional protected, page-contained window below remains invalidated like ordinary code.
          bool CanHashFault = false;
          if (RetireFaultBlocksEnabled() &&
              (B.BlockStatus == Frontend::Decoder::DecodedBlockStatus::INVALID_INST ||
               B.BlockStatus == Frontend::Decoder::DecodedBlockStatus::UNIMPLEMENTED_INST) &&
              (I.PC & (FEXCore::Utils::FEX_PAGE_SIZE - 1)) <= FEXCore::Utils::FEX_PAGE_SIZE - 64) {
            const auto Range = SyscallHandler->QueryGuestExecutableRange(Thread, I.PC);
            CanHashFault = Range.Writable && Range.Size >= 64 && I.PC >= Range.Base && I.PC - Range.Base <= Range.Size - 64;
          }
          // A whole readable, protected window also covers the decoder's special
          // thunk payload. Boundary and fetch faults retain the original path.
          CodeRanges.emplace_back(I.PC, CanHashFault ? 64 : 15);
          FailedInstruction |= !CanHashFault;
          continue;
        }
        HasDecodedInstruction = true;
        if (!CodeRanges.empty() && CodeRanges.back().first + CodeRanges.back().second == I.PC) {
          CodeRanges.back().second += I.InstSize;
        } else {
          CodeRanges.emplace_back(I.PC, I.InstSize);
        }
      }
    }
    // The pages are protected by now, so memory holds what was decoded unless a write landed before the protection
    if (Reinstatable && !FailedInstruction && !CodeRanges.empty() && Thread->FrontendDecoder->DecodedCodeUnchanged()) {
      CodeHash = HashCodeRanges(CodeRanges);
      // Highball HB_FEX_SMC_INLINE: bit 0 records whether the block checks its own bytes (compiled for an inline page),
      // the only kind ReinstateRetired may put back onto a page that is not write-protected
      CodeHash = (CodeHash & ~1ULL) | (SMCInlineEnabled() && HbTouchesInlinePage(CodePages) ? 1 : 0);
    }
  }
  // v18 (diagnosis): an entry point compiled before: undec = the same bytes as last time, emu = other bytes, float = not
  // hashable now; the table keeps the latest hash (racy on purpose)
  if (Thread->ThreadStats && !HbCompiledHashes.empty()) {
    auto& HashSlot = HbCompiledHashes[HbIndex];
    if (HbSeen) {
      if (!CodeHash) {
        Thread->ThreadStats->AccumulatedFloatFallbackCount++;
      } else if (HashSlot == (CodeHash & ~1ULL)) {
        Thread->ThreadStats->AccumulatedSMCStoresUndecoded++;
      } else {
        Thread->ThreadStats->AccumulatedSMCStoresEmulated++;
      }
    }
    HashSlot = CodeHash & ~1ULL;
  }

  // Insert to lookup cache (batched under a single write lock)
  Thread->LookupCache->AddBlockMappings(Thread, CompiledCode.EntryPoints, CodePages, CodeRanges, CodeHash);
  FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedSMCStoresUnchanged, CompiledCode.EntryPoints.size());
  Thread->FrontendDecoder->MarkKnownBlocks();

  // Clear any relocations that might have been generated
  if (!CodeCache.IsGeneratingCache) {
    Thread->CPUBackend->ClearRelocations();
  }

  Thread->FrontendDecoder->ValidateDisownedOrFree();
  Thread->OpDispatcher->ValidateDisownedOrFree();

  return (uintptr_t)CodePtr;
}

uintptr_t ContextImpl::CompileSingleStep(FEXCore::Core::CpuStateFrame* Frame, uint64_t GuestRIP) {
  FEXCORE_PROFILE_SCOPED("CompileSingleStep");
  auto Thread = Frame->Thread;

  static_cast<ContextImpl*>(Thread->CTX)->SyscallHandler->PreCompile();

  // Invalidate might take a unique lock on this, to guarantee that during invalidation no code gets compiled
  auto lk = GuardSignalDeferringSection<std::shared_lock>(CodeInvalidationMutex, Thread);

  Thread->FrontendDecoder->SetupDecodeInstructionsAtEntry(Thread, GuestRIP, 1);
  auto [CompiledCode, DebugData, StartAddr, Length, _] = CompileCode(Thread, GuestRIP, 1);
  auto CodePtr = CompiledCode.EntryPoints[GuestRIP];
  if (CodePtr == nullptr) {
    return 0;
  }

  // Clear any relocations that might have been generated
  Thread->CPUBackend->ClearRelocations();

  return (uintptr_t)CodePtr;
}

void ContextImpl::HbEraseBlockEntries(uint64_t Entry, uint64_t Block) {
  LOGMAN_THROW_A_FMT(CodeInvalidationMutex.try_lock() == false, "CodeInvalidationMutex needs to be unique_locked here");
  std::scoped_lock lk {CodeBufferListLock};
  auto it = CodeBufferList.begin();
  while (it != CodeBufferList.end()) {
    if (auto Strong = it->lock()) {
      auto wl = Strong->LookupCache->AcquireWriteLock();
      Strong->LookupCache->Erase(Entry, wl);
      if (Block != Entry) {
        Strong->LookupCache->Erase(Block, wl);
      }
      it++;
    } else {
      it = CodeBufferList.erase(it);
    }
  }
}

bool ContextImpl::HbRemovePrivateBlockEntries(FEXCore::Core::InternalThreadState* Thread, uint64_t Entry, uint64_t Block) {
  if (!Thread->CPUBackend->IsPrivateCodeBuffer()) {
    return false;
  }
  // Highball (v20): the unit lives in this thread's private buffer, so only this thread's map, L1/L2 caches and
  // call-return stack can refer to it. The shared lock keeps the exclusive invalidations out; the walk of every
  // thread under the exclusive lock (RemoveBlockEntries) is what made a stub ring cost ~75 us per stale unit.
  std::shared_lock lk(CodeInvalidationMutex);
  if (!HbIsInlinePage(Entry)) {
    return false;
  }
  {
    auto wl = Thread->LookupCache->Shared->AcquireWriteLock();
    Thread->LookupCache->Shared->Erase(Entry, wl);
    if (Block != Entry) {
      Thread->LookupCache->Shared->Erase(Block, wl);
    }
  }
  Thread->FrontendDecoder->ResetExecutableRangeCache();
  bool Cached = Thread->LookupCache->InvalidateCacheRange(Entry, 1);
  if ((Block & FEXCore::Utils::FEX_PAGE_MASK) != (Entry & FEXCore::Utils::FEX_PAGE_MASK)) {
    Cached |= Thread->LookupCache->InvalidateCacheRange(Block, 1);
  }
  if (Cached) {
    ResetThreadCallRetStack(Thread);
  }
  return true;
}

void ContextImpl::InvalidateCodeBuffersCodeRange(uint64_t Start, uint64_t Length) {
  FEXCORE_PROFILE_SCOPED("InvalidateCodeBuffersCodeRange");

  LOGMAN_THROW_A_FMT(CodeInvalidationMutex.try_lock() == false, "CodeInvalidationMutex needs to be unique_locked here");
  std::scoped_lock lk {CodeBufferListLock};
  auto it = CodeBufferList.begin();
  while (it != CodeBufferList.end()) {
    if (auto Strong = it->lock()) {
      Strong->LookupCache->InvalidateRange(Start, Length);
      it++;
    } else {
      it = CodeBufferList.erase(it);
    }
  }
}

// Highball smc-precise: MarkPageCode over every code buffer's map (as InvalidateCodeBuffersCodeRange), for the write fault
// handler deciding whether a store into Page touches translated code. The caller holds CodeInvalidationMutex, so no
// compilation adds blocks meanwhile.
bool ContextImpl::SMCMarkPageCode(uint64_t Page, uint64_t Start, uint64_t Length, uint8_t* Mask) {
  LOGMAN_THROW_A_FMT(CodeInvalidationMutex.try_lock() == false, "CodeInvalidationMutex needs to be unique_locked here");
  std::scoped_lock lk {CodeBufferListLock};
  bool Touches = false;
  auto it = CodeBufferList.begin();
  while (it != CodeBufferList.end()) {
    if (auto Strong = it->lock()) {
      auto& Map = *Strong->LookupCache;
      auto rlk = Map.AcquireReadLock();
      Touches |= Map.MarkPageCode(Page, Start, Length, Mask, rlk);
      it++;
    } else {
      it = CodeBufferList.erase(it);
    }
  }
  return Touches;
}

// Highball smc-retire: InvalidateCodeBuffersCodeRange for a write fault on code. Blocks whose bytes are known are kept
// aside in their map (GuestToHostMap::RetiredBlock) for ReinstateRetired.
void ContextImpl::RetireCodeBuffersCodeRange(uint64_t Start, uint64_t Length) {
  FEXCORE_PROFILE_SCOPED("RetireCodeBuffersCodeRange");

  LOGMAN_THROW_A_FMT(CodeInvalidationMutex.try_lock() == false, "CodeInvalidationMutex needs to be unique_locked here");
  std::scoped_lock lk {CodeBufferListLock};
  auto it = CodeBufferList.begin();
  while (it != CodeBufferList.end()) {
    if (auto Strong = it->lock()) {
      Strong->LookupCache->InvalidateRange(Start, Length, true);
      it++;
    } else {
      it = CodeBufferList.erase(it);
    }
  }
}

uint64_t ContextImpl::HashCodeRanges(std::span<const std::pair<uint64_t, uint64_t>> Ranges) {
  uint64_t Hash = 0;
  for (const auto& [Start, Size] : Ranges) {
    Hash = XXH3_64bits_withSeed(reinterpret_cast<const void*>(Start), Size, Hash);
  }
  return Hash ? Hash : 1;
}

// Highball smc-retire: a retired block at GuestRIP in this thread's code buffer whose instruction bytes are back. The
// caller holds CodeInvalidationMutex shared, so nothing retires or purges meanwhile. Its pages are protected again
// before the bytes are hashed: a write after the protection faults and waits for this compilation to end, then
// invalidates the reinstated block. Returns its host code, or 0 to translate.
uintptr_t ContextImpl::ReinstateRetired(FEXCore::Core::InternalThreadState* Thread, uint64_t GuestRIP) {
  // HB_FEX_SMC_REINSTATE (diagnosis, 2026-10-18): 0 keeps retiring blocks but never puts one back, 2 puts one back only
  // where every page still holds live code, so reinstating changes no page protection; 1 (default) puts them back.
  static const int Mode = [] {
    const char* Env = getenv("HB_FEX_SMC_REINSTATE");
    return Env && Env[0] ? atoi(Env) : 1;
  }();
  if (Mode == 0) {
    return 0;
  }
  auto& Map = *Thread->LookupCache->Shared;
  std::array<GuestToHostMap::RetiredBlock, GuestToHostMap::GRAVE_WAYS> Found;
  size_t Count;
  uint64_t Generation;
  {
    auto lk = Map.AcquireReadLock();
    Count = Map.FindRetired(GuestRIP, Found.data(), lk);
    Generation = Map.ClearGeneration;

    if (Mode == 2) {
      size_t Kept = 0;
      for (size_t i = 0; i < Count; i++) {
        bool AllLive = true;
        for (auto Page : Found[i].CodePages) {
          AllLive &= Map.PageHoldsCode(Page, lk);
        }
        if (AllLive) {
          if (Kept != i) {
            Found[Kept] = Found[i];
          }
          Kept++;
        }
      }
      Count = Kept;
    }
  }
  if (!Count) {
    return 0;
  }
  if (HasCustomIRHandlers.load(std::memory_order_relaxed)) {
    std::shared_lock lk(CustomIRMutex);
    if (CustomIRHandlers.contains(GuestRIP)) {
      return 0;
    }
  }

  const std::array<uint64_t, 1> Entry {GuestRIP};
  for (size_t i = 0; i < Count; i++) {
    const auto& R = Found[i];
    bool Executable = true;
    for (auto Page : R.CodePages) {
      Executable &= SyscallHandler->QueryGuestExecutableRange(Thread, Page).Size != 0;
    }
    // Highball HB_FEX_SMC_INLINE: onto a page that is not write-protected only a block that checks its own bytes (bit 0
    // of its hash) may come back, and that page stays unprotected
    const bool OnInline = SMCInlineEnabled() && HbTouchesInlinePage(R.CodePages);
    if (!Executable || (OnInline && !(R.CodeHash & 1))) {
      continue;
    }
    for (auto Page : R.CodePages) {
      if (Thread->LookupCache->AddBlockExecutableRange(Thread, Entry, Page, FEXCore::Utils::FEX_PAGE_SIZE) &&
          !(OnInline && HbIsInlinePage(Page))) {
        SyscallHandler->MarkGuestExecutableRange(Thread, Page, FEXCore::Utils::FEX_PAGE_SIZE);
      }
    }
    if (((HashCodeRanges(R.Ranges) & ~1ULL) | (R.CodeHash & 1)) != R.CodeHash) {
      FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedSMCRetiredMisses, 1);
      continue;
    }
    if (!Thread->LookupCache->ReinstateRetiredBlock(Generation, R)) {
      return 0;
    }
    FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedSMCBlocksReinstated, 1);
    return R.HostCode;
  }
  return 0;
}

void ContextImpl::InvalidateThreadCachedCodeRange(FEXCore::Core::InternalThreadState* Thread, uint64_t Start, uint64_t Length) {
  LOGMAN_THROW_A_FMT(CodeInvalidationMutex.try_lock() == false, "CodeInvalidationMutex needs to be unique_locked here");

  // Ensures now-modified mappings aren't cached as being in their previous non-executable state.
  // Accessing FrontendDecoder is safe as the thread's code invalidation mutex must be locked here.
  Thread->FrontendDecoder->ResetExecutableRangeCache();

  if (Thread->LookupCache->InvalidateCacheRange(Start, Length)) {
    FEXCORE_PROFILE_SCOPED("InvalidateCallRet");

    if (CallRetEpochEnabled()) {
      ResetThreadCallRetStack(Thread);
      return;
    }

    if (HbCallRetSink && HbCallRetSink->Count < std::size(HbCallRetSink->Threads)) {
      HbCallRetSink->Threads[HbCallRetSink->Count++] = Thread;
      return;
    }
    // This may cause access violations in the thread on Windows as zeroing is not atomic, this is handled by the frontend
    Allocator::VirtualDontNeed(Thread->CallRetStackBase, FEXCore::Core::InternalThreadState::CALLRET_STACK_SIZE);
  }
}

void ContextImpl::ResetThreadCallRetStack(FEXCore::Core::InternalThreadState* Thread) {
  if (CallRetEpochEnabled()) {
    std::atomic_ref(Thread->CurrentFrame->CallRetEpoch).fetch_add(FEXCore::Core::CpuStateFrame::CALLRET_EPOCH_STEP, std::memory_order_release);
    return;
  }
  Allocator::VirtualDontNeed(Thread->CallRetStackBase, FEXCore::Core::InternalThreadState::CALLRET_STACK_SIZE);
}

void ContextImpl::ThreadRemoveCodeEntryFromJit(FEXCore::Core::CpuStateFrame* Frame, uint64_t GuestRIP) {
  FEXCORE_PROFILE_INSTANT_INCREMENT(Frame->Thread, AccumulatedJITHotInstructions, 1);
  auto* CTX = static_cast<ContextImpl*>(Frame->Thread->CTX);
  // Highball HB_FEX_SMC_INLINE_BLOCK_REMOVE (2026-10-30): a failed byte check on an inline page removes the failing unit's
  // entry and the resuming block's entry (the JIT stored the resume address in State.rip), not the whole page: every
  // block on such a page checks its own bytes, so the page's other blocks are still right. FH6's protection changes a
  // few blocks per cycle on the pages that hold its whole job, and the page-wide removal made it translate the job
  // again every cycle (~15,000 blocks a second).
  if (CTX->SMCInlineBlockRemoveEnabled() && CTX->SyscallHandler->HbRemoveGuestBlockEntries(Frame->Thread, GuestRIP, Frame->State.rip)) {
    return;
  }
  CTX->SyscallHandler->InvalidateGuestCodeRange(Frame->Thread, GuestRIP, 1);
}

std::optional<CustomIRResult>
ContextImpl::AddCustomIREntrypoint(uintptr_t Entrypoint, CustomIREntrypointHandler Handler, void* Creator, void* Data) {
  LOGMAN_THROW_A_FMT(Config.Is64BitMode || !(Entrypoint >> 32), "64-bit Entrypoint in 32-bit mode {:x}", Entrypoint);

  std::unique_lock lk(CustomIRMutex);

  auto InsertedIterator = CustomIRHandlers.emplace(Entrypoint, CustomIRHandlerEntry {Handler, Creator, Data});
  HasCustomIRHandlers = true;

  if (!InsertedIterator.second) {
    const auto& [fn, Creator, Data] = InsertedIterator.first->second;
    return CustomIRResult(Creator, Data);
  }

  return std::nullopt;
}

void ContextImpl::AddThunkTrampolineIRHandler(uintptr_t Entrypoint, uintptr_t GuestThunkEntrypoint) {
  LOGMAN_THROW_A_FMT(Entrypoint, "Tried to link null pointer address to guest function");
  LOGMAN_THROW_A_FMT(GuestThunkEntrypoint, "Tried to link address to null pointer guest function");
  if (!Config.Is64BitMode) {
    LOGMAN_THROW_A_FMT((Entrypoint >> 32) == 0, "Tried to link 64-bit address in 32-bit mode");
    LOGMAN_THROW_A_FMT((GuestThunkEntrypoint >> 32) == 0, "Tried to link 64-bit address in 32-bit mode");
  }

  LogMan::Msg::DFmt("Thunks: Adding guest trampoline from address {:#x} to guest function {:#x}", Entrypoint, GuestThunkEntrypoint);

  auto Result = AddCustomIREntrypoint(
    Entrypoint,
    [this, GuestThunkEntrypoint](uintptr_t Entrypoint, FEXCore::IR::IREmitter* emit) {
      auto IRHeader = emit->_IRHeader(emit->Invalid(), Entrypoint, 0, 0, 0, 0);
      auto Block = emit->CreateCodeNode(true, 0);
      IRHeader.first->Blocks = emit->WrapNode(Block);
      emit->SetCurrentCodeBlock(Block);

      const auto GPRSize = this->Config.Is64BitMode ? IR::OpSize::i64Bit : IR::OpSize::i32Bit;

      // Thunk entry-points don't get cached, don't need to be padded.
      if (GPRSize == IR::OpSize::i64Bit) {
        IR::Ref R = emit->_StoreRegister(emit->Constant(Entrypoint), GPRSize);
        R->Reg = IR::PhysicalRegister(IR::RegClass::GPRFixed, X86State::REG_R11).Raw;
      } else {
        emit->_StoreContextFPR(GPRSize, emit->_VCastFromGPR(IR::OpSize::i64Bit, IR::OpSize::i64Bit, emit->Constant(Entrypoint)),
                               offsetof(Core::CPUState, mm[0][0]));
      }
      emit->_ExitFunction(IR::OpSize::i64Bit, emit->Constant(GuestThunkEntrypoint), IR::BranchHint::None, emit->Invalid(), emit->Invalid());
    },
    ThunkHandler, (void*)GuestThunkEntrypoint);

  if (Result.has_value()) {
    if (Result->Creator != ThunkHandler) {
      ERROR_AND_DIE_FMT("Input address for AddThunkTrampoline is already linked by another module");
    }
    if (Result->Data != (void*)GuestThunkEntrypoint) {
      // NOTE: This may happen in Vulkan thunks if the Vulkan driver resolves two different symbols
      //       to the same function (e.g. vkGetPhysicalDeviceFeatures2/vkGetPhysicalDeviceFeatures2KHR)
      LogMan::Msg::EFmt("Input address for AddThunkTrampoline is already linked elsewhere");
    }
  }
}

void ContextImpl::AddForceTSOInformation(const IntervalList<uint64_t>& ValidRanges, fextl::set<uint64_t>&& Instructions) {
  LogMan::Throw::AFmt(CodeInvalidationMutex.try_lock() == false, "CodeInvalidationMutex needs to be unique_locked here");
  ForceTSOValidRanges.Insert(ValidRanges);
  ForceTSOInstructions.merge(std::move(Instructions));
}

void ContextImpl::RemoveForceTSOInformation(uint64_t Address, uint64_t Size) {
  LogMan::Throw::AFmt(CodeInvalidationMutex.try_lock() == false, "CodeInvalidationMutex needs to be unique_locked here");

  ForceTSOValidRanges.Remove({Address, Address + Size});
  ForceTSOInstructions.erase(ForceTSOInstructions.lower_bound(Address), ForceTSOInstructions.upper_bound(Address + Size));
}

void ContextImpl::MarkMonoBackpatcherBlock(uint64_t BlockEntry) {
  MonoBackpatcherBlock.store(BlockEntry, std::memory_order_relaxed);
}

void ContextImpl::RemoveCustomIREntrypoint(FEXCore::Core::InternalThreadState* Thread, uintptr_t Entrypoint) {
  LOGMAN_THROW_A_FMT(Config.Is64BitMode || !(Entrypoint >> 32), "64-bit Entrypoint in 32-bit mode {:x}", Entrypoint);

  std::scoped_lock lk(CustomIRMutex);

  CustomIRHandlers.erase(Entrypoint);
  HasCustomIRHandlers = !CustomIRHandlers.empty();
  SyscallHandler->InvalidateGuestCodeRange(Thread, Entrypoint, 1);
}

void ContextImpl::MonoBackpatcherWrite(FEXCore::Core::CpuStateFrame* Frame, uint8_t Size, uint64_t Address, uint64_t Value) {
  auto Thread = Frame->Thread;
  auto CTX = static_cast<ContextImpl*>(Thread->CTX);
  {
    auto lk = GuardSignalDeferringSection(CTX->CodeInvalidationMutex, Thread);

    if (Size == 8) {
      *reinterpret_cast<uint64_t*>(Address) = Value;
    } else if (Size == 4) {
      *reinterpret_cast<uint32_t*>(Address) = Value;
    } else {
      ERROR_AND_DIE_FMT("Unexpected write size for backpatcher: {}", Size);
    }
  }

  CTX->SyscallHandler->InvalidateGuestCodeRange(Thread, Address, Size);
}

void ContextImpl::ConfigureAOTGen(FEXCore::Core::InternalThreadState* Thread, fextl::set<uint64_t>* ExternalBranches, uint64_t SectionMaxAddress) {
  Thread->FrontendDecoder->SetExternalBranches(ExternalBranches);
}
} // namespace FEXCore::Context

#ifdef _WIN32
namespace FEXCore::Allocator {
bool (*HbZeroPagesHook)(void* Ptr, size_t Size, uint32_t WinProt) = nullptr;
uintptr_t HbNearAnchor = 0;
}
#endif
