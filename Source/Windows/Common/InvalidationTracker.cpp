// SPDX-License-Identifier: MIT

#include <FEXCore/Utils/LogManager.h>
#include <FEXCore/Utils/TypeDefines.h>
#include <FEXCore/Utils/SignalScopeGuards.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Config/Config.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/Utils/SHMStats.h>
#include "InvalidationTracker.h"
#include "FEXUnixLib.h"
#include <atomic>
#include <mutex>
#include <cstdlib>
#include <cstring>
#include <windef.h>
#include <winternl.h>

namespace FEX::Windows {
InvalidationTracker::InvalidationTracker(FEXCore::Context::Context& CTX, const std::unordered_map<DWORD, FEXCore::Core::InternalThreadState*>& Threads)
  : CTX {CTX}
  , Threads {Threads} {
  FEX_CONFIG_OPT(SMCChecks, SMCCHECKS);
  SMCDetectionDisabled = (SMCChecks == FEXCore::Config::CONFIG_SMC_NONE);
  // Highball smc-precise: opt-in (HB_FEX_SMC_REPLAY=1). With the replay and smc-retire both on, Microsoft Flight
  // Simulator 2024 hung 45 s into every flight on 2026-10-18 (its main thread ran into an unmapped page and Wine's
  // unwinder recursed until the stack ran out), cause not yet found. HB_FEX_SMC_SAME=0 writes stores that change nothing
  // anyway, HB_FEX_SMC_VERIFY=1 reads every replayed store back through the program's own address (diagnosis).
  if (const char* Replay = getenv("HB_FEX_SMC_REPLAY"); Replay && Replay[0] == '1') {
    ReplayEnabled = true;
  }
  if (const char* Skip = getenv("HB_FEX_SMC_SKIP_SAME"); Skip && Skip[0] == '1') {
    SkipSameEnabled = true;
  }
  if (const char* SkipBurst = getenv("HB_FEX_SMC_SKIP_BURST"); SkipBurst && SkipBurst[0]) {
    SkipBurstLimit = static_cast<uint32_t>(strtoul(SkipBurst, nullptr, 0));
  }
  if (const char* Defer = getenv("HB_FEX_SMC_DEFER_CALLRET"); Defer && Defer[0] == '1') {
    DeferCallRet = true;
  }
  if (const char* Same = getenv("HB_FEX_SMC_SAME"); Same && Same[0] == '0') {
    ReplaySkipUnchanged = false;
  }
  if (const char* Verify = getenv("HB_FEX_SMC_VERIFY"); Verify && Verify[0] == '1') {
    ReplayVerify = true;
  }
  if (const char* Burst = getenv("HB_FEX_SMC_BURST"); Burst && Burst[0]) {
    ReplayBurstLimit = static_cast<uint32_t>(strtoul(Burst, nullptr, 0));
  }

  MEMORY_BASIC_INFORMATION Info;
  uint64_t Address = 0;

  while (VirtualQuery(reinterpret_cast<LPCVOID>(Address), &Info, sizeof(Info))) {
    uint64_t BaseAddress = reinterpret_cast<uint64_t>(Info.BaseAddress);
    if (Info.State == MEM_COMMIT) {
      HandleMemoryProtectionNotification(BaseAddress, Info.RegionSize, Info.Protect);
    }

    Address = BaseAddress + Info.RegionSize;
  }
}

// Highball HB_FEX_SMC_INLINE_RETIRE_PROT / _FREE (2026-10-30): a change of execute permission, or a free, retires the
// range's blocks (ReinstateRetired puts one back when the same bytes are at the same address and its pages are executable
// again) instead of purging them. FH6's protection thread flips its code between executable and not, or frees and
// reallocates it, and translated the same blocks again ~18,000 times a second.
static bool HbRetireOnProtectionChange() {
  static const bool Enabled = [] {
    const char* Setting = getenv("HB_FEX_SMC_INLINE_RETIRE_PROT");
    return Setting && Setting[0] == '1';
  }();
  return Enabled;
}
// HB_FEX_SMC_INLINE_KEEP_READ (2026-10-30): a file read into memory that holds translated code keeps the translations of
// inline pages (they check their own bytes); the read's untracked-write window (P5R path) does the same
static bool HbKeepInlineOnRead() {
  static const bool Enabled = [] {
    const char* Setting = getenv("HB_FEX_SMC_INLINE_KEEP_READ");
    return Setting && Setting[0] == '1';
  }();
  return Enabled;
}
// HB_FEX_SMC_INLINE_RETIRE_UNMAP (2026-10-30): an unmapped section's blocks are retired instead of purged. FH6's protection
// thread maps a view of an image, runs its job from it and unmaps it, about every 0.4 s, at the same address with the same
// bytes, so the next map's first run reinstates the blocks instead of translating ~7,000 of them again.
static bool HbRetireOnUnmap() {
  static const bool Enabled = [] {
    const char* Setting = getenv("HB_FEX_SMC_INLINE_RETIRE_UNMAP");
    return Setting && Setting[0] == '1';
  }();
  return Enabled;
}
static bool HbRetireOnFree() {
  static const bool Enabled = [] {
    const char* Setting = getenv("HB_FEX_SMC_INLINE_RETIRE_FREE");
    return Setting && Setting[0] == '1';
  }();
  return Enabled;
}

static bool ProtHasExec(ULONG Prot) {
  return (Prot & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
}

static bool ProtIsReadable(ULONG Prot) {
  return (Prot & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE |
                  PAGE_EXECUTE_WRITECOPY)) != 0;
}

static bool ProtIsWritable(ULONG Prot) {
  return (Prot & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
}

void InvalidationTracker::HandleMemoryProtectionNotification(uint64_t Address, uint64_t Size, ULONG Prot, FEXCore::Core::InternalThreadState* Thread) {
  const auto AlignedBase = Address & FEXCore::Utils::FEX_PAGE_MASK;
  const auto AlignedSize = (Address - AlignedBase + Size + FEXCore::Utils::FEX_PAGE_SIZE - 1) & FEXCore::Utils::FEX_PAGE_MASK;

  // 0: nothing to invalidate, 1: the range stays executable, 2: it lost execute permission
  const int NeedsInvalidate = [&]() {
    std::unique_lock Lock(IntervalsLock);

    FEXCore::IntervalList<uint64_t>::Interval ProtInterval {AlignedBase, AlignedBase + AlignedSize};
    // Highball HB_FEX_SMC_INLINE: whether the whole range was executable before this change. Only then may inline pages
    // keep their translations: a range that gains execute permission may hold stubs that raise the access violation
    // for code run while it was not executable.
    const auto Before = XIntervals.Query(AlignedBase);
    const bool WasExecutable = Before.Enclosed && Before.Interval.End >= AlignedBase + AlignedSize;

    const bool HasExec = ProtHasExec(Prot);
    const bool EffectiveExec = HasExec || (DEPDisabled && ProtIsReadable(Prot));
    const bool EffectiveRWX = EffectiveExec && ProtIsWritable(Prot);

    if (EffectiveRWX && (Prot & (PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY))) {
      WriteCopyIntervals.Insert(ProtInterval);
    } else {
      WriteCopyIntervals.Remove(ProtInterval);
    }
    if (!(DEPDisabled && !HasExec && EffectiveExec)) {
      DEPPromotedIntervals.Remove(ProtInterval);
    }

    if (EffectiveExec) {
      XIntervals.Insert(ProtInterval);
      if (EffectiveRWX) {
        LogMan::Msg::DFmt("Add SMC interval: {:X} - {:X}", AlignedBase, AlignedBase + AlignedSize);
        RWXIntervals.Insert(ProtInterval);
      } else {
        // A transition from RWX to RX must stop treating FEX's RX trap as guest RWX.
        RWXIntervals.Remove(ProtInterval);
      }
      if (DEPDisabled && !HasExec) {
        DEPPromotedIntervals.Insert(ProtInterval);
      }
      return WasExecutable ? 1 : 2;
    } else if (XIntervals.Intersect(ProtInterval)) {
      XIntervals.Remove(ProtInterval);
      RWXIntervals.Remove(ProtInterval);
      if (DEPDisabled) {
        DEPPromotedIntervals.Remove(ProtInterval);
      }
      return 2;
    }

    return 0;
  }();

  // IntervalsLock cannot be held during invalidation
  if (NeedsInvalidate == 1) {
    // Highball HB_FEX_SMC_INLINE: the range was and stays executable, so inline pages keep their translations (they check
    // their own bytes before running). In FH6 (2026-10-30, v5), with no write fault left, ~18,000 translations a second
    // were still redone, nearly all of code translated before, beside ~30 memory calls a second.
    InvalidateNonInlinePages(Thread, AlignedBase, AlignedBase + AlignedSize);
  } else if (NeedsInvalidate == 2) {
    InvalidateIntervalInternal(AlignedBase, AlignedSize, HbRetireOnProtectionChange());
    // Highball (diagnosis): pages invalidated because the range gained or lost execute permission, counted in the
    // float-fallback slot (unused on this path)
    if (Thread && Thread->ThreadStats) {
      Thread->ThreadStats->AccumulatedFloatFallbackCount += AlignedSize / FEXCore::Utils::FEX_PAGE_SIZE;
    }
  }
}

void InvalidationTracker::HandleProcessExecuteFlagsChange(ULONG Flags) {
  const bool DisableDEP = (Flags & MEM_EXECUTE_OPTION_ENABLE) != 0;

  std::scoped_lock CodeLock(CTX.GetCodeInvalidationMutex());
  std::unique_lock Lock(IntervalsLock);

  if (DisableDEP == DEPDisabled) {
    return;
  }

  DEPDisabled = DisableDEP;

  if (DisableDEP) {
    DEPPromotedIntervals.Clear();

    MEMORY_BASIC_INFORMATION Info;
    uint64_t Address = 0;

    while (VirtualQuery(reinterpret_cast<LPCVOID>(Address), &Info, sizeof(Info))) {
      uint64_t BaseAddress = reinterpret_cast<uint64_t>(Info.BaseAddress);
      if (Info.State == MEM_COMMIT && ProtIsReadable(Info.Protect) && !ProtHasExec(Info.Protect)) {
        const auto AlignedBase = BaseAddress & FEXCore::Utils::FEX_PAGE_MASK;
        const auto AlignedSize = (BaseAddress - AlignedBase + Info.RegionSize + FEXCore::Utils::FEX_PAGE_SIZE - 1) & FEXCore::Utils::FEX_PAGE_MASK;
        FEXCore::IntervalList<uint64_t>::Interval ProtInterval {AlignedBase, AlignedBase + AlignedSize};

        XIntervals.Insert(ProtInterval);
        if (ProtIsWritable(Info.Protect)) {
          RWXIntervals.Insert(ProtInterval);
          if (Info.Protect & PAGE_WRITECOPY) {
            WriteCopyIntervals.Insert(ProtInterval);
          }
        }
        DEPPromotedIntervals.Insert(ProtInterval);
      }

      Address = BaseAddress + Info.RegionSize;
    }
  } else {
    for (const auto& Interval : DEPPromotedIntervals) {
      XIntervals.Remove(Interval);
      RWXIntervals.Remove(Interval);
      WriteCopyIntervals.Remove(Interval);
    }
    DEPPromotedIntervals.Clear();
  }

  // Invalidate all cached code: previously-compiled blocks may contain NoExec stubs for addresses
  // that are now executable (or reference regions whose executability just changed).
  InvalidateIntervalInternalLocked(0, std::numeric_limits<uint64_t>::max());
}

void InvalidationTracker::HandleImageMap(std::string_view Name, uint64_t Address) {
  auto* Nt = RtlImageNtHeader(reinterpret_cast<HMODULE>(Address));
  auto* SectionsBegin = IMAGE_FIRST_SECTION(Nt);
  auto* SectionsEnd = SectionsBegin + Nt->FileHeader.NumberOfSections;
  uint64_t LastExecutableSectionEnd = 0;

  for (auto* Section = SectionsBegin; Section != SectionsEnd; Section++) {
    if (Section->Characteristics & IMAGE_SCN_MEM_EXECUTE) {
      const uint64_t SectionAddress = Address + Section->VirtualAddress;
      const uint64_t SectionSize = Section->Misc.VirtualSize ? Section->Misc.VirtualSize : Section->SizeOfRawData;
      const uint64_t SectionBase = SectionAddress & FEXCore::Utils::FEX_PAGE_MASK;
      const uint64_t SectionEnd = (SectionAddress + SectionSize + FEXCore::Utils::FEX_PAGE_SIZE - 1) & FEXCore::Utils::FEX_PAGE_MASK;
      FEXCore::IntervalList<uint64_t> SectionWriteCopy;
      if (Section->Characteristics & IMAGE_SCN_MEM_WRITE) {
        for (uint64_t Cursor = SectionBase; Cursor < SectionEnd;) {
          MEMORY_BASIC_INFORMATION Info;
          if (!VirtualQuery(reinterpret_cast<void*>(Cursor), &Info, sizeof(Info))) {
            break;
          }
          const uint64_t Next = std::min(SectionEnd, reinterpret_cast<uint64_t>(Info.BaseAddress) + Info.RegionSize);
          if (Next <= Cursor) {
            break;
          }
          if (Info.Protect & (PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY)) {
            SectionWriteCopy.Insert({Cursor, Next});
          }
          Cursor = Next;
        }
      }
      std::unique_lock Lock(IntervalsLock);
      XIntervals.Insert({SectionBase, SectionEnd});
      LastExecutableSectionEnd = std::max(LastExecutableSectionEnd, SectionEnd);
      if (Section->Characteristics & IMAGE_SCN_MEM_WRITE) {
        LogMan::Msg::DFmt("Add image SMC interval: {:X} - {:X}", SectionBase, SectionBase + Section->Misc.VirtualSize);
        RWXIntervals.Insert({SectionBase, SectionEnd});
        WriteCopyIntervals.Insert(SectionWriteCopy);
      }
    }
  }

  FEX_CONFIG_OPT(MonoHacks, MONOHACKS);
  if (MonoHacks && (Name == "mono-2.0-bdwgc.dll" || Name == "mono.dll")) {
    FEX_CONFIG_OPT(MaxInst, MAXINST);
    FEX_CONFIG_OPT(Multiblock, MULTIBLOCK);
    if (Multiblock && MaxInst() >= 500) {
      // Require these settings to ensure we can safely hook all SMC sites in a single block
      CTX.MarkMonoDetected();
      MonoBackpatcherDetectionPending = true;
      MonoBase = Address;
      MonoEnd = LastExecutableSectionEnd;
    } else {
      LogMan::Msg::IFmt("Not applying mono hacks, Multiblock with MaxInst >= 500 required");
    }
  }
}

InvalidationTracker::InvalidateContainingSectionResult InvalidationTracker::InvalidateContainingSection(uint64_t Address, bool Free) {
  MEMORY_BASIC_INFORMATION Info;
  if (NtQueryVirtualMemory(NtCurrentProcess(), reinterpret_cast<void*>(Address), MemoryBasicInformation, &Info, sizeof(Info), nullptr)) {
    return {Address, 0};
  }

  const auto SectionBase = reinterpret_cast<uint64_t>(Info.AllocationBase);
  auto SectionSize = reinterpret_cast<uint64_t>(Info.BaseAddress) + Info.RegionSize - SectionBase;

  while (!NtQueryVirtualMemory(NtCurrentProcess(), reinterpret_cast<void*>(SectionBase + SectionSize), MemoryBasicInformation, &Info,
                               sizeof(Info), nullptr) &&
         reinterpret_cast<uint64_t>(Info.AllocationBase) == SectionBase) {
    SectionSize += Info.RegionSize;
  }

  InvalidateIntervalInternal(SectionBase, SectionSize, Free && HbRetireOnUnmap());

  if (Free) {
    std::unique_lock Lock(IntervalsLock);
    XIntervals.Remove({SectionBase, SectionBase + SectionSize});
    RWXIntervals.Remove({SectionBase, SectionBase + SectionSize});
    WriteCopyIntervals.Remove({SectionBase, SectionBase + SectionSize});
    DEPPromotedIntervals.Remove({SectionBase, SectionBase + SectionSize});
  }

  return {SectionBase, SectionSize};
}

void InvalidationTracker::InvalidateAlignedInterval(uint64_t Address, uint64_t Size, bool Free) {
  if (!Address) {
    // Match the Windows behaviour when passed a NULL base address.
    Size = std::numeric_limits<uint64_t>::max();
  }

  const auto AlignedBase = Address & FEXCore::Utils::FEX_PAGE_MASK;
  const auto AlignedSize = std::max(Size, (Address - AlignedBase + Size + FEXCore::Utils::FEX_PAGE_SIZE - 1) & FEXCore::Utils::FEX_PAGE_MASK);

  InvalidateIntervalInternal(AlignedBase, AlignedSize, Free && Address && HbRetireOnFree());

  if (Free) {
    std::unique_lock Lock(IntervalsLock);
    XIntervals.Remove({AlignedBase, AlignedBase + AlignedSize});
    RWXIntervals.Remove({AlignedBase, AlignedBase + AlignedSize});
    WriteCopyIntervals.Remove({AlignedBase, AlignedBase + AlignedSize});
    DEPPromotedIntervals.Remove({AlignedBase, AlignedBase + AlignedSize});
  }
}

// Highball HB_FEX_SMC_INLINE: an instruction cache flush, or a notice that memory was written behind the JIT's back, asks
// for the range's translations to go. Pages whose translations check their own bytes (inline pages) keep theirs: a block
// whose bytes changed fails its check and is translated again, and one whose bytes did not change is still right.
// Counted in the precise-store slots, unused here: kept pages as emulated stores, dropped pages as stores on code.
void InvalidationTracker::InvalidateFlushedInterval(FEXCore::Core::InternalThreadState* Thread, uint64_t Address, uint64_t Size) {
  if (!Address || !Size) {
    InvalidateAlignedInterval(Address, Size, false);
    return;
  }
  const uint64_t AlignedBase = Address & FEXCore::Utils::FEX_PAGE_MASK;
  const uint64_t AlignedEnd = (Address + Size + FEXCore::Utils::FEX_PAGE_SIZE - 1) & FEXCore::Utils::FEX_PAGE_MASK;
  InvalidateNonInlinePages(Thread, AlignedBase, AlignedEnd);
}

void InvalidationTracker::InvalidateNonInlinePages(FEXCore::Core::InternalThreadState* Thread, uint64_t AlignedBase, uint64_t AlignedEnd) {
  // The runs of pages to invalidate, worked out with the inline set held still. A page that turns inline before the
  // invalidation below only loses its translations once more.
  fextl::vector<std::pair<uint64_t, uint64_t>> Runs;
  uint64_t Kept = 0;
  uint64_t Dropped = 0;
  {
    std::shared_lock Lock(CTX.GetCodeInvalidationMutex());
    uint64_t Page = AlignedBase;
    while (Page < AlignedEnd) {
      const uint64_t Next = CTX.HbNextInlinePage(Page);
      const uint64_t RunEnd = std::min(Next, AlignedEnd);
      if (RunEnd > Page) {
        Runs.push_back({Page, RunEnd});
        Dropped += (RunEnd - Page) / FEXCore::Utils::FEX_PAGE_SIZE;
      }
      if (Next >= AlignedEnd) {
        break;
      }
      Kept++;
      Page = Next + FEXCore::Utils::FEX_PAGE_SIZE;
    }
  }
  for (const auto& [Begin, End] : Runs) {
    InvalidateAlignedInterval(Begin, End - Begin, false);
  }
  if (Thread && Thread->ThreadStats) {
    Thread->ThreadStats->AccumulatedSMCStoresEmulated += Kept;
    Thread->ThreadStats->AccumulatedSMCStoresOnCode += Dropped;
  }
}

bool InvalidationTracker::KeepInlineOnRead() {
  return HbKeepInlineOnRead();
}

void InvalidationTracker::InvalidateNonInlinePagesLocked(uint64_t AlignedBase, uint64_t AlignedEnd) {
  uint64_t Page = AlignedBase;
  while (Page < AlignedEnd) {
    const uint64_t Next = CTX.HbNextInlinePage(Page);
    const uint64_t RunEnd = std::min(Next, AlignedEnd);
    if (RunEnd > Page) {
      InvalidateIntervalInternalLocked(Page, RunEnd - Page);
    }
    if (Next >= AlignedEnd) {
      break;
    }
    Page = Next + FEXCore::Utils::FEX_PAGE_SIZE;
  }
}

void InvalidationTracker::ReprotectRWXIntervals(uint64_t Address, uint64_t Size) {
  ProtectRWXIntervalsInternal(Address, Size, false);
}

namespace {
// Highball smc-precise: the stores FEX's arm64 backend emits for guest memory, decoded from the faulting instruction.
// Writeback forms, atomics, exclusives and structure stores are not replayed: the old path handles them.
struct ReplayedStore {
  uint64_t Address;
  uint32_t Size;
  alignas(16) uint8_t Data[32];
};

uint64_t SignExtend(uint64_t Value, unsigned Bits) {
  const uint64_t Sign = 1ULL << (Bits - 1);
  Value &= (1ULL << Bits) - 1;
  return (Value ^ Sign) - Sign;
}

bool ExtendRegisterOffset(uint32_t Option, uint64_t Rm, uint64_t& Out) {
  switch (Option) {
  case 0b010: Out = static_cast<uint32_t>(Rm); return true;                                              // UXTW
  case 0b011: Out = Rm; return true;                                                                     // LSL (UXTX)
  case 0b110: Out = static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(Rm))); return true;  // SXTW
  case 0b111: Out = Rm; return true;                                                                     // SXTX
  default: return false;
  }
}

bool DecodeReplayableStore(uint32_t I, const uint64_t* X, uint64_t Sp, const __uint128_t* V, ReplayedStore& S) {
  const uint32_t Rt = I & 31;
  const uint32_t Rn = (I >> 5) & 31;
  const uint64_t Base = Rn == 31 ? Sp : X[Rn];
  auto GPR = [&](uint32_t R) -> uint64_t {
    return R == 31 ? 0 : X[R]; // the zero register as data or offset
  };
  auto PutGPR = [&](uint32_t Offset, uint32_t R, uint32_t Bytes) {
    const uint64_t Value = GPR(R);
    memcpy(S.Data + Offset, &Value, Bytes);
  };
  auto PutV = [&](uint32_t Offset, uint32_t R, uint32_t Bytes) {
    const __uint128_t Value = V[R];
    memcpy(S.Data + Offset, &Value, Bytes);
  };

  // General registers, one element: STR (unsigned offset), STUR, STR (register), STLR, STLUR
  if ((I & 0x3FC00000) == 0x39000000) {
    const uint32_t Log2 = I >> 30;
    S.Size = 1u << Log2;
    S.Address = Base + (static_cast<uint64_t>((I >> 10) & 0xFFF) << Log2);
    PutGPR(0, Rt, S.Size);
    return true;
  }
  if ((I & 0x3FE00C00) == 0x38000000 || (I & 0x3FE00C00) == 0x19000000) {
    S.Size = 1u << (I >> 30);
    S.Address = Base + SignExtend((I >> 12) & 0x1FF, 9);
    PutGPR(0, Rt, S.Size);
    return true;
  }
  if ((I & 0x3FE00C00) == 0x38200800) {
    const uint32_t Log2 = I >> 30;
    uint64_t Offset;
    if (!ExtendRegisterOffset((I >> 13) & 7, GPR((I >> 16) & 31), Offset)) {
      return false;
    }
    if ((I >> 12) & 1) {
      Offset <<= Log2;
    }
    S.Size = 1u << Log2;
    S.Address = Base + Offset;
    PutGPR(0, Rt, S.Size);
    return true;
  }
  if ((I & 0x3FFFFC00) == 0x089FFC00) {
    S.Size = 1u << (I >> 30);
    S.Address = Base;
    PutGPR(0, Rt, S.Size);
    return true;
  }
  // General registers, a pair: STP (signed offset), STNP; opc 00 is 32-bit, 10 is 64-bit
  if ((I & 0x3FC00000) == 0x29000000 || (I & 0x3FC00000) == 0x28000000) {
    const uint32_t Opc = I >> 30;
    if (Opc != 0 && Opc != 2) {
      return false;
    }
    const uint32_t Element = Opc == 2 ? 8 : 4;
    S.Size = 2 * Element;
    S.Address = Base + SignExtend((I >> 15) & 0x7F, 7) * Element;
    PutGPR(0, Rt, Element);
    PutGPR(Element, (I >> 10) & 31, Element);
    return true;
  }
  // SIMD and FP registers, one element: STR (unsigned offset), STUR, STR (register); opc<1> set with size 00 is 128-bit
  auto SimdElement = [&](uint32_t& Bytes, uint32_t& Log2) -> bool {
    const uint32_t Size = I >> 30;
    if ((I >> 23) & 1) {
      if (Size != 0) {
        return false;
      }
      Bytes = 16;
      Log2 = 4;
    } else {
      Bytes = 1u << Size;
      Log2 = Size;
    }
    return true;
  };
  if ((I & 0x3F400000) == 0x3D000000) {
    uint32_t Bytes, Log2;
    if (!SimdElement(Bytes, Log2)) {
      return false;
    }
    S.Size = Bytes;
    S.Address = Base + (static_cast<uint64_t>((I >> 10) & 0xFFF) << Log2);
    PutV(0, Rt, Bytes);
    return true;
  }
  if ((I & 0x3F600C00) == 0x3C000000) {
    uint32_t Bytes, Log2;
    if (!SimdElement(Bytes, Log2)) {
      return false;
    }
    S.Size = Bytes;
    S.Address = Base + SignExtend((I >> 12) & 0x1FF, 9);
    PutV(0, Rt, Bytes);
    return true;
  }
  if ((I & 0x3F600C00) == 0x3C200800) {
    uint32_t Bytes, Log2;
    uint64_t Offset;
    if (!SimdElement(Bytes, Log2) || !ExtendRegisterOffset((I >> 13) & 7, GPR((I >> 16) & 31), Offset)) {
      return false;
    }
    if ((I >> 12) & 1) {
      Offset <<= Log2;
    }
    S.Size = Bytes;
    S.Address = Base + Offset;
    PutV(0, Rt, Bytes);
    return true;
  }
  // SIMD and FP registers, a pair: STP (signed offset), STNP; opc 00 is 32-bit, 01 64-bit, 10 128-bit
  if ((I & 0x3FC00000) == 0x2D000000 || (I & 0x3FC00000) == 0x2C000000) {
    const uint32_t Opc = I >> 30;
    if (Opc == 3) {
      return false;
    }
    const uint32_t Element = 4u << Opc;
    S.Size = 2 * Element;
    S.Address = Base + SignExtend((I >> 15) & 0x7F, 7) * Element;
    PutV(0, Rt, Element);
    PutV(Element, (I >> 10) & 31, Element);
    return true;
  }
  return false;
}

// Highball (measurement): the replay decoder, then STR, STP (general and SIMD) with writeback, for classification only
bool DecodeStoreForClass(uint32_t I, const uint64_t* X, uint64_t Sp, const __uint128_t* V, ReplayedStore& S) {
  if (DecodeReplayableStore(I, X, Sp, V, S)) {
    return true;
  }
  const uint32_t Rt = I & 31;
  const uint32_t Rn = (I >> 5) & 31;
  const uint64_t Base = Rn == 31 ? Sp : X[Rn];
  auto GPR = [&](uint32_t R) -> uint64_t {
    return R == 31 ? 0 : X[R];
  };
  // STR (immediate) post-index 0x..000400, pre-index 0x..000C00, general registers
  if ((I & 0x3FE00400) == 0x38000400) {
    S.Size = 1u << (I >> 30);
    const uint64_t Imm = SignExtend((I >> 12) & 0x1FF, 9);
    S.Address = ((I >> 11) & 1) ? Base + Imm : Base;
    const uint64_t Value = GPR(Rt);
    memcpy(S.Data, &Value, S.Size);
    return true;
  }
  // STP general registers post-index (0x28800000) and pre-index (0x29800000)
  if ((I & 0x3FC00000) == 0x28800000 || (I & 0x3FC00000) == 0x29800000) {
    const uint32_t Opc = I >> 30;
    if (Opc != 0 && Opc != 2) {
      return false;
    }
    const uint32_t Element = Opc == 2 ? 8 : 4;
    const uint64_t Imm = SignExtend((I >> 15) & 0x7F, 7) * Element;
    S.Size = 2 * Element;
    S.Address = ((I & 0x3FC00000) == 0x29800000) ? Base + Imm : Base;
    const uint64_t A = GPR(Rt), B = GPR((I >> 10) & 31);
    memcpy(S.Data, &A, Element);
    memcpy(S.Data + Element, &B, Element);
    return true;
  }
  // STP SIMD post-index (0x2C800000) and pre-index (0x2D800000)
  if ((I & 0x3FC00000) == 0x2C800000 || (I & 0x3FC00000) == 0x2D800000) {
    const uint32_t Opc = I >> 30;
    if (Opc == 3) {
      return false;
    }
    const uint32_t Element = 4u << Opc;
    const uint64_t Imm = SignExtend((I >> 15) & 0x7F, 7) * Element;
    S.Size = 2 * Element;
    S.Address = ((I & 0x3FC00000) == 0x2D800000) ? Base + Imm : Base;
    const __uint128_t A = V[Rt], B = V[(I >> 10) & 31];
    memcpy(S.Data, &A, Element);
    memcpy(S.Data + Element, &B, Element);
    return true;
  }
  // STR SIMD post-index and pre-index (0x3C000400 / 0x3C000C00 forms)
  if ((I & 0x3F600400) == 0x3C000400) {
    const uint32_t Size = I >> 30;
    uint32_t Bytes = ((I >> 23) & 1) ? (Size == 0 ? 16 : 0) : (1u << Size);
    if (!Bytes) {
      return false;
    }
    const uint64_t Imm = SignExtend((I >> 12) & 0x1FF, 9);
    S.Size = Bytes;
    S.Address = ((I >> 11) & 1) ? Base + Imm : Base;
    const __uint128_t A = V[Rt];
    memcpy(S.Data, &A, Bytes);
    return true;
  }
  return false;
}

// Highball HB_FEX_SMC_SKIP_SAME: the stores DecodeStoreForClass knows, with what stepping over one must do: the base
// register's writeback (pre- and post-index both add the immediate), and whether it is a release store (not skipped)
struct StoreStep {
  bool Release {};
  bool Writeback {};
  uint32_t Rn {};
  int64_t Delta {};
};
bool DecodeStoreStep(uint32_t I, const uint64_t* X, uint64_t Sp, const __uint128_t* V, ReplayedStore& S, StoreStep& Step) {
  if (!DecodeStoreForClass(I, X, Sp, V, S)) {
    return false;
  }
  Step = {};
  Step.Rn = (I >> 5) & 31;
  // STLR, STLUR: release semantics
  if ((I & 0x3FFFFC00) == 0x089FFC00 || (I & 0x3FE00C00) == 0x19000000) {
    Step.Release = true;
  }
  if ((I & 0x3FE00400) == 0x38000400 || (I & 0x3F600400) == 0x3C000400) { // STR general or SIMD, pre/post-index
    Step.Writeback = true;
    Step.Delta = static_cast<int64_t>(SignExtend((I >> 12) & 0x1FF, 9));
  } else if ((I & 0x3FC00000) == 0x28800000 || (I & 0x3FC00000) == 0x29800000) { // STP general, post/pre-index
    const uint32_t Element = (I >> 30) == 2 ? 8 : 4;
    Step.Writeback = true;
    Step.Delta = static_cast<int64_t>(SignExtend((I >> 15) & 0x7F, 7) * Element);
  } else if ((I & 0x3FC00000) == 0x2C800000 || (I & 0x3FC00000) == 0x2D800000) { // STP SIMD, post/pre-index
    const uint32_t Element = 4u << (I >> 30);
    Step.Writeback = true;
    Step.Delta = static_cast<int64_t>(SignExtend((I >> 15) & 0x7F, 7) * Element);
  }
  return true;
}

void CountReplay(FEXCore::Core::InternalThreadState* Thread, uint64_t FEXCore::SHMStats::ThreadStats::* Field) {
  if (Thread->ThreadStats) {
    std::atomic_ref<uint64_t>(Thread->ThreadStats->*Field).fetch_add(1, std::memory_order_relaxed);
  }
}
} // namespace

bool InvalidationTracker::ReplayBurstExceeded(uint64_t Page) {
  // NOTE: CodeInvalidationMutex is held by the caller. Past 32 replayed stores into one page within 100 ms, the old path
  // (invalidate, leave writable) is cheaper: the page's later stores then cost nothing until its code runs again.
  uint64_t Now, Frequency;
  __asm__ volatile("mrs %0, cntvct_el0" : "=r"(Now));
  __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(Frequency));
  auto& Burst = ReplayBursts[(Page >> 12) % ReplayBursts.size()];
  if (Burst.Page != Page || Now - Burst.WindowStart > Frequency / 10) {
    Burst = {Page, Now, 0};
  }
  return ++Burst.Count > ReplayBurstLimit;
}

bool InvalidationTracker::TryReplayCodePageStore(FEXCore::Core::InternalThreadState* Thread, const uint64_t* X, uint64_t Sp,
                                                 uint64_t& Pc, const __uint128_t* V, uint64_t FaultAddress) {
  using Stats = FEXCore::SHMStats::ThreadStats;
  {
    std::shared_lock Lock(IntervalsLock);
    if (!ReplayEnabled || SMCDetectionDisabled || !RWXIntervals.Query(FaultAddress).Enclosed) {
      return false;
    }
  }

  ReplayedStore S;
  const uint32_t Instr = *reinterpret_cast<const uint32_t*>(Pc);
  uint64_t Reason = 0;
  if (!DecodeReplayableStore(Instr, X, Sp, V, S)) {
    Reason = 1;
  } else if (FaultAddress < S.Address || FaultAddress >= S.Address + S.Size) {
    Reason = 2;
  } else if ((S.Address & FEXCore::Utils::FEX_PAGE_MASK) != ((S.Address + S.Size - 1) & FEXCore::Utils::FEX_PAGE_MASK)) {
    Reason = 3;
  }
  if (Reason) {
    CountReplay(Thread, &Stats::AccumulatedSMCStoresUndecoded);
    return false;
  }
  const uint64_t Page = S.Address & FEXCore::Utils::FEX_PAGE_MASK;

  std::scoped_lock CodeLock(CTX.GetCodeInvalidationMutex());

  // A store that leaves memory as it is changes nothing, code or data: no write, no invalidation. (The game's copy
  // protection writes code bytes back unchanged most of the time.)
  if (ReplaySkipUnchanged && memcmp(reinterpret_cast<const void*>(S.Address), S.Data, S.Size) == 0) {
    Pc += 4;
    CountReplay(Thread, &Stats::AccumulatedSMCStoresUnchanged);
    return true;
  }

  if (ReplayBurstExceeded(Page)) {
    CountReplay(Thread, &Stats::AccumulatedSMCStoresUndecoded);
    return false;
  }

  memset(ReplayMask.data(), 0, ReplayMask.size());
  if (CTX.SMCMarkPageCode(Page, S.Address, S.Size, ReplayMask.data())) {
    CountReplay(Thread, &Stats::AccumulatedSMCStoresOnCode);
    return false;
  }

  // Write through a second, writable mapping of the page: the page itself stays protected for every thread, so another
  // thread's write into code still faults and invalidates. (Opening the page for the store let such a write land unseen
  // and run stale: smcdata.exe, 1,960 stale calls of 2,000.)
  if (!FEX::Windows::UnixLib::AliasWrite(reinterpret_cast<void*>(S.Address), S.Data, S.Size)) {
    CountReplay(Thread, &Stats::AccumulatedSMCStoresUndecoded);
    return false;
  }
  // HB_FEX_SMC_VERIFY=1: the bytes must show through the program's own address; if not, the old path writes them
  if (ReplayVerify && memcmp(reinterpret_cast<const void*>(S.Address), S.Data, S.Size) != 0) {
    CountReplay(Thread, &Stats::AccumulatedSMCStoresUndecoded);
    return false;
  }

  Pc += 4;
  CountReplay(Thread, &Stats::AccumulatedSMCStoresEmulated);
  return true;
}

bool InvalidationTracker::HandleRWXAccessViolation(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPc, uint64_t FaultAddress) {
  const auto [NeedsInvalidate, UntrapProt] = [&](uint64_t Address) -> std::pair<bool, ULONG> {
    std::shared_lock Lock(IntervalsLock);
    if (!RWXIntervals.Query(Address).Enclosed) {
      return {false, 0};
    }
    return {true, GetUntrapProt(Address)};
  }(FaultAddress);

  if (NeedsInvalidate) {
    FEXCore::Context::Context::CallRetResetSink Sink;
    Sink.Count = 0;
    const bool Stats = Thread && Thread->ThreadStats;
    // IntervalsLock cannot be held during invalidation
    {
      const uint64_t LockBegin = Stats ? FEXCore::SHMStats::GetCycleCounter() : 0;
      std::scoped_lock Lock(CTX.GetCodeInvalidationMutex());
      // Highball (2026-10-19): how long a write fault waits for the compilation lock and holds it (the timer is
      // declared after the lock, so it stops just before the unlock)
      struct HoldTimer {
        FEXCore::Core::InternalThreadState* Thread;
        uint64_t Begin;
        ~HoldTimer() {
          if (Thread) {
            Thread->ThreadStats->AccumulatedSMCLockHoldTime += FEXCore::SHMStats::GetCycleCounter() - Begin;
          }
        }
      } Hold {Stats ? Thread : nullptr, Stats ? FEXCore::SHMStats::GetCycleCounter() : 0};
      if (Stats) {
        Thread->ThreadStats->AccumulatedSMCLockWaitTime += Hold.Begin - LockBegin;
      }

      if (DeferCallRet) {
        CTX.SetCallRetResetSink(&Sink);
      }
      HbFaultStats = Stats ? Thread->ThreadStats : nullptr;
      // Highball HB_FEX_SMC_INLINE: pages that joined the inline set counted as unchanged stores, pages refused for a
      // full set as undecoded ones (the store replay that owns those slots is off with it)
      const int Inline = CTX.HbMarkSMCPage(FaultAddress & FEXCore::Utils::FEX_PAGE_MASK);
      if (Stats && Inline == 1) {
        Thread->ThreadStats->AccumulatedSMCStoresUnchanged++;
      } else if (Stats && Inline == 2) {
        Thread->ThreadStats->AccumulatedSMCStoresUndecoded++;
      }
      // Highball smc-retire: the page's blocks are kept aside, to come back if the guest writes their bytes back
      InvalidateIntervalInternalLocked(FaultAddress & FEXCore::Utils::FEX_PAGE_MASK, FEXCore::Utils::FEX_PAGE_SIZE, true);
      HbFaultStats = nullptr;
      if (DeferCallRet) {
        CTX.SetCallRetResetSink(nullptr);
      }

      // Invalidate, then unprotect the faulting page with the compilation lock held to ensure that any racing invalidations are not dropped.
      const uint64_t UntrapBegin = Stats ? FEXCore::SHMStats::GetCycleCounter() : 0;
      ULONG TmpProt;
      void* TmpAddress = reinterpret_cast<void*>(FaultAddress);
      SIZE_T TmpSize = 1;
      NtProtectVirtualMemory(NtCurrentProcess(), &TmpAddress, &TmpSize, UntrapProt, &TmpProt);
      if (Stats) {
        Thread->ThreadStats->AccumulatedSMCUntrapTime += FEXCore::SHMStats::GetCycleCounter() - UntrapBegin;
      }
    }
    // Highball HB_FEX_SMC_DEFER_CALLRET: the call-return stacks of the threads whose cached blocks this invalidated,
    // cleared with compilation open again (the caller holds ThreadCreationMutex, which keeps those threads alive)
    if (Sink.Count) {
      const uint64_t ResetBegin = Stats ? FEXCore::SHMStats::GetCycleCounter() : 0;
      for (size_t i = 0; i < Sink.Count; i++) {
        CTX.ResetThreadCallRetStack(Sink.Threads[i]);
      }
      if (Stats) {
        Thread->ThreadStats->AccumulatedSMCDeferredResetTime += FEXCore::SHMStats::GetCycleCounter() - ResetBegin;
      }
    }
    DetectMonoBackpatcherBlock(Thread, HostPc);
    return true;
  }
  return false;
}

bool InvalidationTracker::RemoveBlockEntries(FEXCore::Core::InternalThreadState* Thread, uint64_t Entry, uint64_t Block) {
  // Highball (v20): a thread on a private code buffer removes its own unit under the shared lock
  if (CTX.HbRemovePrivateBlockEntries(Thread, Entry, Block)) {
    return true;
  }
  std::scoped_lock CodeLock(CTX.GetCodeInvalidationMutex());
  if (!CTX.HbIsInlinePage(Entry)) {
    return false;
  }
  CTX.HbEraseBlockEntries(Entry, Block);
  // The threads' lookup caches and call-return stacks, as InvalidateIntervalInternalLocked does for a range
  for (auto T : Threads) {
    CTX.InvalidateThreadCachedCodeRange(T.second, Entry, 1);
    if ((Block & FEXCore::Utils::FEX_PAGE_MASK) != (Entry & FEXCore::Utils::FEX_PAGE_MASK)) {
      CTX.InvalidateThreadCachedCodeRange(T.second, Block, 1);
    }
  }
  return true;
}

bool InvalidationTracker::BeginUntrackedWriteLocked(uint64_t Address, uint64_t Size) {
  return ProtectRWXIntervalsInternal(Address, Size, true);
}

ULONG InvalidationTracker::GuestProtection(uint64_t Address, ULONG Prot) {
  std::shared_lock Lock(IntervalsLock, std::try_to_lock);
  if (!Lock.owns_lock() || SMCDetectionDisabled || !RWXIntervals.Query(Address).Enclosed) {
    return Prot;
  }
  // The modifiers (PAGE_GUARD, PAGE_NOCACHE, PAGE_WRITECOMBINE) stay as they are
  constexpr ULONG Modifiers = PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE;
  if ((Prot & ~Modifiers) == GetTrapProt(Address)) {
    return GetUntrapProt(Address) | (Prot & Modifiers);
  }
  return Prot;
}

bool InvalidationTracker::GuestProtectionRange(uint64_t Address, ULONG& Prot, SIZE_T& Size) {
  std::shared_lock Lock(IntervalsLock, std::try_to_lock);
  if (!Lock.owns_lock()) {
    return false;
  }
  if (SMCDetectionDisabled) {
    return true;
  }

  const auto RWX = RWXIntervals.Query(Address);
  Size = ProtectionRegionSize(Address, Size);
  constexpr ULONG Modifiers = PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE;
  if (RWX.Enclosed && (Prot & ~Modifiers) == GetTrapProt(Address)) {
    Prot = GetUntrapProt(Address) | (Prot & Modifiers);
  }
  return true;
}

bool InvalidationTracker::MemoryCallCannotConcernCode(uint64_t Address, uint64_t Size, ULONG Prot, bool Fresh) {
  if (ProtHasExec(Prot) || (!Fresh && Size == 0)) {
    return false;
  }
  std::shared_lock Lock(IntervalsLock);
  if (DEPDisabled) {
    return false;
  }
  if (Fresh) {
    return true;
  }
  const auto AlignedBase = Address & FEXCore::Utils::FEX_PAGE_MASK;
  const auto AlignedSize = (Address - AlignedBase + Size + FEXCore::Utils::FEX_PAGE_SIZE - 1) & FEXCore::Utils::FEX_PAGE_MASK;
  return !XIntervals.Intersect({AlignedBase, AlignedBase + AlignedSize});
}

int InvalidationTracker::ClassifyCodePageStore(const uint64_t* X, uint64_t Sp, uint64_t Pc, const __uint128_t* V, uint64_t FaultAddress) {
  {
    std::shared_lock Lock(IntervalsLock, std::try_to_lock);
    if (!Lock.owns_lock() || !RWXIntervals.Query(FaultAddress).Enclosed) {
      return -1;
    }
  }
  ReplayedStore S;
  const uint32_t Instr = *reinterpret_cast<const uint32_t*>(Pc);
  if (!DecodeStoreForClass(Instr, X, Sp, V, S) || FaultAddress < S.Address || FaultAddress >= S.Address + S.Size ||
      S.Size > sizeof(S.Data) ||
      (S.Address & FEXCore::Utils::FEX_PAGE_MASK) != ((S.Address + S.Size - 1) & FEXCore::Utils::FEX_PAGE_MASK)) {
    return 0; // not decoded, or a store across two pages (the next one may not be readable)
  }
  // the page is read-execute (trapped), so reading it is fine
  return memcmp(reinterpret_cast<const void*>(S.Address), S.Data, S.Size) == 0 ? 1 : 2;
}

bool InvalidationTracker::TrySkipUnchangedStore(uint64_t* X, uint64_t& Sp, uint64_t& Pc, const __uint128_t* V, uint64_t FaultAddress) {
  if (!SkipSameEnabled) {
    return false;
  }
  {
    std::shared_lock Lock(IntervalsLock);
    if (SMCDetectionDisabled || !RWXIntervals.Query(FaultAddress).Enclosed) {
      return false;
    }
  }
  ReplayedStore S;
  StoreStep Step;
  const uint32_t Instr = *reinterpret_cast<const uint32_t*>(Pc);
  if (!DecodeStoreStep(Instr, X, Sp, V, S, Step) || Step.Release || FaultAddress < S.Address || FaultAddress >= S.Address + S.Size ||
      S.Size > sizeof(S.Data) ||
      (S.Address & FEXCore::Utils::FEX_PAGE_MASK) != ((S.Address + S.Size - 1) & FEXCore::Utils::FEX_PAGE_MASK)) {
    return false;
  }
  if (memcmp(reinterpret_cast<const void*>(S.Address), S.Data, S.Size) != 0) {
    return false;
  }
  // a bulk copy of unchanged bytes is cheaper as one invalidation than as a fault per store
  const uint64_t Page = S.Address & FEXCore::Utils::FEX_PAGE_MASK;
  uint64_t Now, Frequency;
  __asm__ volatile("mrs %0, cntvct_el0" : "=r"(Now));
  __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(Frequency));
  auto& Burst = SkipBursts[(Page >> 12) % SkipBursts.size()];
  if (Burst.Page != Page || Now - Burst.WindowStart > Frequency / 10) {
    Burst = {Page, Now, 0};
  }
  if (++Burst.Count > SkipBurstLimit) {
    return false;
  }
  if (Step.Writeback) {
    if (Step.Rn == 31) {
      Sp += Step.Delta;
    } else {
      X[Step.Rn] += Step.Delta;
    }
  }
  Pc += 4;
  return true;
}

FEXCore::HLE::ExecutableRangeInfo InvalidationTracker::QueryExecutableRange(uint64_t Address) {
  std::shared_lock Lock(IntervalsLock);
  const auto XResult = XIntervals.Query(Address);
  if (!XResult.Enclosed) {
    return {};
  }
  const auto RWXResult = RWXIntervals.Query(Address);
  if (RWXResult.Enclosed) {
    return {RWXResult.Interval.Offset, RWXResult.Interval.End - RWXResult.Interval.Offset, true};
  } else if (RWXResult.Size && RWXResult.Size < XResult.Size) {
    return {XResult.Interval.Offset, RWXResult.Interval.Offset - XResult.Interval.Offset, false};
  }
  return {XResult.Interval.Offset, XResult.Interval.End - XResult.Interval.Offset, false};
}

void InvalidationTracker::DetectMonoBackpatcherBlock(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPc) {
  if (!MonoBackpatcherDetectionPending) {
    return;
  }

  if (!CTX.IsAddressInCodeBuffer(Thread, HostPc)) {
    return;
  }

  uint64_t RIP = CTX.RestoreRIPFromHostPC(Thread, HostPc);
  if (!RIP || RIP < MonoBase || RIP >= MonoEnd) {
    return;
  }

  static constexpr uint8_t XChgOp = 0x87;
  if (*reinterpret_cast<uint8_t*>(RIP) != XChgOp && *reinterpret_cast<uint8_t*>(RIP + 1) != XChgOp) {
    return;
  }

  uint64_t BlockEntry = CTX.GetGuestBlockEntry(Thread);
  LogMan::Msg::DFmt("Detected mono backpatcher at: {:X}", BlockEntry);
  DisableSMCDetection();
  {
    std::scoped_lock CodeLock(CTX.GetCodeInvalidationMutex());
    CTX.MarkMonoBackpatcherBlock(BlockEntry);
  }
  InvalidateAlignedInterval(BlockEntry, FEXCore::Utils::FEX_PAGE_SIZE, false);
}

void InvalidationTracker::DisableSMCDetection() {
  std::unique_lock Lock(IntervalsLock);
  SMCDetectionDisabled = true;
  uint64_t Address = 0;

  // Reprotect all RWX intervals as writable
  FEXCore::IntervalList<uint64_t>::QueryResult Query;
  do {
    Query = RWXIntervals.Query(Address);
    Query.Size = ProtectionRegionSize(Address, Query.Size);
    if (Query.Enclosed) {
      void* TmpAddress = reinterpret_cast<void*>(Address);
      SIZE_T TmpSize = static_cast<SIZE_T>(Query.Size);
      ULONG TmpProt;
      NtProtectVirtualMemory(NtCurrentProcess(), &TmpAddress, &TmpSize, GetUntrapProt(Address), &TmpProt);
    }
    Address += Query.Size;
  } while (Query.Size);
}

ULONG InvalidationTracker::GetTrapProt(uint64_t Address) const {
  if (DEPDisabled && DEPPromotedIntervals.Query(Address).Enclosed) {
    return PAGE_READONLY;
  }
  return PAGE_EXECUTE_READ;
}

ULONG InvalidationTracker::GetUntrapProt(uint64_t Address) const {
  const bool WriteCopy = WriteCopyIntervals.Query(Address).Enclosed;
  if (DEPDisabled && DEPPromotedIntervals.Query(Address).Enclosed) {
    return WriteCopy ? PAGE_WRITECOPY : PAGE_READWRITE;
  }
  return WriteCopy ? PAGE_EXECUTE_WRITECOPY : PAGE_EXECUTE_READWRITE;
}

uint64_t InvalidationTracker::ProtectionRegionSize(uint64_t Address, uint64_t Size) const {
  for (const auto* Intervals : {&RWXIntervals, &DEPPromotedIntervals, &WriteCopyIntervals}) {
    const auto Query = Intervals->Query(Address);
    if (Query.Size) {
      Size = std::min(Size, Query.Size);
    }
  }
  return Size;
}

void InvalidationTracker::InvalidateIntervalInternal(uint64_t Address, uint64_t Size, bool Retire) {
  FEXCore::Context::Context::CallRetResetSink Sink;
  Sink.Count = 0;
  const bool Defer = DeferCallRet && HbThreadsMutex;
  {
    std::scoped_lock CodeLock(CTX.GetCodeInvalidationMutex());
    if (Defer) {
      CTX.SetCallRetResetSink(&Sink);
    }
    InvalidateIntervalInternalLocked(Address, Size, Retire);
    if (Defer) {
      CTX.SetCallRetResetSink(nullptr);
    }
  }
  // Highball HB_FEX_SMC_DEFER_CALLRET: the call-return stacks, cleared with compilation open again
  if (Sink.Count) {
    std::scoped_lock ThreadsLock(*HbThreadsMutex);
    for (size_t i = 0; i < Sink.Count; i++) {
      CTX.ResetThreadCallRetStack(Sink.Threads[i]);
    }
  }
}

void InvalidationTracker::InvalidateIntervalInternalLocked(uint64_t Address, uint64_t Size, bool Retire) {
  // NOTE: This assumes CodeInvalidationMutex is locked by the caller
  const uint64_t BuffersBegin = HbFaultStats ? FEXCore::SHMStats::GetCycleCounter() : 0;
  if (Retire) {
    CTX.RetireCodeBuffersCodeRange(Address, Size);
  } else {
    CTX.InvalidateCodeBuffersCodeRange(Address, Size);
  }
  const uint64_t ThreadsBegin = HbFaultStats ? FEXCore::SHMStats::GetCycleCounter() : 0;
  for (auto Thread : Threads) {
    CTX.InvalidateThreadCachedCodeRange(Thread.second, Address, Size);
  }
  if (HbFaultStats) {
    HbFaultStats->AccumulatedSMCInvBuffersTime += ThreadsBegin - BuffersBegin;
    HbFaultStats->AccumulatedSMCInvThreadsTime += FEXCore::SHMStats::GetCycleCounter() - ThreadsBegin;
  }
}

bool InvalidationTracker::ProtectRWXIntervalsInternal(uint64_t Address, uint64_t Size, bool ForWriteLocked) {
  const auto End = Address + Size;
  std::shared_lock Lock(IntervalsLock);

  if (SMCDetectionDisabled) {
    return false;
  }

  bool HitRWXInterval = false;
  do {
    auto Query = RWXIntervals.Query(Address);
    Query.Size = ProtectionRegionSize(Address, Query.Size);
    if (Query.Enclosed) {
      if (!HitRWXInterval) {
        if (ForWriteLocked) {
          // If we are protecting as writable, then the entire range must be invalidated before any protections are
          // applied and the invalidation mutex must be locked throughout.
          // Do this lazily only when an RWX region is actually hit.
          // NOTE: This assumes CodeInvalidationMutex is locked by the caller
          if (HbKeepInlineOnRead()) {
            InvalidateNonInlinePagesLocked(Address & FEXCore::Utils::FEX_PAGE_MASK,
                                           (End + FEXCore::Utils::FEX_PAGE_SIZE - 1) & FEXCore::Utils::FEX_PAGE_MASK);
          } else {
            InvalidateIntervalInternalLocked(Address, Size);
          }
        }
        HitRWXInterval = true;
      }
      void* TmpAddress = reinterpret_cast<void*>(Address);
      SIZE_T TmpSize = static_cast<SIZE_T>(std::min(End, Address + Query.Size) - Address);
      ULONG TmpProt;
      NtProtectVirtualMemory(NtCurrentProcess(), &TmpAddress, &TmpSize, ForWriteLocked ? GetUntrapProt(Address) : GetTrapProt(Address), &TmpProt);
    } else if (!Query.Size) {
      // No more regions past `Address` in the interval list
      break;
    }

    Address += Query.Size;
  } while (Address < End);

  return HitRWXInterval;
}

} // namespace FEX::Windows
