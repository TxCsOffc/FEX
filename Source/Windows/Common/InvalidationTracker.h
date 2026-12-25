// SPDX-License-Identifier: MIT
#pragma once

#include <FEXCore/Utils/IntervalList.h>
#include <FEXCore/Utils/SHMStats.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <array>
#include <mutex>
#include <shared_mutex>
#include <unordered_map>
#include <string_view>

namespace FEXCore::Core {
struct InternalThreadState;
}

namespace FEXCore::Context {
class Context;
}

namespace FEX::Windows {
/**
 * @brief Handles SMC and regular code invalidation
 */
class InvalidationTracker {
public:
  InvalidationTracker(FEXCore::Context::Context& CTX, const std::unordered_map<DWORD, FEXCore::Core::InternalThreadState*>& Threads);
  // Highball HB_FEX_SMC_INLINE: Thread (optional) is charged with the inline pages a change that keeps the range
  // executable left alone
  void HandleMemoryProtectionNotification(uint64_t Address, uint64_t Size, ULONG Prot, FEXCore::Core::InternalThreadState* Thread = nullptr);
  void HandleProcessExecuteFlagsChange(ULONG Flags);
  void HandleImageMap(std::string_view Name, uint64_t Address);
  struct InvalidateContainingSectionResult {
    uint64_t SectionStart;
    uint64_t SectionSize;
  };
  InvalidateContainingSectionResult InvalidateContainingSection(uint64_t Address, bool Free);
  void InvalidateAlignedInterval(uint64_t Address, uint64_t Size, bool Free);
  // Highball HB_FEX_SMC_INLINE: InvalidateAlignedInterval for an instruction cache flush or a dirty-memory notice, which
  // leaves inline pages' translations in place (they check their own bytes)
  void InvalidateFlushedInterval(FEXCore::Core::InternalThreadState* Thread, uint64_t Address, uint64_t Size);
  // Invalidates the pages of [AlignedBase, AlignedEnd) that are not inline pages
  void InvalidateNonInlinePages(FEXCore::Core::InternalThreadState* Thread, uint64_t AlignedBase, uint64_t AlignedEnd);
  // The same with CodeInvalidationMutex already held exclusive by the caller
  void InvalidateNonInlinePagesLocked(uint64_t AlignedBase, uint64_t AlignedEnd);
  // Whether HB_FEX_SMC_INLINE_KEEP_READ is on
  static bool KeepInlineOnRead();
  void ReprotectRWXIntervals(uint64_t Address, uint64_t Size);
  bool HandleRWXAccessViolation(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPC, uint64_t FaultAddress);
  // Highball HB_FEX_SMC_INLINE_BLOCK_REMOVE: see SyscallHandler::HbRemoveGuestBlockEntries
  bool RemoveBlockEntries(FEXCore::Core::InternalThreadState* Thread, uint64_t Entry, uint64_t Block);

  // Highball smc-precise: a write fault on a page that holds translated code, raised by a JIT store at Pc. When the store
  // is one this decodes and changes no translated instruction byte, it is written for the guest with the page kept
  // protected, Pc steps past it, and true is returned: the page's blocks stay compiled. Anything else returns false for
  // HandleRWXAccessViolation (invalidate the page, leave it writable). X holds X0-X30. ThreadCreationMutex must be held.
  bool TryReplayCodePageStore(FEXCore::Core::InternalThreadState* Thread, const uint64_t* X, uint64_t Sp, uint64_t& Pc,
                              const __uint128_t* V, uint64_t FaultAddress);

  // Unprotects any RWX intervals in the input interval and invalidates code
  // NOTE: CodeInvalidationMutex must be locked when calling this, and if true is returned, kept locked until the write ends.
  bool BeginUntrackedWriteLocked(uint64_t Address, uint64_t Size);

  FEXCore::HLE::ExecutableRangeInfo QueryExecutableRange(uint64_t Address);

  // Highball (2026-10-19, measurement): a write fault about to invalidate FaultAddress's page: 0 when the store at
  // Pc is not decoded, 1 when it writes the bytes already there, 2 when it changes them. X, Sp, V: the faulting context.
  int ClassifyCodePageStore(const uint64_t* X, uint64_t Sp, uint64_t Pc, const __uint128_t* V, uint64_t FaultAddress);

  // Highball HB_FEX_SMC_SKIP_SAME=1: steps over a store that writes the bytes already at FaultAddress (Pc + 4, writeback
  // applied to X or Sp), leaving the page protected and its code compiled. ThreadCreationMutex must be held.
  bool TrySkipUnchangedStore(uint64_t* X, uint64_t& Sp, uint64_t& Pc, const __uint128_t* V, uint64_t FaultAddress);

  // Highball (2026-10-19): whether a memory call setting Prot over [Address, Address + Size) leaves this tracker's
  // state as it is: Prot is not executable (DEP on) and no executable interval meets the range; Fresh: the range is
  // a new reservation, which holds no interval. The memory notifications then skip ThreadCreationMutex.
  bool MemoryCallCannotConcernCode(uint64_t Address, uint64_t Size, ULONG Prot, bool Fresh);

  // The protection the program set at Address, given the one the page has: FEX's write trap on a read-write-execute
  // page (read-execute, or read-only for a DEP-promoted one) reads back as the program's own protection. Never blocks
  // (ntdll calls it while the program queries memory, maybe while this tracker's lock is held elsewhere).
  ULONG GuestProtection(uint64_t Address, ULONG Prot);
  // Adjust one physical memory region, stopping at the next guest-protection boundary.
  // Never blocks, like GuestProtection; false leaves both outputs unchanged.
  bool GuestProtectionRange(uint64_t Address, ULONG& Prot, SIZE_T& Size);

private:
  void DetectMonoBackpatcherBlock(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPC);
  void DisableSMCDetection();
  // Retire (Highball smc-retire): keep the blocks aside for ReinstateRetired instead of purging them
  void InvalidateIntervalInternal(uint64_t Address, uint64_t Size, bool Retire = false);
  // NOTE: This assumed CodeInvalidationMutex is locked by the caller. Retire: a write fault on code (Highball smc-retire)
  void InvalidateIntervalInternalLocked(uint64_t Address, uint64_t Size, bool Retire = false);

  // NOTE: If ForWriteLocked is true then this assumes CodeInvalidationMutex is locked by the caller,
  // and any code in the range will be invalidated before protection as RWX, otherwise protects as RX if false.
  bool ProtectRWXIntervalsInternal(uint64_t Address, uint64_t Size, bool ForWriteLocked);

  // Returns the correct protection for trapping (removing write) or untrapping (restoring write) an RWX interval.
  // For DEP-promoted regions (originally non-exec), uses PAGE_READONLY/PAGE_READWRITE instead of PAGE_EXECUTE_READ/PAGE_EXECUTE_READWRITE.
  // NOTE: Must be called with IntervalsLock held.
  ULONG GetTrapProt(uint64_t Address) const;
  ULONG GetUntrapProt(uint64_t Address) const;
  uint64_t ProtectionRegionSize(uint64_t Address, uint64_t Size) const;

  FEXCore::IntervalList<uint64_t> XIntervals;
  FEXCore::IntervalList<uint64_t> RWXIntervals;
  FEXCore::IntervalList<uint64_t> WriteCopyIntervals; // Protected by IntervalsLock
  std::shared_mutex IntervalsLock;
  FEXCore::Context::Context& CTX;
  const std::unordered_map<DWORD, FEXCore::Core::InternalThreadState*>& Threads;
  bool SMCDetectionDisabled {false};                    // Protected by IntervalsLock
  bool DEPDisabled {false};                             // Protected by IntervalsLock
  FEXCore::IntervalList<uint64_t> DEPPromotedIntervals; // Protected by IntervalsLock

  bool MonoBackpatcherDetectionPending {false};
  uint64_t MonoBase {0};
  uint64_t MonoEnd {0};

  // Highball smc-precise state, protected by CodeInvalidationMutex (no allocation in the fault path: allocating there
  // deadlocked a game through Wine's FLS critical section, 2026-10-16)
  bool ReplayEnabled {false};
  // Highball (2026-10-19): HB_FEX_SMC_DEFER_CALLRET=1, and the faulting thread's stats during a write fault's
  // invalidation (both protected by CodeInvalidationMutex)
  bool DeferCallRet {false};
  // HB_FEX_SMC_SKIP_SAME state, protected by ThreadCreationMutex
  bool SkipSameEnabled {false};
  uint32_t SkipBurstLimit {64};
  struct SkipBurst {
    uint64_t Page;
    uint64_t WindowStart;
    uint32_t Count;
  };
  std::array<SkipBurst, 1024> SkipBursts {};
public:
  // The mutex that keeps Threads stable (ARM64EC's ThreadCreationMutex); without it nothing is deferred
  std::recursive_mutex* HbThreadsMutex {};
private:
  FEXCore::SHMStats::ThreadStats* HbFaultStats {};
  bool ReplaySkipUnchanged {true};
  bool ReplayVerify {false};
  // Past this many replayed stores into one page within 100 ms, the old path (invalidate, leave writable) is cheaper: a
  // replay costs about 8 us, recompiling a page's blocks milliseconds (smcdata.exe). HB_FEX_SMC_BURST overrides it.
  uint32_t ReplayBurstLimit {2000};
  std::array<uint8_t, 4096> ReplayMask {};
  struct ReplayBurst {
    uint64_t Page;
    uint64_t WindowStart;
    uint32_t Count;
  };
  std::array<ReplayBurst, 1024> ReplayBursts {};
  bool ReplayBurstExceeded(uint64_t Page);
};
} // namespace FEX::Windows
