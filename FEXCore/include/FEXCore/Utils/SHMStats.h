// SPDX-License-Identifier: MIT
#pragma once
#include <atomic>
#include <cstddef>
#include <cstdint>

#ifdef ARCHITECTURE_x86_64
#include <x86intrin.h>
#endif

namespace FEXCore::SHMStats {
#ifdef ARCHITECTURE_arm64
/**
 * @brief Get the raw cycle counter with synchronizing isb.
 *
 * `CNTVCTSS_EL0` also does the same thing, but requires the FEAT_ECV feature.
 */
static inline uint64_t GetCycleCounter() {
  uint64_t Result {};
  __asm volatile(R"(
      isb;
      mrs %[Res], CNTVCT_EL0;
    )"
                 : [Res] "=r"(Result));
  return Result;
}
#else
static inline uint64_t GetCycleCounter() {
  unsigned dummy;
  uint64_t tsc = __rdtscp(&dummy);
  return tsc;
}
#endif
// FEXCore live-stats
constexpr uint8_t STATS_VERSION = 2;
enum class AppType : uint8_t {
  LINUX_32,
  LINUX_64,
  WIN_ARM64EC,
  WIN_WOW64,
};

// Only append new members to the end of {ThreadStatsHeader, ThreadStats} to allow old tools time to support new information.
// FEX isn't guaranteeing /not/ breaking compatibility with versions, but trying to not cause too much churn.
struct ThreadStatsHeader {
  uint8_t Version;
  AppType app_type;
  uint16_t ThreadStatsSize;
  char fex_version[48];
  std::atomic<uint32_t> Head;
  std::atomic<uint32_t> Size;
  uint32_t Pad;
};

struct ThreadStats {
  std::atomic<uint32_t> Next;
  std::atomic<uint32_t> TID;

  // Accumulated time (In unscaled CPU cycles!)
  uint64_t AccumulatedJITTime;
  uint64_t AccumulatedSignalTime;

  // Accumulated event counts
  uint64_t AccumulatedSIGBUSCount;
  uint64_t AccumulatedSMCCount;
  uint64_t AccumulatedFloatFallbackCount;

  uint64_t AccumulatedCacheMissCount;
  uint64_t AccumulatedCacheReadLockTime;
  uint64_t AccumulatedCacheWriteLockTime;

  uint64_t AccumulatedJITCount;

  uint64_t AccumulatedDiskCacheHitCount;
  uint64_t AccumulatedDiskCacheMissCount;
  uint64_t AccumulatedDiskCacheLookupTime;
  uint64_t Padding;

  // Highball smc-precise (Windows frontend): write faults on pages that hold translated code
  uint64_t AccumulatedSMCStoresEmulated;    // written for the guest, no translated instruction byte changed: nothing invalidated
  uint64_t AccumulatedSMCStoresUnchanged;   // the store left memory as it was: nothing written, nothing invalidated
  uint64_t AccumulatedSMCStoresOnCode;      // changed a translated instruction byte: the page invalidated as before
  uint64_t AccumulatedSMCStoresUndecoded;   // not a store this path replays, or a burst on one page: the page invalidated as before
  // Highball smc-retire
  uint64_t AccumulatedSMCRetiredMisses;    // a retired block at the entry point, its instruction bytes different: translated
  uint64_t AccumulatedSMCBlocksReinstated; // a retired block put back, its instruction bytes the same: not translated
  // Highball (2026-10-19): where translation time goes
  uint64_t AccumulatedJITInstructions;  // guest instructions translated
  uint64_t AccumulatedJITWritableCount; // compiles whose entry point lies in read-write-execute memory
  uint64_t AccumulatedJITWritableTime;  // their compile time (cycles)
  uint64_t AccumulatedJITCompileTime;   // compile time proper: decoding, IR, code generation (cycles)
  uint64_t AccumulatedJITLockWaitTime;  // a compile waiting for CodeInvalidationMutex shared (cycles)
  uint64_t AccumulatedLinkLockWaitTime; // block linking waiting for CodeInvalidationMutex and the lookup cache (cycles)
  uint64_t AccumulatedSMCLockWaitTime;  // a write fault on code waiting for CodeInvalidationMutex exclusive (cycles)
  uint64_t AccumulatedSMCLockHoldTime;  // a write fault holding it: invalidation and the page's protection (cycles)
  uint64_t AccumulatedJITWritableInstructions; // guest instructions of the compiles starting in read-write-execute memory
  uint64_t AccumulatedJITProtectTime;  // a compile protecting the pages of its new code against writes (cycles)
  // ARM64EC's ThreadCreationMutex, held across every memory allocation, free and protection change of the process
  uint64_t AccumulatedTCMWaitTime;     // memory-call notifications waiting for it (cycles)
  uint64_t AccumulatedAVTCMWaitTime;   // the access-violation handler waiting for it (cycles)
  uint64_t AccumulatedVMNotifyCount;   // memory calls notified
  uint64_t AccumulatedVMHoldTime;      // the mutex held across them: the call and FEX's bookkeeping (cycles)
  uint64_t AccumulatedVMTrackerTime;   // FEX's bookkeeping after them: intervals, invalidation (cycles)
  uint64_t HbVMHoldBegin;              // scratch: when the current memory call's hold began
  // A write fault's exclusive section, in the faulting thread (cycles)
  uint64_t AccumulatedSMCInvBuffersTime;   // invalidating the page in the code buffers
  uint64_t AccumulatedSMCInvThreadsTime;   // in every thread's lookup cache, clearing call-return stacks unless deferred
  uint64_t AccumulatedSMCUntrapTime;       // unprotecting the page
  uint64_t AccumulatedSMCDeferredResetTime; // clearing call-return stacks after the unlock (HB_FEX_SMC_DEFER_CALLRET=1)
  // What the write faults that go on to invalidate a page write (2026-10-19 04:45)
  uint64_t AccumulatedSMCJitSame;     // from FEX's code buffer, the bytes already in memory
  uint64_t AccumulatedSMCJitDiff;     // from FEX's code buffer, other bytes
  uint64_t AccumulatedSMCNativeSame;  // from native code, the bytes already in memory
  uint64_t AccumulatedSMCNativeDiff;  // from native code, other bytes
  uint64_t AccumulatedSMCNativeUndec; // from native code, a store the decoder does not know
  uint64_t SMCLastNativePc;           // the last native fault's PC
  // HB_FEX_SMC_HOT_MAXINST: compiles starting on a page a write fault invalidated recently, and their instructions
  uint64_t AccumulatedJITHotCount;
  uint64_t AccumulatedJITHotInstructions;
};

// Ensure 16-byte alignment to take advantage of ARM single-copy atomicity.
static_assert(sizeof(ThreadStats) % 16 == 0, "Needs to be 16-byte aligned!");

template<typename T, size_t FlatOffset = 0>
class AccumulationBlock final {
public:
  AccumulationBlock(T* Stat)
    : Begin {Stat ? GetCycleCounter() : 0}
    , Stat {Stat} {}

  ~AccumulationBlock() {
    if (Stat) {
      const auto Duration = GetCycleCounter() - Begin + FlatOffset;
      auto ref = std::atomic_ref<T>(*Stat);
      ref.fetch_add(Duration, std::memory_order_relaxed);
    }
  }

private:
  uint64_t Begin;
  T* Stat;
};
#define UniqueScopeName2(name, line) name##line
#define UniqueScopeName(name, line) UniqueScopeName2(name, line)

#define FEXCORE_PROFILE_ACCUMULATION(ThreadState, Stat)                                                                          \
  FEXCore::SHMStats::AccumulationBlock<decltype(ThreadState->ThreadStats->Stat)> UniqueScopeName(ScopedAccumulation_, __LINE__)( \
    ThreadState->ThreadStats ? &ThreadState->ThreadStats->Stat : nullptr);
#define FEXCORE_PROFILE_INSTANT_INCREMENT(ThreadState, Stat, value) \
  do {                                                              \
    if (ThreadState->ThreadStats) {                                 \
      ThreadState->ThreadStats->Stat += value;                      \
    }                                                               \
  } while (0)

} // namespace FEXCore::SHMStats
