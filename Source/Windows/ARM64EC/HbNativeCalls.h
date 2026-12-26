// SPDX-License-Identifier: MIT
// Highball HB_FEX_NATIVE_CALLS: cheaper calls from x64 code into Wine's ntdll, kernelbase, kernel32 and ucrtbase.
//
// Leaving the JIT clears FPCR.NEP/AH and coming back sets them, and each FPCR write stalls an Apple core for about 10 ns:
// most of the cost of a short system function.
//   1: functions that do no floating-point arithmetic are called with FPCR as it is. The names below were checked against
//      the machine code of the engine's DLLs and of ntdll.so, following direct calls.
//   2: also runs the simplest ones as x64 code inside the JIT, see HbNativeStubs.S.
//   3 (default): also leaves FPCR alone for calls into the graphics runtime (d3d9, d3d11, d3d12, d3d12core, dxgi), which a
//      game makes thousands of times a frame. That code does use floating point, and the graphics framework behind it then
//      runs with NEP and AH set too. NEP keeps the upper lanes of scalar results instead of clearing them; AH changes NaN
//      signs, min/max of NaNs and signed zeros, and the precision of estimates. This is not proven harmless: it rests on
//      rendering tests giving the same pixels as mode 0. Use 2 if a game draws something wrong.
//   0: off.
// Only modules carrying Wine's builtin signature take part. An exported x64 thunk that was patched (a hook) no longer
// jumps to the ARM64EC function, so a hook keeps working.
#pragma once

struct HbStub {
  const char* Name;
  uint32_t Offset;
};
#include "HbNativeStubs.inc"

namespace HbNativeCalls {
constexpr uint64_t ACTION_KEEP_FPCR = 1; // any larger value is the address of an x64 stub

struct Entry {
  uint64_t Target;
  uint64_t Action;
};
constexpr size_t TABLE_BITS = 12; // ExitFunction's lookup in Dispatcher.cpp uses bits [13:2] of the target
struct Range {
  uint64_t Base;
  uint64_t Size;
};
// Read by the dispatcher (Dispatcher.cpp): the graphics modules, then the functions by address
static struct {
  Range Graphics[4];
  Entry Functions[1 << TABLE_BITS];
} Shared;
static auto& Table = Shared.Functions;
static Entry Collided[32]; // Functions whose slot was taken: direct jumps to them still find their action here
static std::atomic<size_t> CollidedCount;

struct ThunkEntry {
  uint64_t ThunkAddr;
  uint64_t SlowTarget;
  uint64_t AuxTarget;
  uint64_t AuxPtr;
  FEXCore::HLE::HbNativeStubKind Kind;
};
static ThunkEntry ThunkTable[1 << TABLE_BITS];
static ThunkEntry ThunkCollided[64];
static std::atomic<size_t> ThunkCollidedCount;

static uint8_t* StubPage;
static int Mode;

static constexpr uint8_t WineThunkPattern[] = {0x48, 0x8b, 0xc4, 0x48, 0x89, 0x58, 0x20, 0x55, 0x5d, 0xe9};

// Extract ntdll's addr_wait_table pointer from Wine's ARM64EC RtlWakeAddressAll after verifying the exact
// 256-bucket, 24-byte-stride, +0x14 waiters-count check. Returns 0 if anything differs.
static uint64_t FindWineAddrWaitTable(uint64_t WakeAllAddr, uint64_t NtBase, uint64_t NtSize) {
  if (!WakeAllAddr || WakeAllAddr < NtBase || WakeAllAddr + 192 > NtBase + NtSize || (WakeAllAddr & 3)) {
    return 0;
  }
  const auto* Insns = reinterpret_cast<const uint32_t*>(WakeAllAddr);
  for (size_t i = 0; i + 7 < 48; ++i) {
    // ubfx X_bucket, X_addr, #4, #8  (0xd3442c00 | (Rn<<5) | Rd)
    const uint32_t I0 = Insns[i];
    if ((I0 & 0xfffffc00U) != 0xd3442c00U) {
      continue;
    }
    const uint32_t BucketReg = I0 & 31U;
    // mov W_stride, #0x18 (0x52800300 | Rd)
    const uint32_t I1 = Insns[i + 1];
    if ((I1 & 0xffffffe0U) != 0x52800300U) {
      continue;
    }
    const uint32_t StrideReg = I1 & 31U;
    // adrp X_base, page
    const uint32_t I2 = Insns[i + 2];
    if ((I2 & 0x9f000000U) != 0x90000000U) {
      continue;
    }
    const uint32_t BaseReg = I2 & 31U;
    // add X_base, X_base, #imm12 (unshifted)
    const uint32_t I3 = Insns[i + 3];
    if ((I3 & 0xffc003ffU) != (0x91000000U | (BaseReg << 5) | BaseReg)) {
      continue;
    }
    // dmb ish
    if (Insns[i + 4] != 0xd5033bbfU) {
      continue;
    }
    // umaddl X_entry, W_bucket, W_stride, X_base
    const uint32_t I5 = Insns[i + 5];
    if ((I5 & 0xffffffe0U) != (0x9ba00000U | (StrideReg << 16) | (BaseReg << 10) | (BucketReg << 5))) {
      continue;
    }
    const uint32_t EntryReg = I5 & 31U;
    // ldr W_waiters, [X_entry, #0x14]
    const uint32_t I6 = Insns[i + 6];
    if ((I6 & 0xffffffe0U) != (0xb9400000U | (5U << 10) | (EntryReg << 5))) {
      continue;
    }
    const uint32_t WaitersReg = I6 & 31U;
    // cbz W_waiters, target
    const uint32_t I7 = Insns[i + 7];
    if ((I7 & 0xff00001fU) != (0x34000000U | WaitersReg)) {
      continue;
    }
    // Decode adrp + add target address
    const uint64_t AdrpPC = (WakeAllAddr + (i + 2) * 4) & ~0xFFFULL;
    const uint32_t ImmLo = (I2 >> 29) & 3U;
    const uint32_t ImmHi = (I2 >> 5) & 0x7ffffU;
    int64_t Imm21 = static_cast<int64_t>((ImmHi << 2) | ImmLo);
    if (Imm21 & (1LL << 20)) {
      Imm21 -= (1LL << 21);
    }
    const uint32_t AddImm12 = (I3 >> 10) & 0xfffU;
    const uint64_t TableAddr = static_cast<uint64_t>(static_cast<int64_t>(AdrpPC) + (Imm21 << 12)) + AddImm12;
    if (TableAddr < NtBase || TableAddr + 256 * 24 > NtBase + NtSize) {
      return 0;
    }
    SRWLOCK Dummy = SRWLOCK_INIT;
    const uint64_t Bucket = (reinterpret_cast<uint64_t>(&Dummy) >> 4) & 0xffU;
    const uint32_t Waiters = *reinterpret_cast<const volatile uint32_t*>(TableAddr + Bucket * 24 + 0x14);
    if (Waiters != 0) {
      return 0;
    }
    return TableAddr;
  }
  return 0;
}

static FEXCore::HLE::HbNativeStubKind StubKindByIndex(size_t Index) {
  using K = FEXCore::HLE::HbNativeStubKind;
  static constexpr K Kinds[] = {
    K::GetCurrentThreadId,
    K::GetCurrentProcessId,
    K::GetCurrentProcess,
    K::GetCurrentThread,
    K::GetProcessHeap,
    K::RtlGetLastWin32Error,
    K::RtlSetLastWin32Error,
    K::TlsGetValue,
    K::TlsSetValue,
    K::RtlEnterCriticalSection,
    K::RtlTryEnterCriticalSection,
    K::RtlLeaveCriticalSection,
    K::RtlAcquireSRWLockExclusive,
    K::RtlTryAcquireSRWLockExclusive,
    K::RtlAcquireSRWLockShared,
    K::RtlReleaseSRWLockShared,
    K::RtlQueryPerformanceCounter,
  };
  static_assert(std::size(Kinds) == std::size(HbStubs));
  return Index < std::size(Kinds) ? Kinds[Index] : K::None;
}

static void AddThunk(uint64_t ThunkAddr, uint64_t SlowTarget, FEXCore::HLE::HbNativeStubKind Kind, uint64_t AuxTarget = 0, uint64_t AuxPtr = 0) {
  auto& E = ThunkTable[(ThunkAddr >> 2) & ((1 << TABLE_BITS) - 1)];
  if (E.ThunkAddr == ThunkAddr) {
    return;
  }
  if (E.ThunkAddr) {
    if (const size_t Count = ThunkCollidedCount.load(); Count < std::size(ThunkCollided)) {
      ThunkCollided[Count] = {ThunkAddr, SlowTarget, AuxTarget, AuxPtr, Kind};
      ThunkCollidedCount.store(Count + 1, std::memory_order_release);
    }
    return;
  }
  E.SlowTarget = SlowTarget;
  E.AuxTarget = AuxTarget;
  E.AuxPtr = AuxPtr;
  E.Kind = Kind;
  __atomic_store_n(&E.ThunkAddr, ThunkAddr, __ATOMIC_RELEASE);
}

static FEXCore::HLE::HbNativeStubInfo LookupDirectStub(uint64_t Entry) {
  using K = FEXCore::HLE::HbNativeStubKind;
  if (!Mode) {
    return {};
  }
  if (StubPage && Entry - reinterpret_cast<uint64_t>(StubPage) < sizeof(HbStubCode)) {
    const uint32_t Off = static_cast<uint32_t>(Entry - reinterpret_cast<uint64_t>(StubPage));
    const auto* Slots = reinterpret_cast<const std::atomic<uint64_t>*>(StubPage + FEXCore::Utils::FEX_PAGE_SIZE);
    for (size_t i = 0; i < std::size(HbStubs); ++i) {
      if (HbStubs[i].Offset == Off) {
        return {StubKindByIndex(i), Slots[i].load(std::memory_order_acquire)};
      }
    }
    return {};
  }
  const ThunkEntry* Found = nullptr;
  const auto& E = ThunkTable[(Entry >> 2) & ((1 << TABLE_BITS) - 1)];
  if (__atomic_load_n(&E.ThunkAddr, __ATOMIC_ACQUIRE) == Entry) {
    Found = &E;
  } else {
    for (size_t i = 0, Count = ThunkCollidedCount.load(std::memory_order_acquire); i < Count; ++i) {
      if (ThunkCollided[i].ThunkAddr == Entry) {
        Found = &ThunkCollided[i];
        break;
      }
    }
  }
  if (!Found) {
    return {};
  }
  // Re-verify live thunk bytes so any runtime hook written over the export compiles as normal x64 code.
  const auto* Thunk = reinterpret_cast<const uint8_t*>(Entry);
  if (memcmp(Thunk, WineThunkPattern, sizeof(WineThunkPattern)) != 0) {
    return {};
  }
  int32_t Offset;
  memcpy(&Offset, Thunk + sizeof(WineThunkPattern), sizeof(Offset));
  const uint64_t Target = Entry + sizeof(WineThunkPattern) + sizeof(Offset) + Offset;
  if (Target != Found->SlowTarget) {
    return {};
  }
  return {Found->Kind, Found->SlowTarget, Found->AuxTarget, Found->AuxPtr};
}

static constexpr const char* KeepFPCR[] = {
  // ntdll
  "NtClearEvent", "NtDelayExecution", "NtGetCurrentProcessorNumber", "NtQueryPerformanceCounter", "NtReleaseMutant",
  "NtReleaseSemaphore", "NtResetEvent", "NtSetEvent", "NtWaitForMultipleObjects", "NtWaitForSingleObject", "NtYieldExecution",
  "RtlAcquireSRWLockExclusive", "RtlAcquireSRWLockShared", "RtlAllocateHeap", "RtlDeleteCriticalSection", "RtlEnterCriticalSection",
  "RtlFlsGetValue", "RtlFlsSetValue", "RtlFreeHeap", "RtlGetLastWin32Error", "RtlInitializeCriticalSection",
  "RtlInitializeCriticalSectionAndSpinCount", "RtlInitializeCriticalSectionEx", "RtlInterlockedFlushSList", "RtlInterlockedPopEntrySList",
  "RtlInterlockedPushEntrySList", "RtlLeaveCriticalSection", "RtlQueryDepthSList", "RtlQueryPerformanceCounter",
  "RtlQueryPerformanceFrequency", "RtlReAllocateHeap", "RtlReleaseSRWLockExclusive", "RtlReleaseSRWLockShared", "RtlSetLastWin32Error",
  "RtlSizeHeap", "RtlSleepConditionVariableCS", "RtlSleepConditionVariableSRW", "RtlTryAcquireSRWLockExclusive",
  "RtlTryAcquireSRWLockShared", "RtlTryEnterCriticalSection", "RtlWaitOnAddress", "RtlWakeAddressAll", "RtlWakeAddressSingle",
  "RtlWakeAllConditionVariable", "RtlWakeConditionVariable", "memchr", "memcmp", "memcpy", "memmove", "memset",
  // kernelbase and kernel32
  "FlsGetValue", "FlsSetValue", "GetCurrentProcess", "GetCurrentProcessId", "GetCurrentProcessorNumber", "GetCurrentThread",
  "GetCurrentThreadId", "GetLastError", "GetProcessHeap", "GetSystemTimeAsFileTime", "GetTickCount", "GetTickCount64", "HeapAlloc", "HeapFree",
  "HeapReAlloc", "HeapSize", "QueryPerformanceCounter", "QueryPerformanceFrequency", "ReleaseMutex", "ReleaseSemaphore", "ResetEvent",
  "SetEvent", "SetLastError", "Sleep", "SleepConditionVariableCS", "SleepConditionVariableSRW", "SwitchToThread", "TlsGetValue",
  "TlsSetValue", "WaitForMultipleObjects", "WaitForMultipleObjectsEx", "WaitForSingleObject", "WaitForSingleObjectEx", "WaitOnAddress",
  // ucrtbase
  "_aligned_free", "free", "strchr", "strcmp", "strlen", "strncmp", "strstr", "wcslen"};

// The kernel32 names of functions whose stub carries the ntdll name
static constexpr std::pair<const char*, const char*> Aliases[] = {{"GetLastError", "RtlGetLastWin32Error"}, {"SetLastError", "RtlSetLastWin32Error"},
                                                               {"QueryPerformanceCounter", "RtlQueryPerformanceCounter"}};

static size_t Slot(uint64_t Target) {
  return (Target >> 2) & ((1 << TABLE_BITS) - 1);
}

static uint64_t Find(uint64_t Target) {
  const auto& E = Table[Slot(Target)];
  if (E.Target == Target) {
    return E.Action;
  }
  for (size_t i = 0, Count = CollidedCount.load(std::memory_order_acquire); i < Count; ++i) {
    if (Collided[i].Target == Target) {
      return Collided[i].Action;
    }
  }
  return 0;
}

// For jumps with a known target, which the JIT resolves when it translates them
static uint64_t Action(uint64_t Target) {
  if (const uint64_t Known = Find(Target)) {
    return Known;
  }
  for (const auto& R : Shared.Graphics) {
    if (Target - R.Base < __atomic_load_n(&R.Size, __ATOMIC_ACQUIRE)) {
      return ACTION_KEEP_FPCR;
    }
  }
  return 0;
}

static bool IsStub(uint64_t RIP) {
  return StubPage && RIP - reinterpret_cast<uint64_t>(StubPage) < sizeof(HbStubCode);
}

// The stubs write RTL_CRITICAL_SECTION and RTL_SRWLOCK themselves: check that this ntdll uses them the way they expect
static bool LocksAsExpected() {
  RTL_CRITICAL_SECTION CS {};
  RtlInitializeCriticalSection(&CS);
  bool OK = CS.LockCount == -1 && CS.RecursionCount == 0 && !CS.OwningThread;
  RtlEnterCriticalSection(&CS);
  RtlEnterCriticalSection(&CS);
  OK &= CS.LockCount == 1 && CS.RecursionCount == 2 && reinterpret_cast<uintptr_t>(CS.OwningThread) == GetCurrentThreadId();
  RtlLeaveCriticalSection(&CS);
  OK &= CS.LockCount == 0 && CS.RecursionCount == 1;
  RtlLeaveCriticalSection(&CS);
  OK &= CS.LockCount == -1 && CS.RecursionCount == 0 && !CS.OwningThread;
  RtlDeleteCriticalSection(&CS);

  SRWLOCK Lock = SRWLOCK_INIT;
  const auto Value = [&Lock]() { return *reinterpret_cast<volatile uint64_t*>(&Lock); };
  RtlAcquireSRWLockExclusive(&Lock);
  OK &= Value() == 0x10001;
  RtlReleaseSRWLockExclusive(&Lock);
  OK &= Value() == 0;
  RtlAcquireSRWLockShared(&Lock);
  RtlAcquireSRWLockShared(&Lock);
  OK &= Value() == 0x20000;
  RtlReleaseSRWLockShared(&Lock);
  OK &= Value() == 0x10000;
  RtlReleaseSRWLockShared(&Lock);
  return OK && Value() == 0;
}

// The timer stub computes what Wine's function returns from the counter: check the counter's rate, the scale FEX gives the
// TSC, and that both agree, time the Mac slept included
static bool TimerAsExpected() {
  FEX_CONFIG_OPT(SmallTSCScale, SMALLTSCSCALE);
  const auto Counter = []() {
    uint64_t Value;
    __asm__ volatile("isb\nmrs %0, cntvct_el0" : "=r"(Value));
    return Value;
  };
  uint64_t Frequency;
  __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(Frequency));
  LARGE_INTEGER Rate {};
  RtlQueryPerformanceFrequency(&Rate);
  if (Frequency != 24'000'000 || Rate.QuadPart != 10'000'000 || !SmallTSCScale()) {
    return false;
  }
  for (int i = 0; i < 64; ++i) {
    LARGE_INTEGER Value {};
    const uint64_t Before = Counter() * 5 / 12;
    RtlQueryPerformanceCounter(&Value);
    const uint64_t After = Counter() * 5 / 12;
    if (static_cast<uint64_t>(Value.QuadPart) < Before || static_cast<uint64_t>(Value.QuadPart) > After) {
      return false;
    }
  }
  return true;
}

// Before any guest code runs. Returns the page to report as executable, or null
static void* Init(bool IsWine) {
  const char* Setting = std::getenv("HB_FEX_NATIVE_CALLS");
  Mode = !IsWine ? 0 : (Setting && Setting[0] >= '0' && Setting[0] <= '3' && !Setting[1]) ? Setting[0] - '0' : 3;
  if (Mode < 2 || !LocksAsExpected()) {
    Mode = std::min(Mode, 1);
    return nullptr;
  }
  constexpr size_t Page = FEXCore::Utils::FEX_PAGE_SIZE;
  static_assert(sizeof(HbStubCode) <= Page);
  auto* Base = static_cast<uint8_t*>(::VirtualAlloc(nullptr, Page * 2, MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN, PAGE_READWRITE));
  if (!Base) {
    Mode = 1;
    return nullptr;
  }
  memset(Base, 0xcc, Page);
  memcpy(Base, HbStubCode, sizeof(HbStubCode));
  DWORD Old;
  if (!::VirtualProtect(Base, Page, PAGE_EXECUTE_READ, &Old)) {
    Mode = 1;
    return nullptr;
  }
  return StubPage = Base;
}

static void Add(uint64_t Target, uint64_t Action) {
  auto& E = Table[Slot(Target)];
  if (E.Target == Target) {
    return; // Another name of the same function
  }
  if (E.Target) {
    if (const size_t Count = CollidedCount.load(); Count < std::size(Collided)) {
      Collided[Count] = {Target, Action};
      CollidedCount.store(Count + 1, std::memory_order_release);
    }
    return;
  }
  E.Action = Action;
  __atomic_store_n(&E.Target, Target, __ATOMIC_RELEASE);
}

static void HandleImageMap(uint64_t Base, std::string_view Name) {
  if (!Mode) {
    return;
  }
  const auto Is = [&Name](std::string_view Other) {
    return Name.size() == Other.size() && std::equal(Name.begin(), Name.end(), Other.begin(), [](char A, char B) { return (A | 0x20) == (B | 0x20); });
  };
  const bool Graphics = Mode >= 3 && (Is("d3d9.dll") || Is("d3d11.dll") || Is("d3d12.dll") || Is("d3d12core.dll") || Is("dxgi.dll"));
  if (!Graphics && !Is("ntdll.dll") && !Is("kernelbase.dll") && !Is("kernel32.dll") && !Is("ucrtbase.dll")) {
    return;
  }
  const auto* Image = reinterpret_cast<const uint8_t*>(Base);
  const auto* Dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(Image);
  static constexpr char Signature[] = "Wine builtin DLL";
  if (Dos->e_lfanew < 0x40 + static_cast<LONG>(sizeof(Signature)) || memcmp(Image + 0x40, Signature, sizeof(Signature))) {
    return;
  }
  const auto* Nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(Image + Dos->e_lfanew);
  if (Graphics) {
    for (auto& R : Shared.Graphics) {
      if (!R.Size) {
        R.Base = Base;
        __atomic_store_n(&R.Size, Nt->OptionalHeader.SizeOfImage, __ATOMIC_RELEASE);
        break;
      }
    }
    return;
  }
  const auto& Dir = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
  if (Nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC || !Dir.Size) {
    return;
  }
  const auto* Exports = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(Image + Dir.VirtualAddress);
  const auto* Names = reinterpret_cast<const uint32_t*>(Image + Exports->AddressOfNames);
  const auto* Ordinals = reinterpret_cast<const uint16_t*>(Image + Exports->AddressOfNameOrdinals);
  const auto* Functions = reinterpret_cast<const uint32_t*>(Image + Exports->AddressOfFunctions);

  // The ARM64EC function behind an export: the target of the jump that ends its x64 thunk
  const auto Resolve = [&](const char* Function, uint64_t* OutThunk = nullptr) -> uint64_t {
    size_t Low = 0, High = Exports->NumberOfNames;
    while (Low < High) {
      const size_t Middle = (Low + High) / 2;
      const int Order = strcmp(reinterpret_cast<const char*>(Image + Names[Middle]), Function);
      if (!Order) {
        const uint32_t RVA = Functions[Ordinals[Middle]];
        const uint8_t* Thunk = Image + RVA;
        if (RVA - Dir.VirtualAddress < Dir.Size || memcmp(Thunk, WineThunkPattern, sizeof(WineThunkPattern))) {
          return 0; // Forwarded, or not a thunk into this module
        }
        int32_t Offset;
        memcpy(&Offset, Thunk + sizeof(WineThunkPattern), sizeof(Offset));
        const uint64_t Target = Base + RVA + sizeof(WineThunkPattern) + sizeof(Offset) + Offset;
        if (Target - Base < Nt->OptionalHeader.SizeOfImage && RtlIsEcCode(Target)) {
          if (OutThunk) {
            *OutThunk = Base + RVA;
          }
          return Target;
        }
        return 0;
      }
      Order < 0 ? Low = Middle + 1 : High = Middle;
    }
    return 0;
  };

  if (StubPage) {
    static const bool Timer = TimerAsExpected();
    auto* Slots = reinterpret_cast<std::atomic<uint64_t>*>(StubPage + FEXCore::Utils::FEX_PAGE_SIZE);
    for (size_t i = 0; i < std::size(HbStubs); ++i) {
      if (!Timer && !strcmp(HbStubs[i].Name, "RtlQueryPerformanceCounter")) {
        continue;
      }
      const auto AddStub = [&](const char* Function) {
        uint64_t ThunkAddr = 0;
        if (const uint64_t Target = Resolve(Function, &ThunkAddr)) {
          uint64_t Empty {};
          Slots[i].compare_exchange_strong(Empty, Target);
          Add(Target, reinterpret_cast<uint64_t>(StubPage) + HbStubs[i].Offset);
          if (ThunkAddr) {
            AddThunk(ThunkAddr, Target, StubKindByIndex(i));
          }
        }
      };
      AddStub(HbStubs[i].Name);
      for (const auto& [Alias, Stub] : Aliases) {
        if (!strcmp(Stub, HbStubs[i].Name)) {
          AddStub(Alias);
        }
      }
    }
    // Direct ARM64 stub for RtlReleaseSRWLockExclusive when ntdll's addr_wait_table layout matches.
    if (Is("ntdll.dll")) {
      uint64_t ReleaseThunk = 0;
      const uint64_t ReleaseEC = Resolve("RtlReleaseSRWLockExclusive", &ReleaseThunk);
      const uint64_t WakeAllEC = Resolve("RtlWakeAddressAll");
      const uint64_t WaitTable = FindWineAddrWaitTable(WakeAllEC, Base, Nt->OptionalHeader.SizeOfImage);
      if (ReleaseThunk && ReleaseEC && WakeAllEC && WaitTable) {
        AddThunk(ReleaseThunk, ReleaseEC, FEXCore::HLE::HbNativeStubKind::RtlReleaseSRWLockExclusive, WakeAllEC, WaitTable + 0x14);
      }
    }
  }
  for (const char* Function : KeepFPCR) {
    uint64_t ThunkAddr = 0;
    if (const uint64_t Target = Resolve(Function, &ThunkAddr)) {
      if (!Find(Target)) {
        Add(Target, ACTION_KEEP_FPCR);
        if (ThunkAddr) {
          AddThunk(ThunkAddr, Target, FEXCore::HLE::HbNativeStubKind::KeepFPCRJump);
        }
      }
    }
  }
}

static void HandleImageUnmap(uint64_t Base, uint64_t Size) {
  for (auto& R : Shared.Graphics) {
    if (R.Size && R.Base - Base < Size) {
      __atomic_store_n(&R.Size, 0, __ATOMIC_RELEASE);
    }
  }
  for (auto& E : Table) {
    if (E.Target && E.Target - Base < Size) {
      __atomic_store_n(&E.Target, 0, __ATOMIC_RELEASE);
    }
  }
  for (size_t i = 0, Count = CollidedCount.load(); i < Count; ++i) {
    if (Collided[i].Target - Base < Size) {
      Collided[i].Target = 0;
    }
  }
  for (auto& E : ThunkTable) {
    if (E.ThunkAddr && E.ThunkAddr - Base < Size) {
      __atomic_store_n(&E.ThunkAddr, 0, __ATOMIC_RELEASE);
    }
  }
  for (size_t i = 0, Count = ThunkCollidedCount.load(); i < Count; ++i) {
    if (ThunkCollided[i].ThunkAddr - Base < Size) {
      ThunkCollided[i].ThunkAddr = 0;
    }
  }
}
} // namespace HbNativeCalls
