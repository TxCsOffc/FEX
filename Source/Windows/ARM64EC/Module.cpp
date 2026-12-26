// SPDX-License-Identifier: MIT
/*
$info$
tags: Bin|ARM64EC
desc: Implements the ARM64EC BT module API using FEXCore
$end_info$
*/

#include <FEXCore/fextl/fmt.h>
#include <FEXCore/Core/X86Enums.h>
#include <FEXCore/Core/SignalDelegator.h>
#include <FEXCore/Core/Context.h>
#include <FEXCore/Core/CoreState.h>
#include <FEXCore/Core/DebugRegisters.h>
#include <FEXCore/Core/DiskCacheFileMapper.h>
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <FEXCore/Config/Config.h>
#include <FEXCore/Utils/Allocator.h>
#include <FEXCore/Utils/LogManager.h>
#include <FEXCore/Utils/Threads.h>
#include <FEXCore/Utils/Profiler.h>
#include <FEXCore/Utils/SHMStats.h>
#include <FEXCore/Utils/EnumOperators.h>
#include <FEXCore/Utils/EnumUtils.h>
#include <FEXCore/Utils/FPState.h>
#include <FEXCore/Utils/ArchHelpers/Arm64.h>
#include <FEXCore/Utils/MathUtils.h>
#include <FEXCore/Utils/TypeDefines.h>
#include <FEXCore/Utils/SignalScopeGuards.h>

#include "Windows/Common/Allocator.h"
#include "Windows/Common/EnvironmentVariablesHandling.h"
#include "Windows/Common/FEXUnixLib.h"
#include "Common/CallRetStack.h"
#include "Common/JITGuardPage.h"
#include "Common/Config.h"
#include "Common/Exception.h"
#include "Common/ImageTracker.h"
#include "Common/InvalidationTracker.h"
#include "Common/Threads.h"
#include "Common/OvercommitTracker.h"
#include "Common/TSOHandlerConfig.h"
#include "Common/CPUFeatures.h"
#include "Common/Logging.h"
#include "Common/Module.h"
#include "Common/CRT/CRT.h"
#include "Common/PortabilityInfo.h"
#include "Common/Handle.h"
#include "DummyHandlers.h"
#include "BTInterface.h"
#include "Windows/Common/SHMStats.h"

#include <cstdint>
#include <cstdio>
#include <type_traits>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <utility>
#include <ntstatus.h>
#include <windef.h>
#include <winternl.h>
#include <winnt.h>
#include <wine/debug.h>

namespace Exception {
class ECSyscallHandler;
}

extern "C" {
extern IMAGE_DOS_HEADER __ImageBase; // Provided by the linker

extern void* ExitFunctionEC;
extern void* HbExitFunctionECKeepFPCR;
extern void* CheckCall;
extern void* ExitFunctionSuspendPoint;
extern void* ExitFunctionSuspendResumePoint;
extern uint64_t SyscallTable[];
extern uint64_t SyscallTableEnd[];

void* X64ReturnInstr; // See Module.S
uint64_t HbExitFpcrClearMask = 0x9f06; // FPCR bits ExitFunctionEC clears, see Module.S
uintptr_t NtDllBase;

// Exports on ARM64EC point to x64 fast forward sequences to allow for redirecting to the JIT if functions are hotpatched. This LUT is from their addresses to the relative addresses of the native code exports.
uint32_t* NtDllRedirectionLUT;
uint32_t NtDllRedirectionLUTSize;

// Wine doesn't support issuing direct system calls with SVC, and like Windows it also doesn't have 'stable' syscall numbers
void* WineSyscallDispatcher;
uint64_t WineNtContinueSyscallId;
uint64_t WineNtAllocateVirtualMemorySyscallId;
uint64_t WineNtProtectVirtualMemorySyscallId;
uint64_t WineNtRaiseExceptionSyscallId;

NTSTATUS NtContinueNative(ARM64_NT_CONTEXT* NativeContext, BOOLEAN Alert);
NTSTATUS NtAllocateVirtualMemoryNative(HANDLE, PVOID*, ULONG_PTR, SIZE_T*, ULONG, ULONG);
NTSTATUS NtProtectVirtualMemoryNative(HANDLE, PVOID*, SIZE_T*, ULONG, ULONG*);
NTSTATUS NtRaiseExceptionNative(EXCEPTION_RECORD*, ARM64_NT_CONTEXT*, BOOL);
static fextl::string AppConfigName {};

[[noreturn]]
void JumpSetStack(uintptr_t PC, uintptr_t SP);
}

struct ThreadCPUArea {
  static constexpr size_t TEBCPUAreaOffset = 0x1788;
  CHPE_V2_CPU_AREA_INFO* Area;

  explicit ThreadCPUArea(_TEB* TEB)
    : Area(*reinterpret_cast<CHPE_V2_CPU_AREA_INFO**>(reinterpret_cast<uintptr_t>(TEB) + TEBCPUAreaOffset)) {}

  uint64_t& EmulatorStackLimit() const {
    return Area->EmulatorStackLimit;
  }

  uint64_t& EmulatorStackBase() const {
    return Area->EmulatorStackBase;
  }

  ARM64EC_NT_CONTEXT& ContextAmd64() const {
    return *Area->ContextAmd64;
  }

  FEXCore::Core::CpuStateFrame*& StateFrame() const {
    return reinterpret_cast<FEXCore::Core::CpuStateFrame*&>(Area->EmulatorData[0]);
  }

  FEXCore::Core::InternalThreadState*& ThreadState() const {
    return reinterpret_cast<FEXCore::Core::InternalThreadState*&>(Area->EmulatorData[1]);
  }

  uint64_t& DispatcherLoopTopEnterEC() const {
    return reinterpret_cast<uint64_t&>(Area->EmulatorData[2]);
  }

  uint64_t& DispatcherLoopTopEnterECFillSRA() const {
    return reinterpret_cast<uint64_t&>(Area->EmulatorData[3]);
  }
};

struct FrontendThreadData {
  FEX::Windows::ScopedHandle ThreadHandle;
  bool InLockedRWXRead {};
  // Highball HB_FEX_VM_FASTPATH: per nesting depth of memory notifications, whether the call skipped ThreadCreationMutex
  uint32_t HbVMDepth {};
  uint64_t HbVMSkipBits {};
  FrontendThreadData(FEX::Windows::ScopedHandle&& ThreadHandle)
    : ThreadHandle {std::move(ThreadHandle)} {}
};

namespace {
fextl::unique_ptr<FEXCore::Context::Context> CTX;
fextl::unique_ptr<FEX::DummyHandlers::DummySignalDelegator> SignalDelegator;
fextl::unique_ptr<Exception::ECSyscallHandler> SyscallHandler;
fextl::unique_ptr<FEX::Windows::StatAlloc> StatAllocHandler;
std::optional<FEX::Windows::InvalidationTracker> InvalidationTracker;
std::optional<FEX::Windows::CPUFeatures> CPUFeatures;
std::optional<FEX::Windows::OvercommitTracker> OvercommitTracker;
std::optional<FEX::Windows::ImageTracker> ImageTracker;

std::recursive_mutex ThreadCreationMutex;
// Map of TIDs to their FEX thread state, `ThreadCreationMutex` must be locked when accessing
std::unordered_map<DWORD, FEXCore::Core::InternalThreadState*> Threads;

// Highball (2026-10-19): the per-thread waits for ThreadCreationMutex in the memory notifications (FEX_PROFILESTATS=1)
FEXCore::SHMStats::ThreadStats* HbStats(FEXCore::Core::InternalThreadState* Thread) {
  return Thread ? Thread->ThreadStats : nullptr;
}
void HbLockForMemoryCall(FEXCore::Core::InternalThreadState* Thread);
FrontendThreadData* GetFrontendThreadData(FEXCore::Core::InternalThreadState* Thread);
// Before a memory call: takes ThreadCreationMutex unless the call may skip it, and remembers which at this depth
void HbBeforeMemoryCall(FEXCore::Core::InternalThreadState* Thread, bool CanSkip) {
  auto* FD = GetFrontendThreadData(Thread);
  const uint32_t Depth = FD->HbVMDepth++;
  const bool Skip = CanSkip && Depth < 64;
  if (Depth < 64) {
    FD->HbVMSkipBits = Skip ? (FD->HbVMSkipBits | (1ULL << Depth)) : (FD->HbVMSkipBits & ~(1ULL << Depth));
  }
  if (!Skip) {
    HbLockForMemoryCall(Thread);
  }
}
// After it: whether the call skipped the mutex (then it is not held)
bool HbAfterMemoryCallSkipped(FEXCore::Core::InternalThreadState* Thread) {
  auto* FD = GetFrontendThreadData(Thread);
  if (FD->HbVMDepth == 0) {
    return false;
  }
  const uint32_t Depth = --FD->HbVMDepth;
  return Depth < 64 && ((FD->HbVMSkipBits >> Depth) & 1);
}

void HbLockForMemoryCall(FEXCore::Core::InternalThreadState* Thread) {
  auto* S = HbStats(Thread);
  const uint64_t Begin = S ? FEXCore::SHMStats::GetCycleCounter() : 0;
  ThreadCreationMutex.lock();
  if (S) {
    const uint64_t Now = FEXCore::SHMStats::GetCycleCounter();
    S->AccumulatedTCMWaitTime += Now - Begin;
    S->AccumulatedVMNotifyCount++;
    S->HbVMHoldBegin = Now;
  }
}
void HbUnlockAfterMemoryCall(FEXCore::Core::InternalThreadState* Thread) {
  auto* S = HbStats(Thread);
  if (S && S->HbVMHoldBegin) {
    S->AccumulatedVMHoldTime += FEXCore::SHMStats::GetCycleCounter() - S->HbVMHoldBegin;
    S->HbVMHoldBegin = 0;
  }
  ThreadCreationMutex.unlock();
}
std::atomic<int> HbVMFastPathState {-1};
bool HbVMFastPath() {
  int State = HbVMFastPathState.load(std::memory_order_relaxed);
  if (State < 0) {
    const char* Env = getenv("HB_FEX_VM_FASTPATH");
    State = Env && Env[0] == '1';
    HbVMFastPathState.store(State, std::memory_order_relaxed);
  }
  return State != 0;
}

// The extent of the allocation a MEM_RELEASE at Address frees (0 when it cannot tell: the old path then runs)
uint64_t HbAllocationExtent(void* Address) {
  const auto Base = reinterpret_cast<uint64_t>(Address);
  uint64_t Cur = Base;
  for (int i = 0; i < 16; i++) {
    MEMORY_BASIC_INFORMATION Info;
    if (!VirtualQuery(reinterpret_cast<LPCVOID>(Cur), &Info, sizeof(Info))) {
      return 0;
    }
    if (Info.State == MEM_FREE || reinterpret_cast<uint64_t>(Info.AllocationBase) != Base) {
      return Cur - Base;
    }
    Cur = reinterpret_cast<uint64_t>(Info.BaseAddress) + Info.RegionSize;
  }
  return 0;
}

struct HbTrackerTimer {
  FEXCore::SHMStats::ThreadStats* S;
  uint64_t Begin;
  explicit HbTrackerTimer(FEXCore::Core::InternalThreadState* Thread)
    : S {HbStats(Thread)}
    , Begin {S ? FEXCore::SHMStats::GetCycleCounter() : 0} {}
  ~HbTrackerTimer() {
    if (S) {
      S->AccumulatedVMTrackerTime += FEXCore::SHMStats::GetCycleCounter() - Begin;
    }
  }
};

std::pair<NTSTATUS, ThreadCPUArea> GetThreadCPUArea(HANDLE Thread) {
  THREAD_BASIC_INFORMATION Info;
  const NTSTATUS Err = NtQueryInformationThread(Thread, ThreadBasicInformation, &Info, sizeof(Info), nullptr);
  return {Err, ThreadCPUArea(reinterpret_cast<_TEB*>(Info.TebBaseAddress))};
}

ThreadCPUArea GetCPUArea() {
  return ThreadCPUArea(NtCurrentTeb());
}

FrontendThreadData* GetFrontendThreadData(FEXCore::Core::InternalThreadState* Thread) {
  return static_cast<FrontendThreadData*>(Thread->FrontendPtr);
}

class ScopedCallbackDisable {
private:
  bool Prev;

public:
  ScopedCallbackDisable() {
    const auto CPUArea = GetCPUArea();
    Prev = CPUArea.Area->InSyscallCallback;
    CPUArea.Area->InSyscallCallback = true;
  }

  ~ScopedCallbackDisable() {
    GetCPUArea().Area->InSyscallCallback = Prev;
  }
};

bool IsEmulatorStackAddress(const ThreadCPUArea CPUArea, uint64_t Address) {
  return Address <= CPUArea.EmulatorStackBase() && Address >= CPUArea.EmulatorStackLimit();
}

bool IsDispatcherAddress(uint64_t Address) {
  const auto& Config = SignalDelegator->GetConfig();
  return Address >= Config.DispatcherBegin && Address < Config.DispatcherEnd;
}


void FillNtDllLUTs(HMODULE NtDll) {
  ULONG Size;
  const auto* LoadConfig =
    reinterpret_cast<_IMAGE_LOAD_CONFIG_DIRECTORY64*>(RtlImageDirectoryEntryToData(NtDll, true, IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG, &Size));
  const auto* CHPEMetadata = reinterpret_cast<IMAGE_ARM64EC_METADATA*>(LoadConfig->CHPEMetadataPointer);
  const auto* RedirectionTableBegin = reinterpret_cast<IMAGE_ARM64EC_REDIRECTION_ENTRY*>(NtDllBase + CHPEMetadata->RedirectionMetadata);
  const auto* RedirectionTableEnd = RedirectionTableBegin + CHPEMetadata->RedirectionMetadataCount;

  NtDllRedirectionLUTSize = std::prev(RedirectionTableEnd)->Source + 1;

  SIZE_T AllocSize = NtDllRedirectionLUTSize * sizeof(uint32_t);
  NtAllocateVirtualMemoryNative(NtCurrentProcess(), reinterpret_cast<void**>(&NtDllRedirectionLUT), 0, &AllocSize, MEM_COMMIT | MEM_RESERVE,
                                PAGE_READWRITE);
  for (auto It = RedirectionTableBegin; It != RedirectionTableEnd; It++) {
    NtDllRedirectionLUT[It->Source] = It->Destination;
  }
}

template<typename T>
void WriteModuleRVA(HMODULE Module, LONG RVA, T Data) {
  if (!RVA) {
    return;
  }

  void* Address = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(Module) + RVA);
  void* ProtAddress = Address;
  SIZE_T ProtSize = sizeof(T);
  ULONG Prot;
  NtProtectVirtualMemoryNative(NtCurrentProcess(), &ProtAddress, &ProtSize, PAGE_READWRITE, &Prot);
  *reinterpret_cast<T*>(Address) = Data;
  NtProtectVirtualMemoryNative(NtCurrentProcess(), &ProtAddress, &ProtSize, Prot, &Prot);
}

void PatchCallChecker() {
  // See the comment for CheckCall in Module.S for why this is necessary
  const auto Module = reinterpret_cast<HMODULE>(&__ImageBase);
  ULONG Size;
  const auto* LoadConfig =
    reinterpret_cast<_IMAGE_LOAD_CONFIG_DIRECTORY64*>(RtlImageDirectoryEntryToData(Module, true, IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG, &Size));
  const auto* CHPEMetadata = reinterpret_cast<IMAGE_ARM64EC_METADATA*>(LoadConfig->CHPEMetadataPointer);
  WriteModuleRVA(Module, CHPEMetadata->__os_arm64x_dispatch_call, &CheckCall);
  WriteModuleRVA(Module, CHPEMetadata->__os_arm64x_dispatch_icall, &CheckCall);
  WriteModuleRVA(Module, CHPEMetadata->__os_arm64x_dispatch_icall_cfg, &CheckCall);
}

// Fills in the syscall numbers necessary to call *Native variants of syscalls from FEX under wine.
void ParseWineSyscallNumbers(HMODULE NtDll) {
  ULONG Size;
  const auto* Exports = reinterpret_cast<IMAGE_EXPORT_DIRECTORY*>(RtlImageDirectoryEntryToData(NtDll, true, IMAGE_DIRECTORY_ENTRY_EXPORT, &Size));
  const auto* NameTable = reinterpret_cast<uint32_t*>(NtDllBase + Exports->AddressOfNames);
  const auto* FunctionTable = reinterpret_cast<uint32_t*>(NtDllBase + Exports->AddressOfFunctions);
  const auto* OrdinalTable = reinterpret_cast<uint16_t*>(NtDllBase + Exports->AddressOfNameOrdinals);
  struct SyscallEntry {
    const char* Name;
    uint32_t RVA;

    bool operator<(const SyscallEntry& Other) const {
      return RVA < Other.RVA;
    }
  };

  // Cannot use any syscalls at this stage, so rely on a stack-allocated array
  std::array<SyscallEntry, 0x200> SyscallTable;
  auto SyscallTableEnd = SyscallTable.begin();

  // Windows/Wine orders syscalls in memory by their ID, take advantage of that to find the syscall indices for those
  // which we need to manually issue. Note that all functions starting with Nt besides NtGetTickCount are syscalls.
  for (uint32_t Idx = 0; Idx < Exports->NumberOfNames; Idx++) {
    const char* Name = reinterpret_cast<const char*>(NtDllBase + NameTable[Idx]);
    if (Name[0] == 'N' && Name[1] == 't' && strcmp(Name, "NtGetTickCount") != 0) {
      *SyscallTableEnd++ = {Name, FunctionTable[OrdinalTable[Idx]]};
    }
  }

  // Sort such that index 0 is now syscall 0, etc
  std::sort(SyscallTable.begin(), SyscallTableEnd);

  for (auto it = SyscallTable.begin(); it != SyscallTableEnd; it++) {
    uint32_t CurSyscallId = static_cast<uint32_t>(std::distance(SyscallTable.begin(), it));
    if (strcmp(it->Name, "NtContinue") == 0) {
      WineNtContinueSyscallId = CurSyscallId;
    } else if (strcmp(it->Name, "NtAllocateVirtualMemory") == 0) {
      WineNtAllocateVirtualMemorySyscallId = CurSyscallId;
    } else if (strcmp(it->Name, "NtProtectVirtualMemory") == 0) {
      WineNtProtectVirtualMemorySyscallId = CurSyscallId;
    } else if (strcmp(it->Name, "NtRaiseException") == 0) {
      WineNtRaiseExceptionSyscallId = CurSyscallId;
    }
  }
}

uint64_t GetNTSyscallNo(HMODULE NtDll, const char* ExportName) {
  ULONG LoadConfigSize;
  const _IMAGE_LOAD_CONFIG_DIRECTORY64* NtDllLoadConfig = reinterpret_cast<_IMAGE_LOAD_CONFIG_DIRECTORY64*>(
    RtlImageDirectoryEntryToData(NtDll, true, IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG, &LoadConfigSize));

  const IMAGE_ARM64EC_METADATA* NtDllARM64ECMetadata = reinterpret_cast<IMAGE_ARM64EC_METADATA*>(NtDllLoadConfig->CHPEMetadataPointer);

  // This redirection table stores a mapping from x64 entry points for fast forward sequences,
  // to the real ARM64EC implementation of the function.
  const IMAGE_ARM64EC_REDIRECTION_ENTRY* RedirectionTableBegin =
    reinterpret_cast<IMAGE_ARM64EC_REDIRECTION_ENTRY*>(NtDllBase + NtDllARM64ECMetadata->RedirectionMetadata);
  const IMAGE_ARM64EC_REDIRECTION_ENTRY* RedirectionTableEnd = RedirectionTableBegin + NtDllARM64ECMetadata->RedirectionMetadataCount;

  // Walk through the table until we find an entry matching the x64 FFS.
  const uintptr_t x64FFS = reinterpret_cast<uintptr_t>(GetProcAddress(NtDll, ExportName)) - NtDllBase;
  uintptr_t ARM64ECImplementation = 0;
  for (const IMAGE_ARM64EC_REDIRECTION_ENTRY* RedirectionEntry = RedirectionTableBegin; RedirectionEntry != RedirectionTableEnd;
       RedirectionEntry++) {
    if (RedirectionEntry->Source == x64FFS) {
      ARM64ECImplementation = NtDllBase + RedirectionEntry->Destination;
      break;
    }
  }

  // Now walk through the syscall FFS table and find which entry points to the ARM64EC implementation
  // we found in the previous table. The index of this entry in that table will be the syscall number.
  const uintptr_t* SyscallImplementationTable = reinterpret_cast<uintptr_t*>(GetProcAddress(NtDll, "__arm64ec_syscall_ffs"));
  const uint32_t* SyscallImplementationCount = reinterpret_cast<uint32_t*>(GetProcAddress(NtDll, "__arm64ec_syscall_ffs_size"));
  if (!ARM64ECImplementation || !SyscallImplementationTable || !SyscallImplementationCount) {
    return -1;
  }

  for (uint64_t SyscallNo = 0; SyscallNo < *SyscallImplementationCount; SyscallNo++) {
    if (SyscallImplementationTable[SyscallNo] == ARM64ECImplementation) {
      return SyscallNo;
    }
  }
  return -1;
}

// Syscall thunks may have been patched before FEX has loaded, the default call checker installed by ntdll into FEX will
// try to invoke the JIT when calling such patched syscalls but this obviously doesn't work before FEX is initalised.
// This function parses ntdll and sets up a custom call checker to prevent this, as such it must avoid using any syscall
// thunks itself.
bool InitSyscalls() {
  // The ntdll exports called by GetModuleHandle/GetProcAddress aren't known to be patched before JIT init by any current
  // software so are safe to call, but if that changes the loader structures in the PEB could be parsed manually.
  const auto NtDll = GetModuleHandleW(L"ntdll.dll");
  NtDllBase = reinterpret_cast<uintptr_t>(NtDll);

  const auto WineSyscallDispatcherPtr = reinterpret_cast<void**>(GetProcAddress(NtDll, "__wine_syscall_dispatcher"));
  if (WineSyscallDispatcherPtr) {
    WineSyscallDispatcher = *WineSyscallDispatcherPtr;
    ParseWineSyscallNumbers(NtDll);
  } else {
    // NT syscall numbers may change between versions, so we need to find the numbers
    // for the syscalls we need ahead of time.
    WineNtContinueSyscallId = GetNTSyscallNo(NtDll, "NtContinue");
    WineNtAllocateVirtualMemorySyscallId = GetNTSyscallNo(NtDll, "NtAllocateVirtualMemory");
    WineNtProtectVirtualMemorySyscallId = GetNTSyscallNo(NtDll, "NtProtectVirtualMemory");
    WineNtRaiseExceptionSyscallId = GetNTSyscallNo(NtDll, "NtRaiseException");

    // Fail if the syscall number we found is beyond the bounds
    // of our static table. This is almost certainly not going
    // to happen, but failing here will make debugging easier later on.
    const uint64_t SyscallTableSize = SyscallTableEnd - SyscallTable;
    if (std::max({WineNtContinueSyscallId, WineNtAllocateVirtualMemorySyscallId, WineNtProtectVirtualMemorySyscallId,
                  WineNtRaiseExceptionSyscallId}) >= SyscallTableSize) {
      return false;
    }
  }

  FillNtDllLUTs(NtDll);
  PatchCallChecker();
  return true;
}

#include "HbNativeCalls.h"

void HandleImageMap(uint64_t Address, bool MainImage = false) {
  fextl::string ModulePath = FEX::Windows::GetSectionFilePath(Address);
  fextl::string ModuleName = fextl::string {FEX::Windows::BaseName(ModulePath)};
  InvalidationTracker->HandleImageMap(ModuleName, Address);
  ImageTracker->HandleImageMap(ModulePath, Address, MainImage);
  HbNativeCalls::HandleImageMap(Address, ModuleName);
}

void HandleImageUnmap(uint64_t Address, uint64_t Size) {
  ImageTracker->HandleImageUnmap(Address, Size);
  HbNativeCalls::HandleImageUnmap(Address, Size);
}
} // namespace

namespace Exception {
static std::optional<FEX::Windows::TSOHandlerConfig> HandlerConfig;
static uintptr_t KiUserExceptionDispatcher;

struct alignas(16) KiUserExceptionDispatcherStackLayout {
  ARM64_NT_CONTEXT Context;
  uint64_t Pad[4]; // Only present on newer Windows versions, likely for SVE.
  EXCEPTION_RECORD Rec;
  uint64_t Align;
  uint64_t Redzone[2];
};

static bool HandleUnalignedAccess(const ThreadCPUArea CPUArea, ARM64_NT_CONTEXT& Context, bool IsJIT) {
  auto Thread = CPUArea.ThreadState();
  FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedSIGBUSCount, 1);
  const auto Result =
    FEXCore::ArchHelpers::Arm64::HandleUnalignedAccess(Thread, HandlerConfig->GetUnalignedHandlerType(), Context.Pc, &Context.X0, IsJIT);
  Context.Pc += Result.value_or(0);
  return Result.has_value();
}

// x64 state with no place in the ARM64EC register mapping travels in registers ARM64EC code never uses; the layout is
// shared with Wine's dlls/ntdll/unwind.h (Highball's patch):
//   X13 = FCW | FSW << 16 | abridged FTW << 32 | FOP << 40, X14 = MXCSR | EFlags << 32, X28 = Marker | flags,
//   V16-V31 = YMM upper halves.
// An x64 context Wine builds from such a native context carries Tag in FltSave's software-available bytes: its EFlags,
// x87 and MXCSR fields are then the thread's state and are loaded as they are.
namespace X64StateExtension {
constexpr uint64_t Marker = 0x4842583600000000ULL;
constexpr uint64_t FlagX87 = 0x1;
constexpr uint64_t FlagYMM = 0x2;
constexpr uint64_t Tag = 0x6574617473343678ULL; // "x64state"
constexpr size_t TagOffset = offsetof(XSAVE_FORMAT, Reserved4) + 88;

static bool HasTag(const CONTEXT& Context) {
  uint64_t Value;
  memcpy(&Value, reinterpret_cast<const uint8_t*>(&Context.FltSave) + TagOffset, sizeof(Value));
  return Value == Tag;
}

} // namespace X64StateExtension

// The x86 debug registers travel in the ARM64 context's breakpoint registers, which nothing else uses on this side:
// Bvr[0-3] DR0-DR3, Bvr[4] DR6, Bvr[5] DR7, Bcr[7] a tag. ntdll's conversion (dlls/ntdll/unwind.h) maps them to the
// x64 context's Dr fields under CONTEXT_DEBUG_REGISTERS and back. They read as Windows reports them
// (DebugRegistersForContext): DR6 with the bits of a hit being delivered, all 0 while DR7 enables nothing.
#define CONTEXT_ARM64_FEX_YMMSTATE (CONTEXT_ARM64 | 0x00000040)

namespace X64DebugRegisters {
constexpr uint32_t Tag = 0x52443436; // "64DR"

static void Pack(ARM64_NT_CONTEXT& Context, const FEXCore::Core::CPUState& State) {
  const auto Regs = FEXCore::X86State::DebugRegistersForContext(State.dr, State.dr6, State.dr7);
  Context.ContextFlags |= CONTEXT_ARM64_DEBUG_REGISTERS;
  for (uint32_t i = 0; i < 4; ++i) {
    Context.Bvr[i] = Regs.DR[i];
  }
  Context.Bvr[4] = Regs.DR6;
  Context.Bvr[5] = Regs.DR7;
  Context.Bcr[7] = Tag;
}
} // namespace X64DebugRegisters

static void LoadStateFromECContext(FEXCore::Core::InternalThreadState* Thread, CONTEXT& Context) {
  auto& State = Thread->CurrentFrame->State;
  const bool Extended = X64StateExtension::HasTag(Context);

  if ((Context.ContextFlags & CONTEXT_DEBUG_REGISTERS) == CONTEXT_DEBUG_REGISTERS) {
    // DR6 is not taken from a context, as on Windows. Recompiling for new breakpoints allocates code memory, which
    // must not come back into the emulator through ntdll's memory notifications while it holds its code cache locks.
    ScopedCallbackDisable Guard;
    CTX->SetDebugRegisters(Thread, &Context.Dr0, Context.Dr7);
  }

  if ((Context.ContextFlags & CONTEXT_INTEGER) == CONTEXT_INTEGER) {
    // General register state
    State.gregs[FEXCore::X86State::REG_RAX] = Context.Rax;
    State.gregs[FEXCore::X86State::REG_RCX] = Context.Rcx;
    State.gregs[FEXCore::X86State::REG_RDX] = Context.Rdx;
    State.gregs[FEXCore::X86State::REG_RBX] = Context.Rbx;

    State.gregs[FEXCore::X86State::REG_RSI] = Context.Rsi;
    State.gregs[FEXCore::X86State::REG_RDI] = Context.Rdi;
    State.gregs[FEXCore::X86State::REG_R8] = Context.R8;
    State.gregs[FEXCore::X86State::REG_R9] = Context.R9;
    State.gregs[FEXCore::X86State::REG_R10] = Context.R10;
    State.gregs[FEXCore::X86State::REG_R11] = Context.R11;
    State.gregs[FEXCore::X86State::REG_R12] = Context.R12;
    State.gregs[FEXCore::X86State::REG_R13] = Context.R13;
    State.gregs[FEXCore::X86State::REG_R14] = Context.R14;
    State.gregs[FEXCore::X86State::REG_R15] = Context.R15;
  }

  if ((Context.ContextFlags & CONTEXT_CONTROL) == CONTEXT_CONTROL) {
    State.rip = Context.Rip;
    State.gregs[FEXCore::X86State::REG_RSP] = Context.Rsp;
    State.gregs[FEXCore::X86State::REG_RBP] = Context.Rbp;
    CTX->SetFlagsFromCompactedEFLAGS(Thread, Context.EFlags);
    // RF lets the instruction the thread resumes at run once without taking its instruction breakpoint
    State.resume_flag_rip = State.flags[FEXCore::X86State::RFLAG_RF_LOC] ? State.rip : ~0ULL;
    State.flags[FEXCore::X86State::RFLAG_RF_LOC] = 0;
  }

  if ((Context.ContextFlags & CONTEXT_SEGMENTS) == CONTEXT_SEGMENTS) {
    State.es_idx = Context.SegEs & 0xffff;
    State.cs_idx = Context.SegCs & 0xffff;
    State.ss_idx = Context.SegSs & 0xffff;
    State.ds_idx = Context.SegDs & 0xffff;
    State.fs_idx = Context.SegFs & 0xffff;
    State.gs_idx = Context.SegGs & 0xffff;

    // The TEB is the only populated GDT entry by default
    const auto TEB = reinterpret_cast<uint64_t>(NtCurrentTeb());
    auto GDT = State.GetSegmentFromIndex(State, (Context.SegGs & 0xffff));
    State.SetGDTBase(GDT, TEB);
    State.SetGDTLimit(GDT, 0xF'FFFFU);
    State.gs_cached = TEB;
    State.fs_cached = 0;
    State.es_cached = 0;
    State.cs_cached = 0;
    State.ss_cached = 0;
    State.ds_cached = 0;
  }

  if ((Context.ContextFlags & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT) {
    // Floating-point register state
    if ((Context.ContextFlags & CONTEXT_XSTATE) == CONTEXT_XSTATE) {
      const auto* Ymm = RtlLocateExtendedFeature(reinterpret_cast<CONTEXT_EX*>(&Context + 1), XSTATE_AVX, nullptr);
      CTX->SetXMMRegistersFromState(Thread, reinterpret_cast<const __uint128_t*>(Context.FltSave.XmmRegisters),
                                    reinterpret_cast<const __uint128_t*>(Ymm));
    } else {
      CTX->SetXMMRegistersFromState(Thread, reinterpret_cast<const __uint128_t*>(Context.FltSave.XmmRegisters), nullptr);
    }
    // The MXCSR control bits (masks, rounding, FZ, DAZ) follow the context: an exception handler may change the masks
    // before continuing. The status flags are in FPSR, which ntdll restores from the same MxCsr.
    State.mxcsr = Context.MxCsr & 0xFFC0;

    if (Extended) {
      // The x87 environment and the registers in stack order (FloatRegisters[i] is ST(i), mm[] is physical)
      State.FCW = Context.FltSave.ControlWord;
      FEX::Windows::SetX87StatusWord(State, Context.FltSave.StatusWord);
      State.AbridgedFTW = Context.FltSave.TagWord;
      const uint32_t Top = State.flags[FEXCore::X86State::X87FLAG_TOP_LOC];
      for (uint32_t i = 0; i < 8; ++i) {
        memcpy(State.mm[(Top + i) & 7], &Context.FltSave.FloatRegisters[i], sizeof(State.mm[0]));
      }
    } else if (Context.FltSave.ControlWord != 0) {
      // A Wine without the extension builds these x64 contexts from ARM64 ones that carry no x87 control, status or
      // tag state: FltSave arrives zeroed on every system call return and exception continue, so the JIT's x87 state
      // (registers included, which that context holds in an unknown rotation) is kept then. A control word of 0 never
      // occurs in practice (Windows initialises 0x27f); a context from NtSetContextThread or an FXSAVE image has one.
      memcpy(State.mm, Context.FltSave.FloatRegisters, sizeof(State.mm));
      State.FCW = Context.FltSave.ControlWord;
      FEX::Windows::SetX87StatusWord(State, Context.FltSave.StatusWord);
      State.AbridgedFTW = Context.FltSave.TagWord;
    }
  }

  // TODO: These are super incorrect for debug registers.
  if constexpr (false) {
    if ((Context.ContextFlags & CONTEXT_DEBUG_REGISTERS) == CONTEXT_DEBUG_REGISTERS) {
      // If any of the debug register state changed then we need to invalidate.
      const bool Dr0Changed = (Context.Dr0 != State.Dr[0]) || ((Context.Dr7 ^ State.Dr7) & ((0b1111 << 16) | (0b11 << 0)));
      const bool Dr1Changed = (Context.Dr1 != State.Dr[1]) || ((Context.Dr7 ^ State.Dr7) & ((0b1111 << 20) | (0b11 << 2)));
      const bool Dr2Changed = (Context.Dr2 != State.Dr[2]) || ((Context.Dr7 ^ State.Dr7) & ((0b1111 << 24) | (0b11 << 4)));
      const bool Dr3Changed = (Context.Dr3 != State.Dr[3]) || ((Context.Dr7 ^ State.Dr7) & ((0b1111 << 28) | (0b11 << 6)));

      if (Dr0Changed || Dr1Changed || Dr2Changed || Dr3Changed) {
        std::scoped_lock Lock(ThreadCreationMutex);
        // Need to clear both context and state addresses if changed.
        // Only if the BP type was instruction class.
        if (Dr0Changed) {
          if (Context.Dr0 && ((Context.Dr7 >> 16) & 0b11) == 0) {
            InvalidationTracker->InvalidateAlignedInterval(Context.Dr0, 8, false);
          }

          if (State.Dr[0] && ((State.Dr7 >> 16) & 0b11) == 0) {
            InvalidationTracker->InvalidateAlignedInterval(State.Dr[0], 8, false);
          }
        }
        if (Dr1Changed) {
          if (Context.Dr1 && ((Context.Dr7 >> 20) & 0b11) == 0) {
            InvalidationTracker->InvalidateAlignedInterval(Context.Dr1, 8, false);
          }

          if (State.Dr[1] && ((State.Dr7 >> 20) & 0b11) == 0) {
            InvalidationTracker->InvalidateAlignedInterval(State.Dr[1], 8, false);
          }
        }
        if (Dr2Changed) {
          if (Context.Dr2 && ((Context.Dr7 >> 24) & 0b11) == 0) {
            InvalidationTracker->InvalidateAlignedInterval(Context.Dr2, 8, false);
          }

          if (State.Dr[2] && ((State.Dr7 >> 24) & 0b11) == 0) {
            InvalidationTracker->InvalidateAlignedInterval(State.Dr[2], 8, false);
          }
        }
        if (Dr3Changed) {
          if (Context.Dr3 && ((Context.Dr7 >> 28) & 0b11) == 0) {
            InvalidationTracker->InvalidateAlignedInterval(Context.Dr3, 8, false);
          }

          if (State.Dr[3] && ((State.Dr7 >> 28) & 0b11) == 0) {
            InvalidationTracker->InvalidateAlignedInterval(State.Dr[3], 8, false);
          }
        }
      }

      // Update context now that we have invalidated.
      State.Dr[0] = Context.Dr0;
      State.Dr[1] = Context.Dr1;
      State.Dr[2] = Context.Dr2;
      State.Dr[3] = Context.Dr3;
      State.Dr6 = Context.Dr6;
      State.Dr7 = Context.Dr7;
    }
  }
}

static void ReconstructThreadState(FEXCore::Core::InternalThreadState* Thread, ARM64_NT_CONTEXT& Context) {
  const auto& Config = SignalDelegator->GetConfig();
  auto& State = Thread->CurrentFrame->State;

  State.rip = CTX->RestoreRIPFromHostPC(Thread, Context.Pc);

  // Spill all SRA GPRs
  for (size_t i = 0; i < Config.SRAGPRCount; i++) {
    State.gregs[i] = Context.X[Config.SRAGPRMapping[i]];
  }

  // A REP MOVS/STOS stopped inside its copy loop continues from the iteration it reached, as on x86
  CTX->RestoreStringOpProgressFromHostPC(Thread, Context.Pc, Context.X);

  // Spill all SRA FPRs
  for (size_t i = 0; i < Config.SRAFPRCount; i++) {
    memcpy(State.xmm.sse.data[i], &Context.V[Config.SRAFPRMapping[i]], sizeof(__uint128_t));
  }

  // Spill EFlags
  uint32_t EFlags = CTX->ReconstructCompactedEFLAGS(Thread, true, Context.X, Context.Cpsr);
  CTX->SetFlagsFromCompactedEFLAGS(Thread, EFlags);

  // TODO: These are super incorrect for debug registers.
  if constexpr (false) {
    State.Dr[0] = Context.Bvr[0];
    State.Dr[1] = Context.Bvr[1];
    State.Dr[2] = Context.Bvr[2];
    State.Dr[3] = Context.Bvr[3];
    State.Dr6 = Context.Bcr[0];
    State.Dr7 = Context.Bcr[1];
  }
}

// Reconstructs an x64 context from the input thread's state, packed into a regular ARM64 context following the ARM64EC register mapping
static ARM64_NT_CONTEXT StoreStateToPackedECContext(FEXCore::Core::InternalThreadState* Thread, uint32_t FPCR, uint32_t FPSR) {
  ARM64_NT_CONTEXT ECContext {};

  ECContext.ContextFlags = CONTEXT_ARM64_FULL;
  if (CPUFeatures->IsFeaturePresent(PF_AVX2_INSTRUCTIONS_AVAILABLE)) {
    // Highball's Wine carries the YMM upper halves in V[16..31] when this is set (removed upstream in 2612)
    ECContext.ContextFlags |= CONTEXT_ARM64_FEX_YMMSTATE;
  }

  auto& State = Thread->CurrentFrame->State;

  ECContext.X8 = State.gregs[FEXCore::X86State::REG_RAX];
  ECContext.X0 = State.gregs[FEXCore::X86State::REG_RCX];
  ECContext.X1 = State.gregs[FEXCore::X86State::REG_RDX];
  ECContext.X27 = State.gregs[FEXCore::X86State::REG_RBX];
  ECContext.Sp = State.gregs[FEXCore::X86State::REG_RSP];
  ECContext.Fp = State.gregs[FEXCore::X86State::REG_RBP];
  ECContext.X25 = State.gregs[FEXCore::X86State::REG_RSI];
  ECContext.X26 = State.gregs[FEXCore::X86State::REG_RDI];
  ECContext.X2 = State.gregs[FEXCore::X86State::REG_R8];
  ECContext.X3 = State.gregs[FEXCore::X86State::REG_R9];
  ECContext.X4 = State.gregs[FEXCore::X86State::REG_R10];
  ECContext.X5 = State.gregs[FEXCore::X86State::REG_R11];
  ECContext.X19 = State.gregs[FEXCore::X86State::REG_R12];
  ECContext.X20 = State.gregs[FEXCore::X86State::REG_R13];
  ECContext.X21 = State.gregs[FEXCore::X86State::REG_R14];
  ECContext.X22 = State.gregs[FEXCore::X86State::REG_R15];

  ECContext.Pc = State.rip;

  CTX->ReconstructXMMRegisters(Thread, reinterpret_cast<__uint128_t*>(&ECContext.V[0]), reinterpret_cast<__uint128_t*>(&ECContext.V[16]));

  // The x87 registers in the ST(i) slots of the x64 context (FloatRegisters[i] is ST(i)); mm[] is in physical order.
  const uint32_t Top = State.flags[FEXCore::X86State::X87FLAG_TOP_LOC] & 7;
  const auto ST = [&](uint32_t i) -> const uint64_t* {
    return State.mm[(Top + i) & 7];
  };
  ECContext.Lr = ST(0)[0];
  ECContext.X6 = ST(1)[0];
  ECContext.X7 = ST(2)[0];
  ECContext.X9 = ST(3)[0];
  ECContext.X16 = (ST(3)[1] & 0xffff) << 48 | (ST(2)[1] & 0xffff) << 32 | (ST(1)[1] & 0xffff) << 16 | (ST(0)[1] & 0xffff);
  ECContext.X10 = ST(4)[0];
  ECContext.X11 = ST(5)[0];
  ECContext.X12 = ST(6)[0];
  ECContext.X15 = ST(7)[0];
  ECContext.X17 = (ST(7)[1] & 0xffff) << 48 | (ST(6)[1] & 0xffff) << 32 | (ST(5)[1] & 0xffff) << 16 | (ST(4)[1] & 0xffff);

  // Zero the disallowed registers that carry nothing
  ECContext.X18 = 0;
  ECContext.X23 = 0;
  ECContext.X24 = 0;

  uint32_t EFlags = CTX->ReconstructCompactedEFLAGS(Thread, false, nullptr, 0);

  // The rest of the x64 state (see X64StateExtension): x87 environment, the guest's MXCSR with its flags (FPSR holds
  // them while the JIT runs), all of EFlags. NZCV+SS below stay authoritative for the flags they map.
  const uint32_t MXCSR = (State.mxcsr & 0xFFC0) | FEX::Windows::MXCSRFlagsFromFPSR(FPSR);
  ECContext.X13 = State.FCW | static_cast<uint64_t>(FEX::Windows::X87StatusWord(State)) << 16 | static_cast<uint64_t>(State.AbridgedFTW) << 32;
  ECContext.X14 = MXCSR | static_cast<uint64_t>(EFlags) << 32;
  ECContext.X28 = X64StateExtension::Marker | X64StateExtension::FlagX87;
  if (ECContext.ContextFlags & CONTEXT_ARM64_FEX_YMMSTATE & ~CONTEXT_ARM64) {
    ECContext.X28 |= X64StateExtension::FlagYMM;
  }

  ECContext.Cpsr = 0;
  ECContext.Cpsr |= (EFlags & (1U << FEXCore::X86State::RFLAG_TF_RAW_LOC)) ? (1U << 21) : 0;
  ECContext.Cpsr |= (EFlags & (1U << FEXCore::X86State::RFLAG_OF_RAW_LOC)) ? (1U << 28) : 0;
  ECContext.Cpsr |= (EFlags & (1U << FEXCore::X86State::RFLAG_CF_RAW_LOC)) ? (1U << 29) : 0;
  ECContext.Cpsr |= (EFlags & (1U << FEXCore::X86State::RFLAG_ZF_RAW_LOC)) ? (1U << 30) : 0;
  ECContext.Cpsr |= (EFlags & (1U << FEXCore::X86State::RFLAG_SF_RAW_LOC)) ? (1U << 31) : 0;

  // The FPCR as the guest sees it: the trap enables always follow the MXCSR masks (the JIT exits clear them before
  // host code runs), DAZ is reported in bit 19 where ntdll's fpcsr_to_mxcsr reads it, NEP/AH/FIZ are JIT-internal.
  const uint32_t Unmasked = ~State.mxcsr;
  uint32_t GuestFPCR = FPCR & ~(0x9f00u | (1u << 19) | 0x7u);
  GuestFPCR |= ((Unmasked >> 7) & 1) << 8;    // IM -> IOE
  GuestFPCR |= ((Unmasked >> 8) & 1) << 15;   // DM -> IDE
  GuestFPCR |= ((Unmasked >> 9) & 0xf) << 9;  // ZM OM UM PM -> DZE OFE UFE IXE
  GuestFPCR |= ((State.mxcsr >> 6) & 1) << 19; // DAZ
  ECContext.Fpcr = GuestFPCR;
  ECContext.Fpsr = FPSR;

  X64DebugRegisters::Pack(ECContext, State);

  return ECContext;
}

static void RaiseException(FEXCore::Core::InternalThreadState* Thread, const EXCEPTION_RECORD& Rec, ARM64_NT_CONTEXT& GuestContext) {
  auto& Fault = Thread->CurrentFrame->SynchronousFaultData;

  // A debug trap reported its DR6 bits in that context and the thread's DR6 reads 0 from here on, as on Windows. A
  // data breakpoint matched by an instruction that then faulted is not reported: the instruction restarts.
  Thread->CurrentFrame->State.dr6 = 0;
  Thread->CurrentFrame->DebugWatchHit = 0;

  // x64 Windows runs exception handlers with TF and DF clear (a handler's string instructions go forwards) and
  // restores the interrupted flags from the context, which carries all of them (X64StateExtension).
  uint32_t EFlags = CTX->ReconstructCompactedEFLAGS(Thread, false, nullptr, 0);
  EFlags &= ~((1 << FEXCore::X86State::RFLAG_TF_RAW_LOC) | (1 << FEXCore::X86State::RFLAG_DF_RAW_LOC));
  CTX->SetFlagsFromCompactedEFLAGS(Thread, EFlags);

  BOOL FirstChance = TRUE;
  const bool HostFault = !Fault.FaultToTopAndGeneratedException;
  const bool IntoTrap = !HostFault && Fault.TrapNo == FEXCore::X86State::X86_TRAPNO_OF;
  EXCEPTION_RECORD GuestRec = FEX::Windows::HandleGuestException(Fault, Rec, GuestContext.Pc, GuestContext.X8, GuestContext.X0, FirstChance,
                                                                  FEX::Windows::X87PendingExceptions(Thread->CurrentFrame->State));
  if (FEX::Windows::ReportsResumeFlag(GuestRec.ExceptionCode, IntoTrap)) {
    // The EFLAGS image of a fault has RF set (X14 holds EFLAGS in its upper half, X64StateExtension)
    GuestContext.X14 |= static_cast<uint64_t>(1U << FEXCore::X86State::RFLAG_RF_LOC) << 32;
  }
  if (const uint32_t Flags = HostFault ? FEX::Windows::MXCSRFlagsForFloatException(GuestRec.ExceptionCode) : 0) {
    // An unmasked SSE exception trapped on the host (the FPCR trap enables follow the guest's MXCSR masks in JIT
    // code). Windows x64 reports #XM with the MXCSR, status flag included, in ExceptionInformation[1]; the flag
    // stays set in FPSR for STMXCSR after the handler continues.
    GuestContext.Fpsr |= FEX::Windows::FPSRBitsFromMXCSRFlags(Flags);
    GuestRec.NumberParameters = 2;
    GuestRec.ExceptionInformation[0] = 0;
    GuestRec.ExceptionInformation[1] = (Thread->CurrentFrame->State.mxcsr & 0xFFC0) | FEX::Windows::MXCSRFlagsFromFPSR(GuestContext.Fpsr);
  }
  if (GuestRec.ExceptionCode == EXCEPTION_SINGLE_STEP) {
    GuestContext.Cpsr &= ~(1 << 21); // PSTATE.SS
  } else if (GuestRec.ExceptionCode == EXCEPTION_BREAKPOINT) {
    // INT3 will set RIP to the instruction following it, undo this (any edge cases with multibyte instructions that trigger breakpoints are bugs present in Windows also)
    GuestContext.Pc -= 1;
  }

  NtRaiseExceptionNative(&GuestRec, &GuestContext, FirstChance);
}

static void RethrowGuestException(FEXCore::Core::InternalThreadState* Thread, const EXCEPTION_RECORD& Rec, ARM64_NT_CONTEXT& HostContext) {
  LogMan::Msg::DFmt("Reconstructing context");
  if (!IsDispatcherAddress(HostContext.Pc)) {
    ReconstructThreadState(Thread, HostContext);
  }
  auto GuestContext = StoreStateToPackedECContext(Thread, HostContext.Fpcr, HostContext.Fpsr);
  LogMan::Msg::DFmt("pc: {:X} rip: {:X}", HostContext.Pc, GuestContext.Pc);

  RaiseException(Thread, Rec, GuestContext);
}

[[noreturn]]
static void SynchronousExceptionHandler(FEXCore::Context::Context* CTX, FEXCore::Core::CpuStateFrame* Frame) {
  // Coming in to this function, the guest state is synchronized and the host thread is in a safe location.
  auto Thread = Frame->Thread;

  uint64_t FPCR, FPSR;
  __asm volatile("mrs %[fpcr], fpcr" : [fpcr] "=r"(FPCR));
  __asm volatile("mrs %[fpsr], fpsr" : [fpsr] "=r"(FPSR));

  auto Context = StoreStateToPackedECContext(Thread, static_cast<uint32_t>(FPCR), static_cast<uint32_t>(FPSR));
  EXCEPTION_RECORD Record {}; // HandleGuestException fills it from SynchronousFaultData

  RaiseException(Thread, Record, Context);
  ERROR_AND_DIE_FMT("This should always noreturn");
}

class ECSyscallHandler : public FEXCore::HLE::SyscallHandler, public FEXCore::Allocator::FEXAllocOperators {
public:
  ECSyscallHandler() = default;

  void HandleSyscall(FEXCore::Core::CpuStateFrame* Frame) override {
    // The guest's MXCSR status flags are the FPSR cumulative bits: read them before any C++ code can add its own
    uint64_t FPCR, FPSR;
    __asm volatile("mrs %[fpcr], fpcr" : [fpcr] "=r"(FPCR));
    __asm volatile("mrs %[fpsr], fpsr" : [fpsr] "=r"(FPSR));

    ProcessPendingCrossProcessEmulatorWork();

    // Manually raise an exeption with the current JIT state packed into a native context, ntdll handles this and
    // reenters the JIT (see dlls/ntdll/signal_arm64ec.c in wine).

    auto* Thread = GetCPUArea().ThreadState();
    KiUserExceptionDispatcherStackLayout DispatchArgs {
      .Context = StoreStateToPackedECContext(Thread, static_cast<uint32_t>(FPCR), static_cast<uint32_t>(FPSR)),
      .Rec = {.ExceptionCode = STATUS_EMULATION_SYSCALL}};
    // PC is expected to hold the return address after the thunk, so skip over the INT 2E/SYSCALL instruction.
    DispatchArgs.Context.Pc += 2;
    JumpSetStack(KiUserExceptionDispatcher, reinterpret_cast<uintptr_t>(&DispatchArgs));
  }

  std::optional<FEXCore::ExecutableFileSectionInfo> LookupExecutableFileSection(FEXCore::Core::InternalThreadState*, uint64_t Address) override {
    return ImageTracker->LookupExecutableFileSection(Address);
  }

  uint64_t HbNativeCallAction(uint64_t Target) override {
    return HbNativeCalls::Action(Target);
  }

  bool HbIsNativeCallStub(uint64_t RIP) override {
    return HbNativeCalls::IsStub(RIP);
  }

  FEXCore::HLE::HbNativeStubInfo HbLookupDirectStub(uint64_t Entry) override {
    return HbNativeCalls::LookupDirectStub(Entry);
  }

  void MarkGuestExecutableRange(FEXCore::Core::InternalThreadState* Thread, uint64_t Start, uint64_t Length) override {
    InvalidationTracker->ReprotectRWXIntervals(Start, Length);
  }

  bool HbRemoveGuestBlockEntries(FEXCore::Core::InternalThreadState* Thread, uint64_t Entry, uint64_t Block) override {
    ScopedCallbackDisable Guard;
    return InvalidationTracker->RemoveBlockEntries(Thread, Entry, Block);
  }

  void InvalidateGuestCodeRange(FEXCore::Core::InternalThreadState* Thread, uint64_t Start, uint64_t Length) override {
    // Removing cached translations can free FEX's own metadata. Do not reenter
    // the invalidation tracker through ntdll while its code-cache lock is held.
    ScopedCallbackDisable Guard;
    InvalidationTracker->InvalidateAlignedInterval(Start, Length, false);
  }

  void MarkOvercommitRange(uint64_t Start, uint64_t Length) override {
    OvercommitTracker->MarkRange(Start, Length);
  }

  void UnmarkOvercommitRange(uint64_t Start, uint64_t Length) override {
    OvercommitTracker->UnmarkRange(Start, Length);
  }

  FEXCore::HLE::ExecutableRangeInfo QueryGuestExecutableRange(FEXCore::Core::InternalThreadState* Thread, uint64_t Address) override {
    return InvalidationTracker->QueryExecutableRange(Address);
  }

  void PreCompile() override {
    ProcessPendingCrossProcessEmulatorWork();
  }
};
} // namespace Exception

extern "C" void SyncThreadContext(CONTEXT* Context) {
  ProcessPendingCrossProcessEmulatorWork();
  auto* Thread = GetCPUArea().ThreadState();
  // All other EFlags bits are lost when converting to/from an ARM64EC context, so merge them in from the current JIT state.
  // This is advisable over dropping their values as thread suspend/resume uses this function, and that can happen at any point in guest code.
  static constexpr uint32_t ECValidEFlagsMask {(1U << FEXCore::X86State::RFLAG_OF_RAW_LOC) | (1U << FEXCore::X86State::RFLAG_CF_RAW_LOC) |
                                               (1U << FEXCore::X86State::RFLAG_ZF_RAW_LOC) | (1U << FEXCore::X86State::RFLAG_SF_RAW_LOC) |
                                               (1U << FEXCore::X86State::RFLAG_TF_RAW_LOC)};

  // A context that carries the extension has all of them (an exception handler or SetThreadContext may have changed them).
  if (!Exception::X64StateExtension::HasTag(*Context)) {
    uint32_t StateEFlags = CTX->ReconstructCompactedEFLAGS(Thread, false, nullptr, 0);
    Context->EFlags = (Context->EFlags & ECValidEFlagsMask) | (StateEFlags & ~ECValidEFlagsMask);
  }
  Exception::LoadStateFromECContext(Thread, *Context);
}

// Highball (v21): the calling thread writes (true) or executes (false) the emulator's MAP_JIT code buffers
static void HbJitWriteToggle(bool Enable) {
  ULONG Value = Enable ? 1 : 0;
  NtSetInformationThread(GetCurrentThread(), static_cast<THREADINFOCLASS>(0x7fe), &Value, sizeof(Value));
}

NTSTATUS ProcessInit() {
  if (!InitSyscalls()) {
    return STATUS_NOT_SUPPORTED;
  }

  FEX::Windows::InitCRTProcess();
  // After the CRT: the environment is not readable before it
  if (const char* Setting = std::getenv("HB_FEX_MAPJIT"); Setting && Setting[0] == '1') {
    FEXCore::Context::HbJitWriteFn = HbJitWriteToggle;
  }
  // Highball HB_FEX_NEAR=0: leave executable memory where top-down allocation puts it (see AllocatorHooks.h)
  if (const char* Setting = std::getenv("HB_FEX_NEAR"); !Setting || Setting[0] != '0') {
    FEXCore::Allocator::HbNearAnchor = reinterpret_cast<uintptr_t>(&ExitFunctionEC);
  }
  // Highball HB_FEX_LAZY_AFP=1: the JIT uses FPCR.NEP but not FPCR.AH (x86 MIN/MAX and RCP/RSQRT are emulated as on
  // hosts without AFP), and NEP stays set while native code and FEX's helpers run, so calls between x64 and ARM64EC
  // code stop writing FPCR, which serializes the core on Apple chips. NEP only changes the upper lanes of scalar
  // SIMD&FP results, which compiled code does not read: Wine's CRT math gave bit-identical results over 10,610 calls
  // with it set (AH, set the same way, changed signs and results). Off unless set.
  if (const char* Setting = std::getenv("HB_FEX_LAZY_AFP"); Setting && Setting[0] == '1') {
    HbExitFpcrClearMask = 0x9f02; // AH (never set in this mode) and the trap enables; NEP stays
    FEXCore::Context::HbLazyAFP = true;
  }
  FEX::Windows::SetupThreadHandlers();
  const auto ExecutablePath = FEX::Windows::GetExecutableFilePath();
  AppConfigName = FEX::Windows::BaseName(ExecutablePath);
  FEX::Config::LoadConfig(AppConfigName, _environ, FEX::ReadPortabilityInformation());
  FEXCore::Config::ReloadMetaLayer();
  FEX::Windows::Logging::Init();
  FEXCore::Config::Set(FEXCore::Config::CONFIG_APP_FILENAME, ExecutablePath);
  FEXCore::Config::Set(FEXCore::Config::CONFIG_APP_CONFIG_NAME, AppConfigName);

  FEXCore::Config::Set(FEXCore::Config::CONFIG_IS64BIT_MODE, "1");

  FEXCore::Profiler::Init("", "");

  SignalDelegator = fextl::make_unique<FEX::DummyHandlers::DummySignalDelegator>();
  SyscallHandler = fextl::make_unique<Exception::ECSyscallHandler>();

  const auto NtDll = GetModuleHandleW(L"ntdll.dll");
  const bool IsWine = !!GetProcAddress(NtDll, "wine_get_version");
  OvercommitTracker.emplace(IsWine);

  FEX::Windows::SetupEnvironmentVariableValues(NtDll);

  FEX::Windows::Allocator::SetupHooks(NtDll);
  FEX::Windows::UnixLib::Init(NtDll);
  // Highball HB_FEX_HOST_ZERO=1: FEX's own memory cleared by the unix library (see FEXCore::Allocator::HbZeroPagesHook)
  if (const char* HostZero = getenv("HB_FEX_HOST_ZERO"); HostZero && HostZero[0] == '1' && FEX::Windows::UnixLib::Available()) {
    FEXCore::Allocator::HbZeroPagesHook = [](void* Ptr, size_t Size, uint32_t WinProt) -> bool {
      uint32_t HostProt;
      if (WinProt == PAGE_READWRITE) {
        HostProt = 3; // PROT_READ | PROT_WRITE
      } else if (WinProt == PAGE_READONLY) {
        HostProt = 1; // PROT_READ
      } else {
        return false;
      }
      return FEX::Windows::UnixLib::ZeroPages(Ptr, Size, HostProt);
    };
  }
  if (FEX::Windows::UnixLib::Available()) {
    FEXCore::DiskCache::SetFileMapper(FEX::Windows::UnixLib::MapFile);
  }

  {
    auto HostFeatures =
      FEX::Windows::CPUFeatures::FetchHostFeatures(IsWine, FEXCore::HostFeatures::HostTypeEnum::Arm64ec, FEX::Windows::UnixLib::GetPID());
    CTX = FEXCore::Context::Context::CreateNewContext(HostFeatures);
    CTX->SetCPUIDHostFeatures(FEX::Windows::FetchCPUFeatures().GetCPUIDFeatureRegisters());
  }

  CTX->SetSignalDelegator(SignalDelegator.get());
  CTX->SetSyscallHandler(SyscallHandler.get());
  CTX->InitCore();
  Exception::HandlerConfig.emplace(*CTX);
  InvalidationTracker.emplace(*CTX, Threads);
  InvalidationTracker->HbThreadsMutex = &ThreadCreationMutex;
  ImageTracker.emplace(*CTX, false);

  if (void* Stubs = HbNativeCalls::Init(IsWine)) {
    InvalidationTracker->HandleMemoryProtectionNotification(reinterpret_cast<uint64_t>(Stubs), FEXCore::Utils::FEX_PAGE_SIZE, PAGE_EXECUTE_READ);
  }

  auto MainModule = reinterpret_cast<__TEB*>(NtCurrentTeb())->Peb->ImageBaseAddress;
  HandleImageMap(reinterpret_cast<uint64_t>(MainModule), true);

  HandleImageMap(NtDllBase);

  CPUFeatures.emplace(*CTX);

  X64ReturnInstr = ::VirtualAlloc(nullptr, FEXCore::Utils::FEX_PAGE_SIZE, MEM_COMMIT | MEM_TOP_DOWN, PAGE_EXECUTE_READWRITE);
  InvalidationTracker->HandleMemoryProtectionNotification(reinterpret_cast<uint64_t>(X64ReturnInstr), FEXCore::Utils::FEX_PAGE_SIZE,
                                                          PAGE_EXECUTE_READ);
  *reinterpret_cast<uint8_t*>(X64ReturnInstr) = 0xc3;

  const uintptr_t KiUserExceptionDispatcherFFS = reinterpret_cast<uintptr_t>(GetProcAddress(NtDll, "KiUserExceptionDispatcher"));
  Exception::KiUserExceptionDispatcher = NtDllRedirectionLUT[KiUserExceptionDispatcherFFS - NtDllBase] + NtDllBase;

  FEX_CONFIG_OPT(ProfileStats, PROFILESTATS);
  FEX_CONFIG_OPT(StartupSleep, STARTUPSLEEP);
  FEX_CONFIG_OPT(StartupSleepProcName, STARTUPSLEEPPROCNAME);

  if (IsWine && ProfileStats()) {
    StatAllocHandler = fextl::make_unique<FEX::Windows::StatAlloc>(FEXCore::SHMStats::AppType::WIN_ARM64EC);
  }

  if (StartupSleep() && (StartupSleepProcName().empty() || AppConfigName == StartupSleepProcName())) {
    LogMan::Msg::IFmt("[{}][{}] Sleeping for {} seconds", GetCurrentProcessId(), AppConfigName, StartupSleep());
    std::this_thread::sleep_for(std::chrono::seconds(StartupSleep()));
  }

  return STATUS_SUCCESS;
}

static void SuspendAllThreads() {
  // Pulse suspending with lock to ensure threads exit.
  const auto CurrentThread = GetCurrentThreadId();
  while (true) {
    bool AllSuspended = true;
    {
      // Hold the thread creation mutex so none are created while we're suspending.
      std::scoped_lock Lock(ThreadCreationMutex);
      for (auto& Thread : Threads) {
        bool Self = Thread.first == CurrentThread;
        if (Self) {
          // Don't suspend self.
          continue;
        }

        auto FrontendData = GetFrontendThreadData(Thread.second);
        ULONG SuspendCount {};
        RtlWow64SuspendThread(*FrontendData->ThreadHandle, &SuspendCount);

        if (SuspendCount != 0) {
          // This will wait for the thread to be suspended. Only execute if we know the thread /should/ be suspended.
          // SuspendCount may saturate to max, but we don't care here.
          CONTEXT TmpContext;
          TmpContext.ContextFlags = CONTEXT_CONTROL;
          NtGetContextThread(*FrontendData->ThreadHandle, &TmpContext);
        } else {
          // Wasn't suspended.
          AllSuspended = false;
        }
      }
    }

    if (AllSuspended) {
      // All threads suspended, free to continue.
      break;
    }

    // Wait a second to let threads catch up.
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }
}

#ifdef HB_PGO_GEN
void HbDumpProfile();
#endif
void ProcessTerm(HANDLE Handle, BOOL After, NTSTATUS Status) {
  if (After == false) {
    // Someone called `NtTerminateProcess`. It is FEX's responsibility to spin down the threads in this moment.
    // After we return from this, WINE will start indiscriminately killing threads with SIGQUIT.
    // If we don't stop them now, then locks will be held by dead threads while the final process thread is trying to finish.
    // This isn't 100% correct since another process calling `NtTerminateProcess` on our current process will SIGQUIT without warning.
    // We need WINE patches to capture this properly.
    SuspendAllThreads();
#ifdef HB_PGO_GEN
    HbDumpProfile();
#endif
  }
}

// Returns true if exception dispatch should be halted and the execution context restored to NativeContext
bool ResetToConsistentStateImpl(const ThreadCPUArea CPUArea, EXCEPTION_RECORD* Exception, CONTEXT* GuestContext, ARM64_NT_CONTEXT* NativeContext) {
  auto Thread = CPUArea.ThreadState();
  FEXCORE_PROFILE_ACCUMULATION(Thread, AccumulatedSignalTime);
  LogMan::Msg::DFmt("Exception: Code: {:X} Address: {:X}", Exception->ExceptionCode, reinterpret_cast<uintptr_t>(Exception->ExceptionAddress));
  // v18 (diagnosis): jsame = exceptions seen here, jdiff = illegal instructions, rmiss = access violations, oncode = the
  // last code (absolute); reinst below = rethrown as guest exceptions
  if (Thread->ThreadStats) {
    auto* S = Thread->ThreadStats;
    S->AccumulatedSMCJitSame++;
    if (Exception->ExceptionCode == EXCEPTION_ILLEGAL_INSTRUCTION) {
      S->AccumulatedSMCJitDiff++;
    } else if (Exception->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
      S->AccumulatedSMCRetiredMisses++;
    }
    S->AccumulatedSMCStoresOnCode = Exception->ExceptionCode;
  }

  if (NativeContext->Pc == reinterpret_cast<uint64_t>(&ExitFunctionSuspendPoint)) {
    // A suspend interrupt can occur in ExitFunctionEC before InSimulation is unset and set SuspendDoorbell. If this
    // occurs then it is still our duty to cooperatively suspend with an appropriate context. To support this, after
    // unsetting InSimulation a brk #0xCAFE instruction will be raised that we can handle here.
    NativeContext->Pc = reinterpret_cast<uintptr_t>(&ExitFunctionSuspendResumePoint); // Jump to the suspend resume point.
    *CPUArea.Area->SuspendDoorbell = 0;
    return true;
  }

  if (Exception->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
    const auto FaultAddress = static_cast<uint64_t>(Exception->ExceptionInformation[1]);

    if (FEX::Windows::CallRetStack::HandleAccessViolation(Thread, FaultAddress, NativeContext->X17)) {
      return true;
    }

    if (FEX::Windows::JITGuardPage::HandleJITGuardPage(Thread, reinterpret_cast<void*>(FaultAddress), NativeContext->X,
                                                       reinterpret_cast<__uint128_t*>(NativeContext->V), &NativeContext->Pc)) {
      return true;
    }

    const uint64_t HbAVBegin = Thread->ThreadStats ? FEXCore::SHMStats::GetCycleCounter() : 0;
    std::scoped_lock Lock(ThreadCreationMutex);
    if (Thread->ThreadStats) {
      Thread->ThreadStats->AccumulatedAVTCMWaitTime += FEXCore::SHMStats::GetCycleCounter() - HbAVBegin;
    }
    // Highball smc-precise: a JIT store into the data of a page that holds translated code is written for the guest with
    // the page kept protected and its blocks kept compiled; anything else (code bytes changed, other instructions, bursts)
    // takes the page invalidation below.
    if (InvalidationTracker && Exception->ExceptionInformation[0] == 1 && CTX->IsAddressInCodeBuffer(Thread, NativeContext->Pc) &&
        InvalidationTracker->TryReplayCodePageStore(Thread, reinterpret_cast<const uint64_t*>(NativeContext->X), NativeContext->Sp,
                                                    NativeContext->Pc, reinterpret_cast<const __uint128_t*>(NativeContext->V), FaultAddress)) {
      return true;
    }
    // Highball (2026-10-19, measurement): what the write that is about to invalidate a page writes
    if (InvalidationTracker && Thread->ThreadStats && Exception->ExceptionInformation[0] == 1) {
      const bool FromJit = CTX->IsAddressInCodeBuffer(Thread, NativeContext->Pc);
      const int Class = InvalidationTracker->ClassifyCodePageStore(reinterpret_cast<const uint64_t*>(NativeContext->X), NativeContext->Sp,
                                                                  NativeContext->Pc, reinterpret_cast<const __uint128_t*>(NativeContext->V),
                                                                  FaultAddress);
      auto* S = Thread->ThreadStats;
      if (Class >= 0) {
        if (FromJit) {
          (Class == 1 ? S->AccumulatedSMCJitSame : S->AccumulatedSMCJitDiff)++;
        } else {
          (Class == 1 ? S->AccumulatedSMCNativeSame : Class == 2 ? S->AccumulatedSMCNativeDiff : S->AccumulatedSMCNativeUndec)++;
          S->SMCLastNativePc = NativeContext->Pc;
        }
      }
    }
    // Highball HB_FEX_SMC_SKIP_SAME=1: a store of the bytes already there is stepped over, nothing invalidated
    if (InvalidationTracker && Exception->ExceptionInformation[0] == 1 &&
        InvalidationTracker->TrySkipUnchangedStore(reinterpret_cast<uint64_t*>(NativeContext->X), NativeContext->Sp, NativeContext->Pc,
                                                   reinterpret_cast<const __uint128_t*>(NativeContext->V), FaultAddress)) {
      FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedSMCStoresUnchanged, 1);
      return true;
    }
    if (InvalidationTracker && InvalidationTracker->HandleRWXAccessViolation(Thread, NativeContext->Pc, FaultAddress)) {
      FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedSMCCount, 1);
      if (CTX->IsAddressInCodeBuffer(Thread, NativeContext->Pc) && !CTX->IsCurrentBlockSingleInst(CPUArea.ThreadState()) &&
          CTX->IsAddressInCurrentBlock(Thread, FaultAddress & FEXCore::Utils::FEX_PAGE_MASK, FEXCore::Utils::FEX_PAGE_SIZE)) {
        // If we are not patching ourself (single inst block case) and potentially patching the current block, this is inline SMC. Reconstruct the current context (before the SMC write) then single step the write to reduce it to regular SMC.
        Exception::ReconstructThreadState(Thread, *NativeContext);
        LogMan::Msg::DFmt("Handled inline self-modifying code: pc: {:X} rip: {:X} fault: {:X}", NativeContext->Pc,
                          Thread->CurrentFrame->State.rip, FaultAddress);
        NativeContext->Pc = CPUArea.DispatcherLoopTopEnterECFillSRA();
        NativeContext->Sp = CPUArea.EmulatorStackBase();
        NativeContext->X11 = 1;                                        // Set ENTRY_FILL_SRA_SINGLE_INST_REG to force a single step
        NativeContext->X17 = reinterpret_cast<uint64_t>(CPUArea.Area); // Set EC_ENTRY_CPUAREA_REG
      } else {
        LogMan::Msg::DFmt("Handled self-modifying code: pc: {:X} fault: {:X}", NativeContext->Pc, FaultAddress);
      }

      return true;
    }
  }

  bool IsJIT = CTX->IsAddressInCodeBuffer(Thread, NativeContext->Pc);
  if (Exception->ExceptionCode == EXCEPTION_DATATYPE_MISALIGNMENT && Exception::HandleUnalignedAccess(CPUArea, *NativeContext, IsJIT)) {
    LogMan::Msg::DFmt("Handled unaligned atomic: new pc: {:X}", NativeContext->Pc);
    return true;
  }

  if (NativeContext->Pc == reinterpret_cast<uint64_t>(&FEXCore::Assert::ForcedAssert)) {
    LogMan::Msg::DFmt("FEX: Forced assert");
    NtTerminateProcess(NtCurrentProcess(), 0x42);
  }

  if (!IsJIT && (NativeContext->Fpcr & 0x9f00) && FEX::Windows::MXCSRFlagsForFloatException(Exception->ExceptionCode) &&
      RtlIsEcCode(NativeContext->Pc)) {
    // A floating-point trap in native host code (not the guest exception re-raised below, which ntdll passes through
    // here again with the guest RIP): the trap enables are armed from the guest's MXCSR masks for JIT code only, but
    // a context restored by ntdll (NtContinue) carries them until the JIT is entered again. Record the flag as a masked
    // exception would and continue with the traps off.
    NativeContext->Fpsr |= FEX::Windows::FPSRBitsFromMXCSRFlags(FEX::Windows::MXCSRFlagsForFloatException(Exception->ExceptionCode));
    NativeContext->Fpcr &= ~0x9f00u;
    LogMan::Msg::DFmt("Neutralised a floating-point trap in host code at {:X}", NativeContext->Pc);
    return true;
  }

  if (!IsJIT && !IsDispatcherAddress(NativeContext->Pc)) {
    LogMan::Msg::DFmt("Passing through exception");
    return false;
  }

  // The JIT (in CompileBlock) emits code to check the suspend doorbell at the start of every block, and run the following instruction if it is set:
  static constexpr uint32_t SuspendTrapMagic {0xD4395FC0}; // brk #0xCAFE
  if (Exception->ExceptionCode == EXCEPTION_ILLEGAL_INSTRUCTION && *reinterpret_cast<uint32_t*>(NativeContext->Pc) == SuspendTrapMagic) {
    Exception::ReconstructThreadState(Thread, *NativeContext);
    // The same check stops for a data breakpoint the previous instruction hit: #DB now, a trap with RIP at this
    // instruction, which is raised as a guest exception below (the doorbell is answered at the next block start)
    if (Thread->CurrentFrame->DebugWatchHit) {
      Thread->CurrentFrame->DebugWatchHit = 0;
      Exception->ExceptionCode = EXCEPTION_SINGLE_STEP;
      Exception->ExceptionFlags = 0;
      Exception->NumberParameters = 0;
    } else {
      *NativeContext = Exception::StoreStateToPackedECContext(Thread, NativeContext->Fpcr, NativeContext->Fpsr);
      // The thread resumed here with RF from an instruction breakpoint and has not run the instruction yet: RF is still
      // set, so the context ntdll continues with keeps it (X14 holds EFlags in its upper half, X64StateExtension)
      const auto& State = Thread->CurrentFrame->State;
      if (State.resume_flag_rip == State.rip) {
        NativeContext->X14 |= static_cast<uint64_t>(1U << FEXCore::X86State::RFLAG_RF_LOC) << 32;
      }
      LogMan::Msg::DFmt("Suspending: RIP: {:X} SP: {:X}", NativeContext->Pc, NativeContext->Sp);
      CPUArea.Area->InSimulation = 0;
      *CPUArea.Area->SuspendDoorbell = 0;
      return true;
    }
  }

  // Guest divide errors (EmitDivideTraps): the JIT stopped at a brk before the DIV/IDIV wrote anything, so the
  // reconstructed state is the one from before the instruction, as with a real #DE. Windows reports a zero divisor
  // as STATUS_INTEGER_DIVIDE_BY_ZERO and a quotient that does not fit as STATUS_INTEGER_OVERFLOW.
  static constexpr uint32_t DivideZeroTrapMagic {0xD4200000 | (FEXCore::X86State::DIVIDE_TRAP_ZERO << 5)};
  static constexpr uint32_t DivideOverflowTrapMagic {0xD4200000 | (FEXCore::X86State::DIVIDE_TRAP_OVERFLOW << 5)};
  if (Exception->ExceptionCode == EXCEPTION_ILLEGAL_INSTRUCTION && IsJIT) {
    const uint32_t Instr = *reinterpret_cast<uint32_t*>(NativeContext->Pc);
    if (Instr == DivideZeroTrapMagic || Instr == DivideOverflowTrapMagic) {
      Exception->ExceptionCode = Instr == DivideZeroTrapMagic ? EXCEPTION_INT_DIVIDE_BY_ZERO : EXCEPTION_INT_OVERFLOW;
      Exception->ExceptionFlags = 0;
      Exception->NumberParameters = 0;
    }
  }

  if (IsEmulatorStackAddress(CPUArea, reinterpret_cast<uint64_t>(__builtin_frame_address(0)))) {
    if (Thread->ThreadStats) {
      Thread->ThreadStats->AccumulatedSMCBlocksReinstated++;
    }
    Exception::RethrowGuestException(Thread, *Exception, *NativeContext);
    LogMan::Msg::DFmt("Rethrowing onto guest stack: {:X}", NativeContext->Sp);
    return true;
  } else {
    LogMan::Msg::EFmt("Unexpected exception in JIT code on guest stack");
    return false;
  }
}

NTSTATUS ResetToConsistentState(EXCEPTION_RECORD* Exception, CONTEXT* GuestContext, ARM64_NT_CONTEXT* NativeContext) {
  bool Cont {};
  if (Exception->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
    const auto FaultAddress = static_cast<uint64_t>(Exception->ExceptionInformation[1]);

    if (OvercommitTracker) {
      {
        ScopedCallbackDisable guard;
        Cont = OvercommitTracker->HandleAccessViolation(FaultAddress);
      }
      if (Cont) {
        NtContinueNative(NativeContext, false);
      }
    }
  }

  const auto CPUArea = GetCPUArea();
  if (!CPUArea.ThreadState()) {
    return STATUS_SUCCESS;
  }

  {
    ScopedCallbackDisable guard;
    Cont = ResetToConsistentStateImpl(CPUArea, Exception, GuestContext, NativeContext);
  }

  if (Cont) {
    NtContinueNative(NativeContext, false);
  }

  // TODO: These are super incorrect for debug registers.
  if constexpr (false) {
    auto Thread = CPUArea.ThreadState();
    auto& State = Thread->CurrentFrame->State;

    if ((GuestContext->ContextFlags & CONTEXT_DEBUG_REGISTERS) == CONTEXT_DEBUG_REGISTERS) {
      // If any of the debug register state changed then we need to invalidate.
      const bool Dr0Changed = (GuestContext->Dr0 != State.Dr[0]) || ((GuestContext->Dr7 ^ State.Dr7) & ((0b1111 << 16) | (0b11 << 0)));
      const bool Dr1Changed = (GuestContext->Dr1 != State.Dr[1]) || ((GuestContext->Dr7 ^ State.Dr7) & ((0b1111 << 20) | (0b11 << 2)));
      const bool Dr2Changed = (GuestContext->Dr2 != State.Dr[2]) || ((GuestContext->Dr7 ^ State.Dr7) & ((0b1111 << 24) | (0b11 << 4)));
      const bool Dr3Changed = (GuestContext->Dr3 != State.Dr[3]) || ((GuestContext->Dr7 ^ State.Dr7) & ((0b1111 << 28) | (0b11 << 6)));

      if (Dr0Changed || Dr1Changed || Dr2Changed || Dr3Changed) {
        std::scoped_lock Lock(ThreadCreationMutex);
        // Need to clear both context and state addresses if changed.
        // Only if the BP type was instruction class.
        if (Dr0Changed) {
          if (GuestContext->Dr0 && ((GuestContext->Dr7 >> 16) & 0b11) == 0) {
            InvalidationTracker->InvalidateAlignedInterval(GuestContext->Dr0, 8, false);
          }

          if (State.Dr[0] && ((State.Dr7 >> 16) & 0b11) == 0) {
            InvalidationTracker->InvalidateAlignedInterval(State.Dr[0], 8, false);
          }
        }
        if (Dr1Changed) {
          if (GuestContext->Dr1 && ((GuestContext->Dr7 >> 20) & 0b11) == 0) {
            InvalidationTracker->InvalidateAlignedInterval(GuestContext->Dr1, 8, false);
          }

          if (State.Dr[1] && ((State.Dr7 >> 20) & 0b11) == 0) {
            InvalidationTracker->InvalidateAlignedInterval(State.Dr[1], 8, false);
          }
        }
        if (Dr2Changed) {
          if (GuestContext->Dr2 && ((GuestContext->Dr7 >> 24) & 0b11) == 0) {
            InvalidationTracker->InvalidateAlignedInterval(GuestContext->Dr2, 8, false);
          }

          if (State.Dr[2] && ((State.Dr7 >> 24) & 0b11) == 0) {
            InvalidationTracker->InvalidateAlignedInterval(State.Dr[2], 8, false);
          }
        }
        if (Dr3Changed) {
          if (GuestContext->Dr3 && ((GuestContext->Dr7 >> 28) & 0b11) == 0) {
            InvalidationTracker->InvalidateAlignedInterval(GuestContext->Dr3, 8, false);
          }

          if (State.Dr[3] && ((State.Dr7 >> 28) & 0b11) == 0) {
            InvalidationTracker->InvalidateAlignedInterval(State.Dr[3], 8, false);
          }
        }
      }

      // Update context now that we have invalidated.
      State.Dr[0] = GuestContext->Dr0;
      State.Dr[1] = GuestContext->Dr1;
      State.Dr[2] = GuestContext->Dr2;
      State.Dr[3] = GuestContext->Dr3;
      State.Dr6 = GuestContext->Dr6;
      State.Dr7 = GuestContext->Dr7;
    }
  }

  CPUArea.Area->InSimulation = false;
  CPUArea.Area->InSyscallCallback = false;
  return STATUS_SUCCESS;
}

void NotifyMemoryAlloc(void* Address, SIZE_T Size, ULONG Type, ULONG Prot, BOOL After, NTSTATUS Status) {
  if (!InvalidationTracker || !GetCPUArea().ThreadState()) {
    return;
  }

  if (!After) {
    const bool Fresh = !Address || (Type & MEM_RESERVE);
    HbBeforeMemoryCall(GetCPUArea().ThreadState(),
                       HbVMFastPath() && ((Type & (MEM_RESET | MEM_RESET_UNDO)) ||
                                          InvalidationTracker->MemoryCallCannotConcernCode(reinterpret_cast<uint64_t>(Address),
                                                                                          static_cast<uint64_t>(Size), Prot, Fresh)));
  } else if (HbAfterMemoryCallSkipped(GetCPUArea().ThreadState())) {
    if (!Status && !(Type & (MEM_RESET | MEM_RESET_UNDO)) &&
        !InvalidationTracker->MemoryCallCannotConcernCode(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size), Prot, false)) {
      std::scoped_lock Lock(ThreadCreationMutex);
      InvalidationTracker->HandleMemoryProtectionNotification(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size), Prot, GetCPUArea().ThreadState());
    }
  } else {
    // MEM_RESET(_UNDO) ignores the passed permissions.
    // MEM_RESERVE doesn't actually allow anything to use the memory.
    const bool WasSuccess = Status == STATUS_SUCCESS;
    const bool IsNotReset = (Type & (MEM_RESET | MEM_RESET_UNDO)) == 0;
    // (Type & MEM_COMMIT) = Need to track
    // (Type & (MEM_COMMIT | MEM_RESERVE)) = Need to track
    // (TYPE & MEM_RESERVE) = No need to track
    const bool IsNotReserveWithoutCommit = (Type & (MEM_COMMIT | MEM_RESERVE)) != MEM_RESERVE;
    if (WasSuccess && IsNotReset && IsNotReserveWithoutCommit) {
      HbTrackerTimer Timer {GetCPUArea().ThreadState()};
      InvalidationTracker->HandleMemoryProtectionNotification(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size), Prot, GetCPUArea().ThreadState());
    }
    HbUnlockAfterMemoryCall(GetCPUArea().ThreadState());
  }
}

void NotifyMemoryFree(void* Address, SIZE_T Size, ULONG FreeType, BOOL After, NTSTATUS Status) {
  if (!InvalidationTracker || !GetCPUArea().ThreadState()) {
    return;
  }

  if (!After) {
    bool CanSkip = false;
    if (HbVMFastPath()) {
      const uint64_t Extent = Size ? static_cast<uint64_t>(Size) : HbAllocationExtent(Address);
      CanSkip = Extent && InvalidationTracker->MemoryCallCannotConcernCode(reinterpret_cast<uint64_t>(Address), Extent, PAGE_NOACCESS, false);
    }
    HbBeforeMemoryCall(GetCPUArea().ThreadState(), CanSkip);
  } else if (HbAfterMemoryCallSkipped(GetCPUArea().ThreadState())) {
    // An executable interval in the freed range now came from another thread's call in between: the old path
    if (!Status && Size && !InvalidationTracker->MemoryCallCannotConcernCode(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size), PAGE_NOACCESS, false)) {
      std::scoped_lock Lock(ThreadCreationMutex);
      InvalidationTracker->InvalidateAlignedInterval(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size), true);
    }
  } else {
    if (!Status) {
      HbTrackerTimer Timer {GetCPUArea().ThreadState()};
      InvalidationTracker->InvalidateAlignedInterval(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size), true);
    }
    HbUnlockAfterMemoryCall(GetCPUArea().ThreadState());
  }
}

void NotifyMemoryProtect(void* Address, SIZE_T Size, ULONG NewProt, BOOL After, NTSTATUS Status) {
  if (!InvalidationTracker || !GetCPUArea().ThreadState()) {
    return;
  }

  if (!After) {
    HbBeforeMemoryCall(GetCPUArea().ThreadState(),
                       HbVMFastPath() && InvalidationTracker->MemoryCallCannotConcernCode(reinterpret_cast<uint64_t>(Address),
                                                                                          static_cast<uint64_t>(Size), NewProt, false));
  } else if (HbAfterMemoryCallSkipped(GetCPUArea().ThreadState())) {
    if (!Status && !InvalidationTracker->MemoryCallCannotConcernCode(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size), NewProt, false)) {
      std::scoped_lock Lock(ThreadCreationMutex);
      InvalidationTracker->HandleMemoryProtectionNotification(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size), NewProt, GetCPUArea().ThreadState());
    }
  } else {
    if (!Status) {
      HbTrackerTimer Timer {GetCPUArea().ThreadState()};
      InvalidationTracker->HandleMemoryProtectionNotification(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size), NewProt, GetCPUArea().ThreadState());
    }
    HbUnlockAfterMemoryCall(GetCPUArea().ThreadState());
  }
}

NTSTATUS NotifyMapViewOfSection(void* Unk1, void* Address, void* Unk2, SIZE_T Size, ULONG AllocType, ULONG Prot) {
  if (!InvalidationTracker || !GetCPUArea().ThreadState()) {
    return STATUS_SUCCESS;
  }

  {
    std::scoped_lock Lock(ThreadCreationMutex);
    HandleImageMap(reinterpret_cast<uint64_t>(Address));
  }


  return STATUS_SUCCESS;
}

void NotifyUnmapViewOfSection(void* Address, BOOL After, NTSTATUS Status) {
  if (!InvalidationTracker || !GetCPUArea().ThreadState()) {
    return;
  }

  if (!After) {
    ThreadCreationMutex.lock();
    auto [Start, Size] = InvalidationTracker->InvalidateContainingSection(reinterpret_cast<uint64_t>(Address), true);
    if (Size) {
      HandleImageUnmap(Start, Size);
    }
  } else {
    ThreadCreationMutex.unlock();
  }
}

void FlushInstructionCacheHeavy(const void* Address, SIZE_T Size) {
  if (!InvalidationTracker || !GetCPUArea().ThreadState()) {
    return;
  }

  std::scoped_lock Lock(ThreadCreationMutex);
  InvalidationTracker->InvalidateFlushedInterval(GetCPUArea().ThreadState(), reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size));
}

void BTCpu64FlushInstructionCache(const void* Address, SIZE_T Size) {
  if (!InvalidationTracker || !GetCPUArea().ThreadState()) {
    return;
  }

  std::scoped_lock Lock(ThreadCreationMutex);
  InvalidationTracker->InvalidateFlushedInterval(GetCPUArea().ThreadState(), reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size));
}

void BTCpu64NotifyMemoryDirty(void* Address, SIZE_T Size) {
  if (!InvalidationTracker || !GetCPUArea().ThreadState()) {
    return;
  }

  std::scoped_lock Lock(ThreadCreationMutex);
  InvalidationTracker->InvalidateFlushedInterval(GetCPUArea().ThreadState(), reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size));
}

void BTCpu64NotifyReadFile(HANDLE Handle, void* Address, SIZE_T Size, BOOL After, NTSTATUS Status) {
  auto* ThreadState = GetCPUArea().ThreadState();
  if (!InvalidationTracker || !ThreadState) {
    return;
  }

  // On file read this can cause JIT code invalidations. FEX previously used to hold locks on `CodeInvalidationMutex` and `ThreadCreationMutex` during
  // this. This was a problem that file reads are blocking and may necessarily never return. A simple unit-test that holds a blocking read, then tries
  // to create threads or JIT code would immediately hang.
  //
  // - PhysX msiexec installer (From Dishonored AppID 205100) did exactly this and hung forever.
  //
  // The alternative approach is to let the read progress as normal and only notify invalidation when the read actually returns. This introduces an
  // unavoidable race which by my logic is fine.
  //
  // 1) If a thread is already jitting code from the address range then in a "real" x86 environment it may see old, new, or a combination of both.
  //   - NtReadFile isn't guaranteed to return new data atomically, in order, or anything of the sort.
  // 2) The calling thread only ever sees the before code, and the after code because `NtReadFile` never leaves "kernel" space before invalidation.
  //
  // The only "gotcha" is that FEX could have write-protected the memory region when a JIT executed the code, and once the `NtReadFile` tries
  // returning data, it faults. This requires coordination between Wine and FEX in order to handle this edge case.
  //
  // Additionally, async reads are still completely untracked with invalidation, which never worked before anyway.

  if (AppConfigName == "P5R.exe") {
    // Use the locking mechanism for (Persona 5 Royal AppID 1687950) which does exactly the problem described above.
    auto& InLockedRWXRead = GetFrontendThreadData(ThreadState)->InLockedRWXRead;
    if (!After) {
      ThreadCreationMutex.lock();
      CTX->GetCodeInvalidationMutex().lock();
      if (InvalidationTracker->BeginUntrackedWriteLocked(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size))) {
        InLockedRWXRead = true;
      } else {
        CTX->GetCodeInvalidationMutex().unlock();
        ThreadCreationMutex.unlock();
      }
    } else {
      if (InLockedRWXRead) {
        InLockedRWXRead = false;
        CTX->GetCodeInvalidationMutex().unlock();
        ThreadCreationMutex.unlock();
      }
    }

    return;
  }

  if (After && Status == STATUS_SUCCESS) {
    std::scoped_lock Lock(ThreadCreationMutex);
    // Highball (diagnosis): pages a file read into memory invalidates, in the padding slot
    if (auto* Stats = HbStats(ThreadState); Stats && Size) {
      Stats->Padding += (static_cast<uint64_t>(Size) + (reinterpret_cast<uint64_t>(Address) & (FEXCore::Utils::FEX_PAGE_SIZE - 1)) +
                         FEXCore::Utils::FEX_PAGE_SIZE - 1) / FEXCore::Utils::FEX_PAGE_SIZE;
    }
    if (FEX::Windows::InvalidationTracker::KeepInlineOnRead()) {
      InvalidationTracker->InvalidateFlushedInterval(ThreadState, reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size));
    } else {
      InvalidationTracker->InvalidateAlignedInterval(reinterpret_cast<uint64_t>(Address), static_cast<uint64_t>(Size), false);
    }
  }
}

NTSTATUS ThreadInit() {
  std::scoped_lock Lock(ThreadCreationMutex);
  FEX::Windows::InitCRTThread();
  if (Exception::HandlerConfig) {
    Exception::HandlerConfig->ThreadInit();
  }
  const auto CPUArea = GetCPUArea();

  static constexpr size_t EmulatorStackSize = 0x40000;
  const uint64_t EmulatorStack =
    reinterpret_cast<uint64_t>(::VirtualAlloc(nullptr, EmulatorStackSize, MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN, PAGE_READWRITE));
  CPUArea.EmulatorStackLimit() = EmulatorStack;
  CPUArea.EmulatorStackBase() = EmulatorStack + EmulatorStackSize;

  auto* Thread = CTX->CreateThread();

  // Default segment setup.
  auto Frame = Thread->CurrentFrame;
  auto NewSegments = new FEXCore::Core::CPUState::gdt_segment[32];

  // Setup initial code-segment GDT
  auto& GDT = NewSegments[FEXCore::Core::CPUState::DEFAULT_USER_CS];
  FEXCore::Core::CPUState::SetGDTBase(&GDT, 0);
  FEXCore::Core::CPUState::SetGDTLimit(&GDT, 0xF'FFFFU);
  GDT.L = 1; // L = Long Mode = 64-bit
  GDT.D = 0; // D = Default Operand SIze = Reserved

  Frame->State.segment_arrays[FEXCore::Core::CPUState::SEGMENT_ARRAY_INDEX_GDT] = &NewSegments[0];
  // TODO: LDTs are currently unsupported, mirror them to GDT.
  Frame->State.segment_arrays[FEXCore::Core::CPUState::SEGMENT_ARRAY_INDEX_LDT] = &NewSegments[0];

  Frame->State.cs_idx = FEXCore::Core::CPUState::DEFAULT_USER_CS << 3;
  Frame->State.cs_cached = FEXCore::Core::CPUState::CalculateGDTBase(GDT);

  FEX::Windows::CallRetStack::InitializeThread(Thread);
  Thread->CurrentFrame->Pointers.ExitFunctionEC = reinterpret_cast<uintptr_t>(&ExitFunctionEC);
  Thread->CurrentFrame->Pointers.HbExitFunctionECKeepFPCR = reinterpret_cast<uintptr_t>(&HbExitFunctionECKeepFPCR);
  Thread->CurrentFrame->Pointers.HbNativeCallTable = reinterpret_cast<uintptr_t>(&HbNativeCalls::Shared);
  Thread->CurrentFrame->Pointers.SynchronousExceptionHandler = reinterpret_cast<uintptr_t>(&Exception::SynchronousExceptionHandler);
  CPUArea.StateFrame() = Thread->CurrentFrame;

  uint64_t EnterEC = Thread->CurrentFrame->Pointers.DispatcherLoopTopEnterEC;
  CPUArea.DispatcherLoopTopEnterEC() = EnterEC;

  uint64_t EnterECFillSRA = Thread->CurrentFrame->Pointers.DispatcherLoopTopEnterECFillSRA;
  CPUArea.DispatcherLoopTopEnterECFillSRA() = EnterECFillSRA;

  CPUArea.ContextAmd64() = {.ContextFlags = CONTEXT_CONTROL | CONTEXT_SEGMENTS | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT | CONTEXT_DEBUG_REGISTERS,
                            .AMD64_SegCs = (FEXCore::Core::CPUState::DEFAULT_USER_CS << 3) | 3,
                            .AMD64_SegDs = 0x2b,
                            .AMD64_SegEs = 0x2b,
                            .AMD64_SegFs = 0x53,
                            .AMD64_SegGs = 0x2b,
                            .AMD64_SegSs = 0x2b,
                            .AMD64_EFlags = 0x202,
                            .AMD64_MxCsr = 0x1f80,
                            .AMD64_MxCsr_copy = 0x1f80,
                            .AMD64_ControlWord = 0x27f};
  Exception::LoadStateFromECContext(Thread, CPUArea.ContextAmd64().AMD64_Context);

  Thread->FrontendPtr =
    new FrontendThreadData(FEX::Windows::DupHandle(GetCurrentThread(), THREAD_QUERY_INFORMATION | THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT));

  {
    auto ThreadTID = GetCurrentThreadId();
    Threads.emplace(ThreadTID, Thread);
    if (StatAllocHandler) {
      Thread->ThreadStats = StatAllocHandler->AllocateSlot(ThreadTID);
    }
  }

  CPUArea.ThreadState() = Thread;
  CPUArea.Area->SuspendDoorbell = reinterpret_cast<ULONG*>(&Thread->CurrentFrame->SuspendDoorbell);
  return STATUS_SUCCESS;
}

NTSTATUS ThreadTerm(HANDLE Thread, LONG ExitCode) {
  if (!FEX::Windows::ValidateHandleAccess(Thread, THREAD_TERMINATE)) {
    return STATUS_ACCESS_DENIED;
  }

  auto ThreadDup = FEX::Windows::DupHandle(Thread, THREAD_QUERY_INFORMATION | THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT);

  THREAD_BASIC_INFORMATION Info;
  if (auto Err = NtQueryInformationThread(*ThreadDup, ThreadBasicInformation, &Info, sizeof(Info), nullptr); Err) {
    return Err;
  }

  const auto ThreadTID = reinterpret_cast<uint64_t>(Info.ClientId.UniqueThread);
  bool Self = ThreadTID == GetCurrentThreadId();
  if (!Self) {
    CONTEXT TmpContext;
    // If we are suspending a thread that isn't ourselves, try to suspend it first so we know internal JIT locks aren't being held.
    NtSuspendThread(*ThreadDup, NULL);
    // This will wait for the thread to be suspended
    TmpContext.ContextFlags = CONTEXT_CONTROL;
    NtGetContextThread(*ThreadDup, &TmpContext);
  }

  const auto [Err, CPUArea] = GetThreadCPUArea(*ThreadDup);
  if (Err) {
    return Err;
  }

  {
    std::scoped_lock Lock(ThreadCreationMutex);
    auto it = Threads.find(ThreadTID);
    if (it == Threads.end()) {
      // Thread already terminated
      return STATUS_SUCCESS;
    }

    Threads.erase(it);
    if (StatAllocHandler) {
      StatAllocHandler->DeallocateSlot(CPUArea.ThreadState()->ThreadStats);
    }
  }
  auto ThreadState = CPUArea.ThreadState();

  delete GetFrontendThreadData(ThreadState);

  // GDT and LDT are mirrored, only free one.
  delete[] ThreadState->CurrentFrame->State.segment_arrays[FEXCore::Core::CPUState::SEGMENT_ARRAY_INDEX_GDT];

  FEX::Windows::CallRetStack::DestroyThread(ThreadState);
  CTX->DestroyThread(ThreadState);
  ::VirtualFree(reinterpret_cast<void*>(CPUArea.EmulatorStackLimit()), 0, MEM_RELEASE);
  if (ThreadTID == GetCurrentThreadId()) {
    FEX::Windows::DeinitCRTThread();
  }

  return STATUS_SUCCESS;
}

BOOLEAN BTCpu64IsProcessorFeaturePresent(UINT Feature) {
  return CPUFeatures->IsFeaturePresent(Feature) ? TRUE : FALSE;
}

// Not part of the Windows emulator interface. The MXCSR control bits of the calling thread's x64 code (masks, RC, FZ,
// DAZ), for ntdll's __os_arm64x_get_x64_information and __os_arm64x_set_x64_information, which the x64 CRT's
// _controlfp uses. The exception masks live only here: the JIT arms the FPCR trap enables from them, and native code
// runs with the trap enables off. The status flags are FPSR, and native code keeps RC, FZ and DAZ in FPCR as well,
// which the JIT takes back when it is entered again.
BOOL GetX64Mxcsr(UINT32* Mxcsr) {
  auto* Thread = GetCPUArea().ThreadState();
  if (!Thread) {
    return FALSE;
  }
  *Mxcsr = Thread->CurrentFrame->State.mxcsr & 0xFFC0;
  return TRUE;
}

BOOL SetX64Mxcsr(UINT32 Mxcsr) {
  auto* Thread = GetCPUArea().ThreadState();
  if (!Thread) {
    return FALSE;
  }
  Thread->CurrentFrame->State.mxcsr = Mxcsr & 0xFFC0;
  return TRUE;
}

// Not part of the Windows emulator interface. What x86-64 Windows keeps of the debug registers a context sets
// (DebugRegistersAsKept): ntdll puts the debug registers of a context it hands on (SetThreadContext, NtContinue) in
// this form, and this export tells it that the emulator implements them. Only the Dr fields are read and written.
void KeepX64DebugRegisters(CONTEXT* Context) {
  const uint64_t DR[4] = {Context->Dr0, Context->Dr1, Context->Dr2, Context->Dr3};
  const auto Regs = FEXCore::X86State::DebugRegistersAsKept(DR, Context->Dr7);
  Context->Dr0 = Regs.DR[0];
  Context->Dr1 = Regs.DR[1];
  Context->Dr2 = Regs.DR[2];
  Context->Dr3 = Regs.DR[3];
  Context->Dr6 = Regs.DR6;
  Context->Dr7 = Regs.DR7;
}

// Not part of the Windows emulator interface. The protection a program set on the page at Address, given the one the
// page has (Prot), for ntdll's NtProtectVirtualMemory (the old protection it returns) and NtQueryVirtualMemory: FEX
// makes the program's read-write-execute pages that hold translated code read-execute, so that a write faults into its
// SMC tracking, and a program must not see that step. A program that saved a page's protection, changed it and
// restored what it saved got read-execute back from FEX and faulted on its own next write (smcprot.exe, 2026-10-18).
ULONG GuestProtection(void* Address, ULONG Prot) {
  if (!InvalidationTracker) {
    return Prot;
  }
  return InvalidationTracker->GuestProtection(reinterpret_cast<uint64_t>(Address), Prot);
}

// Optional ntdll query hook: report guest protections and their next boundary.
BOOL GuestProtectionRange(void* Address, ULONG* Prot, SIZE_T* Size) {
  return !InvalidationTracker ||
         InvalidationTracker->GuestProtectionRange(reinterpret_cast<uint64_t>(Address), *Prot, *Size);
}

// Not part of the Windows emulator interface. The calling thread's x87 state, for ntdll's RtlCaptureContext and setjmp,
// which run as native code and cannot read it: x64 Windows captures the live control word and RtlRestoreContext and
// longjmp load it back, so a made up one would reset the precision and rounding of every program that unwinds an
// exception or longjmps. Fills the x87 part of an FXSAVE image (control, status and abridged tag word, the registers
// in ST(i) order); MXCSR and the XMM registers are left to the caller. The JIT is not running on this thread here, so
// the thread state holds the current values.
void GetX87State(XMM_SAVE_AREA32* FltSave) {
  auto* Thread = GetCPUArea().ThreadState();
  if (!Thread) {
    return;
  }

  const auto& State = Thread->CurrentFrame->State;
  const unsigned Top = State.flags[FEXCore::X86State::X87FLAG_TOP_LOC] & 7;
  FltSave->ControlWord = State.FCW;
  FltSave->StatusWord = FEX::Windows::X87StatusWord(State);
  FltSave->TagWord = State.AbridgedFTW;
  for (unsigned i = 0; i < 8; ++i) {
    memset(&FltSave->FloatRegisters[i], 0, sizeof(FltSave->FloatRegisters[i]));
    memcpy(&FltSave->FloatRegisters[i], State.mm[(Top + i) & 7], 10);
  }
}

void UpdateProcessorInformation(SYSTEM_CPU_INFORMATION* Info) {
  CPUFeatures->UpdateInformation(Info);
}
