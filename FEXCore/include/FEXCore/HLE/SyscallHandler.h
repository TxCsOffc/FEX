// SPDX-License-Identifier: MIT
#pragma once
#include <cstdint>
#include <optional>

#include <FEXCore/Core/CodeCache.h>
#include <FEXCore/IR/IR.h>
#include <FEXCore/fextl/string.h>

namespace FEXCore::Context {
class Context;
}

namespace FEXCore::Core {
struct InternalThreadState;
struct CpuStateFrame;
} // namespace FEXCore::Core

namespace FEXCore::HLE {
struct ExecutableRangeInfo {
  uint64_t Base;
  uint64_t Size;
  bool Writable;
};

enum class HbNativeStubKind : uint8_t {
  None = 0,
  KeepFPCRJump,
  GetCurrentThreadId,
  GetCurrentProcessId,
  GetCurrentProcess,
  GetCurrentThread,
  GetProcessHeap,
  RtlGetLastWin32Error,
  RtlSetLastWin32Error,
  TlsGetValue,
  TlsSetValue,
  RtlEnterCriticalSection,
  RtlTryEnterCriticalSection,
  RtlLeaveCriticalSection,
  RtlAcquireSRWLockExclusive,
  RtlTryAcquireSRWLockExclusive,
  RtlReleaseSRWLockExclusive,
  RtlAcquireSRWLockShared,
  RtlReleaseSRWLockShared,
  RtlQueryPerformanceCounter,
};

struct HbNativeStubInfo {
  HbNativeStubKind Kind {HbNativeStubKind::None};
  uint64_t SlowTarget {0};
  uint64_t AuxTarget {0};
  uint64_t AuxPtr {0};
};

class SyscallHandler;
class SourcecodeResolver;

class SyscallHandler {
public:
  virtual ~SyscallHandler() = default;

  virtual void HandleSyscall(FEXCore::Core::CpuStateFrame* Frame) = 0;

  virtual void MarkGuestExecutableRange(FEXCore::Core::InternalThreadState* Thread, uint64_t Start, uint64_t Length) {}
  virtual void InvalidateGuestCodeRange(FEXCore::Core::InternalThreadState* Thread, uint64_t Start, uint64_t Length) {}
  // Highball HB_FEX_SMC_INLINE_BLOCK_REMOVE: a block's own byte check failed on a page whose translations all check
  // themselves; removes the unit's entry and the resuming block's entry alone and returns true, or false when the page
  // is not such a page (the caller then invalidates the page)
  virtual bool HbRemoveGuestBlockEntries(FEXCore::Core::InternalThreadState* Thread, uint64_t Entry, uint64_t Block) {
    return false;
  }
  // Highball HB_FEX_NATIVE_CALLS: how the JIT calls this ARM64EC function: 0 as any other, 1 leaving FPCR alone, otherwise
  // the address of x64 code to run in its place
  virtual uint64_t HbNativeCallAction(uint64_t Target) {
    return 0;
  }
  // Such x64 code: its jumps lead to the ARM64EC function it stands for
  virtual bool HbIsNativeCallStub(uint64_t RIP) {
    return false;
  }
  // Highball: direct hand-tuned ARM64 fast path for an unmodified Wine export thunk or HbNativeStub entry
  virtual HbNativeStubInfo HbLookupDirectStub(uint64_t Entry) {
    return {};
  }
  virtual void MarkOvercommitRange(uint64_t Start, uint64_t Length) {}
  virtual void UnmarkOvercommitRange(uint64_t Start, uint64_t Length) {}
  virtual ExecutableRangeInfo QueryGuestExecutableRange(FEXCore::Core::InternalThreadState* Thread, uint64_t Address) = 0;
  virtual std::optional<ExecutableFileSectionInfo> LookupExecutableFileSection(Core::InternalThreadState* Thread, uint64_t GuestAddr) = 0;

  virtual void PreCompile() {}

  virtual SourcecodeResolver* GetSourcecodeResolver() {
    return nullptr;
  }

  virtual void SleepThread(FEXCore::Context::Context* CTX, FEXCore::Core::CpuStateFrame* Frame) {}
};
} // namespace FEXCore::HLE
