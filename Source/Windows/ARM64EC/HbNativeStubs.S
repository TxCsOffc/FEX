// Highball HB_FEX_NATIVE_CALLS=2: x64 bodies of ntdll/kernelbase functions that are a few plain instructions, or whose
// uncontended path is. The JIT runs them in place of the call into Wine's ARM64EC code. They do what the Wine function
// does; every case they don't cover jumps to it (SLOW) with the arguments untouched. x64 assembly, built by
// HbNativeStubs.sh into HbNativeStubs.inc. Leaf functions: no stack use, volatile registers only.
.intel_syntax noprefix
.text
.set INDEX, 0
.macro STUB name
  .balign 32, 0xcc
  .globl \name
\name:
  .set SLOT, INDEX
  .set INDEX, INDEX + 1
.endm
// The slot page follows the code page; slot n holds the ARM64EC address of the function stub n stands for
.macro SLOW
  jmp qword ptr [rip + slots + 8 * SLOT]
.endm

STUB GetCurrentThreadId
  mov eax, dword ptr gs:[0x48]
  ret
STUB GetCurrentProcessId
  mov eax, dword ptr gs:[0x40]
  ret
STUB GetCurrentProcess
  mov rax, -1
  ret
STUB GetCurrentThread
  mov rax, -2
  ret
STUB GetProcessHeap
  mov rax, qword ptr gs:[0x60]
  mov rax, qword ptr [rax + 0x30]
  ret
STUB RtlGetLastWin32Error
  mov eax, dword ptr gs:[0x68]
  ret
STUB RtlSetLastWin32Error
  mov dword ptr gs:[0x68], ecx
  ret
STUB TlsGetValue
  cmp ecx, 64
  jae 1f
  mov ecx, ecx
  mov dword ptr gs:[0x68], 0
  mov rax, qword ptr gs:[rcx * 8 + 0x1480]
  ret
1:SLOW
STUB TlsSetValue
  cmp ecx, 64
  jae 1f
  mov ecx, ecx
  mov qword ptr gs:[rcx * 8 + 0x1480], rdx
  mov eax, 1
  ret
1:SLOW

// RTL_CRITICAL_SECTION: LockCount 8, RecursionCount 0xc, OwningThread 0x10
STUB RtlEnterCriticalSection
  test cl, 7
  jnz 2f
  xor edx, edx
  mov r8d, dword ptr gs:[0x48]
  mov eax, -1
  lock cmpxchg dword ptr [rcx + 8], edx
  jne 1f
  mov qword ptr [rcx + 0x10], r8
  mov dword ptr [rcx + 0xc], 1
  xor eax, eax
  ret
1:cmp qword ptr [rcx + 0x10], r8
  jne 2f
  lock inc dword ptr [rcx + 8]
  inc dword ptr [rcx + 0xc]
  xor eax, eax
  ret
2:SLOW
STUB RtlTryEnterCriticalSection
  test cl, 7
  jnz 2f
  xor edx, edx
  mov r8d, dword ptr gs:[0x48]
  mov eax, -1
  lock cmpxchg dword ptr [rcx + 8], edx
  jne 1f
  mov qword ptr [rcx + 0x10], r8
  mov dword ptr [rcx + 0xc], 1
  mov eax, 1
  ret
1:cmp qword ptr [rcx + 0x10], r8
  jne 3f
  lock inc dword ptr [rcx + 8]
  inc dword ptr [rcx + 0xc]
  mov eax, 1
  ret
3:xor eax, eax
  ret
2:SLOW
STUB RtlLeaveCriticalSection
  test cl, 7
  jnz 3f
  mov eax, dword ptr [rcx + 0xc]
  cmp eax, 1
  jne 1f
  // Last release. With a waiter the owner fields go back, still under the lock, and Wine's code does the hand-over
  mov r8, qword ptr [rcx + 0x10]
  xor r9d, r9d
  mov dword ptr [rcx + 0xc], r9d
  mov qword ptr [rcx + 0x10], r9
  mov edx, -1
  xor eax, eax
  lock cmpxchg dword ptr [rcx + 8], edx
  jne 2f
  xor eax, eax
  ret
1:jl 3f
  dec eax
  mov dword ptr [rcx + 0xc], eax
  lock dec dword ptr [rcx + 8]
  xor eax, eax
  ret
2:mov qword ptr [rcx + 0x10], r8
  mov dword ptr [rcx + 0xc], 1
3:SLOW

// Wine's RTL_SRWLOCK: low 16 bits held exclusively (bit 0) + 2 per exclusive waiter, high 16 bits owners. Shared
// waiters leave no trace in the lock, so releasing an exclusive lock always goes to Wine, which wakes them
STUB RtlAcquireSRWLockExclusive
  test cl, 3
  jnz 1f
  xor eax, eax
  mov edx, 0x10001
  lock cmpxchg dword ptr [rcx], edx
  jne 1f
  ret
1:SLOW
STUB RtlTryAcquireSRWLockExclusive
  test cl, 3
  jnz 1f
  xor eax, eax
  mov edx, 0x10001
  lock cmpxchg dword ptr [rcx], edx
  jne 1f
  mov eax, 1
  ret
1:SLOW
STUB RtlAcquireSRWLockShared
  test cl, 3
  jnz 1f
  mov eax, dword ptr [rcx]
2:test ax, ax
  jnz 1f
  lea edx, [rax + 0x10000]
  lock cmpxchg dword ptr [rcx], edx
  jne 2b
  ret
1:SLOW
STUB RtlReleaseSRWLockShared
  test cl, 3
  jnz 1f
  mov eax, dword ptr [rcx]
2:test ax, ax
  jnz 1f
  cmp eax, 0x10000
  jb 1f
  lea edx, [rax - 0x10000]
  lock cmpxchg dword ptr [rcx], edx
  jne 2b
  ret
1:SLOW
// Wine: mach_continuous_time() in units of 100 ns. That is the ARM counter FEX's RDTSCP returns times 64 (TimerAsExpected
// checks both), at 24 MHz: counter * 5 / 12
STUB RtlQueryPerformanceCounter
  mov r8, rcx
  rdtscp
  shl rdx, 32
  or rax, rdx
  shr rax, 6
  lea rax, [rax + 4 * rax]
  movabs rdx, 0xaaaaaaaaaaaaaaab
  mul rdx
  shr rdx, 3
  mov qword ptr [r8], rdx
  mov eax, 1
  ret
.balign 32, 0xcc
.globl StubsEnd
StubsEnd:
  .org 0x1000, 0xcc
slots:
