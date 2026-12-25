// SPDX-License-Identifier: MIT
#pragma once

#include <ntstatus.h>
#include <windef.h>
#include <winternl.h>

#include <FEXCore/Utils/LogManager.h>
#include <FEXCore/Debug/InternalThreadState.h>

namespace FEX::Windows {

static inline EXCEPTION_RECORD ReconstructExceptionRecordFromSynchronousFault(FEXCore::Core::CpuStateFrame::SynchronousFaultDataStruct& Fault) {
  LOGMAN_THROW_A_FMT(Fault.FaultToTopAndGeneratedException, "Can't reconstruct ExceptionRecord without synchronous fault!");
  EXCEPTION_RECORD Record = {};

  // Need to translate exception record in synchronous fault handler.
  switch (Fault.Signal) {
  case FEXCore::Core::FAULT_SIGILL: Record.ExceptionCode = EXCEPTION_ILLEGAL_INSTRUCTION; break;
  case FEXCore::Core::FAULT_SIGTRAP:
    switch (Fault.TrapNo) {
    case FEXCore::X86State::X86_TRAPNO_DB: Record.ExceptionCode = EXCEPTION_SINGLE_STEP; break;
    case FEXCore::X86State::X86_TRAPNO_BP: Record.ExceptionCode = EXCEPTION_BREAKPOINT; break;
    default: LogMan::Msg::EFmt("Unknown SIGTRAP trap: {}", Fault.TrapNo); break;
    }
    break;
  case FEXCore::Core::FAULT_SIGSEGV: Record.ExceptionCode = EXCEPTION_ACCESS_VIOLATION; break;
  default: ERROR_AND_DIE_FMT("Unknown fault signal"); break;
  }

  return Record;
}

// MXCSR status flag(s) implied by a floating-point exception code (overflow and underflow results are also inexact), 0 for other codes
static inline uint32_t MXCSRFlagsForFloatException(DWORD Code) {
  switch (static_cast<NTSTATUS>(Code)) {
  case STATUS_FLOAT_INVALID_OPERATION: return 0x01;
  case STATUS_FLOAT_DENORMAL_OPERAND: return 0x02;
  case STATUS_FLOAT_DIVIDE_BY_ZERO: return 0x04;
  case STATUS_FLOAT_OVERFLOW: return 0x08 | 0x20;
  case STATUS_FLOAT_UNDERFLOW: return 0x10 | 0x20;
  case STATUS_FLOAT_INEXACT_RESULT: return 0x20;
  default: return 0;
  }
}

// MXCSR IE(0) DE(1) ZE(2) OE(3) UE(4) PE(5) <-> FPSR IOC(0) IDC(7) DZC(1) OFC(2) UFC(3) IXC(4)
static inline uint32_t FPSRBitsFromMXCSRFlags(uint32_t Flags) {
  return (Flags & 1) | ((Flags >> 2) & 0xf) << 1 | ((Flags >> 1) & 1) << 7;
}
static inline uint32_t MXCSRFlagsFromFPSR(uint32_t FPSR) {
  return (FPSR & 1) | ((FPSR >> 1) & 0xf) << 2 | ((FPSR >> 7) & 1) << 1;
}

// The x87 status word from FEX's flags (IE DE ZE OE UE PE SF, ES with B mirroring it, C0-C3, TOP), and back
static inline uint16_t X87StatusWord(const FEXCore::Core::CPUState& State) {
  using namespace FEXCore::X86State;
  uint16_t Value = (State.flags[X87FLAG_TOP_LOC] & 7) << 11;
  Value |= (State.flags[X87FLAG_C0_LOC] & 1) << 8 | (State.flags[X87FLAG_C1_LOC] & 1) << 9 | (State.flags[X87FLAG_C2_LOC] & 1) << 10 |
           (State.flags[X87FLAG_C3_LOC] & 1) << 14;
  for (int i = 0; i < 7; ++i) {
    Value |= (State.flags[X87FLAG_IE_LOC + i] & 1) << i;
  }
  Value |= (State.flags[X87FLAG_ES_LOC] & 1) << 7 | (State.flags[X87FLAG_ES_LOC] & 1) << 15;
  return Value;
}

static inline void SetX87StatusWord(FEXCore::Core::CPUState& State, uint16_t Value) {
  using namespace FEXCore::X86State;
  for (int i = 0; i < 7; ++i) {
    State.flags[X87FLAG_IE_LOC + i] = (Value >> i) & 1;
  }
  State.flags[X87FLAG_ES_LOC] = (Value >> 7) & 1;
  State.flags[X87FLAG_B_LOC] = (Value >> 7) & 1;
  State.flags[X87FLAG_C0_LOC] = (Value >> 8) & 1;
  State.flags[X87FLAG_C1_LOC] = (Value >> 9) & 1;
  State.flags[X87FLAG_C2_LOC] = (Value >> 10) & 1;
  State.flags[X87FLAG_C3_LOC] = (Value >> 14) & 1;
  State.flags[X87FLAG_TOP_LOC] = (Value >> 11) & 0b111;
}

// The unmasked pending x87 exception flags (bits 0-5) and the stack fault bit (bit 6) for the #MF decode
static inline uint32_t X87PendingExceptions(const FEXCore::Core::CPUState& State) {
  uint32_t Flags = 0;
  for (int i = 0; i < 6; ++i) {
    Flags |= (State.flags[FEXCore::X86State::X87FLAG_IE_LOC + i] & 1) << i;
  }
  uint32_t Pending = Flags & ~State.FCW & 0x3f;
  if (State.flags[FEXCore::X86State::X87FLAG_SF_LOC]) {
    Pending |= 0x40;
  }
  return Pending;
}

// x86 saves EFLAGS with RF set for a fault, so that continuing at the faulting instruction does not take its instruction
// breakpoint again, and Windows hands that image to the handler. Traps (int3 and the other software interrupts, a single
// step, a data breakpoint, INTO) and an instruction breakpoint leave RF clear. Measured on Windows Server 2022 and
// 2025: RF in the contexts of ud2, divide errors, access violations, DEP, hlt and in, not for int3 or a trap-flag step.
static inline bool ReportsResumeFlag(DWORD Code, bool IntoTrap) {
  switch (static_cast<NTSTATUS>(Code)) {
  case EXCEPTION_BREAKPOINT:
  case EXCEPTION_SINGLE_STEP:
  case STATUS_STACK_BUFFER_OVERRUN:
  case STATUS_ASSERTION_FAILURE: return false;
  case EXCEPTION_INT_OVERFLOW: return !IntoTrap;
  default: return true;
  }
}

template<typename TReg>
static inline EXCEPTION_RECORD HandleGuestException(FEXCore::Core::CpuStateFrame::SynchronousFaultDataStruct& Fault,
                                                    const EXCEPTION_RECORD& Src, TReg& Rip, TReg Rax, TReg Cx, BOOL& FirstChance,
                                                    uint32_t X87Pending = 0) {
  EXCEPTION_RECORD Dst = Src;
  Dst.ExceptionAddress = reinterpret_cast<void*>(Rip);

  if (!Fault.FaultToTopAndGeneratedException) {
    return Dst;
  }
  Fault.FaultToTopAndGeneratedException = false;

  Dst.ExceptionFlags = 0;
  Dst.NumberParameters = 0;

  switch (Fault.Signal) {
  case FEXCore::Core::FAULT_SIGILL: Dst.ExceptionCode = EXCEPTION_ILLEGAL_INSTRUCTION; return Dst;
  case FEXCore::Core::FAULT_SIGFPE:
    // x87 #MF at a waiting instruction: decoded from the unmasked pending flags in the kernel's priority order
    if (X87Pending & 0x01) {
      Dst.ExceptionCode = (X87Pending & 0x40) ? STATUS_FLOAT_STACK_CHECK : STATUS_FLOAT_INVALID_OPERATION;
    } else if (X87Pending & 0x02) {
      Dst.ExceptionCode = STATUS_FLOAT_DENORMAL_OPERAND;
    } else if (X87Pending & 0x04) {
      Dst.ExceptionCode = STATUS_FLOAT_DIVIDE_BY_ZERO;
    } else if (X87Pending & 0x08) {
      Dst.ExceptionCode = STATUS_FLOAT_OVERFLOW;
    } else if (X87Pending & 0x10) {
      Dst.ExceptionCode = STATUS_FLOAT_UNDERFLOW;
    } else {
      Dst.ExceptionCode = STATUS_FLOAT_INEXACT_RESULT;
    }
    return Dst;
  case FEXCore::Core::FAULT_SIGTRAP:
    switch (Fault.TrapNo) {
    case FEXCore::X86State::X86_TRAPNO_DB: Dst.ExceptionCode = EXCEPTION_SINGLE_STEP; return Dst;
    case FEXCore::X86State::X86_TRAPNO_BP:
      Dst.ExceptionAddress = reinterpret_cast<void*>(Rip - 1);
      Dst.ExceptionCode = EXCEPTION_BREAKPOINT;
      Dst.NumberParameters = 1;
      Dst.ExceptionInformation[0] = 0;
      return Dst;
    default: LogMan::Msg::EFmt("Unknown SIGTRAP trap: {}", Fault.TrapNo); break;
    }
    break;
  case FEXCore::Core::FAULT_SIGSEGV:
    switch (Fault.TrapNo) {
    case FEXCore::X86State::X86_TRAPNO_GP:
      if ((Fault.err_code & 0b111) == 0b010) {
        switch (Fault.err_code >> 3) {
        case 3:
          Rip += 2;
          Dst.ExceptionAddress = reinterpret_cast<void*>(Rip - 1);
          Dst.ExceptionCode = EXCEPTION_BREAKPOINT;
          Dst.NumberParameters = 1;
          Dst.ExceptionInformation[0] = 0;
          return Dst;
        case 0x29:
          Dst.ExceptionCode = STATUS_STACK_BUFFER_OVERRUN;
          Dst.ExceptionFlags = EXCEPTION_NONCONTINUABLE;
          Dst.ExceptionAddress = reinterpret_cast<void*>(Rip);
          Dst.NumberParameters = 1;
          Dst.ExceptionInformation[0] = Cx;
          FirstChance = FALSE;
          return Dst;
        case 0x2c: Dst.ExceptionCode = STATUS_ASSERTION_FAILURE; return Dst;
        case 0x2d:
          Rip += 3;
          Dst.ExceptionCode = EXCEPTION_BREAKPOINT;
          Dst.ExceptionAddress = reinterpret_cast<void*>(Rip);
          Dst.NumberParameters = 1;
          Dst.ExceptionInformation[0] = Rax;
          // Note that ExceptionAddress doesn't equal the reported context RIP here, this discrepancy expected and not having it can trigger anti-debug logic.
          return Dst;
        default: LogMan::Msg::EFmt("Unknown interrupt: 0x{:X}", Fault.err_code >> 3); break;
        }
      } else {
        Dst.ExceptionCode = EXCEPTION_PRIV_INSTRUCTION;
        return Dst;
      }
      break;
    case FEXCore::X86State::X86_TRAPNO_OF: Dst.ExceptionCode = EXCEPTION_INT_OVERFLOW; return Dst;
    case FEXCore::X86State::X86_TRAPNO_PF:
      // A page-fault raised by an explicit break in JIT code is always an execute fault
      Dst.ExceptionCode = EXCEPTION_ACCESS_VIOLATION;
      Dst.NumberParameters = 2;
      Dst.ExceptionInformation[0] = EXCEPTION_EXECUTE_FAULT;
      Dst.ExceptionInformation[1] = Fault.FaultAddress ? Fault.FaultAddress : Rip;
      return Dst;
    default: LogMan::Msg::EFmt("Unknown SIGSEGV trap: {}", Fault.TrapNo); break;
    }
    break;
  default: LogMan::Msg::EFmt("Unknown signal type: {}", Fault.Signal); break;
  }

  // Default to SIGILL
  Dst.ExceptionCode = EXCEPTION_ILLEGAL_INSTRUCTION;
  return Dst;
}
} // namespace FEX::Windows
