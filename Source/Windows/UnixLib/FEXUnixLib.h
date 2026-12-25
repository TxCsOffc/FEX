// SPDX-License-Identifier: MIT
#pragma once
#include <cstddef>
#include <cstdint>

enum class FEXUnixLibFunctions : uint32_t {
  SetHardwareTSOControl,
  SetKernelUnalignedAtomicControl,
  Madvise,
  SetVMAName,
  GetSHMStatsVMA,
  DeleteSHMStatsFile,
  MapFile,
  GetPID,
  AliasWrite,
  ZeroPages,
  CheckSupportsTPIDRRO_CPU,
  MAX,
};

// Structures for passing arguments to unix library handlers.
// This must match between wow64, arm64ec, and Linux.
struct FEXUnixLib_SetHardwareTSOControlArgs {
  bool Enable;
};
static_assert(sizeof(FEXUnixLib_SetHardwareTSOControlArgs) == 1);

// These match the prctl flag values for PR_ARM64_SET_UNALIGN_ATOMIC
static constexpr uint64_t FEX_UNALIGN_ATOMIC_EMULATE = 1ULL << 0;
static constexpr uint64_t FEX_UNALIGN_ATOMIC_BACKPATCH = 1ULL << 1;
static constexpr uint64_t FEX_UNALIGN_ATOMIC_STRICT_SPLIT_LOCKS = 1ULL << 2;

struct FEXUnixLib_SetKernelUnalignedAtomicControl {
  uint64_t Flags;
};
static_assert(sizeof(FEXUnixLib_SetKernelUnalignedAtomicControl) == 8);

struct FEXUnixLib_Madvise {
  const void* Addr;
  size_t Size;
  int32_t Advise;
  uint32_t pad;
};
static_assert(sizeof(FEXUnixLib_Madvise) == 24);

struct FEXUnixLib_SetVMAName {
  const void* Addr;
  size_t Size;
  const char* Name;
};
static_assert(sizeof(FEXUnixLib_SetVMAName) == 24);

struct FEXUnixLib_GetSHMStatsVMA {
  void* SHMBase;
  uint32_t MapSize;
  uint32_t MaxSize;
};
static_assert(sizeof(FEXUnixLib_GetSHMStatsVMA) == 16);

struct FEXUnixLib_MapFile {
  int32_t FD;
  uint64_t MapSize;
  void* Result;
};
static_assert(sizeof(FEXUnixLib_MapFile) == 24);

struct FEXUnixLib_GetPID {
  uint32_t Result;
};

// Highball smc-precise: write Size bytes at Addr through a second, writable mapping of the same memory (macOS: the
// engine's fexunixlib_darwin.cpp), leaving the page's own protection as it is for every thread.
struct FEXUnixLib_AliasWrite {
  void* Addr;
  const void* Data;
  uint32_t Size;
  uint32_t Pad;
};
static_assert(sizeof(FEXUnixLib_GetPID) == 4);

struct FEXUnixLib_CheckSupportsTPIDRRO_CPU {
  uint32_t Result;
};
static_assert(sizeof(FEXUnixLib_CheckSupportsTPIDRRO_CPU) == 4);

// Highball (2026-10-19): fresh zero pages over [Addr, Addr + Size) with host protection Prot (PROT_ bits), in one call
struct FEXUnixLib_ZeroPages {
  void* Addr;
  uint64_t Size;
  uint32_t Prot;
  uint32_t Pad;
};
static_assert(sizeof(FEXUnixLib_ZeroPages) == 24);
