// SPDX-License-Identifier: MIT
/*
$info$
tags: Bin|ARM64EC
desc: Writes the counters of a profile build (HB_PGO_GEN) to C:\\fexprof-<pid>.profraw when the process ends
$end_info$
*/
// The compiler's own profile runtime needs a C library that this module doesn't have. This writes the same raw format
// (version 11, see InstrProfData.inc) from the sections the compiler fills.
#include <cstdint>
#include <cstdio>
#include <windef.h>
#include <winbase.h>
#include <winternl.h>

extern "C" {
int __llvm_profile_runtime = 0;
extern const uint64_t __llvm_profile_raw_version;
}

#define BOUND(Name, Section, ...) __attribute__((section(Section), used)) alignas(8) static __VA_ARGS__ uint64_t Name[1] = {0}
BOUND(DataA, ".lprfd$A");
BOUND(DataZ, ".lprfd$Z");
BOUND(CountersA, ".lprfc$A");
BOUND(CountersZ, ".lprfc$Z");
BOUND(NamesA, ".lprfn$A", const);
BOUND(NamesZ, ".lprfn$Z", const);

void HbDumpProfile() {
  constexpr size_t DATA_SIZE = 72;
  // Address arithmetic through integers: these are different arrays to the compiler
  const auto A = [](const void* P) {
    uintptr_t V = reinterpret_cast<uintptr_t>(P);
    __asm volatile("" : "+r"(V));
    return V;
  };
  const uintptr_t Data = A(DataA + 1), Counters = A(CountersA + 1), Names = A(NamesA + 1);
  const size_t NumData = (A(DataZ) - Data) / DATA_SIZE;
  const size_t NumCounters = (A(CountersZ) - Counters) / 8;
  const size_t NamesSize = A(NamesZ) - Names;

  uint64_t Header[19] {};
  Header[0] = 0xff6c70726f667281ULL; // "\xfflprofr\x81"
  Header[1] = __llvm_profile_raw_version;
  Header[3] = NumData;
  Header[5] = NumCounters;
  Header[12] = NamesSize;
  Header[13] = static_cast<uint32_t>(Counters - Data); // COFF has only 32-bit relative relocations
  Header[15] = Names;
  Header[18] = 2; // IPVK_Last

  wchar_t Path[64] = L"\\??\\C:\\fexprof-";
  size_t Len = 0;
  while (Path[Len]) {
    Len++;
  }
  const uint64_t PID = GetCurrentProcessId();
  for (int Shift = 28; Shift >= 0; Shift -= 4) {
    Path[Len++] = L"0123456789abcdef"[(PID >> Shift) & 15];
  }
  for (const wchar_t* E = L".profraw"; *E; E++) {
    Path[Len++] = *E;
  }

  UNICODE_STRING Name {static_cast<USHORT>(Len * 2), static_cast<USHORT>(Len * 2), Path};
  OBJECT_ATTRIBUTES Attributes;
  InitializeObjectAttributes(&Attributes, &Name, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
  HANDLE File;
  IO_STATUS_BLOCK IOSB;
  if (NtCreateFile(&File, GENERIC_WRITE | SYNCHRONIZE, &Attributes, &IOSB, nullptr, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_OVERWRITE_IF,
                   FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, nullptr, 0) < 0) {
    return;
  }
  const auto Write = [&](const void* P, size_t Size) {
    NtWriteFile(File, nullptr, nullptr, nullptr, &IOSB, P, static_cast<ULONG>(Size), nullptr, nullptr);
  };
  Write(Header, sizeof(Header));
  Write(reinterpret_cast<const void*>(Data), NumData * DATA_SIZE);
  Write(reinterpret_cast<const void*>(Counters), NumCounters * 8);
  Write(reinterpret_cast<const void*>(Names), NamesSize);
  const uint64_t Zero {};
  Write(&Zero, (8 - NamesSize % 8) % 8);
  NtClose(File);
}
