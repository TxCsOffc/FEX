# FEX for Windows games on Apple silicon (macOS, ARM64EC)

A fork of [FEX](https://github.com/FEX-Emu/FEX) 2612.1 that builds `libarm64ecfex.dll`, the x86-64 translator an ARM64EC Wine loads as `xtajit64.dll`, for Wine on macOS. No Rosetta. It is made for the arm64 Wine 11.23 engines of [Highball](https://github.com/gauthierpiarrette/highball-engine); it is not an official FEX or Highball build. Upstream's readme follows below.

## What is different from FEX 2612.1

- **Highball's 35 FEX patches**, ported from FEX 2610: x86-64 exceptions and x87 details, self-modifying code, hardware TSO in every thread, `MAP_JIT`. By Gauthier Piarrette (0001-0033 except 0031), Tarik Caramanico (0031), Inesh Dey (0034) and TxCsOffc (0035); details in [highball-engine](https://github.com/gauthierpiarrette/highball-engine/tree/main/fex).
- **Cheap calls into Windows functions** (`HB_FEX_NATIVE_CALLS`, 0-3, default 3). FEX wrote FPCR twice on every call from x64 into native code, which stalls Apple cores. Functions without float math no longer do it, and the simplest ones (critical sections, SRW locks including `RtlReleaseSRWLockExclusive`, thread id, TLS, `QueryPerformanceCounter`) are emitted directly as hand-tuned ARM64 stubs in the JIT — bypassing Wine's x64 export thunks after live-byte verification, reading TEB fields directly via `x18`, reading `CNTVCTSS_EL0` for QPC, using plain LSE `cas` when Apple hardware TSO is active (with `casa`/`casl` fallback), and using Release-CAS + Load-Acquire (`casl` + `ldar`) against Wine's verified `addr_wait_table` waiters bucket for exclusive SRW unlock. The stubs check at start that this Wine keeps its locks, wait table, and clock the way they expect, and stay off if not.
- **Calls stay predicted, lower call/return and entry overhead.** With Highball's call-return epoch on, linked calls were patched in as `b` instead of `bl`, so every matching return was mispredicted; fixed. The epoch check uses a single `ldr` on the hot path (`dmb ishld` only on cold mismatch), return misses are placed out-of-line so hot returns execute a not-taken `cbnz` straight into `ret`, `DispatcherLoopTopEnterEC` skips FPCR/MXCSR conversion when both are at defaults, suspend traps (`brk #0xCAFE`) are placed out-of-line, and pure single-block leaf functions skip the suspend check (and `InlineJITBlockHeader` when register-only) when no debug breakpoints are active.
- **Translated code sits near the libraries** (`HB_FEX_NEAR=0` turns it off). On an M5 Max an indirect branch to a target more than a few GB away costs 1.5-2 ns extra; the code buffer used to be terabytes away.
- **A second, hashed block cache** in the dispatcher: programs with thousands of call targets no longer go through a lock and a map lookup on every miss.
- **New code is translated once.** FEX follows branches from every entry it meets, so a function with a big `switch` was translated again from each case, up to 20 times. A block that is already translated now ends the unit there, guarded by a 32 KB L1-resident bitset filter (`HB_FEX_KNOWN_BLOCKS=0` turns it off).
- **Less work per new block:** no `QueryPerformanceCounter` system calls while translating, half as many write-protection switches of the code memory, inline `constexpr` IR metadata tables and `IREmitter` helpers, O(1) `CreateNewCodeBlockAtEnd`, fast-in-range byte decoding and direct ModRM dispatch (bypassing ARM64EC indirect-call checks), cached executable-range queries, flat reusable buffers and inline small-vectors replacing tree/heap allocations across the frontend, dead-flag pass, register allocator, lookup cache, and JIT, batched block-mapping writes, and no code-byte copies on read-only pages.
- **Profile-guided build** (`HB_PGO_GEN`, `HB_PGO_USE`), used for the released file.

## Numbers

M5 Max, macOS 27.3, Wine 11.23, Highball's engine settings (head-to-head in the same session). "Before" is FEX 2610 with the same 35 patches, CrossArch is Apple's own translator (`libcrossarchitecture`) in the same Wine. Lower is better.

| | before | this fork | CrossArch |
|---|---|---|---|
| `GetCurrentThreadId` | 25.7 ns | 1.17 ns | 1.14 ns |
| Critical section, enter + leave | 57 ns | 3.20 ns | 3.59 ns |
| SRW lock, acquire + release | 72 ns | 3.47 ns | 8.83 ns |
| `TlsGetValue` | 25.6 ns | 1.96 ns | 2.05 ns |
| `HeapAlloc` + `HeapFree` | 128 ns | 29.8 ns | 38.8 ns |
| `WaitForSingleObject`, signalled | 62 ns | 44.1 ns | 45.6 ns |
| `QueryPerformanceCounter` | 43.6 ns | 11.9 ns | 14.1 ns |
| 5 million direct calls | 26.2 ms | 4.69 ms | 3.84 ms |
| 1 million nested calls | 35.6 ms | 6.09 ms | 6.32 ms |
| D3D11, 9000 draws + 36000 locks, CPU per frame | 5.1 ms | 1.49 ms | 1.73 ms |
| A small new function, first run | 3.7 us | 2.79 us | 3.53 us |
| Microsoft's shader compiler (`d3dcompiler_47`), warm | — | 33.5 ms | 35.7 ms |
| Microsoft's shader compiler (`d3dcompiler_47`), first run (cold) | 195 ms | 122 ms | 97 ms |
| Data written next to code, 100000 times | 0.2 ms | 0.1 ms | 850 ms |

This fork is now ahead of CrossArch on critical sections, SRW locks (2.5x faster), TLS, QPC, heap, `WaitForSingleObject`, nested calls, virtual calls, scalar float, SSE min/max, pointer chasing, small new functions, warm `d3dcompiler_47`, D3D11 draw submission, and self-modifying/adjacent data writes. Bare direct leaf calls and the first run of very large cold programs remain slightly slower than CrossArch.

**These are small test programs, not games.** No game frame rate has been measured with this build yet. It passes the correctness tests in [`macos-bench`](macos-bench) and draws the same pixels as the build before in our D3D11 and D3D12 test scenes.

Known gaps: GFNI is not advertised, and 7 x87 details (environment pointers and similar) are not exact, as before.

## Build and use

With [llvm-mingw](https://github.com/mstorsjo/llvm-mingw) in `PATH`:

```sh
git submodule update --init --recursive
cmake -G Ninja -B build -DCMAKE_TOOLCHAIN_FILE=$PWD/Data/CMake/toolchain_mingw.cmake -DMINGW_TRIPLE=arm64ec-w64-mingw32 -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF -DENABLE_ASSERTIONS=OFF -DBUILD_FEXCONFIG=OFF -DENABLE_CCACHE=OFF -DENABLE_LTO=False -DTUNE_CPU=apple-m1 -DTUNE_ARCH=generic
ninja -C build arm64ecfex
```

That is the plain build. For the profile-guided one, configure a second build directory with `-DHB_PGO_GEN=ON` and use its DLL: each program writes `C:\fexprof-<pid>.profraw` when it ends. Merge the files with `llvm-profdata merge -o fex.profdata *.profraw`, then configure a third one with `-DHB_PGO_USE=/full/path/fex.profdata`.

Keep a copy of the old file, then put `build/Bin/libarm64ecfex.dll` in as `xtajit64.dll`, in the engine (`lib/wine/aarch64-windows`) and in the bottle's `drive_c/windows/system32`: Wine loads the bottle's copy. It relies on Highball's Wine patches and on the engine's settings; `HB_FEX_MAPJIT=1` in particular, without it new code translates about four times slower.

If a game draws something wrong, try `HB_FEX_NATIVE_CALLS=2`, then `0`.

Written with help from Claude. Licence: MIT, like FEX.

---

[中文](https://github.com/FEX-Emu/FEX/blob/main/docs/Readme_CN.md)
# FEX: Emulate x86 Programs on ARM64
FEX allows you to run x86 applications on ARM64 Linux devices, similar to qemu-user and box64.
It offers broad compatibility with both 32-bit and 64-bit binaries, and it can be used alongside Wine/Proton to play Windows games.

It supports forwarding API calls to host system libraries like OpenGL or Vulkan to reduce emulation overhead.
An experimental code cache helps minimize in-game stuttering as much as possible.
Furthermore, a per-app configuration system allows tweaking performance per game, e.g. by skipping costly memory model emulation.
We also provide a user-friendly FEXConfig GUI to explore and change these settings.

## Prerequisites
FEX requires ARMv8.0-a or newer hardware, with minimum extensions FEAT_FP and FEAT_CRC32.

It has been tested with the following Linux distributions, though others are likely to work as well:

- Arch Linux
- Fedora Linux
- openSUSE
- Ubuntu 22.04/24.04/24.10/25.04

An x86-64 RootFS is required and can be downloaded using our `FEXRootFSFetcher` tool for many distributions.
For other distributions you will need to generate your own RootFS (our [wiki page](https://wiki.fex-emu.com/index.php/Development:Setting_up_RootFS) might help).

## Quick Start
### For Ubuntu 22.04, 24.04, 24.10 and 25.04
Execute the following command in the terminal to install FEX through a PPA.

```sh
curl --silent https://raw.githubusercontent.com/FEX-Emu/FEX/main/Scripts/InstallFEX.py | python3
```

This command will walk you through installing FEX through a PPA, and downloading a RootFS for use with FEX.

### For other Distributions
Follow the guide on the official FEX-Emu Wiki [here](https://wiki.fex-emu.com/index.php/Development:Setting_up_FEX).

### Navigating the Source
See the [Source Outline](docs/SourceOutline.md) for more information.
