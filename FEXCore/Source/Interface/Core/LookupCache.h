// SPDX-License-Identifier: MIT
#pragma once
#include <algorithm>
#include "Interface/Context/Context.h"
#include <FEXCore/Utils/ThreadPoolAllocator.h>
#include <FEXCore/Utils/LogManager.h>
#include <FEXCore/Utils/SHMStats.h>
#include <FEXCore/Utils/WritePriorityMutex.h>

#include <FEXCore/fextl/map.h>
#include <FEXCore/fextl/memory_resource.h>
#include <FEXCore/fextl/robin_map.h>
#include <FEXCore/fextl/robin_set.h>
#include <FEXCore/fextl/vector.h>
#include <FEXCore/fextl/memory_resource.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <stddef.h>
#include <utility>
#include <mutex>

namespace FEXCore {
struct LookupCacheBaseLockToken {
protected:
  // Protected constructor - only derived classes can construct
  LookupCacheBaseLockToken() = default;
};

struct LookupCacheWriteLockToken : public LookupCacheBaseLockToken {
private:
  // Only constructible by GuestToHostMap
  friend struct GuestToHostMap;
  LookupCacheWriteLockToken(FEXCore::Utils::WritePriorityMutex::Mutex& Mutex)
    : Lock {Mutex} {}
  std::lock_guard<FEXCore::Utils::WritePriorityMutex::Mutex> Lock;
};

struct LookupCacheReadLockToken : public LookupCacheBaseLockToken {
private:
  // Only constructible by GuestToHostMap
  friend struct GuestToHostMap;
  LookupCacheReadLockToken(FEXCore::Utils::WritePriorityMutex::Mutex& Mutex)
    : Lock {Mutex} {}
  std::shared_lock<FEXCore::Utils::WritePriorityMutex::Mutex> Lock;
};

struct GuestToHostMap {
  FEXCore::Utils::WritePriorityMutex::Mutex Lock {};

  [[nodiscard]]
  LookupCacheWriteLockToken AcquireWriteLock() {
    return LookupCacheWriteLockToken {Lock};
  }

  [[nodiscard]]
  LookupCacheReadLockToken AcquireReadLock() {
    return LookupCacheReadLockToken {Lock};
  }

  struct BlockLinkTag {
    uint64_t GuestDestination;
    FEXCore::Context::ExitFunctionLinkData* HostLink;

    bool operator<(const BlockLinkTag& other) const {
      if (GuestDestination < other.GuestDestination) {
        return true;
      } else if (GuestDestination == other.GuestDestination) {
        return HostLink < other.HostLink;
      } else {
        return false;
      }
    }
  };

  // Use a monotonic buffer resource to allocate both the std::pmr::map and its members.
  // This allows us to quickly clear the block link map by clearing the monotonic allocator.
  // If we had allocated the block link map without the MBR, then clearing the map would require slowly
  // walking each block member and destructing objects.
  //
  // This makes `BlockLinks` look like a raw pointer that could memory leak, but since it is backed by the MBR, it won't.
  fextl::pmr::named_monotonic_page_buffer_resource BlockLinks_mbr;
  using BlockLinksMapType = std::pmr::map<BlockLinkTag, FEXCore::Context::BlockDelinkerFunc>;
  fextl::unique_ptr<std::pmr::polymorphic_allocator<std::byte>> BlockLinks_pma;
  BlockLinksMapType* BlockLinks;

  struct SmallPages {
    static constexpr size_t INLINE_CAP = 2;
    uint64_t Inline[INLINE_CAP] {};
    uint32_t InlineCount {};
    fextl::vector<uint64_t> Extra;

    SmallPages() = default;
    SmallPages(std::span<const uint64_t> Src) {
      Assign(Src);
    }
    void Assign(std::span<const uint64_t> Src) {
      const size_t N = Src.size();
      if (N <= INLINE_CAP) {
        InlineCount = static_cast<uint32_t>(N);
        for (size_t i = 0; i < N; ++i) {
          Inline[i] = Src[i];
        }
        Extra.clear();
      } else {
        InlineCount = 0;
        Extra.assign(Src.begin(), Src.end());
      }
    }
    void resize(size_t N) {
      if (N <= INLINE_CAP) {
        Extra.clear();
        InlineCount = static_cast<uint32_t>(N);
      } else {
        InlineCount = 0;
        Extra.resize(N);
      }
    }
    size_t size() const { return Extra.empty() ? InlineCount : Extra.size(); }
    bool empty() const { return size() == 0; }
    uint64_t* data() { return Extra.empty() ? Inline : Extra.data(); }
    const uint64_t* data() const { return Extra.empty() ? Inline : Extra.data(); }
    uint64_t* begin() { return data(); }
    uint64_t* end() { return data() + size(); }
    const uint64_t* begin() const { return data(); }
    const uint64_t* end() const { return data() + size(); }
    uint64_t& operator[](size_t i) { return data()[i]; }
    const uint64_t& operator[](size_t i) const { return data()[i]; }
    operator std::span<const uint64_t>() const { return {data(), size()}; }
    template<typename Fn>
    void ForEach(Fn&& F) const {
      for (uint64_t P : *this) {
        F(P);
      }
    }
    fextl::vector<uint64_t> ToVector() const {
      return fextl::vector<uint64_t>(begin(), end());
    }
  };

  struct SmallRanges {
    static constexpr size_t INLINE_CAP = 2;
    std::pair<uint64_t, uint64_t> Inline[INLINE_CAP] {};
    uint32_t InlineCount {};
    fextl::vector<std::pair<uint64_t, uint64_t>> Extra;

    SmallRanges() = default;
    SmallRanges(std::span<const std::pair<uint64_t, uint64_t>> Src) {
      const size_t N = Src.size();
      if (N <= INLINE_CAP) {
        InlineCount = static_cast<uint32_t>(N);
        for (size_t i = 0; i < N; ++i) {
          Inline[i] = Src[i];
        }
      } else {
        InlineCount = INLINE_CAP;
        for (size_t i = 0; i < INLINE_CAP; ++i) {
          Inline[i] = Src[i];
        }
        Extra.assign(Src.begin() + INLINE_CAP, Src.end());
      }
    }
    bool empty() const { return InlineCount == 0; }
    template<typename Fn>
    void ForEach(Fn&& F) const {
      for (uint32_t i = 0; i < InlineCount; ++i) {
        F(Inline[i]);
      }
      for (const auto& R : Extra) {
        F(R);
      }
    }
    fextl::vector<std::pair<uint64_t, uint64_t>> ToVector() const {
      fextl::vector<std::pair<uint64_t, uint64_t>> V;
      V.reserve(InlineCount + Extra.size());
      ForEach([&](const auto& R) { V.push_back(R); });
      return V;
    }
  };

  struct BlockEntry {
    uint64_t HostCode;
    SmallPages CodePages;
    // Highball smc-precise: the guest instruction bytes the block was decoded from, as [first, first + second); empty
    // when unknown (a block from the disk cache), which the store replay treats as touching any store on its pages
    SmallRanges Ranges;
    // Highball smc-retire: hash of the bytes in Ranges when the block was compiled (XXH3), 0 when the block may not be
    // reinstated (unknown bytes, or compiled for single steps, breakpoints or an instruction limit)
    uint64_t CodeHash {};
  };

  // Highball smc-retire: a block a write fault invalidated, kept so CompileBlock can reinstate its host code when the
  // guest writes the same instruction bytes back (copy protections that decrypt a function, run it and encrypt it again
  // made FEX translate the same code over and over). The host code stays valid: code buffers only grow, and this map
  // goes away with its buffer. Slots are preallocated (no allocation in the fault path), GRAVE_WAYS per set of
  // entry points, the oldest replaced first.
  struct RetiredBlock {
    uint64_t Address {}; // guest entry point, 0 when the slot is free
    uint64_t HostCode {};
    uint64_t CodeHash {};
    uint64_t Stamp {};     // RetireClock when retired
    uint64_t FirstPage {}; // CodePages' lowest and highest page numbers, for wide purges
    uint64_t LastPage {};
    fextl::vector<uint64_t> CodePages;
    fextl::vector<std::pair<uint64_t, uint64_t>> Ranges;
  };
  // Highball (2026-10-19): HB_FEX_SMC_GRAVE_SETS overrides the number of sets (default 4096)
  size_t GraveSets = 4096;
  static constexpr size_t GRAVE_WAYS = 4;
  // Pages whose code was invalidated for any other reason (protection change, free, unmap, an untracked write) since a
  // block's retirement: such a block is not reinstated even when its bytes match, since what it was compiled against
  // (the executability of the pages it ends on) may have changed. One stamp per hash slot of pages; collisions only
  // refuse more.
  static constexpr size_t PURGE_SLOTS = 65536;
  fextl::vector<RetiredBlock> Retired;
  fextl::vector<uint64_t> PurgeStamps;
  uint64_t RetireClock {};
  // Highball (diagnosis, 2026-10-30): why retirement does not bring blocks back
  uint64_t HbRetireNoHash {}; // RetireBlock refused: the block has no hash
  uint64_t HbRetireOK {};     // blocks retired
  uint64_t HbFindPurged {};   // FindRetired candidates refused for a purge after their retirement
  uint64_t HbFindMiss {};     // FindRetired set had no entry with this address
  uint64_t HbErased {};        // Erase calls that removed a live entry (v15)
  uint64_t HbInvRangeCalls {}; // InvalidateRange calls (v15)
  // Bumped by ClearCache: a reinstatement looked up before a clear is not committed after it
  uint64_t ClearGeneration {};

  size_t GraveSet(uint64_t Address) const {
    return (Address * 0x9E3779B97F4A7C15ULL >> 32) % GraveSets;
  }
  static size_t PurgeSlot(uint64_t PageNumber) {
    return (PageNumber * 0x9E3779B97F4A7C15ULL >> 40) % PURGE_SLOTS;
  }

  fextl::robin_map<uint64_t, BlockEntry> BlockList;

  fextl::map<uint64_t, fextl::vector<uint64_t>> CodePages;
  uint64_t LastCodePage {~0ULL};
  fextl::vector<uint64_t>* LastCodePageVec {nullptr};

  GuestToHostMap();

  // Adds to Guest -> Host code mapping
  const BlockEntry& AddBlockMapping(uint64_t Address, std::span<const uint64_t> CodePages, void* HostCode,
                                    std::span<const std::pair<uint64_t, uint64_t>> Ranges, uint64_t CodeHash,
                                    const LookupCacheWriteLockToken&) {
    // This may replace an existing mapping
    // NOTE: Generally no previous entry should exist, however there is one exception:
    //       If the backend updates the active thread's CodeBuffer, the new associated LookupCache
    //       may already contain the block address. Since is comparatively rare, we'll just leak
    //       one of the two blocks in this case.
    return BlockList
      .insert_or_assign(Address, BlockEntry {(uintptr_t)HostCode, SmallPages(CodePages), SmallRanges(Ranges), CodeHash})
      .first->second;
  }

  const BlockEntry* FindBlock(uint64_t Address, const LookupCacheReadLockToken&) {
    auto HostCode = BlockList.find(Address);
    if (HostCode == BlockList.end()) {
      return nullptr;
    }
    return &HostCode->second;
  }
  // Highball (diagnosis v14)
  bool HbContains(uint64_t Address, const LookupCacheBaseLockToken&) const {
    return BlockList.find(Address) != BlockList.end();
  }
  size_t HbSize() const {
    return BlockList.size();
  }

  bool Erase(uint64_t Address, const LookupCacheWriteLockToken&) {
    // Sever any links to this block
    auto lower = BlockLinks->lower_bound({Address, nullptr});
    auto upper = BlockLinks->upper_bound({Address, reinterpret_cast<FEXCore::Context::ExitFunctionLinkData*>(UINTPTR_MAX)});
    for (auto it = lower; it != upper; it = BlockLinks->erase(it)) {
      it->second(it->first.HostLink);
    }

    // Remove from BlockList
    const bool Removed = BlockList.erase(Address) != 0;
    if (Removed) {
      HbErased++;
    }
    return Removed;
  }

  // Retire (Highball smc-retire): the caller is a write fault on code, and blocks with a known CodeHash are kept for
  // reinstatement instead of being dropped. Any other invalidation purges retired blocks on its pages.
  void InvalidateRange(uint64_t Start, uint64_t Length, bool Retire = false) {
    auto lk = AcquireWriteLock();
    HbInvRangeCalls++;

    auto lower = CodePages.lower_bound(Start >> 12);
    auto upper = CodePages.upper_bound((Start + Length - 1) >> 12);

    if (!Retire) {
      PurgeRetired(Start, Length, lk);
    }
    for (auto it = lower; it != upper; it++) {
      for (const auto& Entry : it->second) {
        if (Retire) {
          RetireBlock(Entry, lk);
        }
        Erase(Entry, lk);
      }
    }
    CodePages.erase(lower, upper);
    LastCodePage = ~0ULL;
    LastCodePageVec = nullptr;
  }

  // Moves a live block into its set's free or oldest slot (or refreshes the slot holding the same version). Only moves
  // vectors: the slot's previous buffers are freed, nothing is allocated.
  void RetireBlock(uint64_t Address, const LookupCacheWriteLockToken&) {
    auto it = BlockList.find(Address);
    if (it != BlockList.end() && !it->second.CodeHash) {
      HbRetireNoHash++;
    }
    if (it == BlockList.end() || !it->second.CodeHash || Retired.empty() || it->second.CodePages.empty()) {
      return;
    }
    HbRetireOK++;
    auto& Entry = it->second;
    RetiredBlock* Set = &Retired[GraveSet(Address) * GRAVE_WAYS];
    RetiredBlock* Slot = nullptr;
    for (size_t w = 0; w < GRAVE_WAYS && !Slot; w++) {
      if (Set[w].Address == Address && Set[w].CodeHash == Entry.CodeHash) {
        Slot = &Set[w];
      }
    }
    for (size_t w = 0; w < GRAVE_WAYS && !Slot; w++) {
      if (!Set[w].Address) {
        Slot = &Set[w];
      }
    }
    if (!Slot) {
      Slot = &Set[0];
      for (size_t w = 1; w < GRAVE_WAYS; w++) {
        if (Set[w].Stamp < Slot->Stamp) {
          Slot = &Set[w];
        }
      }
    }
    Slot->Address = Address;
    Slot->HostCode = Entry.HostCode;
    Slot->CodeHash = Entry.CodeHash;
    Slot->Stamp = ++RetireClock;
    uint64_t MinPage = ~0ULL, MaxPage = 0;
    Entry.CodePages.ForEach([&](uint64_t P) {
      const uint64_t PN = P >> 12;
      MinPage = std::min(MinPage, PN);
      MaxPage = std::max(MaxPage, PN);
    });
    Slot->FirstPage = MinPage;
    Slot->LastPage = MaxPage;
    Slot->CodePages = Entry.CodePages.ToVector();
    Slot->Ranges = Entry.Ranges.ToVector();
  }

  void PurgeRetired(uint64_t Start, uint64_t Length, const LookupCacheWriteLockToken&) {
    if (Retired.empty() || !Length) {
      return;
    }
    const uint64_t FirstPage = Start >> 12;
    const uint64_t LastPage = (Start + Length - 1) >> 12;
    if (LastPage - FirstPage < PURGE_SLOTS) {
      const uint64_t Stamp = ++RetireClock;
      for (uint64_t Page = FirstPage; Page <= LastPage; Page++) {
        PurgeStamps[PurgeSlot(Page)] = Stamp;
      }
    } else {
      for (auto& R : Retired) {
        if (R.Address && R.FirstPage <= LastPage && FirstPage <= R.LastPage) {
          R.Address = 0;
        }
      }
    }
  }

  // Copies out the retired versions of Address that no purge has touched since their retirement. Returns how many.
  size_t FindRetired(uint64_t Address, RetiredBlock* Out, const LookupCacheBaseLockToken&) const {
    if (Retired.empty()) {
      return 0;
    }
    const RetiredBlock* Set = &Retired[GraveSet(Address) * GRAVE_WAYS];
    size_t Count = 0;
    bool Seen = false;
    for (size_t w = 0; w < GRAVE_WAYS; w++) {
      const auto& R = Set[w];
      if (R.Address != Address) {
        continue;
      }
      Seen = true;
      bool Purged = false;
      for (auto Page : R.CodePages) {
        Purged |= PurgeStamps[PurgeSlot(Page >> 12)] > R.Stamp;
      }
      if (!Purged) {
        Out[Count++] = R;
      } else {
        const_cast<GuestToHostMap*>(this)->HbFindPurged++;
      }
    }
    if (!Seen) {
      const_cast<GuestToHostMap*>(this)->HbFindMiss++;
    }
    return Count;
  }

  // Whether Page holds live translated code (and so is protected already): no protection changes to reinstate there
  bool PageHoldsCode(uint64_t Page, const LookupCacheBaseLockToken&) const {
    auto it = CodePages.find(Page >> 12);
    return it != CodePages.end() && !it->second.empty();
  }

  void DropRetired(uint64_t Address, uint64_t CodeHash, const LookupCacheWriteLockToken&) {
    if (Retired.empty()) {
      return;
    }
    RetiredBlock* Set = &Retired[GraveSet(Address) * GRAVE_WAYS];
    for (size_t w = 0; w < GRAVE_WAYS; w++) {
      if (Set[w].Address == Address && Set[w].CodeHash == CodeHash) {
        Set[w].Address = 0;
      }
    }
  }

  // Highball smc-precise: marks in Mask (FEX_PAGE_SIZE entries, zeroed by the caller) the guest instruction bytes of
  // every block compiled from Page, and returns whether [Start, Start + Length) overlaps any of them. A block whose
  // bytes are unknown counts as an overlap, so the caller falls back to invalidating the page.
  bool MarkPageCode(uint64_t Page, uint64_t Start, uint64_t Length, uint8_t* Mask, const LookupCacheReadLockToken&) const {
    auto it = CodePages.find(Page >> 12);
    if (it == CodePages.end()) {
      return false;
    }
    bool Touches = false;
    for (auto Address : it->second) {
      auto bit = BlockList.find(Address);
      if (bit == BlockList.end()) {
        continue;
      }
      if (bit->second.Ranges.empty()) {
        Touches = true;
        continue;
      }
      bit->second.Ranges.ForEach([&](const auto& Range) {
        const auto [RStart, RLength] = Range;
        if (RStart < Start + Length && Start < RStart + RLength) {
          Touches = true;
        }
        const uint64_t First = std::max(RStart, Page);
        const uint64_t Last = std::min(RStart + RLength, Page + FEXCore::Utils::FEX_PAGE_SIZE);
        for (uint64_t a = First; a < Last; a++) {
          Mask[a - Page] = 1;
        }
      });
    }
    return Touches;
  }

  void AddBlockLink(uint64_t GuestDestination, FEXCore::Context::ExitFunctionLinkData* HostLink,
                    const FEXCore::Context::BlockDelinkerFunc& delinker, const LookupCacheWriteLockToken&) {
    BlockLinks->insert({{GuestDestination, HostLink}, delinker});
  }

  bool AddBlockExecutableRange(const std::ranges::input_range auto& Addresses, uint64_t Start, uint64_t Length, const LookupCacheWriteLockToken&) {
    bool rv = false;

    for (auto CurrentPage = Start >> 12, EndPage = (Start + Length - 1) >> 12; CurrentPage <= EndPage; CurrentPage++) {
      fextl::vector<uint64_t>* VecPtr;
      if (CurrentPage == LastCodePage && LastCodePageVec) [[likely]] {
        VecPtr = LastCodePageVec;
      } else {
        VecPtr = &CodePages[CurrentPage];
        LastCodePage = CurrentPage;
        LastCodePageVec = VecPtr;
      }
      rv |= VecPtr->empty();
      VecPtr->insert(VecPtr->end(), Addresses.begin(), Addresses.end());
    }

    return rv;
  }

  void ClearCache(const LookupCacheWriteLockToken&);
};

class LookupCache {
public:
  struct LookupCacheEntry {
    uintptr_t HostCode;
    uintptr_t GuestCode;
  };

  LookupCache(FEXCore::Context::ContextImpl* CTX);
  ~LookupCache();

  // Swaps out the underlying GuestToHostMap and clears all associated caches.
  // This interface requires the previous CodeBuffer to be provided despite not using it. This ensures the shared write lock is still valid.
  void ChangeGuestToHostMapping([[maybe_unused]] CPU::CodeBuffer& Prev, GuestToHostMap& NewMap, const LookupCacheWriteLockToken& lk) {
    ClearThreadLocalCaches(lk);
    Shared = &NewMap;
  }

  // Highball: with the L2 cache off (its default), every branch the L1 cache has no entry for went through the C++ lookup
  // and its lock, ~90 ns. L1 is indexed by the low address bits and starts at 8k entries, so two targets 8 KB apart evict
  // each other. This table, at the end of the unused L2 memory just below L1, is indexed by a hash of the address and
  // probed by the dispatcher. Filled and invalidated together with L1.
  constexpr static size_t HASH_ENTRIES = 128 * 1024; // Must be a power of 2
  constexpr static size_t HASH_SHIFT = 17;
  constexpr static size_t HASH_SIZE = HASH_ENTRIES * sizeof(LookupCacheEntry);

  uintptr_t FindBlock(FEXCore::Core::InternalThreadState* Thread, uint64_t Address) {
    uint64_t Lookups = 1;
    if (Thread->CurrentFrame->HbHashHitBudget == 0) {
      Lookups = Thread->CurrentFrame->HbHashHitBudget = FEXCore::Core::CpuStateFrame::HB_HASH_HIT_BATCH;
    }

    // Try L1, no lock needed
    auto& L1Entry = reinterpret_cast<LookupCacheEntry*>(L1Pointer)[Address & L1PointerMask];
    if (L1Entry.GuestCode == Address) {
      return L1Entry.HostCode;
    }

    // L2 and L3 need to be locked
    uintptr_t HostPtr {};
    {
      std::optional<FEXCore::SHMStats::AccumulationBlock<uint64_t>> LockTime(
        Thread->ThreadStats ? &Thread->ThreadStats->AccumulatedCacheReadLockTime : nullptr);
      auto lk = Shared->AcquireReadLock();
      LockTime.reset();

      if (!DisableL2Cache()) {
        // Try L2
        const auto PageIndex = (Address & (VirtualMemSize - 1)) >> 12;
        const auto PageOffset = Address & (0x0FFF);

        const auto Pointers = reinterpret_cast<uintptr_t*>(PagePointer);
        auto LocalPagePointer = Pointers[PageIndex];

        // Do we a page pointer for this address?
        if (LocalPagePointer) {
          // Find there pointer for the address in the blocks
          auto BlockPointers = reinterpret_cast<LookupCacheEntry*>(LocalPagePointer);

          if (BlockPointers[PageOffset].GuestCode == Address) {
            L1Entry.GuestCode = Address;
            L1Entry.HostCode = BlockPointers[PageOffset].HostCode;
            HostPtr = L1Entry.HostCode;
          }
        }
      }

      if (!HostPtr) {
        // Try L3
        auto Entry = Shared->FindBlock(Address, lk);
        if (Entry) {
          CacheBlockMapping(Address, *Entry, false, lk);
          HostPtr = Entry->HostCode;
        }
      }
    }

    if (HostPtr && DynamicL1Cache()) {
      UpdateDynamicL1Stats(Thread, Address, HostPtr, Lookups);
    }

    FEXCORE_PROFILE_INSTANT_INCREMENT(Thread, AccumulatedCacheMissCount, 1);

    return HostPtr;
  }

  void UpdateDynamicL1Stats(FEXCore::Core::InternalThreadState* Thread, uint64_t GuestAddress, uint64_t HostCode, uint64_t Lookups) {
    // If host pointer was found in L2 or L3, then add it to the counter.
    // Keeping track not L1 misses, but specifically L2/L3 hits.
    L2L3CacheHits += Lookups;

    const auto CurrentTime = FEXCore::Utils::CounterClock::now();
    const auto Period = CurrentTime - LastPeriod;
    // Highball: don't wait out the period (it doubled once a second, 7 s to full size) when it is clearly too small
    if (Period >= SamplePeriod || (L2L3CacheHits >= CurrentL1Entries / 2 && CurrentL1Entries < MAX_L1_ENTRIES)) {
      // If larger than the sample period then check if we need to increase L1 cache size.
      const double AveragePerSecond = static_cast<double>(L2L3CacheHits) /
                                      static_cast<double>(std::max<int64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(Period).count(), 1)) * 1000.0;

      if (AveragePerSecond >= DynamicL1CacheIncreaseCountHeuristic()) {
        if (CurrentL1Entries < MAX_L1_ENTRIES) {
          // Entries whose address has the new mask bit set would be unreachable by InvalidateCache
          FEXCore::Allocator::VirtualDontNeed(reinterpret_cast<void*>(L1Pointer), CurrentL1Entries * sizeof(LookupCacheEntry), false);

          CurrentL1Entries <<= 1;
          L1PointerMask = CurrentL1Entries - 1;

          // Update the thread's L1 pointer mask to increase how much cache it uses.
          // Since we're in C-code, this is safe to update here.
          Thread->CurrentFrame->State.L1Mask = GetScaledL1PointerMask();

          // If L1 was just shrunk, then we just removed our cached entry. Add it back.
          AddL1Entry(GuestAddress, HostCode);
        }
      } else if (AveragePerSecond < DynamicL1CacheDecreaseCountHeuristic()) {
        if (CurrentL1Entries > MIN_L1_ENTRIES) {
          CurrentL1Entries >>= 1;
          L1PointerMask = CurrentL1Entries - 1;

          // Madvise the entries that we are dropping. Gives the memory back to the OS.
          LookupCacheEntry* FirstZeroL1Entry = &reinterpret_cast<LookupCacheEntry*>(L1Pointer)[CurrentL1Entries];
          size_t ZeroMemorySize = (MAX_L1_ENTRIES - CurrentL1Entries) * sizeof(LookupCacheEntry);
          FEXCore::Allocator::VirtualDontNeed(FirstZeroL1Entry, ZeroMemorySize, false);

          // Update the thread's L1 pointer mask to increase how much cache it uses.
          // Since we're in C-code, this is safe to update here.
          Thread->CurrentFrame->State.L1Mask = GetScaledL1PointerMask();
        }
      }

      // Update Last period to start again.
      LastPeriod = CurrentTime;
      L2L3CacheHits = 0;
    }
  }

  GuestToHostMap* Shared = nullptr;

  // Appends a list of Block {Address} to CodePages [Start, Start + Length)
  // Returns true if new pages are marked as containing code
  bool AddBlockExecutableRange(FEXCore::Core::InternalThreadState* Thread, auto& Addresses, uint64_t Start, uint64_t Length) {
    std::optional<FEXCore::SHMStats::AccumulationBlock<uint64_t>> LockTime(
      Thread->ThreadStats ? &Thread->ThreadStats->AccumulatedCacheWriteLockTime : nullptr);
    auto lk = Shared->AcquireWriteLock();
    LockTime.reset();

    return Shared->AddBlockExecutableRange(Addresses, Start, Length, lk);
  }

  // Adds to Guest -> Host code mapping
  void AddBlockMapping(FEXCore::Core::InternalThreadState* Thread, uint64_t Address, std::span<const uint64_t> CodePages, void* HostCode,
                       fextl::vector<std::pair<uint64_t, uint64_t>> Ranges = {}, uint64_t CodeHash = 0) {
    std::optional<FEXCore::SHMStats::AccumulationBlock<uint64_t>> LockTime(
      Thread->ThreadStats ? &Thread->ThreadStats->AccumulatedCacheWriteLockTime : nullptr);
    auto lk = Shared->AcquireWriteLock();
    LockTime.reset();

    const auto& Entry = Shared->AddBlockMapping(Address, CodePages, HostCode, std::move(Ranges), CodeHash, lk);

    // There is no need to update L1 or L2, they will get updated on first lookup
    // However, adding to L1 here increases performance
    CacheBlockMapping(Address, Entry, true, lk);
  }

  // Highball: batch-insert all entry points of a compiled unit under one write lock.
  void AddBlockMappings(FEXCore::Core::InternalThreadState* Thread, const auto& EntryPoints, std::span<const uint64_t> CodePages,
                        const fextl::vector<std::pair<uint64_t, uint64_t>>& Ranges, uint64_t CodeHash) {
    std::optional<FEXCore::SHMStats::AccumulationBlock<uint64_t>> LockTime(
      Thread->ThreadStats ? &Thread->ThreadStats->AccumulatedCacheWriteLockTime : nullptr);
    auto lk = Shared->AcquireWriteLock();
    LockTime.reset();

    for (const auto& [GuestAddr, HostAddr] : EntryPoints) {
      const auto& Entry = Shared->AddBlockMapping(GuestAddr, CodePages, HostAddr, Ranges, CodeHash, lk);
      CacheBlockMapping(GuestAddr, Entry, true, lk);
    }
  }

  // Highball smc-retire: puts a retired block back (its bytes verified by the caller) unless the map was cleared since
  // the lookup that found it (Generation), and frees its slot. Returns whether it was put back.
  bool ReinstateRetiredBlock(uint64_t Generation, const GuestToHostMap::RetiredBlock& R) {
    auto lk = Shared->AcquireWriteLock();
    if (Shared->ClearGeneration != Generation) {
      return false;
    }
    const auto& Entry = Shared->AddBlockMapping(R.Address, R.CodePages, reinterpret_cast<void*>(R.HostCode), R.Ranges, R.CodeHash, lk);
    Shared->DropRetired(R.Address, R.CodeHash, lk);
    CacheBlockMapping(R.Address, Entry, true, lk);
    return true;
  }

  // Invalidates L1/L2 for a given guest block
  void InvalidateCache(uint64_t Address, const LookupCacheWriteLockToken& lk) {
    // Do L1
    auto& L1Entry = reinterpret_cast<LookupCacheEntry*>(L1Pointer)[Address & L1PointerMask];
    if (L1Entry.GuestCode == Address) {
      L1Entry.GuestCode = 0;
      // Leave L1Entry.HostCode as is, so that concurrent lookups won't read a null pointer
      // This is a soft guarantee for cross thread invalidation, as atomics are not used
      // and it hasn't been thoroughly tested
    }

    if (DisableL2Cache()) {
      auto& HashEntry = GetHashEntry(Address);
      if (HashEntry.GuestCode == Address) {
        HashEntry.GuestCode = 0;
      }
    }

    if (!DisableL2Cache()) {
      // Do full map
      Address = Address & (VirtualMemSize - 1);
      uint64_t PageOffset = Address & (0x0FFF);
      Address >>= 12;

      uintptr_t* Pointers = reinterpret_cast<uintptr_t*>(PagePointer);
      uint64_t LocalPagePointer = Pointers[Address];
      if (!LocalPagePointer) {
        // Page for this code didn't even exist, nothing to do
        return;
      }

      // Page exists, just set the offset to zero
      auto BlockPointers = reinterpret_cast<LookupCacheEntry*>(LocalPagePointer);
      BlockPointers[PageOffset].GuestCode = 0;
      BlockPointers[PageOffset].HostCode = 0;
    }
  }

  // Invalidates all L1/L2 entries for all guest block that intersect the given range
  bool InvalidateCacheRange(uint64_t Start, uint64_t Length) {
    const uint64_t FirstPage = Start >> 12;
    const uint64_t LastPage = (Start + Length - 1) >> 12;
    if (CachePageFilterEnabled() && Length && LastPage >= FirstPage && LastPage - FirstPage < 8) {
      bool PossiblyCached = false;
      for (uint64_t Page = FirstPage; Page <= LastPage; ++Page) {
        const uint64_t Bit = CachePageFilterBit(Page);
        PossiblyCached |= (CachedPageFilter[Bit >> 6].load(std::memory_order_relaxed) & (1ULL << (Bit & 63))) != 0;
      }
      if (!PossiblyCached) {
        return false;
      }
    }
    auto lk = Shared->AcquireWriteLock();

    auto lower = CachedCodePages.lower_bound(Start >> 12);
    auto upper = CachedCodePages.upper_bound((Start + Length - 1) >> 12);

    for (auto it = lower; it != upper; it++) {
      for (const auto& Entry : it->second) {
        InvalidateCache(Entry, lk);
      }
    }
    bool ret = upper != lower;
    CachedCodePages.erase(lower, upper);
    LastCachedPage = ~0ULL;
    LastCachedPageSet = nullptr;
    return ret;
  }

  void AddBlockLink(uint64_t GuestDestination, FEXCore::Context::ExitFunctionLinkData* HostLink,
                    const FEXCore::Context::BlockDelinkerFunc& delinker, const LookupCacheWriteLockToken& lk) {
    Shared->AddBlockLink(GuestDestination, HostLink, delinker, lk);
  }

  void ClearCache(const LookupCacheWriteLockToken&);
  void ClearL2Cache(const LookupCacheBaseLockToken&);
  void ClearThreadLocalCaches(const LookupCacheWriteLockToken&);

  uintptr_t GetL1Pointer() const {
    return L1Pointer;
  }
  uintptr_t GetScaledL1PointerMask() const {
    return L1PointerMask << FEXCore::ilog2(sizeof(LookupCache::LookupCacheEntry));
  }
  uintptr_t GetPagePointer() const {
    return PagePointer;
  }
  uintptr_t GetVirtualMemorySize() const {
    return VirtualMemSize;
  }

  // This needs to be taken before reads or writes to L2, L3, CodePages,
  // and before writes to L1. Concurrent access from a thread that this LookupCache doesn't belong to
  // may only happen during cross thread invalidation (::Erase).
  // All other operations must be done from the owning thread.
  // Some care is taken so that L1 lookups can be done without locks, and even tearing is unlikely to lead to a crash.
  // This approach has not been fully vetted yet.
  // Also note that L1 lookups might be inlined in the JIT Dispatcher and/or block ends.
  auto AcquireWriteLock() {
    return Shared->AcquireWriteLock();
  }

private:
  LookupCacheEntry& GetHashEntry(uint64_t Address) {
    return reinterpret_cast<LookupCacheEntry*>(L1Pointer - HASH_SIZE)[(Address ^ (Address >> HASH_SHIFT)) & (HASH_ENTRIES - 1)];
  }

  void AddL1Entry(uint64_t GuestAddress, uint64_t HostCode) {
    auto& L1Entry = reinterpret_cast<LookupCacheEntry*>(L1Pointer)[GuestAddress & L1PointerMask];
    L1Entry.GuestCode = GuestAddress;
    L1Entry.HostCode = HostCode;
  }

  void CacheBlockMapping(uint64_t Address, const GuestToHostMap::BlockEntry& Entry, bool L1Only, const LookupCacheBaseLockToken& lk) {
    Entry.CodePages.ForEach([&](uint64_t CodePage) {
      const uint64_t PageNum = CodePage >> 12;
      if (CachePageFilterEnabled()) {
        const uint64_t Bit = CachePageFilterBit(PageNum);
        CachedPageFilter[Bit >> 6].fetch_or(1ULL << (Bit & 63), std::memory_order_relaxed);
      }
      if (PageNum == LastCachedPage && LastCachedPageSet) [[likely]] {
        LastCachedPageSet->insert(Address);
      } else {
        auto& Set = CachedCodePages[PageNum];
        LastCachedPage = PageNum;
        LastCachedPageSet = &Set;
        Set.insert(Address);
      }
    });

    // Do L1
    AddL1Entry(Address, Entry.HostCode);

    if (DisableL2Cache()) {
      auto& HashEntry = GetHashEntry(Address);
      HashEntry.GuestCode = Address;
      HashEntry.HostCode = Entry.HostCode;
    }

    if (!DisableL2Cache() && !L1Only) {
      // Do ful map
      auto FullAddress = Address;
      Address = Address & (VirtualMemSize - 1);

      uint64_t PageOffset = Address & (0x0FFF);
      Address >>= 12;

      uintptr_t* Pointers = reinterpret_cast<uintptr_t*>(PagePointer);
      uint64_t LocalPagePointer = Pointers[Address];
      if (!LocalPagePointer) {
        // We don't have a page pointer for this address
        // Allocate one now if we can
        uintptr_t NewPageBacking = AllocateBackingForPage();
        if (!NewPageBacking) {
          // Couldn't allocate, clear L2 and retry
          ClearL2Cache(lk);
          CacheBlockMapping(FullAddress, Entry, false, lk);
          return;
        }
        Pointers[Address] = NewPageBacking;
        LocalPagePointer = NewPageBacking;
      }

      // Add the new pointer to the page block
      auto BlockPointers = reinterpret_cast<LookupCacheEntry*>(LocalPagePointer);

      // This silently replaces existing mappings
      BlockPointers[PageOffset].GuestCode = FullAddress;
      BlockPointers[PageOffset].HostCode = Entry.HostCode;
    }
  }

  uintptr_t AllocateBackingForPage() {
    uintptr_t NewBase = AllocateOffset;
    uintptr_t NewEnd = AllocateOffset + SIZE_PER_PAGE;

    if (NewEnd >= CODE_SIZE) {
      // We ran out of block backing space. Need to clear the block cache and tell the JIT cores to clear their caches as well
      // Tell whatever is calling this that it needs to do it.
      return 0;
    }

    AllocateOffset = NewEnd;
    return PageMemory + NewBase;
  }

  static bool CachePageFilterEnabled() {
#ifdef ARCHITECTURE_arm64ec
    static const bool Enabled = [] {
      const char* Setting = std::getenv("HB_FEX_SMC_CACHE_FILTER");
      return Setting && Setting[0] == '1';
    }();
    return Enabled;
#else
    return false;
#endif
  }

  static uint64_t CachePageFilterBit(uint64_t Page) {
    return (Page * 0x9E3779B97F4A7C15ULL) >> 48;
  }

  // Bits are set before publishing a cached page and never cleared during this cache's lifetime.
  // Collisions and old pages can only request an unnecessary normal invalidation.
  std::array<std::atomic<uint64_t>, 1024> CachedPageFilter {};

  // Maps from a page index to all blocks in the page that have at some point been fetched into L1/L2
  fextl::map<uint64_t, fextl::robin_set<uint64_t>> CachedCodePages;
  uint64_t LastCachedPage {~0ULL};
  fextl::robin_set<uint64_t>* LastCachedPageSet {nullptr};

  uintptr_t PagePointer;
  uintptr_t PageMemory;
  uintptr_t L1Pointer;
  uintptr_t L1PointerMask;

  size_t TotalCacheSize;

  // Start with 8k entries in L1 to give 128KB of L1 cache to each thread.
  // Max out at 1 million entries to give each thread 16MB of L1 cache maximum.
  constexpr static size_t MIN_L1_ENTRIES = 8 * 1024;        // Must be a power of 2
  constexpr static size_t MAX_L1_ENTRIES = 1 * 1024 * 1024; // Must be a power of 2

  constexpr static size_t CODE_SIZE = 128 * 1024 * 1024;
  constexpr static size_t SIZE_PER_PAGE = FEXCore::Utils::FEX_PAGE_SIZE * sizeof(LookupCacheEntry);
  constexpr static size_t MAX_L1_SIZE = MAX_L1_ENTRIES * sizeof(LookupCacheEntry);

  size_t AllocateOffset {};

  FEXCore::Context::ContextImpl* ctx;
  uint64_t VirtualMemSize {};

  size_t CurrentL1Entries = MIN_L1_ENTRIES;
  uint64_t L2L3CacheHits {};
  FEXCore::Utils::CounterClock::time_point LastPeriod {};
  constexpr static std::chrono::seconds SamplePeriod {1};
  FEX_CONFIG_OPT(DynamicL1CacheIncreaseCountHeuristic, DYNAMICL1CACHEINCREASECOUNTHEURISTIC);
  FEX_CONFIG_OPT(DynamicL1CacheDecreaseCountHeuristic, DYNAMICL1CACHEDECREASECOUNTHEURISTIC);

  FEX_CONFIG_OPT(DynamicL1Cache, DYNAMICL1CACHE);
  FEX_CONFIG_OPT(DisableL2Cache, DISABLEL2CACHE);
};
} // namespace FEXCore
