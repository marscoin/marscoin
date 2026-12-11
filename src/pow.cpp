// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <config/bitcoin-config.h> // IWYU pragma: keep

#include <pow.h>

#include <arith_uint256.h>
#include <bignum.h>
#include <chain.h>
#include <cassert>
#include <logging.h>
#include <primitives/pureheader.h>
#include <primitives/block.h>
#include <streams.h>
#include <uint256.h>

#ifdef ENABLE_RANDOMX_VENDOR
#include <randomx_wrapper.h>

#include <mutex>
#endif

namespace {

#ifdef ENABLE_RANDOMX_VENDOR
struct RandomXCacheSlot {
    randomx::CacheHandle handle;
    uint256 key;
    uint64_t last_used{0};
    bool has_cache{false};
};

template <size_t NSlots>
struct RandomXCachePool {
    std::array<RandomXCacheSlot, NSlots> slots;
    uint64_t clock{0};
    std::mutex mutex;
};

// Validation keeps a 2-slot LRU cache (current + previous epoch per
// doc/quantum-randomx-key-binding-v1.md) to prevent single-slot cache thrashing
// across epoch transitions and historical header checks. Local mining keeps its
// own separate cache and mutex so mining never starves validation.
RandomXCachePool<2> g_randomx_cache;
RandomXCachePool<1> g_randomx_mining_cache;

template <size_t NSlots>
std::optional<uint256> HashWithRandomXPool(RandomXCachePool<NSlots>& pool, const uint256& key, Span<const unsigned char> input)
{
    std::array<unsigned char, 32> hash_out{};
    std::string error;
    std::lock_guard<std::mutex> lock(pool.mutex);

    size_t target = 0;
    bool hit = false;
    for (size_t i = 0; i < NSlots; ++i) {
        if (pool.slots[i].has_cache && pool.slots[i].key == key) {
            target = i;
            hit = true;
            break;
        }
    }
    if (!hit) {
        // Choose first empty slot, or least-recently-used slot.
        for (size_t i = 0; i < NSlots; ++i) {
            if (!pool.slots[i].has_cache) {
                target = i;
                break;
            }
            if (pool.slots[i].last_used < pool.slots[target].last_used) {
                target = i;
            }
        }
        auto& slot = pool.slots[target];
        if (!randomx::InitCache(slot.handle, Span<const unsigned char>(key.begin(), key.size()), error)) {
            LogError("%s: randomx cache init failed: %s\n", __func__, error);
            slot.has_cache = false;
            return std::nullopt;
        }
        slot.key = key;
        slot.has_cache = true;
    }

    auto& slot = pool.slots[target];
    slot.last_used = ++pool.clock;
    if (!randomx::HashOnce(slot.handle, input, hash_out, error)) {
        LogError("%s: randomx hash failed: %s\n", __func__, error);
        return std::nullopt;
    }
    return uint256{Span<const unsigned char>(hash_out.data(), hash_out.size())};
}
#endif

struct Binary53 {
    uint64_t mantissa{0}; // Normalized: 2^52 <= mantissa < 2^53
    int exp{0};           // Exact value is mantissa * 2^exp
};

//! Round exact positive rational (num / den) * 2^extra_pow2 to IEEE-754 binary64
//! (53-bit significand, round-to-nearest ties-to-even) using pure unsigned integer
//! arithmetic (no float/double/long double; zero platform or compiler variance).
Binary53 RoundRatioToBinary53(const arith_uint256& num, const arith_uint256& den, int extra_pow2 = 0)
{
    assert(num > 0 && den > 0);
    int e = static_cast<int>(num.bits()) - static_cast<int>(den.bits());
    if (e >= 0) {
        if (num < (den << e)) --e;
    } else {
        if ((num << (-e)) < den) --e;
    }

    int shift = e - 52;
    arith_uint256 dividend;
    arith_uint256 divisor;
    if (shift >= 0) {
        dividend = num;
        divisor = den << shift;
    } else {
        dividend = num << (-shift);
        divisor = den;
    }

    arith_uint256 q = dividend;
    q /= divisor;
    const arith_uint256 r = dividend - (q * divisor);
    const arith_uint256 twice_r = r << 1;
    if (twice_r > divisor || (twice_r == divisor && (q.GetLow64() & 1U) != 0U)) {
        ++q;
        if (q.GetLow64() == (uint64_t{1} << 53)) {
            q >>= 1;
            ++shift;
        }
    }
    return Binary53{q.GetLow64(), shift + extra_pow2};
}

//! Pure-integer replacement for DarkGravityWave2's historical floating-point
//! timespan calculation (WO-011 / MQ-52). Eliminates the 9-block cross-platform
//! divergence between 64-bit long double (arm64 macOS / Windows x64) and 80-bit/128-bit
//! long double (Linux); verified bit-identical across all 5,999 historical mainnet
//! blocks 120000..125998 (below checkpoint 150000; synthetic edge inputs outside
//! historical mainnet may differ from legacy x87 rounding by 1 ULP, L3).
int64_t ComputeDGW2ActualTimespan(int64_t count_blocks, int64_t target_spacing,
                                  int64_t block_time_avg, int64_t block_time_sum2,
                                  int64_t block_time_count2)
{
    assert(count_blocks > 0 && count_blocks <= 140);
    assert(target_spacing == 123);
    assert(block_time_count2 > 0 && block_time_count2 <= 140);

    const int64_t target_timespan = count_blocks * target_spacing;
    const int64_t min_timespan = target_timespan / 3; // Exact: 123 == 3 * 41
    const int64_t max_timespan = target_timespan * 3;

    // Exact IEEE-754 binary64 values of literals 0.7 and 0.3 scaled by 2^54:
    //   double(0.7) = 3152519739159347 / 2^52 = 12610078956637388 / 2^54
    //   double(0.3) = 5404319552844595 / 2^54
    constexpr uint64_t C07_SCALED{12610078956637388ULL};
    constexpr uint64_t C03_SCALED{5404319552844595ULL};

    auto abs_u64 = [](int64_t v) -> uint64_t {
        return v < 0 ? (uint64_t{0} - static_cast<uint64_t>(v)) : static_cast<uint64_t>(v);
    };

    arith_uint256 pos{0}, neg{0};
    const arith_uint256 term1 = arith_uint256{C07_SCALED} * arith_uint256{abs_u64(block_time_avg)} *
                                arith_uint256{static_cast<uint64_t>(block_time_count2)};
    if (block_time_avg >= 0) pos += term1; else neg += term1;
    const arith_uint256 term2 = arith_uint256{C03_SCALED} * arith_uint256{abs_u64(block_time_sum2)};
    if (block_time_sum2 >= 0) pos += term2; else neg += term2;

    if (pos <= neg) {
        return min_timespan;
    }
    const arith_uint256 num_sa = pos - neg;
    const arith_uint256 den_sa = arith_uint256{static_cast<uint64_t>(block_time_count2)} << 54;

    // Early bounds guarantee all subsequent intermediate values fit well within 128 bits.
    if (num_sa <= den_sa) {
        return min_timespan;
    }
    if (num_sa >= den_sa * arith_uint256{370}) {
        return max_timespan;
    }

    const Binary53 smart_avg = RoundRatioToBinary53(num_sa, den_sa);
    const Binary53 shift = RoundRatioToBinary53(
        arith_uint256{static_cast<uint64_t>(target_spacing)},
        arith_uint256{smart_avg.mantissa},
        -smart_avg.exp);
    const Binary53 f_actual = RoundRatioToBinary53(
        arith_uint256{static_cast<uint64_t>(target_timespan)},
        arith_uint256{shift.mantissa},
        -shift.exp);

    int64_t actual_timespan{0};
    if (f_actual.exp >= 0) {
        if (f_actual.exp >= 10) {
            return max_timespan;
        }
        actual_timespan = static_cast<int64_t>(f_actual.mantissa << f_actual.exp);
    } else if (f_actual.exp > -64) {
        actual_timespan = static_cast<int64_t>(f_actual.mantissa >> (-f_actual.exp));
    }

    if (actual_timespan < min_timespan) return min_timespan;
    if (actual_timespan > max_timespan) return max_timespan;
    return actual_timespan;
}

} // namespace

unsigned int DarkGravityWave2(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params& params) {
    /* current difficulty formula, darkcoin - DarkGravity v2, written by Evan Duffield - evan@darkcoin.io */
    const CBlockIndex *BlockLastSolved = pindexLast;
    const CBlockIndex *BlockReading = pindexLast;
    const CBlockHeader *BlockCreating = pblock;
    BlockCreating = BlockCreating;
    int64_t nBlockTimeAverage = 0;
    int64_t nBlockTimeAveragePrev = 0;
    int64_t nBlockTimeCount = 0;
    int64_t nBlockTimeSum2 = 0;
    int64_t nBlockTimeCount2 = 0;
    int64_t LastBlockTime = 0;
    int64_t PastBlocksMin = 14;
    int64_t PastBlocksMax = 140;
    int64_t CountBlocks = 0;
    CBigNum PastDifficultyAverage;
    CBigNum PastDifficultyAveragePrev;
    int64_t nTargetSpacing = 123; //Marscoin: 2 Mars-minutes. 1 Mars-second is 61.649486615 seconds

    if (BlockLastSolved == NULL || BlockLastSolved->nHeight == 0 || BlockLastSolved->nHeight < PastBlocksMin) { return CBigNum(params.powLimit).GetCompact(); }

    for (unsigned int i = 1; BlockReading && BlockReading->nHeight > 0; i++) {
        if (PastBlocksMax > 0 && i > PastBlocksMax) { break; }
        CountBlocks++;

        if(CountBlocks <= PastBlocksMin)
        {
            if (CountBlocks == 1) {
                PastDifficultyAverage.SetCompact(BlockReading->nBits);
            }
            else
            {
                PastDifficultyAverage = ( ( CBigNum().SetCompact(BlockReading->nBits) - PastDifficultyAveragePrev) / CountBlocks) + PastDifficultyAveragePrev; 
            }
            PastDifficultyAveragePrev = PastDifficultyAverage;
        }

        if(LastBlockTime > 0){
            int64_t Diff = (LastBlockTime - BlockReading->GetBlockTime());
            if(nBlockTimeCount <= PastBlocksMin) {
                nBlockTimeCount++;

                if (nBlockTimeCount == 1) { nBlockTimeAverage = Diff; }
                else { nBlockTimeAverage = ((Diff - nBlockTimeAveragePrev) / nBlockTimeCount) + nBlockTimeAveragePrev; }
                nBlockTimeAveragePrev = nBlockTimeAverage;
            }
            nBlockTimeCount2++;
            nBlockTimeSum2 += Diff;
        }
        LastBlockTime = BlockReading->GetBlockTime();

        if (BlockReading->pprev == NULL) { assert(BlockReading); break; }
        BlockReading = BlockReading->pprev;
    }

    CBigNum bnNew(PastDifficultyAverage);
    if (nBlockTimeCount != 0 && nBlockTimeCount2 != 0) {
            const int64_t nTargetTimespan = CountBlocks * nTargetSpacing;
            const int64_t nActualTimespan = ComputeDGW2ActualTimespan(
                CountBlocks, nTargetSpacing, nBlockTimeAverage, nBlockTimeSum2, nBlockTimeCount2);

            // Retarget
            bnNew *= nActualTimespan;
            bnNew /= nTargetTimespan;
    }

    if (bnNew > CBigNum(params.powLimit)) {
        bnNew = CBigNum(params.powLimit);
    }

    return bnNew.GetCompact();
}


unsigned int DarkGravityWave3(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params& params) {
    /* current difficulty formula, darkcoin - DarkGravity v3, written by Evan Duffield - evan@darkcoin.io */
    const CBlockIndex *BlockLastSolved = pindexLast;
    const CBlockIndex *BlockReading = pindexLast;
    const CBlockHeader *BlockCreating = pblock;
    BlockCreating = BlockCreating;
    int64_t nActualTimespan = 0;
    int64_t LastBlockTime = 0;
    int64_t PastBlocksMin = 24;
    int64_t PastBlocksMax = 24;
    int64_t CountBlocks = 0;
    CBigNum PastDifficultyAverage;
    CBigNum PastDifficultyAveragePrev;
    int64_t nTargetSpacing = params.nPowTargetSpacing;
    int64_t nTargetTimespan = 88775; // Marscoin: 1 Mars-day has 88775 seconds
    nTargetSpacing = 123; // Marscoin: 2 Mars-minutes. 1 Mars-second is 61.649486615 seconds

    if (BlockLastSolved == NULL || BlockLastSolved->nHeight == 0 || BlockLastSolved->nHeight < PastBlocksMin) {
        return CBigNum(params.powLimit).GetCompact();
    }

    for (unsigned int i = 1; BlockReading && BlockReading->nHeight > 0; i++) {
        if (PastBlocksMax > 0 && i > PastBlocksMax) { break; }
        CountBlocks++;

        if(CountBlocks <= PastBlocksMin) {
            if (CountBlocks == 1) {
                PastDifficultyAverage.SetCompact(BlockReading->nBits);
            } else {
                PastDifficultyAverage = ((PastDifficultyAveragePrev * CountBlocks) + (CBigNum().SetCompact(BlockReading->nBits))) / (CountBlocks + 1);
            }
            PastDifficultyAveragePrev = PastDifficultyAverage;
        }

        if(LastBlockTime > 0){
            int64_t Diff = (LastBlockTime - BlockReading->GetBlockTime());
            nActualTimespan += Diff;
        }
        LastBlockTime = BlockReading->GetBlockTime();

        if (BlockReading->pprev == NULL) { assert(BlockReading); break; }
        BlockReading = BlockReading->pprev;
    }

    CBigNum bnNew(PastDifficultyAverage);
    CBigNum bnPowLimit(params.powLimit);
    if (bnNew == 0 || bnNew > bnPowLimit) {
        return bnPowLimit.GetCompact();
    }

    nTargetTimespan = CountBlocks * nTargetSpacing;
    if (nActualTimespan < nTargetTimespan / 3)
        nActualTimespan = nTargetTimespan / 3;
    if (nActualTimespan > nTargetTimespan * 3)
        nActualTimespan = nTargetTimespan * 3;

    // Retarget
    bnNew *= nActualTimespan;
    bnNew /= nTargetTimespan;

    if (bnNew > CBigNum(params.powLimit)) {
        bnNew = CBigNum(params.powLimit);
    }

    return bnNew.GetCompact();
}

unsigned int GravityAsert(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params& params) {

    // Check if we're at the genesis block or before the anchor block
    if (pindexLast == NULL || pindexLast->nHeight < params.nASERTAnchor) {
        return CBigNum(params.powLimit).GetCompact();
    }

    // Find the anchor block. GetAncestor follows the skip list; walking back
    // one block at a time cost one step per block since the anchor, for every
    // header and block checked (over 570,000 steps per block on mainnet in
    // 2026, and growing).
    const CBlockIndex* pindexAnchor = pindexLast->GetAncestor(params.nASERTAnchor);
    if (pindexAnchor == nullptr) {
        return CBigNum(params.powLimit).GetCompact();
    }

    // Calculate time and height differences
    int64_t nTimeDiff = pindexLast->GetBlockTime() - pindexAnchor->GetBlockTime();
    int64_t nHeightDiff = pindexLast->nHeight - pindexAnchor->nHeight;

    // Get the anchor block target
    CBigNum bnAnchorTarget;
    bnAnchorTarget.SetCompact(pindexAnchor->nBits);

    // Calculate the exponent
    int64_t exponent = ((nTimeDiff - params.nASERTSpacing * (nHeightDiff + 1)) * 65536) / params.nASERTHalfLife;

    // Decompose exponent into integer and fractional parts
    int64_t shifts = exponent >> 16;
    uint16_t frac = (uint16_t)exponent;

    // Calculate the factor for the fractional part
    uint64_t factor = 65536ULL + ((195766423245049ULL * frac + 971821376ULL * frac * frac +
                                   5127ULL * frac * frac * frac + (1ULL << 47)) >> 48);

    // Calculate next target
    CBigNum bnNext = bnAnchorTarget * factor;

    // Apply the integer shifts
    shifts -= 16;
    if (shifts < 0) {
        bnNext >>= -shifts;
    } else if (shifts > 0) {
        bnNext <<= shifts;
    }

    // Ensure the result is within bounds
    CBigNum bnPowLimit = CBigNum(params.powLimit);
    if (bnNext > bnPowLimit) {
        bnNext = bnPowLimit;
    }
    if (bnNext == 0) {
        bnNext = 1;
    }

    return bnNext.GetCompact();
}

unsigned int GetNextWorkRequired_V1(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params& params)
{
    assert(pindexLast != nullptr);
    unsigned int nProofOfWorkLimit = UintToArith256(params.powLimit).GetCompact();

    int nHeight = pindexLast->nHeight + 1;
    int nForkOne = 14260;
    int nForkTwo = 70000;
    int64_t nTargetSpacing = params.nPowTargetSpacing;
    int64_t nTargetTimespan = params.nPowTargetTimespan;
    int64_t nInterval = nTargetTimespan / nTargetSpacing;

    //update timeparams per fork
    if (nHeight >= nForkOne) {
        nTargetTimespan = 88775;
    }
    if (nHeight >= nForkTwo) {
        nTargetTimespan = 88775;
        nTargetSpacing = 123;
        nInterval = nTargetTimespan / nTargetSpacing;
    }

    // Only change once per difficulty adjustment interval
    if ((pindexLast->nHeight+1) % nInterval != 0)
    {
        if (params.fPowAllowMinDifficultyBlocks)
        {
            // Special difficulty rule for testnet:
            // If the new block's timestamp is more than 2* 10 minutes
            // then allow mining of a min-difficulty block.
            if (pblock->GetBlockTime() > pindexLast->GetBlockTime() + nTargetSpacing*2)
                return nProofOfWorkLimit;
            else
            {
                // Return the last non-special-min-difficulty-rules-block
                const CBlockIndex* pindex = pindexLast;
                while (pindex->pprev && pindex->nHeight % nInterval != 0 && pindex->nBits == nProofOfWorkLimit)
                    pindex = pindex->pprev;
                return pindex->nBits;
            }
        }
        return pindexLast->nBits;
    }

    // Go back by what we want to be 14 days worth of blocks
    // Litecoin: This fixes an issue where a 51% attack can change difficulty at will.
    // Go back the full period unless it's the first retarget after genesis. Code courtesy of Art Forz
    int blockstogoback = nInterval-1;
    if ((pindexLast->nHeight+1) != nInterval)
        blockstogoback = nInterval;

    // Go back by what we want to be 14 days worth of blocks
    const CBlockIndex* pindexFirst = pindexLast;
    for (int i = 0; pindexFirst && i < blockstogoback; i++)
        pindexFirst = pindexFirst->pprev;
    assert(pindexFirst);

    // Limit adjustment step
    int64_t nActualTimespan = pindexLast->GetBlockTime() - pindexFirst->GetBlockTime();
    if (nActualTimespan < nTargetTimespan/4)
        nActualTimespan = nTargetTimespan/4;
    if (nActualTimespan > nTargetTimespan*4)
        nActualTimespan = nTargetTimespan*4;

    // Retarget
    arith_uint256 bnNew;
    arith_uint256 bnOld;
    bnNew.SetCompact(pindexLast->nBits);
    bnOld = bnNew;
    // Marscoin: intermediate uint256 can overflow by 1 bit
    bool fShift = bnNew.bits() > 235;
    if (fShift)
        bnNew >>= 1;
    bnNew *= nActualTimespan;
    bnNew /= nTargetTimespan;
    if (fShift)
        bnNew <<= 1;

    if (bnNew > UintToArith256(params.powLimit))
        bnNew = UintToArith256(params.powLimit);

    return bnNew.GetCompact();
}

unsigned int GetNextWorkRequired(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params& params) {
    // Chains without retargeting (regtest) keep the previous block's difficulty.
    if (params.fPowNoRetargeting) return pindexLast->nBits;
    if (params.fPowAlwaysAsert) return GravityAsert(pindexLast, pblock, params);

    int nHeight = pindexLast->nHeight+1;
    if (nHeight >= 120000 && nHeight < 125999) {
        return DarkGravityWave2(pindexLast, pblock, params);
    } else if (nHeight >= 126000 && nHeight < 2999999) {
        return DarkGravityWave3(pindexLast, pblock, params);
    } else if (nHeight >= 2999999) {
        return GravityAsert(pindexLast, pblock, params);
    }
    return GetNextWorkRequired_V1(pindexLast, pblock, params);
}

unsigned int CalculateNextWorkRequired(const CBlockIndex* pindexLast, int64_t nFirstBlockTime, const Consensus::Params&)
{
    //required so tests dont fail compilation with undefined reference
    return 0;
}

// Check that on difficulty adjustments, the new difficulty does not increase
// or decrease beyond the permitted limits.
bool PermittedDifficultyTransition(const Consensus::Params& params, int64_t height, uint32_t old_nbits, uint32_t new_nbits)
{
    if (params.fPowAllowMinDifficultyBlocks) return true;

    if (height % params.DifficultyAdjustmentInterval() == 0) {
        int64_t smallest_timespan = params.nPowTargetTimespan/4;
        int64_t largest_timespan = params.nPowTargetTimespan*4;

        const arith_uint256 pow_limit = UintToArith256(params.powLimit);
        arith_uint256 observed_new_target;
        observed_new_target.SetCompact(new_nbits);

        // Calculate the largest difficulty value possible:
        arith_uint256 largest_difficulty_target;
        largest_difficulty_target.SetCompact(old_nbits);
        largest_difficulty_target *= largest_timespan;
        largest_difficulty_target /= params.nPowTargetTimespan;

        if (largest_difficulty_target > pow_limit) {
            largest_difficulty_target = pow_limit;
        }

        // Round and then compare this new calculated value to what is
        // observed.
        arith_uint256 maximum_new_target;
        maximum_new_target.SetCompact(largest_difficulty_target.GetCompact());
        if (maximum_new_target < observed_new_target) return false;

        // Calculate the smallest difficulty value possible:
        arith_uint256 smallest_difficulty_target;
        smallest_difficulty_target.SetCompact(old_nbits);
        smallest_difficulty_target *= smallest_timespan;
        smallest_difficulty_target /= params.nPowTargetTimespan;

        if (smallest_difficulty_target > pow_limit) {
            smallest_difficulty_target = pow_limit;
        }

        // Round and then compare this new calculated value to what is
        // observed.
        arith_uint256 minimum_new_target;
        minimum_new_target.SetCompact(smallest_difficulty_target.GetCompact());
        if (minimum_new_target > observed_new_target) return false;
    } else if (old_nbits != new_nbits) {
        return false;
    }
    return true;
}

// Bypasses the actual proof of work check during fuzz testing with a simplified validation checking whether
// the most significant bit of the last byte of the hash is set.
bool CheckProofOfWork(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    //if constexpr (G_FUZZING) return (hash.data()[31] & 0x80) == 0;
    return CheckProofOfWorkImpl(hash, nBits, params);
}

bool IsProofOfWorkSupported(const Consensus::Params& params)
{
#ifdef ENABLE_RANDOMX_VENDOR
    return true;
#else
    return !params.fPowUseRandomX;
#endif
}

std::optional<uint256> GetRandomXHash(const CPureBlockHeader& header, const uint256& key, PowHashCache cache)
{
#ifndef ENABLE_RANDOMX_VENDOR
    return std::nullopt;
#else
    DataStream input_stream;
    input_stream << header;

    if (cache == PowHashCache::MINING) {
        return HashWithRandomXPool(g_randomx_mining_cache, key, MakeUCharSpan(input_stream));
    }
    return HashWithRandomXPool(g_randomx_cache, key, MakeUCharSpan(input_stream));
#endif
}

std::optional<uint256> GetProofOfWorkHash(const CPureBlockHeader& header, const Consensus::Params& params, PowHashCache cache)
{
    if (!params.fPowUseRandomX) {
        return header.GetPoWHash();
    }
    // Before RandomX key binding, the key is the hashed header's own
    // hashPrevBlock (for an auxpow block, the parent header's).
    return GetRandomXHash(header, header.hashPrevBlock, cache);
}

int RandomXSeedHeight(int height, const Consensus::Params& params)
{
    const int epoch{params.nRandomXSeedEpoch};
    const int lag{params.nRandomXSeedLag};
    if (height <= epoch + lag) return 0;
    return (height - lag - 1) & ~(epoch - 1);
}

uint256 GetRandomXSeedKey(const CBlockIndex& prev, const Consensus::Params& params)
{
    const CBlockIndex* seed{prev.GetAncestor(RandomXSeedHeight(prev.nHeight + 1, params))};
    assert(seed);
    return seed->GetBlockHash();
}

bool IsValidCompactTarget(unsigned int nBits, const Consensus::Params& params)
{
    bool fNegative;
    bool fOverflow;
    arith_uint256 bnTarget;
    bnTarget.SetCompact(nBits, &fNegative, &fOverflow);
    return !(fNegative || bnTarget == 0 || fOverflow || bnTarget > UintToArith256(params.powLimit));
}

bool CheckProofOfWorkWithKey(const CPureBlockHeader& header, unsigned int nBits, const uint256& key, const Consensus::Params& params, PowHashCache cache)
{
    // Validate nBits target range BEFORE invoking expensive RandomX cache init/hashing (P2-1).
    if (!IsValidCompactTarget(nBits, params)) return false;
    // A header whose proof-of-work hash cannot be computed is invalid.
    const std::optional<uint256> pow_hash{GetRandomXHash(header, key, cache)};
    if (!pow_hash) return false;
    return CheckProofOfWork(*pow_hash, nBits, params);
}

bool CheckProofOfWork(const CPureBlockHeader& header, unsigned int nBits, const Consensus::Params& params, PowHashCache cache)
{
    // Validate nBits target range BEFORE invoking expensive RandomX cache init/hashing (P2-1).
    if (!IsValidCompactTarget(nBits, params)) return false;
    // A header whose proof-of-work hash cannot be computed is invalid.
    const std::optional<uint256> pow_hash{GetProofOfWorkHash(header, params, cache)};
    if (!pow_hash) return false;
    return CheckProofOfWork(*pow_hash, nBits, params);
}

bool CheckProofOfWorkImpl(uint256 hash, unsigned int nBits, const Consensus::Params& params)
{
    bool fNegative;
    bool fOverflow;
    arith_uint256 bnTarget;

    bnTarget.SetCompact(nBits, &fNegative, &fOverflow);

    // Check range
    if (fNegative || bnTarget == 0 || fOverflow || bnTarget > UintToArith256(params.powLimit))
        return false;

    // Check proof of work matches claimed amount
    if (UintToArith256(hash) > bnTarget)
        return false;

    return true;
}
