// Copyright (c) 2015-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <config/bitcoin-config.h> // IWYU pragma: keep

#include <chain.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <crypto/common.h>
#include <pow.h>
#include <randomx_profile.h>
#ifdef ENABLE_RANDOMX_VENDOR
#include <randomx_wrapper.h>
#endif
#include <test/data/mainnet_dgw2_119850_126000.raw.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(pow_tests, BasicTestingSetup)

namespace {

//! A chain of block indexes with fixed spacing and difficulty, for the
//! retarget tests. Chains that start at height 0 get skip pointers.
struct RetargetChain {
    std::vector<CBlockIndex> blocks;

    RetargetChain(int first_height, int count, int64_t first_time, int64_t spacing, uint32_t bits) : blocks(count)
    {
        for (int i = 0; i < count; ++i) {
            blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
            blocks[i].nHeight = first_height + i;
            blocks[i].nTime = first_time + i * spacing;
            blocks[i].nBits = bits;
            if (first_height == 0) blocks[i].BuildSkip();
        }
    }

    CBlockIndex& Tip() { return blocks.back(); }
};

arith_uint256 Target(uint32_t bits)
{
    arith_uint256 target;
    target.SetCompact(bits);
    return target;
}

uint32_t Compact(const arith_uint256& target)
{
    return target.GetCompact();
}

//! A difficulty well inside every mainnet limit, about 2^224.
constexpr uint32_t TEST_BITS{0x1d00ffff};
constexpr int64_t START_TIME{1388590627};

} // namespace

/* Mainnet uses aserti3-2d (GravityAsert) from height 2999999 on, anchored at
 * that height. The test anchors it at height 100 of a 50,000-block chain:
 * the result depends only on the anchor and the last block. */
BOOST_AUTO_TEST_CASE(asert_retarget)
{
    Consensus::Params params{CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus()};
    params.fPowAlwaysAsert = true;
    params.nASERTAnchor = 100;
    const int64_t spacing{params.nASERTSpacing};
    const int64_t half_life{params.nASERTHalfLife};

    RetargetChain chain{0, 50'000, START_TIME, spacing, TEST_BITS};
    const CBlockIndex& anchor{chain.blocks[params.nASERTAnchor]};
    CBlockIndex& last{chain.Tip()};
    const int64_t height_diff{last.nHeight - anchor.nHeight};
    // The ideal time of the next block, as the formula counts it.
    const int64_t on_schedule{anchor.GetBlockTime() + spacing * (height_diff + 1)};

    last.nTime = on_schedule;
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&last, nullptr, params), TEST_BITS);

    // One half-life behind schedule doubles the target, one ahead halves it.
    last.nTime = on_schedule + half_life;
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&last, nullptr, params), Compact(Target(TEST_BITS) * 2));
    last.nTime = on_schedule - half_life;
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&last, nullptr, params), Compact(Target(TEST_BITS) / 2));

    // Between, the target moves monotonically.
    last.nTime = on_schedule + half_life / 2;
    const arith_uint256 mid{Target(GetNextWorkRequired(&last, nullptr, params))};
    BOOST_CHECK(mid > Target(TEST_BITS) && mid < Target(TEST_BITS) * 2);

    // Far behind schedule the target stops at the limit; far ahead it stays positive.
    last.nTime = on_schedule + 100 * half_life;
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&last, nullptr, params), UintToArith256(params.powLimit).GetCompact());
    last.nTime = on_schedule - 300 * half_life;
    BOOST_CHECK(Target(GetNextWorkRequired(&last, nullptr, params)) > 0);

    // Before the anchor, blocks are mined at the limit. Right after it, the
    // next block is due one spacing later, so the target is a little lower.
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&chain.blocks[99], nullptr, params), UintToArith256(params.powLimit).GetCompact());
    const arith_uint256 after_anchor{Target(GetNextWorkRequired(&chain.blocks[100], nullptr, params))};
    BOOST_CHECK(after_anchor < Target(TEST_BITS) && after_anchor > Target(TEST_BITS) / 2);
}

/* Mainnet heights 126000 to 2999998 use Dark Gravity Wave v3: the average
 * target of the last 24 blocks, scaled by their timespan against 24 target
 * spacings, within a factor of 3. */
BOOST_AUTO_TEST_CASE(dgw3_retarget)
{
    const Consensus::Params params{CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus()};
    constexpr int64_t spacing{123};
    constexpr int64_t target_timespan{24 * spacing};

    // On schedule. The 24 blocks span 23 intervals, so the result is 23/24 of
    // the average target, as on mainnet.
    RetargetChain steady{200'000, 30, START_TIME, spacing, TEST_BITS};
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&steady.Tip(), nullptr, params), Compact(Target(TEST_BITS) * (23 * spacing) / target_timespan));

    RetargetChain slower{200'000, 30, START_TIME, 2 * spacing, TEST_BITS};
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&slower.Tip(), nullptr, params), Compact(Target(TEST_BITS) * (23 * 2 * spacing) / target_timespan));

    // The timespan is clamped to a factor of 3 either way.
    RetargetChain very_slow{200'000, 30, START_TIME, 1000, TEST_BITS};
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&very_slow.Tip(), nullptr, params), Compact(Target(TEST_BITS) * 3));
    RetargetChain very_fast{200'000, 30, START_TIME, 1, TEST_BITS};
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&very_fast.Tip(), nullptr, params), Compact(Target(TEST_BITS) / 3));
}

/* Mainnet heights 70000 to 119999 use the legacy retarget: every 721 blocks
 * (one Mars-day of 88775 seconds at 123 seconds), within a factor of 4. */
BOOST_AUTO_TEST_CASE(legacy_retarget)
{
    const Consensus::Params params{CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus()};
    constexpr int64_t spacing{123};
    constexpr int64_t timespan{88775};
    constexpr int interval{timespan / spacing}; // 721
    constexpr int retarget_height{interval * 111}; // 80031, the height of the next block

    RetargetChain steady{retarget_height - 1 - interval, interval + 1, START_TIME, spacing, TEST_BITS};
    BOOST_REQUIRE_EQUAL(steady.Tip().nHeight + 1, retarget_height);
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&steady.Tip(), nullptr, params), Compact(Target(TEST_BITS) * (interval * spacing) / timespan));

    RetargetChain very_slow{retarget_height - 1 - interval, interval + 1, START_TIME, 2000, TEST_BITS};
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&very_slow.Tip(), nullptr, params), Compact(Target(TEST_BITS) * 4));
    // The lower clamp is timespan / 4 in integer division.
    RetargetChain very_fast{retarget_height - 1 - interval, interval + 1, START_TIME, 1, TEST_BITS};
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&very_fast.Tip(), nullptr, params), Compact(Target(TEST_BITS) * (timespan / 4) / timespan));

    // Between retargets the difficulty doesn't change.
    RetargetChain between{retarget_height, 10, START_TIME, 1, 0x1c7fffff};
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&between.Tip(), nullptr, params), 0x1c7fffffU);
}

/* Regtest doesn't retarget. */
BOOST_AUTO_TEST_CASE(no_retargeting)
{
    const Consensus::Params params{CreateChainParams(*m_node.args, ChainType::REGTEST)->GetConsensus()};
    BOOST_REQUIRE(params.fPowNoRetargeting);
    RetargetChain chain{0, 10, START_TIME, 1, 0x207fffff};
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&chain.Tip(), nullptr, params), 0x207fffffU);
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_negative_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    nBits = UintToArith256(consensus.powLimit).GetCompact(true);
    hash = uint256{1};
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_overflow_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits{~0x00800000U};
    hash = uint256{1};
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_too_easy_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 nBits_arith = UintToArith256(consensus.powLimit);
    nBits_arith *= 2;
    nBits = nBits_arith.GetCompact();
    hash = uint256{1};
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_biger_hash_than_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 hash_arith = UintToArith256(consensus.powLimit);
    nBits = hash_arith.GetCompact();
    hash_arith *= 2; // hash > nBits
    hash = ArithToUint256(hash_arith);
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(CheckProofOfWork_test_zero_target)
{
    const auto consensus = CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus();
    uint256 hash;
    unsigned int nBits;
    arith_uint256 hash_arith{0};
    nBits = hash_arith.GetCompact();
    hash = ArithToUint256(hash_arith);
    BOOST_CHECK(!CheckProofOfWork(hash, nBits, consensus));
}

BOOST_AUTO_TEST_CASE(GetBlockProofEquivalentTime_test)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    std::vector<CBlockIndex> blocks(10000);
    for (int i = 0; i < 10000; i++) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nTime = 1269211443 + i * chainParams->GetConsensus().nPowTargetSpacing;
        blocks[i].nBits = 0x207fffff; /* target 0x7fffff000... */
        blocks[i].nChainWork = i ? blocks[i - 1].nChainWork + GetBlockProof(blocks[i - 1]) : arith_uint256(0);
    }

    for (int j = 0; j < 1000; j++) {
        CBlockIndex *p1 = &blocks[InsecureRandRange(10000)];
        CBlockIndex *p2 = &blocks[InsecureRandRange(10000)];
        CBlockIndex *p3 = &blocks[InsecureRandRange(10000)];

        int64_t tdiff = GetBlockProofEquivalentTime(*p1, *p2, *p3, chainParams->GetConsensus());
        BOOST_CHECK_EQUAL(tdiff, p1->GetBlockTime() - p2->GetBlockTime());
    }
}

void sanity_check_chainparams(const ArgsManager& args, ChainType chain_type)
{
    const auto chainParams = CreateChainParams(args, chain_type);
    const auto consensus = chainParams->GetConsensus();

    // hash genesis is correct
    BOOST_CHECK_EQUAL(consensus.hashGenesisBlock, chainParams->GenesisBlock().GetHash());

    // target timespan is an even multiple of spacing
    BOOST_CHECK_EQUAL(consensus.nPowTargetTimespan % consensus.nPowTargetSpacing, 0);

    // genesis nBits is positive, doesn't overflow and is lower than powLimit
    arith_uint256 pow_compact;
    bool neg, over;
    pow_compact.SetCompact(chainParams->GenesisBlock().nBits, &neg, &over);
    BOOST_CHECK(!neg && pow_compact != 0);
    BOOST_CHECK(!over);
    BOOST_CHECK(UintToArith256(consensus.powLimit) >= pow_compact);

    // The legacy retarget (GetNextWorkRequired_V1) multiplies a target by up to
    // four target timespans, after halving targets of more than 235 bits.
    // Check that this can't overflow. (Dark Gravity Wave and ASERT compute
    // with arbitrary precision.)
    if (!consensus.fPowNoRetargeting && !consensus.fPowAlwaysAsert) {
        arith_uint256 max_target{UintToArith256(consensus.powLimit)};
        if (max_target.bits() > 235) max_target >>= 1;
        const arith_uint256 max_factor{static_cast<uint64_t>(4 * std::max<int64_t>(consensus.nPowTargetTimespan, 88775))};
        BOOST_CHECK_LE(max_target.bits() + max_factor.bits(), 256U);
    }
}

BOOST_AUTO_TEST_CASE(ChainParams_MAIN_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::MAIN);
}

BOOST_AUTO_TEST_CASE(ChainParams_REGTEST_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::REGTEST);
}

BOOST_AUTO_TEST_CASE(ChainParams_TESTNET_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::TESTNET);
}

BOOST_AUTO_TEST_CASE(ChainParams_TESTNET4_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::TESTNET4);
}

BOOST_AUTO_TEST_CASE(ChainParams_SIGNET_sanity)
{
    sanity_check_chainparams(*m_node.args, ChainType::SIGNET);
}

BOOST_AUTO_TEST_CASE(RandomX_consensus_profile_scaffold)
{
    const auto profile = randomx::GetConsensusProfileV1();
    BOOST_CHECK_EQUAL(profile.upstream_repo, "tevador/RandomX");
    BOOST_CHECK_EQUAL(profile.upstream_tag, "v2.0");
    BOOST_CHECK_EQUAL(profile.upstream_commit, "e0db3c4a8de36d77f50c12f7099bc37401cab88c");
    BOOST_CHECK(randomx::IsConsensusProfilePinned(profile));

    BOOST_CHECK(randomx::ValidateScaffoldFlags(randomx::FLAG_V2).empty());
    BOOST_CHECK_EQUAL(
        randomx::ValidateScaffoldFlags(randomx::FLAG_DEFAULT),
        "RandomX v2 flag is required by consensus profile");
}

BOOST_AUTO_TEST_CASE(regtest_keeps_difficulty)
{
    const auto chain_params = CreateChainParams(*m_node.args, ChainType::REGTEST);
    const auto& consensus = chain_params->GetConsensus();
    BOOST_CHECK(consensus.fPowNoRetargeting);
    BOOST_CHECK_EQUAL(chain_params->GenesisBlock().nBits, UintToArith256(consensus.powLimit).GetCompact());

    // Even at a retarget boundary, regtest keeps the previous block's difficulty.
    CBlockIndex prev;
    prev.nHeight = 2015;
    prev.nTime = 1388590627;
    prev.nBits = 0x207fffff;
    CBlockHeader next;
    next.nTime = prev.nTime + 1;
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&prev, &next, consensus), 0x207fffffU);
}

BOOST_AUTO_TEST_CASE(ChainParams_MARSQNET_params)
{
    const auto params = CreateChainParams(*m_node.args, ChainType::MARSQNET);
    const auto& consensus = params->GetConsensus();
    BOOST_CHECK(params->GetChainType() == ChainType::MARSQNET);
    BOOST_CHECK_EQUAL(params->GetChainTypeString(), "marsqnet");
    BOOST_CHECK(consensus.fPowUseRandomX);
    BOOST_CHECK(consensus.fPowAlwaysAsert);
    BOOST_CHECK(!consensus.fPowNoRetargeting);
    BOOST_CHECK(!consensus.fPowAllowMinDifficultyBlocks);
    BOOST_CHECK(consensus.fStrictChainId);
    BOOST_CHECK_EQUAL(consensus.nAuxpowChainId, 0x4D51);
    BOOST_CHECK_EQUAL(consensus.nABWLActivationHeight, 1);
    BOOST_CHECK(consensus.IsPQWitnessActive(1));
    BOOST_CHECK_EQUAL(consensus.nSubsidyHalvingInterval, 395699);
    // Marsqnet v2's network identity, distinct from the first marsqnet
    // (message start 4d71a7fa, port 29338).
    BOOST_CHECK_EQUAL(params->GetDefaultPort(), 29348);
    BOOST_CHECK_EQUAL(HexStr(params->MessageStart()), "4d5132fa");
    BOOST_CHECK(GetNetworkForMagic(params->MessageStart()) == ChainType::MARSQNET);
    BOOST_CHECK_EQUAL(CreateBaseChainParams(ChainType::MARSQNET)->RPCPort(), 29347);
    BOOST_CHECK_EQUAL(CreateBaseChainParams(ChainType::MARSQNET)->DataDir(), "marsqnet");
    BOOST_CHECK_EQUAL(params->Bech32HRP(), "mqt");
    BOOST_CHECK_EQUAL(params->GenesisBlock().nBits, UintToArith256(consensus.powLimit).GetCompact());
    BOOST_CHECK(params->GetAvailableSnapshotHeights().empty());

    // RandomX key binding: Monero's schedule, active from its height on.
    BOOST_CHECK_EQUAL(consensus.nRandomXKeyBindingHeight, 1600);
    BOOST_CHECK_EQUAL(consensus.nRandomXSeedEpoch, 2048);
    BOOST_CHECK_EQUAL(consensus.nRandomXSeedLag, 64);
    BOOST_CHECK(!consensus.IsRandomXKeyBound(consensus.nRandomXKeyBindingHeight - 1));
    BOOST_CHECK(consensus.IsRandomXKeyBound(consensus.nRandomXKeyBindingHeight));
    // Plain regtest never binds keys.
    BOOST_CHECK(!CreateChainParams(*m_node.args, ChainType::REGTEST)->GetConsensus().IsRandomXKeyBound(1'000'000));
    {
        ArgsManager args;
        args.ForceSetArg("-randomxkeybindingheight", "10");
        args.ForceSetArg("-randomxseedepoch", "16");
        args.ForceSetArg("-randomxseedlag", "4");
        const auto overridden_params = CreateChainParams(args, ChainType::MARSQNET);
        const auto& overridden = overridden_params->GetConsensus();
        BOOST_CHECK_EQUAL(overridden.nRandomXKeyBindingHeight, 10);
        BOOST_CHECK_EQUAL(overridden.nRandomXSeedEpoch, 16);
        BOOST_CHECK_EQUAL(overridden.nRandomXSeedLag, 4);
    }
    {
        ArgsManager args;
        args.ForceSetArg("-randomxseedepoch", "12"); // not a power of two
        BOOST_CHECK_THROW(CreateChainParams(args, ChainType::MARSQNET), std::runtime_error);
    }

    // Plain regtest no longer uses RandomX.
    BOOST_CHECK(!CreateChainParams(*m_node.args, ChainType::REGTEST)->GetConsensus().fPowUseRandomX);

    // -chain=marsqnet, -marsqnet and the deprecated qdevnet spellings select marsqnet.
    BOOST_CHECK(ChainTypeFromString("marsqnet") == ChainType::MARSQNET);
    for (const auto& [arg, value] : std::vector<std::pair<std::string, std::string>>{{"-chain", "marsqnet"}, {"-chain", "qdevnet"}, {"-marsqnet", "1"}, {"-qdevnet", "1"}}) {
        ArgsManager args;
        args.ForceSetArg(arg, value);
        BOOST_CHECK(args.GetChainType() == ChainType::MARSQNET);
    }
}

BOOST_AUTO_TEST_CASE(marsqnet_asert_retargets)
{
    const auto params = CreateChainParams(*m_node.args, ChainType::MARSQNET);
    const auto& consensus = params->GetConsensus();
    const arith_uint256 pow_limit{UintToArith256(consensus.powLimit)};
    const uint32_t limit_bits{pow_limit.GetCompact()};

    // Block 1, the ASERT anchor, is mined at the proof-of-work limit.
    std::vector<CBlockIndex> blocks(102);
    blocks[0].nHeight = 0;
    blocks[0].nTime = params->GenesisBlock().nTime;
    blocks[0].nBits = limit_bits;
    CBlockHeader next;
    next.nTime = blocks[0].nTime + 1;
    BOOST_CHECK_EQUAL(GetNextWorkRequired(&blocks[0], &next, consensus), limit_bits);

    const auto build_chain = [&](int64_t spacing) {
        for (size_t i = 1; i < blocks.size(); ++i) {
            blocks[i].pprev = &blocks[i - 1];
            blocks[i].nHeight = i;
            blocks[i].nTime = blocks[0].nTime + 1000 + (i - 1) * spacing;
            blocks[i].nBits = limit_bits;
        }
        next.nTime = blocks.back().nTime + spacing;
        arith_uint256 target;
        target.SetCompact(GetNextWorkRequired(&blocks.back(), &next, consensus));
        return target;
    };

    // Blocks far faster than the 123-second target make the next block harder.
    BOOST_CHECK(build_chain(1) < pow_limit / 2);
    // Slow blocks never go easier than the limit.
    BOOST_CHECK(build_chain(1000) == arith_uint256().SetCompact(limit_bits));
}

#ifdef ENABLE_RANDOMX_VENDOR
BOOST_AUTO_TEST_CASE(marsqnet_genesis_randomx_pow)
{
    const auto params = CreateChainParams(*m_node.args, ChainType::MARSQNET);
    const CBlockHeader header = params->GenesisBlock().GetBlockHeader();
    BOOST_CHECK(CheckProofOfWork(header, header.nBits, params->GetConsensus()));
}

BOOST_AUTO_TEST_CASE(randomx_key_binding_header_key)
{
    // Under key binding a header's RandomX hash depends on the key it is
    // checked with. A header ground to meet the target with one key does not
    // meet it with another.
    const auto params = CreateChainParams(*m_node.args, ChainType::MARSQNET);
    const auto& consensus = params->GetConsensus();
    const uint256 key_a{params->GenesisBlock().GetHash()};
    const uint256 key_b{};
    CBlockHeader header = params->GenesisBlock().GetBlockHeader();
    header.hashPrevBlock = key_a;
    header.nNonce = 0;
    while (!(CheckProofOfWorkWithKey(header, header.nBits, key_a, consensus) && !CheckProofOfWorkWithKey(header, header.nBits, key_b, consensus))) {
        ++header.nNonce;
    }
    BOOST_CHECK(CheckProofOfWorkWithKey(header, header.nBits, key_a, consensus, PowHashCache::MINING));
    BOOST_CHECK(!CheckProofOfWorkWithKey(header, header.nBits, key_b, consensus));
    BOOST_CHECK(*GetRandomXHash(header, key_a) != *GetRandomXHash(header, key_b));
    // Before key binding, the key is the header's own hashPrevBlock.
    BOOST_CHECK_EQUAL(GetProofOfWorkHash(header, consensus)->GetHex(), GetRandomXHash(header, header.hashPrevBlock)->GetHex());
}

BOOST_AUTO_TEST_CASE(randomx_mining_cache_matches_validation)
{
    // Local mining hashes with its own RandomX cache. It must compute the same
    // proof-of-work hash as validation, including when the two alternate
    // between keys.
    const auto params = CreateChainParams(*m_node.args, ChainType::MARSQNET);
    const auto& consensus = params->GetConsensus();
    CBlockHeader a = params->GenesisBlock().GetBlockHeader();
    CBlockHeader b = a;
    b.hashPrevBlock = a.GetHash();
    b.nNonce = 7;
    for (int round = 0; round < 2; ++round) {
        for (const CBlockHeader* header : {&a, &b}) {
            const auto validation = GetProofOfWorkHash(*header, consensus, PowHashCache::VALIDATION);
            const auto mining = GetProofOfWorkHash(*header, consensus, PowHashCache::MINING);
            BOOST_REQUIRE(validation.has_value() && mining.has_value());
            BOOST_CHECK_EQUAL(validation->GetHex(), mining->GetHex());
        }
    }
    BOOST_CHECK(*GetProofOfWorkHash(a, consensus) != *GetProofOfWorkHash(b, consensus));
    BOOST_CHECK(CheckProofOfWork(a, a.nBits, consensus, PowHashCache::MINING));
}

BOOST_AUTO_TEST_CASE(randomx_cache_handle_safety_and_nbits_short_circuit)
{
    // P2-5: CacheHandle must be move-only RAII so raw RandomX pointers can never double-free or leak.
    static_assert(!std::is_copy_constructible_v<randomx::CacheHandle>);
    static_assert(!std::is_copy_assignable_v<randomx::CacheHandle>);
    static_assert(std::is_move_constructible_v<randomx::CacheHandle>);
    static_assert(std::is_move_assignable_v<randomx::CacheHandle>);

    // P2-1: Invalid nBits (zero, negative, overflow, above powLimit) must short-circuit
    // BEFORE touching RandomX (256 MiB cache thrashing DoS prevention).
    const auto params = CreateChainParams(*m_node.args, ChainType::MARSQNET);
    const auto& consensus = params->GetConsensus();
    CBlockHeader header = params->GenesisBlock().GetBlockHeader();
    header.hashPrevBlock = uint256::ONE; // uncached key

    randomx::SetFailureInjectionForTesting(/*fail_init=*/true, /*fail_hash=*/true);
    for (const uint32_t bad_bits : {0x00000000U, 0x1d800001U, 0x25000001U, 0x20800000U}) {
        header.nBits = bad_bits;
        BOOST_CHECK(!CheckProofOfWork(header, bad_bits, consensus));
    }
    randomx::SetFailureInjectionForTesting(/*fail_init=*/false, /*fail_hash=*/false);

    // 2-slot LRU validation cache: alternating between two keys must remain consistent.
    const uint256 key1 = params->GenesisBlock().GetHash();
    const uint256 key2 = uint256::ONE;
    const auto h1_a = GetRandomXHash(header, key1);
    const auto h2_a = GetRandomXHash(header, key2);
    const auto h1_b = GetRandomXHash(header, key1);
    const auto h2_b = GetRandomXHash(header, key2);
    BOOST_REQUIRE(h1_a && h2_a && h1_b && h2_b);
    BOOST_CHECK_EQUAL(h1_a->GetHex(), h1_b->GetHex());
    BOOST_CHECK_EQUAL(h2_a->GetHex(), h2_b->GetHex());
    BOOST_CHECK(*h1_a != *h2_a);
}
#endif

BOOST_AUTO_TEST_CASE(randomx_seed_height)
{
    Consensus::Params params{};
    params.nRandomXSeedEpoch = 2048;
    params.nRandomXSeedLag = 64;
    // Monero's schedule: the genesis block keys the first 2048 + 64 blocks.
    for (const auto& [height, seed] : std::vector<std::pair<int, int>>{
             {1, 0}, {2112, 0}, {2113, 2048}, {4160, 2048}, {4161, 4096}, {6208, 4096}, {6209, 6144}}) {
        BOOST_CHECK_EQUAL(RandomXSeedHeight(height, params), seed);
    }
    params.nRandomXSeedEpoch = 16;
    params.nRandomXSeedLag = 4;
    for (const auto& [height, seed] : std::vector<std::pair<int, int>>{{20, 0}, {21, 16}, {36, 16}, {37, 32}}) {
        BOOST_CHECK_EQUAL(RandomXSeedHeight(height, params), seed);
    }
    // The seed block is always at least lag + 1 blocks behind the block it keys.
    for (int height = 1; height < 200; ++height) {
        BOOST_CHECK(RandomXSeedHeight(height, params) <= std::max(0, height - params.nRandomXSeedLag - 1));
    }
}

BOOST_AUTO_TEST_CASE(randomx_seed_key_from_chain)
{
    Consensus::Params params{};
    params.nRandomXSeedEpoch = 16;
    params.nRandomXSeedLag = 4;
    std::vector<uint256> hashes(60);
    std::vector<CBlockIndex> blocks(60);
    for (int i = 0; i < 60; ++i) {
        hashes[i] = uint256{static_cast<uint8_t>(i + 1)};
        blocks[i].nHeight = i;
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].phashBlock = &hashes[i];
        blocks[i].BuildSkip();
    }
    // The block after height 19 (height 20) is still keyed by the genesis block,
    // the one after height 20 by block 16, and from height 37 by block 32.
    BOOST_CHECK(GetRandomXSeedKey(blocks[19], params) == hashes[0]);
    BOOST_CHECK(GetRandomXSeedKey(blocks[20], params) == hashes[16]);
    BOOST_CHECK(GetRandomXSeedKey(blocks[35], params) == hashes[16]);
    BOOST_CHECK(GetRandomXSeedKey(blocks[36], params) == hashes[32]);
}

BOOST_AUTO_TEST_CASE(RandomX_pow_fails_closed)
{
    const auto params = CreateChainParams(*m_node.args, ChainType::MARSQNET);
    const auto& consensus = params->GetConsensus();
    const CBlockHeader header = params->GenesisBlock().GetBlockHeader();
    const unsigned int easiest_bits = UintToArith256(consensus.powLimit).GetCompact();

    // A zero hash meets any valid target, so a failed hash must never become one.
    BOOST_CHECK(CheckProofOfWork(uint256{}, easiest_bits, consensus));

#ifdef ENABLE_RANDOMX_VENDOR
    BOOST_CHECK(IsProofOfWorkSupported(consensus));
    const auto hash = GetProofOfWorkHash(header, consensus);
    BOOST_REQUIRE(hash.has_value());
    BOOST_CHECK(!hash->IsNull());
    BOOST_CHECK(*hash != header.GetPoWHash());
    BOOST_CHECK_EQUAL(CheckProofOfWork(header, easiest_bits, consensus), CheckProofOfWork(*hash, easiest_bits, consensus));
#else
    BOOST_CHECK(!IsProofOfWorkSupported(consensus));
    BOOST_CHECK(!GetProofOfWorkHash(header, consensus).has_value());
    BOOST_CHECK(!CheckProofOfWork(header, easiest_bits, consensus));
#endif
}

BOOST_AUTO_TEST_CASE(Scrypt_pow_hash_unchanged)
{
    const auto params = CreateChainParams(*m_node.args, ChainType::MAIN);
    BOOST_CHECK(IsProofOfWorkSupported(params->GetConsensus()));
    const CBlockHeader header = params->GenesisBlock().GetBlockHeader();
    const auto hash = GetProofOfWorkHash(header, params->GetConsensus());
    BOOST_REQUIRE(hash.has_value());
    BOOST_CHECK_EQUAL(*hash, header.GetPoWHash());
}

#ifdef ENABLE_RANDOMX_VENDOR
BOOST_AUTO_TEST_CASE(RandomX_wrapper_deterministic_vectors)
{
    randomx::CacheHandle cache;
    std::string error;

    const std::vector<unsigned char> key_1{'m','a','r','s','-','s','e','e','d','-','e','p','o','c','h','-','0','0','0','1'};
    BOOST_CHECK(randomx::InitCache(cache, Span<const unsigned char>(key_1.data(), key_1.size()), error));
    BOOST_CHECK(error.empty());

    std::array<unsigned char, 32> hash_1a;
    std::array<unsigned char, 32> hash_1b;
    const std::vector<unsigned char> input_1{'b','l','o','c','k','-','h','e','a','d','e','r','-','s','a','m','p','l','e','-','0','0','0','1'};
    BOOST_CHECK(randomx::HashOnce(cache, Span<const unsigned char>(input_1.data(), input_1.size()), hash_1a, error));
    BOOST_CHECK(error.empty());
    BOOST_CHECK(randomx::HashOnce(cache, Span<const unsigned char>(input_1.data(), input_1.size()), hash_1b, error));
    BOOST_CHECK(error.empty());
    BOOST_CHECK_EQUAL(HexStr(hash_1a), HexStr(hash_1b));

    const std::vector<unsigned char> key_2{'m','a','r','s','-','s','e','e','d','-','e','p','o','c','h','-','0','0','0','2'};
    BOOST_CHECK(randomx::InitCache(cache, Span<const unsigned char>(key_2.data(), key_2.size()), error));
    BOOST_CHECK(error.empty());

    std::array<unsigned char, 32> hash_2;
    const std::vector<unsigned char> input_2{'b','l','o','c','k','-','h','e','a','d','e','r','-','s','a','m','p','l','e','-','0','0','0','2'};
    BOOST_CHECK(randomx::HashOnce(cache, Span<const unsigned char>(input_2.data(), input_2.size()), hash_2, error));
    BOOST_CHECK(error.empty());
    BOOST_CHECK_NE(HexStr(hash_1a), HexStr(hash_2));

    randomx::CacheHandle empty_cache;
    std::array<unsigned char, 32> hash_fail;
    BOOST_CHECK(!randomx::HashOnce(empty_cache, Span<const unsigned char>(input_1.data(), input_1.size()), hash_fail, error));
    BOOST_CHECK_EQUAL(error, "RandomX cache is not initialized");

    randomx::ReleaseCache(cache);
}

BOOST_AUTO_TEST_CASE(RandomX_injected_failure_fails_closed)
{
    struct Guard {
        ~Guard() { randomx::SetFailureInjectionForTesting(false, false); }
    } guard;

    const auto mq_params = CreateChainParams(*m_node.args, ChainType::MARSQNET);
    Consensus::Params cp = mq_params->GetConsensus();
    cp.powLimit = uint256{"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
    cp.fPowUseRandomX = true;

    CBlockHeader hdr = mq_params->GenesisBlock().GetBlockHeader();
    hdr.nBits = 0x207fffff; // trivial target — only a PoW failure can reject this header
    const uint256 key_a{uint256::ONE};
    const uint256 key_b = uint256{"0000000000000000000000000000000000000000000000000000000000000002"};

    // Baseline wrapper error paths (empty key, empty input, null VM handle).
    {
        randomx::CacheHandle bad;
        std::string err;
        BOOST_CHECK(!randomx::InitCache(bad, {}, err));
        bad.initialized = true;
        bad.vm = nullptr;
        std::array<unsigned char, 32> out{};
        const std::array<unsigned char, 4> sample{1, 2, 3, 4};
        BOOST_CHECK(!randomx::HashOnce(bad, {}, out, err));
        BOOST_CHECK(!randomx::HashOnce(bad, sample, out, err));
    }

    // Find a valid nonce under trivial target 0x207fffff (~50% pass per try) so fault
    // injection proves a genuinely valid header is rejected fail-closed.
    hdr.nNonce = 0;
    while (!CheckProofOfWorkWithKey(hdr, hdr.nBits, key_b, cp, PowHashCache::VALIDATION)) {
        ++hdr.nNonce;
        BOOST_REQUIRE_LT(hdr.nNonce, 64U);
    }

    // Injected InitCache failure MUST fail closed (std::nullopt + false PoW).
    randomx::SetFailureInjectionForTesting(/*fail_init=*/true, /*fail_hash=*/false);
    BOOST_CHECK(!GetRandomXHash(hdr, key_a, PowHashCache::VALIDATION).has_value());
    BOOST_CHECK(!CheckProofOfWorkWithKey(hdr, hdr.nBits, key_a, cp, PowHashCache::VALIDATION));
    BOOST_CHECK(!CheckProofOfWork(hdr, hdr.nBits, cp, PowHashCache::VALIDATION));

    // Injected HashOnce failure after valid InitCache MUST also fail closed.
    randomx::SetFailureInjectionForTesting(/*fail_init=*/false, /*fail_hash=*/true);
    BOOST_CHECK(!GetRandomXHash(hdr, key_b, PowHashCache::VALIDATION).has_value());
    BOOST_CHECK(!CheckProofOfWorkWithKey(hdr, hdr.nBits, key_b, cp, PowHashCache::VALIDATION));

    // Clearing fault injection restores normal deterministic verification.
    randomx::SetFailureInjectionForTesting(false, false);
    const auto h_ok = GetRandomXHash(hdr, key_b, PowHashCache::VALIDATION);
    BOOST_REQUIRE(h_ok.has_value());
    BOOST_CHECK(CheckProofOfWorkWithKey(hdr, hdr.nBits, key_b, cp, PowHashCache::VALIDATION));
}
#endif

/* Mainnet heights 120000..125998 use DarkGravityWave2 (WO-011 / MQ-52).
 * Verify our pure-integer implementation matches every single mainnet nBits
 * bit-for-bit across all 5,999 blocks — including the 9 heights where legacy
 * 53-bit long double (arm64 macOS / Windows x64) previously diverged from
 * 80-bit x86-64 Linux and 128-bit arm64 Linux — plus extreme clamp safety. */
BOOST_AUTO_TEST_CASE(dgw2_mainnet_determinism)
{
    const Consensus::Params params{CreateChainParams(*m_node.args, ChainType::MAIN)->GetConsensus()};
    BOOST_REQUIRE_GE(sizeof(mainnet_dgw2_119850_126000_raw), 8U);
    const uint32_t start_height = ReadLE32(mainnet_dgw2_119850_126000_raw);
    const uint32_t count = ReadLE32(mainnet_dgw2_119850_126000_raw + 4);
    BOOST_REQUIRE_EQUAL(start_height, 119850U);
    BOOST_REQUIRE_EQUAL(count, 6151U);
    BOOST_REQUIRE_EQUAL(sizeof(mainnet_dgw2_119850_126000_raw), size_t{8} + size_t{count} * 8U);

    std::vector<CBlockIndex> chain(count);
    for (uint32_t i = 0; i < count; ++i) {
        const unsigned char* p = mainnet_dgw2_119850_126000_raw + 8 + i * 8;
        chain[i].pprev = i ? &chain[i - 1] : nullptr;
        chain[i].nHeight = static_cast<int>(start_height + i);
        chain[i].nTime = ReadLE32(p);
        chain[i].nBits = ReadLE32(p + 4);
    }

    // All 5,999 DGW v2 blocks (120000..125998) must match mainnet nBits exactly.
    uint32_t checked{0};
    for (int h = 120000; h <= 125998; ++h) {
        const size_t idx = static_cast<size_t>(h - static_cast<int>(start_height));
        const uint32_t got = GetNextWorkRequired(&chain[idx - 1], nullptr, params);
        BOOST_REQUIRE_MESSAGE(
            got == chain[idx].nBits,
            strprintf("DGW v2 mismatch at height %d: got 0x%08x, expected 0x%08x", h, got, chain[idx].nBits));
        ++checked;
    }
    BOOST_CHECK_EQUAL(checked, 5999U);

    // Explicitly pin the 9 heights where legacy 53-bit long double diverged.
    constexpr std::pair<int, uint32_t> LEGACY_53BIT_DIVERGENT[] = {
        {120624, 0x1d0435acU},
        {120966, 0x1d02e3c6U},
        {121457, 0x1d05cffdU},
        {122357, 0x1d04054aU},
        {123700, 0x1d0df4b7U},
        {123957, 0x1d0ca13eU},
        {124551, 0x1d04e5f2U},
        {125362, 0x1c5c6ad7U},
        {125377, 0x1d008bc9U},
    };
    for (const auto& [h, expected] : LEGACY_53BIT_DIVERGENT) {
        const size_t idx = static_cast<size_t>(h - static_cast<int>(start_height));
        BOOST_CHECK_EQUAL(GetNextWorkRequired(&chain[idx - 1], nullptr, params), expected);
    }

    // Extreme timestamp safety (negative / zero / huge delta) must clamp cleanly without overflow.
    {
        RetargetChain fast{120000, 145, START_TIME, 1, TEST_BITS};
        BOOST_CHECK_EQUAL(GetNextWorkRequired(&fast.Tip(), nullptr, params), Compact(Target(TEST_BITS) / 3));

        RetargetChain slow{120000, 145, START_TIME, 10000, TEST_BITS};
        BOOST_CHECK_EQUAL(GetNextWorkRequired(&slow.Tip(), nullptr, params), Compact(Target(TEST_BITS) * 3));

        RetargetChain backwards{120000, 145, START_TIME + 100000, -100, TEST_BITS};
        BOOST_CHECK_EQUAL(GetNextWorkRequired(&backwards.Tip(), nullptr, params), Compact(Target(TEST_BITS) / 3));
    }
}

BOOST_AUTO_TEST_SUITE_END()
