// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <kernel/chainparams.h>
#include <kernel/freeze_list.h>

#include <arith_uint256.h>
#include <chainparamsseeds.h>
#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <hash.h>
#include <kernel/messagestartchars.h>
#include <logging.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <type_traits>

// Workaround MSVC bug triggering C7595 when calling consteval constructors in
// initializer lists.
// A fix may be on the way:
// https://developercommunity.visualstudio.com/t/consteval-conversion-function-fails/1579014
#if defined(_MSC_VER)
auto consteval_ctor(auto&& input) { return input; }
#else
#define consteval_ctor(input) (input)
#endif

static CBlock CreateGenesisBlock(const char* pszTimestamp, const CScript& genesisOutputScript, uint32_t nTime, uint32_t nNonce, uint32_t nBits, int32_t nVersion, const CAmount& genesisReward)
{
    CMutableTransaction txNew;
    txNew.version = 1;
    txNew.vin.resize(1);
    txNew.vout.resize(1);
    txNew.vin[0].scriptSig = CScript() << 486604799 << CScriptNum(4) << std::vector<unsigned char>((const unsigned char*)pszTimestamp, (const unsigned char*)pszTimestamp + strlen(pszTimestamp));
    txNew.vout[0].nValue = genesisReward;
    txNew.vout[0].scriptPubKey = genesisOutputScript;

    CBlock genesis;
    genesis.nTime    = nTime;
    genesis.nBits    = nBits;
    genesis.nNonce   = nNonce;
    genesis.nVersion = nVersion;
    genesis.vtx.push_back(MakeTransactionRef(std::move(txNew)));
    genesis.hashPrevBlock.SetNull();
    genesis.hashMerkleRoot = BlockMerkleRoot(genesis);
    return genesis;
}

/**
 * Build the genesis block. Note that the output of its generation
 * transaction cannot be spent since it did not originally exist in the
 * database.
 *
 * CBlock(hash=000000000019d6, ver=1, hashPrevBlock=00000000000000, hashMerkleRoot=4a5e1e, nTime=1231006505, nBits=1d00ffff, nNonce=2083236893, vtx=1)
 *   CTransaction(hash=4a5e1e, ver=1, vin.size=1, vout.size=1, nLockTime=0)
 *     CTxIn(COutPoint(000000, -1), coinbase 04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73)
 *     CTxOut(nValue=50.00000000, scriptPubKey=0x5F1DF16B2B704C8A578D0B)
 *   vMerkleTree: 4a5e1e
 */
static CBlock CreateGenesisBlock(uint32_t nTime, uint32_t nNonce, uint32_t nBits, int32_t nVersion, const CAmount& genesisReward)
{
    const char* pszTimestamp = "Forbes 30/Dec/2013 The Year of Bitcoin";
    const CScript genesisOutputScript = CScript() << ParseHex("0x") << OP_CHECKSIG;
    return CreateGenesisBlock(pszTimestamp, genesisOutputScript, nTime, nNonce, nBits, nVersion, genesisReward);
}

/**
 * Main network on which people trade goods and services.
 */
class CMainParams : public CChainParams {
public:
    CMainParams() {
        m_chain_type = ChainType::MAIN;
        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();
        consensus.nSubsidyHalvingInterval = 395699; //668 Sols, every Mars year
        consensus.script_flag_exceptions.emplace( // BIP16 exception
            uint256{"0000000000000000000000000000000000000000000000000000000000000000"}, SCRIPT_VERIFY_NONE);
        consensus.script_flag_exceptions.emplace( // Taproot exception
            uint256{"0000000000000000000000000000000000000000000000000000000000000000"}, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS);
        // BIP34Height is bound to nPQWitnessActivationHeight below (WO-010 / MQ-53):
        // 709 historical mainnet blocks in 940,187..946,528 lack a BIP34 coinbase height
        // push (see doc/bip30-bip34-scan-2026-12.md).
        consensus.BIP34Height = std::numeric_limits<int>::max();
        consensus.BIP34Hash = uint256{};
        consensus.BIP65Height = 388381; // 000000000000000004c2b624ed5d7756c508d90fd0da2c7c679febfa6c4735f0
        consensus.BIP66Height = 363725; // 00000000000000000379eaa19dce8c9b722d46ae6a57c2f1a988119488b50931
        consensus.CSVHeight = 419328; // 000000000000000004a1b34462cb8aeebd5799177f7a29cf28f2d1961716b5b5
        consensus.SegwitHeight = 3387000;
        // The freeze soft fork: from FreezeHeight, the outpoints in
        // kernel/freeze_list.cpp cannot be spent. Upgraded nodes refuse
        // them in the mempool at once (policy).
        consensus.FreezeHeight = 3618000;
        consensus.frozen_outpoints = kernel::MainnetFrozenOutpoints();
        consensus.MinBIP9WarningHeight = 483840; // segwit activation height + miner confirmation window
        consensus.powLimit = uint256{"00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
        consensus.nPowTargetTimespan = 3.5 * 24 * 60 * 60;
        consensus.nPowTargetSpacing = 2.5 * 60;
        consensus.nASERTAnchor = 2999999;
        consensus.nASERTHalfLife = 2 * 60 * 60;
        consensus.nASERTSpacing = 123;
        consensus.fPowAllowMinDifficultyBlocks = false;
        consensus.enforce_BIP94 = false;
        consensus.fPowNoRetargeting = false;
        consensus.nRuleChangeActivationThreshold = 1815; // 90% of 2016
        consensus.nMinerConfirmationWindow = 2016; // nPowTargetTimespan / nPowTargetSpacing
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay

        // Deployment of Taproot (BIPs 340-342)
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].bit = 2;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nStartTime = 1619222400; // April 24th, 2021
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nTimeout = 1628640000; // August 11th, 2021
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].min_activation_height = 709632; // Approximately November 12th, 2021

        consensus.nMinimumChainWork = uint256{"0000000000000000000000000000000000000000000000002f03094770f3d455"};  //block 3100000
        consensus.defaultAssumeValid = uint256{"633d6ddcddb33dfd8392a3650e04c2c3e353be575fe923615476ad603055e147"}; //block 3100000

        consensus.nABWLActivationHeight = 0; // Not activated on mainnet yet (Stage 2 hard fork)
        consensus.nPQWitnessActivationHeight = 3642000; // Stage 1 soft fork (~2027-01-11 00:37 UTC, WO-027)
        consensus.nRescueHeight = consensus.nPQWitnessActivationHeight; // H_r ships with H_pq (D-07)
        consensus.nBreakGlassHeight = 0; // ALWAYS 0 in normal releases (D-07 / MQ-38)
        if (consensus.nPQWitnessActivationHeight > 0) {
            consensus.BIP34Height = consensus.nPQWitnessActivationHeight;
        }

        consensus.nAuxpowChainId = 0x029c;
        consensus.nAuxpowStartHeight = 3145555;
        consensus.nLegacyBlocksBefore = -1;
        consensus.fStrictChainId = true;

        /**
         * The message start string is designed to be unlikely to occur in normal data.
         * The characters are rarely used upper ASCII, not valid as UTF-8, and produce
         * a large 32-bit integer with any alignment.
         */
        pchMessageStart[0] = 0xfb;
        pchMessageStart[1] = 0xc0;
        pchMessageStart[2] = 0xb6;
        pchMessageStart[3] = 0xdb;
        nDefaultPort = 8338;
        nPruneAfterHeight = 100000;
        m_assumed_blockchain_size = 0;  // tbd
        m_assumed_chain_state_size = 0; // tbd

        genesis = CreateGenesisBlock(1388590627, 638933, 0x1e0ffff0, 1, 50 * COIN);
        consensus.hashGenesisBlock = genesis.GetHash();
        assert(consensus.hashGenesisBlock == uint256{"06e005f86644f15d2e4c62b59a038c798a3b0816ba58dcc8c91e02ce5a685299"});
        assert(genesis.hashMerkleRoot == uint256{"b9594f964ad5d42bd99edbfaaeeec900cd0f7563a14d90982cf6675df98d7863"});

        // Note that of those which support the service bits prefix, most only support a subset of
        // possible options.
        // This is fine at runtime as we'll fall back to using them as an addrfetch if they don't support the
        // service bits we want, but we should get them updated to support all service bits wanted by any
        // release ASAP to avoid it where possible.
        vSeeds.emplace_back("dnsseed.marscoin.org.");

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,50);
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,5);
        base58Prefixes[SECRET_KEY] =     std::vector<unsigned char>(1,178);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x88, 0xB2, 0x1E};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x88, 0xAD, 0xE4};

        bech32_hrp = "mars";

        vFixedSeeds = std::vector<uint8_t>(std::begin(chainparams_seed_main), std::end(chainparams_seed_main));

        fDefaultConsistencyChecks = false;
        m_is_mockable_chain = false;

        checkpointData = {
            {
                {        0, uint256{"06e005f86644f15d2e4c62b59a038c798a3b0816ba58dcc8c91e02ce5a685299"}},
                {    75000, uint256{"25714a86429c02a702f4dc381fe26903fb27c54ab395d6c9b7f07a5610d06ac6"}},
                {   150000, uint256{"0eb405cd16dfdb548cd80b362e1858804d8af1a12dea3181c2db8c0c23961268"}},
                {   225000, uint256{"5470937af856994e81254d8d50a8099ed61cf2653f2a6c0f1900f51c5ed3b3f1"}},
                {   300000, uint256{"70963050ed49b884fe79ed660a81d0bec5e7a4c18808cddb975546c94ebbfb9a"}},
                {   375000, uint256{"0676ffe66764d995a55ed90e814086a2581bdf8d78d96d5cd083056f7d584e66"}},
                {   450000, uint256{"bdf61b1973c5eabcad360cb10d411721163eb388033d29eeaba3007acc3c7053"}},
                {   525000, uint256{"15953b6db7df03d292eb02d5bd22f130fcd6a05acf94e95622b720fa7b6925a9"}},
                {   600000, uint256{"1f8976048754eeef7ed06a4316428cbcd2b2fe5ce588f4f85a2561ca62df529a"}},
                {   675000, uint256{"3eacce97f4558d2cbdc7a6e2b513d079ab8608a3318e4a9a37621ad37f5d0db6"}},
                {   750000, uint256{"d4c0b645deffc3d86a7dc350fcb831941cb177f84e32fcad4f916f0b3c9197f0"}},
                {   825000, uint256{"864b7c708f1f8d2e2ed2eba4521db65087ff2c08c493d6393049737e81961190"}},
                {   900000, uint256{"cacfac8d7ac2c29ec8277aac1e598a83c5a76b48b8e107de7365247ff500838e"}},
                {   975000, uint256{"c8ed539fd43a76a5410746ac42552d9b6dfc0429e6613fb87289ee1f29e93219"}},
                {  1050000, uint256{"44363e82678f8cd0b7b5e0b7a18d0192a7aada89bea67eff3ef433cbab37ee2f"}},
                {  1125000, uint256{"1b2d163bcf4b514dbf91c1b0ef205c6f58120ea48cebd2f8e8c40dbb6703fad7"}},
                {  1200000, uint256{"e59c901de330608066f9965e8a6a7c8280e71a3933a18002b9201ea78d30dd4c"}},
                {  1275000, uint256{"bffa338be788f6623aa6bd905079bec1ed4d3a9174933159a93abbeb8eb0bc59"}},
                {  1350000, uint256{"675656eade1f5f88ac0e7bc8ef92d046019e4687512e255b0f154b77c7e8f227"}},
                {  1425000, uint256{"61dc2db3baa99d818bc940c4c0ea0f56cb95fb9791426dde42e558faf6e73a0c"}},
                {  1500000, uint256{"a556400935b0dae5d1caa4a6277709c4d7e2f0fda6a8694241ff69d70ef42524"}},
                {  1575000, uint256{"1e8b9160bb138a0359626627337b92917a865c4dcf3a134346cd141fa4acdcf1"}},
                {  1650000, uint256{"ff76beb0fe9594983cd712735ae6e07ebd2e2a6640ae5302df850e1847b6b389"}},
                {  1725000, uint256{"b4a54c5d302e3125405ee7b2941ac3b71bd9aa23fa42e0fb6dec609db07bb8e5"}},
                {  1800000, uint256{"5d9f0136d7f54e27c0ad349b05c2926059af4ffc85a04ae1f5ece4a811a20cf5"}},
                {  1875000, uint256{"f3a856dbef9c7885c28db1acad2db016cd77b9d737978c6f4d27f85e93285285"}},
                {  1950000, uint256{"863726b3deceaaed732061eb9a7a4a91b346a216d45e457f7462f04d36a11df0"}},
                {  2025000, uint256{"08e36228b9d79e569b1ddbf276d48b844476957aa73ac3f26d234b5e29d97900"}},
                {  2100000, uint256{"3a6f21ebe7bc6d92b72c77ce72d8fe002d294706d498ccfd1232cd1580d395bd"}},
                {  2175000, uint256{"96bcde5d882d785177e34c3e801fa010d1a0d785c96f68a2ee54a02232a90f8d"}},
                {  2250000, uint256{"0e2f8b664d1ffb79bce75116860de81ba5f25d4e8423e3f97bcdfde9e7acd08a"}},
                {  2325000, uint256{"cb1cfc4d739a0c95636962cb19ba6893b2a29dc48096c056c1688dccbbffd583"}},
                {  2400000, uint256{"2684eff4c47770dd0d4029a716fd48331e66d5d7c894ff4505ef89a105c25bed"}},
                {  2475000, uint256{"5ab9c72d922d3585972c826075918df6e1ff91151f605bc774a50ba5552d5ed3"}},
                {  2550000, uint256{"2f57da6c9a50201140f61c8f5346a9d37f3723dda7e569368509a814969d608a"}},
                {  2625000, uint256{"75fc7baed17a7d8a143d7fd48f7293c9c30f67e11568119d8bd7ff034554de3b"}},
                {  2700000, uint256{"5afe23fc682bbf4120fadc90629df4cdcacf08b85c41ceada9fb7c75a179fb48"}},
                {  2775000, uint256{"6551f4c82ae64965bc2412b4a751ec9c0221e659c050242869a507d13cf88836"}},
                {  2850000, uint256{"eeb03081cd4212db0a017ca74d3ce63807953482d15f4bfa6e59d2e6ee018f95"}},
                {  2925000, uint256{"6a1f826799ec6763a7a17c246c1d175ec2beab5733453b466943d4c98fdab40f"}},
                {  3000000, uint256{"a01b0ce4f7d5dfd34eb77652f50dab55c5e6cee63f7c422366a8f893129be650"}},
                {  3075000, uint256{"fdcab8b4d081316ae8e698d4c955625ef573390a145f54b6f4a3066d2ad70239"}},
                {  3150000, uint256{"cd2ecbac21e33d8f925f266603f7927cd897d5a1398498364e1620de0d6cbaf5"}},
            }
        };

        m_assumeutxo_data = {
            {
                .height = 840'000,
                .hash_serialized = AssumeutxoHash{uint256{"a2a5521b1b5ab65f67818e5e8eccabb7171a517f9e2382208f77687310768f96"}},
                .m_chain_tx_count = 991032194,
                .blockhash = consteval_ctor(uint256{"0000000000000000000320283a032748cef8227873ff4872689bf23f1cda83a5"}),
            }
        };

        chainTxData = ChainTxData{
            .nTime    = 1733034606,
            .tx_count = 3432962,
            .dTxRate  = 0.009931445909756999,
        };
    }
};

/**
 * Testnet (v3): public test network which is reset from time to time.
 */
class CTestNetParams : public CChainParams {
public:
    CTestNetParams() {
        m_chain_type = ChainType::TESTNET;
        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();
        consensus.nSubsidyHalvingInterval = 395699; //668 Sols, every Mars year
        consensus.script_flag_exceptions.emplace( // BIP16 exception
            uint256{"0000000000000000000000000000000000000000000000000000000000000000"}, SCRIPT_VERIFY_NONE);
        consensus.script_flag_exceptions.emplace( // Taproot exception
            uint256{"0000000000000000000000000000000000000000000000000000000000000000"}, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS);
        consensus.BIP34Height = 1; // Active alongside nPQWitnessActivationHeight on testnet (WO-010 / MQ-53)
        consensus.BIP34Hash = uint256{};
        consensus.BIP65Height = 581885; // 00000000007f6655f22f98e72ed80d8b06dc761d5da09df0fa1dc4be4f861eb6
        consensus.BIP66Height = 330776; // 000000002104c8c45e99a8853285a3b592602a3ccde2b832481da85e9e4ba182
        consensus.CSVHeight = std::numeric_limits<uint32_t>::max();
        consensus.SegwitHeight = std::numeric_limits<uint32_t>::max();
        consensus.MinBIP9WarningHeight = std::numeric_limits<uint32_t>::max();
        consensus.powLimit = uint256{"00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
        consensus.nPowTargetTimespan = 3.5 * 24 * 60 * 60;
        consensus.nPowTargetSpacing = 2.5 * 60;
        consensus.nASERTAnchor = 100;
        consensus.nASERTHalfLife = 2 * 60 * 60;
        consensus.nASERTSpacing = 123;
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.enforce_BIP94 = false;
        consensus.fPowNoRetargeting = false;
        consensus.nRuleChangeActivationThreshold = 1512; // 75% for testchains
        consensus.nMinerConfirmationWindow = 2016; // nPowTargetTimespan / nPowTargetSpacing
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay

        // Deployment of Taproot (BIPs 340-342)
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].bit = 2;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nStartTime = 1619222400; // April 24th, 2021
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nTimeout = 1628640000; // August 11th, 2021
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].min_activation_height = 0; // No activation delay

        consensus.nMinimumChainWork = uint256{"0000000000000000000000000000000000000000000000000000000000000000"};
        consensus.defaultAssumeValid = uint256{"0000000000000000000000000000000000000000000000000000000000000000"};

        consensus.nABWLActivationHeight = 1; // Active from genesis on testnet/marsqnet
        consensus.nPQWitnessActivationHeight = 1; // Active from genesis on testnet/marsqnet
        consensus.nRescueHeight = 1; // Pre-emptive rescue commitment indexing active on testnet
        consensus.nBreakGlassHeight = 0; // ALWAYS 0 in normal releases

        consensus.nAuxpowChainId = 0x029d;
        consensus.nAuxpowStartHeight = std::numeric_limits<int>::max();
        consensus.nLegacyBlocksBefore = -1;
        consensus.fStrictChainId = true;

        pchMessageStart[0] = 0xfa;
        pchMessageStart[1] = 0xaf;
        pchMessageStart[2] = 0xde;
        pchMessageStart[3] = 0xed;
        nDefaultPort = 18337;
        nPruneAfterHeight = 1000;
        m_assumed_blockchain_size = 0;  // tbd
        m_assumed_chain_state_size = 0; // tbd

        genesis = CreateGenesisBlock(1732912000, 958757, 0x1e0ffff0, 1, 50 * COIN);
        consensus.hashGenesisBlock = genesis.GetHash();
        assert(consensus.hashGenesisBlock == uint256{"395427a340a27e01cf481c7001f6c1d1fdb3b3a1a0dfdb27ff14066444627e42"});
        assert(genesis.hashMerkleRoot == uint256{"b9594f964ad5d42bd99edbfaaeeec900cd0f7563a14d90982cf6675df98d7863"});

        vFixedSeeds.clear();
        vSeeds.clear();
        // nodes with support for servicebits filtering should be at the top

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,111);
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,196);
        base58Prefixes[SECRET_KEY] =     std::vector<unsigned char>(1,239);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};

        bech32_hrp = "tmars";

        vFixedSeeds = std::vector<uint8_t>(std::begin(chainparams_seed_test), std::end(chainparams_seed_test));

        fDefaultConsistencyChecks = false;
        m_is_mockable_chain = false;

        checkpointData = {
            {
                {546, uint256{"000000002a936ca763904c3c35fce2f3556c559c0214345d31b1bcebf76acb70"}},
            }
        };

        m_assumeutxo_data = {
            {
                .height = 2'500'000,
                .hash_serialized = AssumeutxoHash{uint256{"f841584909f68e47897952345234e37fcd9128cd818f41ee6c3ca68db8071be7"}},
                .m_chain_tx_count = 66484552,
                .blockhash = consteval_ctor(uint256{"0000000000000093bcb68c03a9a168ae252572d348a2eaeba2cdf9231d73206f"}),
            }
        };

        chainTxData = ChainTxData{
            // Data from RPC: getchaintxstats 4096 000000000000000465b1a66c9f386308e8c75acef9201f3f577811da09fc90ad
            .nTime    = 1723613341,
            .tx_count = 187917082,
            .dTxRate  = 3.265051477698455,
        };
    }
};

/**
 * Testnet (v4): public test network which is reset from time to time.
 */
class CTestNet4Params : public CChainParams {
public:
    CTestNet4Params() {
        m_chain_type = ChainType::TESTNET4;
        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();
        consensus.nSubsidyHalvingInterval = 395699; //668 Sols, every Mars year
        consensus.BIP34Height = 1;
        consensus.BIP34Hash = uint256{};
        consensus.BIP65Height = 1;
        consensus.BIP66Height = 1;
        consensus.CSVHeight = 1;
        consensus.SegwitHeight = 1;
        consensus.MinBIP9WarningHeight = 0;
        consensus.powLimit = uint256{"00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
        consensus.nPowTargetTimespan = 3.5 * 24 * 60 * 60;
        consensus.nPowTargetSpacing = 2.5 * 60;
        consensus.nASERTAnchor = 100;
        consensus.nASERTHalfLife = 2 * 60 * 60;
        consensus.nASERTSpacing = 123;
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.enforce_BIP94 = true;
        consensus.fPowNoRetargeting = false;
        consensus.nRuleChangeActivationThreshold = 1512; // 75% for testchains
        consensus.nMinerConfirmationWindow = 2016; // nPowTargetTimespan / nPowTargetSpacing
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay

        // Deployment of Taproot (BIPs 340-342)
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].bit = 2;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].min_activation_height = 0; // No activation delay

        consensus.nMinimumChainWork = uint256{"0000000000000000000000000000000000000000000000000000000000000000"};
        consensus.defaultAssumeValid = uint256{"0000000000000000000000000000000000000000000000000000000000000000"};

        pchMessageStart[0] = 0xfc;
        pchMessageStart[1] = 0xc1;
        pchMessageStart[2] = 0xb7;
        pchMessageStart[3] = 0xdc;
        nDefaultPort = 18337;
        nPruneAfterHeight = 1000;
        m_assumed_blockchain_size = 0;  // tbd
        m_assumed_chain_state_size = 0; // tbd

        genesis = CreateGenesisBlock(1388590627, 638933, 0x1e0ffff0, 1, 50 * COIN);
        consensus.hashGenesisBlock = genesis.GetHash();
        assert(consensus.hashGenesisBlock == uint256{"06e005f86644f15d2e4c62b59a038c798a3b0816ba58dcc8c91e02ce5a685299"});
        assert(genesis.hashMerkleRoot == uint256{"b9594f964ad5d42bd99edbfaaeeec900cd0f7563a14d90982cf6675df98d7863"});

        vFixedSeeds.clear();
        vSeeds.clear();
        // nodes with support for servicebits filtering should be at the top

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,111);
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,196);
        base58Prefixes[SECRET_KEY] =     std::vector<unsigned char>(1,239);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};

        bech32_hrp = "tb";

        vFixedSeeds = std::vector<uint8_t>(std::begin(chainparams_seed_testnet4), std::end(chainparams_seed_testnet4));

        fDefaultConsistencyChecks = false;
        m_is_mockable_chain = false;

        checkpointData = {
            {
                {},
            }
        };

        m_assumeutxo_data = {
            {}
        };

        chainTxData = ChainTxData{
            // Data from RPC: getchaintxstats 4096 000000005be348057db991fa5d89fe7c4695b667cfb311391a8db374b6f681fd
            .nTime    = 1723651702,
            .tx_count = 757229,
            .dTxRate  = 0.01570402633472492,
        };
    }
};

/**
 * Signet: test network with an additional consensus parameter (see BIP325).
 */
class SigNetParams : public CChainParams {
public:
    explicit SigNetParams(const SigNetOptions& options)
    {
        std::vector<uint8_t> bin;
        vSeeds.clear();

        if (!options.challenge) {
            bin = ParseHex("512103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae");
            consensus.nMinimumChainWork = uint256{};
            consensus.defaultAssumeValid = uint256{};
            m_assumed_blockchain_size = 0;
            m_assumed_chain_state_size = 0;
            chainTxData = ChainTxData{
                0,
                0,
                0,
            };
        } else {
            bin = *options.challenge;
            consensus.nMinimumChainWork = uint256{};
            consensus.defaultAssumeValid = uint256{};
            m_assumed_blockchain_size = 0;
            m_assumed_chain_state_size = 0;
            chainTxData = ChainTxData{
                0,
                0,
                0,
            };
            LogPrintf("Signet with challenge %s\n", HexStr(bin));
        }

        if (options.seeds) {
            vSeeds = *options.seeds;
        }

        m_chain_type = ChainType::SIGNET;
        consensus.signet_blocks = true;
        consensus.signet_challenge.assign(bin.begin(), bin.end());
        consensus.nSubsidyHalvingInterval = 395699; //668 Sols, every Mars year
        consensus.BIP34Height = 1;
        consensus.BIP34Hash = uint256{};
        consensus.BIP65Height = 1;
        consensus.BIP66Height = 1;
        consensus.CSVHeight = 1;
        consensus.SegwitHeight = 1;
        consensus.nPowTargetTimespan = 3.5 * 24 * 60 * 60;
        consensus.nPowTargetSpacing = 2.5 * 60;
        consensus.nASERTAnchor = 1;
        consensus.nASERTHalfLife = 2 * 60 * 60;
        consensus.nASERTSpacing = consensus.nPowTargetSpacing;
        consensus.fPowAlwaysAsert = true;
        consensus.fPowAllowMinDifficultyBlocks = false;
        consensus.enforce_BIP94 = false;
        consensus.fPowNoRetargeting = false;
        consensus.nRuleChangeActivationThreshold = 1815; // 90% of 2016
        consensus.nMinerConfirmationWindow = 2016; // nPowTargetTimespan / nPowTargetSpacing
        consensus.MinBIP9WarningHeight = 0;
        // Signet blocks are authorized by the BIP325 signature challenge; use a light
        // Scrypt anti-spam powLimit (0x1f0fffff, ~4,096 expected hashes) so CPU grinding
        // matches Bitcoin Signet latency.
        consensus.powLimit = uint256{"000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
        consensus.nABWLActivationHeight = 1;
        consensus.nPQWitnessActivationHeight = 1;
        consensus.nRescueHeight = 1;
        consensus.nBreakGlassHeight = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay

        // Activation of Taproot (BIPs 340-342)
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].bit = 2;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].min_activation_height = 0; // No activation delay

        consensus.nAuxpowStartHeight = 0;
        consensus.nAuxpowChainId = 0x0001;
        consensus.fStrictChainId = true;
        consensus.nLegacyBlocksBefore = 0;

        // message start is defined as the first 4 bytes of the sha256d of the block script
        HashWriter h{};
        h << consensus.signet_challenge;
        uint256 hash = h.GetHash();
        std::copy_n(hash.begin(), 4, pchMessageStart.begin());

        nDefaultPort = 38333;
        nPruneAfterHeight = 1000;

        const CScript genesis_output_script = CScript() << ParseHex("0x") << OP_CHECKSIG;
        genesis = CreateGenesisBlock("marscoin signet 2026-12-05: BIP325 Scrypt post-quantum test network",
                                     genesis_output_script, 1796428800, 6794, 0x1f0fffff, 1, 50 * COIN);
        consensus.hashGenesisBlock = genesis.GetHash();
        assert(genesis.nBits == UintToArith256(consensus.powLimit).GetCompact());
        assert(consensus.hashGenesisBlock == uint256{"6a8d384fc91c0197d710b9400f9d4e48897b9e381a1ba0d69e580f32e433a7cc"});
        assert(genesis.hashMerkleRoot == uint256{"0bd0ae8bca8f5fb04f8cb47f5015f51c0bae7fb95101dffd09522fbd04d9914f"});

        vFixedSeeds.clear();

        checkpointData = {
            {
                {0, consensus.hashGenesisBlock},
            }
        };

        m_assumeutxo_data = {};

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,111);
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,196);
        base58Prefixes[SECRET_KEY] =     std::vector<unsigned char>(1,239);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};

        bech32_hrp = "tb";

        fDefaultConsistencyChecks = false;
        m_is_mockable_chain = false;
    }
};

/**
 * Regression test: intended for private networks only. Has minimal difficulty to ensure that
 * blocks can be found instantly.
 */
class CRegTestParams : public CChainParams
{
public:
    explicit CRegTestParams(const RegTestOptions& opts)
    {
        m_chain_type = ChainType::REGTEST;
        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();
        consensus.nSubsidyHalvingInterval = 150;
        consensus.BIP34Height = 1; // Always active unless overridden
        consensus.BIP34Hash = uint256();
        consensus.BIP65Height = 1;  // Always active unless overridden
        consensus.BIP66Height = 1;  // Always active unless overridden
        consensus.CSVHeight = 1;    // Always active unless overridden
        consensus.SegwitHeight = 0; // Always active unless overridden
        consensus.MinBIP9WarningHeight = 0;
        consensus.powLimit = uint256{"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
        consensus.nPowTargetTimespan = 3.5 * 24 * 60 * 60;
        consensus.nPowTargetSpacing = 2.5 * 60;
        consensus.nASERTHalfLife = 2 * 60 * 60;
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.enforce_BIP94 = true;
        consensus.fPowNoRetargeting = true;
        consensus.nRuleChangeActivationThreshold = 108; // 75% for testchains
        consensus.nMinerConfirmationWindow = 144; // Faster than normal for regtest (144 instead of 2016)

        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0; // No activation delay

        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].bit = 2;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].min_activation_height = 0; // No activation delay

        consensus.nMinimumChainWork = uint256{};
        consensus.defaultAssumeValid = uint256{};

        consensus.nABWLActivationHeight = opts.abwl_activation_height.value_or(1); // Active from genesis on regtest unless overridden
        consensus.nPQWitnessActivationHeight = opts.pqwitness_activation_height.value_or(1); // Active from genesis on regtest unless overridden
        consensus.nRescueHeight = opts.rescue_activation_height.value_or(1); // Active from height 1 on regtest unless overridden
        consensus.nBreakGlassHeight = opts.breakglass_activation_height.value_or(0); // Armed but inactive unless overridden
        consensus.nRescueRevealDelay = opts.rescue_reveal_delay.value_or(10);
        consensus.nRescueCommitLifetime = opts.rescue_commit_lifetime.value_or(100);
        consensus.nRescueKeyGracePeriod = opts.rescue_key_grace_period.value_or(20);
        consensus.nRescueBreakGlassLead = opts.rescue_breakglass_lead.value_or(20);

        consensus.nAuxpowStartHeight = 0;
        consensus.nAuxpowChainId = 0x0001;
        consensus.fStrictChainId = true;
        consensus.nLegacyBlocksBefore = 0;

        pchMessageStart[0] = 0xfa;
        pchMessageStart[1] = 0xbf;
        pchMessageStart[2] = 0xb5;
        pchMessageStart[3] = 0xda;
        nDefaultPort = 18444;
        nPruneAfterHeight = opts.fastprune ? 100 : 1000;
        m_assumed_blockchain_size = 0;
        m_assumed_chain_state_size = 0;

        for (const auto& [dep, height] : opts.activation_heights) {
            switch (dep) {
            case Consensus::BuriedDeployment::DEPLOYMENT_SEGWIT:
                consensus.SegwitHeight = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_HEIGHTINCB:
                consensus.BIP34Height = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_DERSIG:
                consensus.BIP66Height = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_CLTV:
                consensus.BIP65Height = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_CSV:
                consensus.CSVHeight = int{height};
                break;
            case Consensus::BuriedDeployment::DEPLOYMENT_FREEZE:
                consensus.FreezeHeight = int{height};
                break;
            }
        }
        consensus.frozen_outpoints = opts.frozen_outpoints;

        for (const auto& [deployment_pos, version_bits_params] : opts.version_bits_parameters) {
            consensus.vDeployments[deployment_pos].nStartTime = version_bits_params.start_time;
            consensus.vDeployments[deployment_pos].nTimeout = version_bits_params.timeout;
            consensus.vDeployments[deployment_pos].min_activation_height = version_bits_params.min_activation_height;
        }

        genesis = CreateGenesisBlock(1388590627, 2, 0x207fffff, 1, 50 * COIN);
        consensus.hashGenesisBlock = genesis.GetHash();
        assert(consensus.hashGenesisBlock == uint256{"6b876256fe9e596a3a5f99ded7f20b4feae145477600e337482e0396f6a5ab76"});
        assert(genesis.hashMerkleRoot == uint256{"b9594f964ad5d42bd99edbfaaeeec900cd0f7563a14d90982cf6675df98d7863"});

        vFixedSeeds.clear(); //!< Regtest mode doesn't have any fixed seeds.
        vSeeds.clear();
        vSeeds.emplace_back("dummySeed.invalid.");

        fDefaultConsistencyChecks = true;
        m_is_mockable_chain = true;

        checkpointData = {
            {
                {0, consensus.hashGenesisBlock},
            }
        };

        m_assumeutxo_data = {
            {   // For use by unit tests
                .height = 110,
                .hash_serialized = AssumeutxoHash{uint256{"6657b736d4fe4db0cbc796789e812d5dba7f5c143764b1b6905612f1830609d1"}},
                .m_chain_tx_count = 111,
                .blockhash = consteval_ctor(uint256{"696e92821f65549c7ee134edceeeeaaa4105647a3c4fd9f298c0aec0ab50425c"}),
            },
            {
                // For use by fuzz target src/test/fuzz/utxo_snapshot.cpp
                .height = 200,
                .hash_serialized = AssumeutxoHash{uint256{"4f34d431c3e482f6b0d67b64609ece3964dc8d7976d02ac68dd7c9c1421738f2"}},
                .m_chain_tx_count = 201,
                .blockhash = consteval_ctor(uint256{"5e93653318f294fb5aa339d00bbf8cf1c3515488ad99412c37608b139ea63b27"}),
            },
            {
                // For use by test/functional/feature_assumeutxo.py
                .height = 299,
                .hash_serialized = AssumeutxoHash{uint256{"a4bf3407ccb2cc0145c49ebba8fa91199f8a3903daf0883875941497d2493c27"}},
                .m_chain_tx_count = 334,
                .blockhash = consteval_ctor(uint256{"cbcc14a936bba6ae1d346d4054bf95af7d5231c944b6292c36d02ef59a8d1085"}),
            },
        };

        chainTxData = ChainTxData{
            0,
            0,
            0
        };

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,111);
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,196);
        base58Prefixes[SECRET_KEY] =     std::vector<unsigned char>(1,239);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};

        bech32_hrp = "bcrt";
    }
};

/**
 * Marsqnet: the public post-quantum test network. RandomX proof of work with
 * ASERT difficulty from the first block, and ABWL and witness v2 (P2WPQH)
 * active from height 1.
 */
class CMarsqnetParams : public CChainParams
{
public:
    explicit CMarsqnetParams(const MarsqnetOptions& opts)
    {
        m_chain_type = ChainType::MARSQNET;
        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();
        consensus.nSubsidyHalvingInterval = 395699; // Same schedule as mainnet
        consensus.BIP34Height = 1;
        consensus.BIP34Hash = uint256();
        consensus.BIP65Height = 1;
        consensus.BIP66Height = 1;
        consensus.CSVHeight = 1;
        consensus.SegwitHeight = 0;
        consensus.MinBIP9WarningHeight = 0;
        // One CPU hashing RandomX in light mode (about 36 H/s measured) finds a
        // block at this limit in seconds; ASERT raises difficulty as miners join.
        consensus.powLimit = uint256{"00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
        consensus.nPowTargetTimespan = 3.5 * 24 * 60 * 60;
        consensus.nPowTargetSpacing = 123;
        // ASERT at every height, anchored at the first mined block so the
        // genesis timestamp doesn't skew the schedule.
        consensus.fPowAlwaysAsert = true;
        consensus.nASERTAnchor = 1;
        consensus.nASERTHalfLife = 2 * 60 * 60;
        consensus.nASERTSpacing = 123;
        consensus.fPowAllowMinDifficultyBlocks = false;
        consensus.nMinDifficultySince = 0;
        consensus.enforce_BIP94 = false;
        consensus.fPowNoRetargeting = false;
        consensus.fPowUseRandomX = true;
        // RandomX key binding (MQ-16): keys from the chain, no merged mining.
        // Height 1600 leaves time to upgrade every v2 node first; the first
        // key change after it comes at height 2113.
        consensus.nRandomXKeyBindingHeight = 1600;
        consensus.nRandomXSeedEpoch = 2048;
        consensus.nRandomXSeedLag = 64;
        if (opts.randomx_key_binding_height) consensus.nRandomXKeyBindingHeight = *opts.randomx_key_binding_height;
        if (opts.randomx_seed_epoch) consensus.nRandomXSeedEpoch = *opts.randomx_seed_epoch;
        if (opts.randomx_seed_lag) consensus.nRandomXSeedLag = *opts.randomx_seed_lag;
        consensus.nRuleChangeActivationThreshold = 1512; // 75% for testchains
        consensus.nMinerConfirmationWindow = 2016;

        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].min_activation_height = 0;

        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].bit = 2;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nStartTime = Consensus::BIP9Deployment::ALWAYS_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        consensus.vDeployments[Consensus::DEPLOYMENT_TAPROOT].min_activation_height = 0;

        consensus.nMinimumChainWork = uint256{};
        consensus.defaultAssumeValid = uint256{};

        consensus.nABWLActivationHeight = 1; // ABWL active from height 1
        consensus.nPQWitnessActivationHeight = 1; // P2WPQH (witness v2) enforced from height 1
        consensus.nRescueHeight = 1; // Emergency rescue commitment indexing active from height 1
        consensus.nBreakGlassHeight = opts.breakglass_activation_height.value_or(0); // 0 unless staging dry run

        consensus.nAuxpowStartHeight = 0;
        consensus.nAuxpowChainId = 0x4D51;
        consensus.fStrictChainId = true;
        consensus.nLegacyBlocksBefore = 0;

        // "MQ2": marsqnet v2 has its own message start and port, so it never
        // connects to nodes of the first marsqnet (4d71a7fa, port 29338).
        pchMessageStart[0] = 0x4d;
        pchMessageStart[1] = 0x51;
        pchMessageStart[2] = 0x32;
        pchMessageStart[3] = 0xfa;
        nDefaultPort = 29348;
        nPruneAfterHeight = 1000;
        m_assumed_blockchain_size = 1;
        m_assumed_chain_state_size = 1;

        const CScript genesis_output_script = CScript() << ParseHex("0x") << OP_CHECKSIG;
        genesis = CreateGenesisBlock("marsqnet v2 2026-10-09: hash-based signatures, RandomX proof of work",
                                     genesis_output_script, 1791504000, 185, 0x2000ffff, 1, 50 * COIN);
        consensus.hashGenesisBlock = genesis.GetHash();
        assert(genesis.nBits == UintToArith256(consensus.powLimit).GetCompact());
        assert(consensus.hashGenesisBlock == uint256{"61174bcc4b3b9face187ef053b97aad26a07ab227a6647cc6ef38f21d0249a08"});
        assert(genesis.hashMerkleRoot == uint256{"c0c1cb3af2c652eaf8a284ad95f4de32d0cd1e1444fe8afb70d49b3194d653ab"});

        vFixedSeeds.clear();
        vSeeds.clear();

        fDefaultConsistencyChecks = false;
        m_is_mockable_chain = false;

        checkpointData = {
            {
                {0, consensus.hashGenesisBlock},
            }
        };

        m_assumeutxo_data = {};

        chainTxData = ChainTxData{
            0,
            0,
            0
        };

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1,111);
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1,196);
        base58Prefixes[SECRET_KEY] =     std::vector<unsigned char>(1,239);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};

        bech32_hrp = "mqt";
    }
};

std::unique_ptr<const CChainParams> CChainParams::SigNet(const SigNetOptions& options)
{
    return std::make_unique<const SigNetParams>(options);
}

std::unique_ptr<const CChainParams> CChainParams::RegTest(const RegTestOptions& options)
{
    return std::make_unique<const CRegTestParams>(options);
}

std::unique_ptr<const CChainParams> CChainParams::Main()
{
    return std::make_unique<const CMainParams>();
}

std::unique_ptr<const CChainParams> CChainParams::TestNet()
{
    return std::make_unique<const CTestNetParams>();
}

std::unique_ptr<const CChainParams> CChainParams::TestNet4()
{
    return std::make_unique<const CTestNet4Params>();
}

std::unique_ptr<const CChainParams> CChainParams::Marsqnet()
{
    return Marsqnet(MarsqnetOptions{});
}

std::unique_ptr<const CChainParams> CChainParams::Marsqnet(const MarsqnetOptions& options)
{
    return std::make_unique<const CMarsqnetParams>(options);
}

std::vector<int> CChainParams::GetAvailableSnapshotHeights() const
{
    std::vector<int> heights;
    heights.reserve(m_assumeutxo_data.size());

    for (const auto& data : m_assumeutxo_data) {
        heights.emplace_back(data.height);
    }
    return heights;
}

std::optional<ChainType> GetNetworkForMagic(const MessageStartChars& message)
{
    const auto mainnet_msg = CChainParams::Main()->MessageStart();
    const auto testnet_msg = CChainParams::TestNet()->MessageStart();
    const auto testnet4_msg = CChainParams::TestNet4()->MessageStart();
    const auto regtest_msg = CChainParams::RegTest({})->MessageStart();
    const auto signet_msg = CChainParams::SigNet({})->MessageStart();
    const auto marsqnet_msg = CChainParams::Marsqnet()->MessageStart();

    if (std::equal(message.begin(), message.end(), mainnet_msg.data())) {
        return ChainType::MAIN;
    } else if (std::equal(message.begin(), message.end(), testnet_msg.data())) {
        return ChainType::TESTNET;
    } else if (std::equal(message.begin(), message.end(), testnet4_msg.data())) {
        return ChainType::TESTNET4;
    } else if (std::equal(message.begin(), message.end(), regtest_msg.data())) {
        return ChainType::REGTEST;
    } else if (std::equal(message.begin(), message.end(), signet_msg.data())) {
        return ChainType::SIGNET;
    } else if (std::equal(message.begin(), message.end(), marsqnet_msg.data())) {
        return ChainType::MARSQNET;
    }
    return std::nullopt;
}
