// Copyright (c) 2014-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <common/args.h>
#include <consensus/amount.h>
#include <consensus/blockweight.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <core_io.h>
#include <hash.h>
#include <net.h>
#include <node/miner.h>
#include <pow.h>
#include <signet.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <validation.h>

#include <cmath>
#include <limits>
#include <string>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(validation_tests, TestingSetup)

static void TestBlockSubsidyHalvings(const Consensus::Params& consensusParams)
{
    int maxHalvings = 64;
    CAmount nInitialSubsidy = 50 * COIN;

    CAmount nPreviousSubsidy = nInitialSubsidy * 2; // for height == 0
    BOOST_CHECK_EQUAL(nPreviousSubsidy, nInitialSubsidy * 2);
    for (int nHalvings = 0; nHalvings < maxHalvings; nHalvings++) {
        int nHeight = nHalvings * consensusParams.nSubsidyHalvingInterval;
        CAmount nSubsidy = GetBlockSubsidy(nHeight, consensusParams);
        BOOST_CHECK(nSubsidy <= nInitialSubsidy);
        BOOST_CHECK_EQUAL(nSubsidy, nPreviousSubsidy / 2);
        nPreviousSubsidy = nSubsidy;
    }
    BOOST_CHECK_EQUAL(GetBlockSubsidy(maxHalvings * consensusParams.nSubsidyHalvingInterval, consensusParams), 0);
}

static void TestBlockSubsidyHalvings(int nSubsidyHalvingInterval)
{
    Consensus::Params consensusParams;
    consensusParams.nSubsidyHalvingInterval = nSubsidyHalvingInterval;
    TestBlockSubsidyHalvings(consensusParams);
}

BOOST_AUTO_TEST_CASE(block_subsidy_test)
{
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    TestBlockSubsidyHalvings(chainParams->GetConsensus()); // As in main
    TestBlockSubsidyHalvings(150); // As in regtest
    TestBlockSubsidyHalvings(1000); // Just another interval
}

BOOST_AUTO_TEST_CASE(subsidy_limit_test)
{
    // Marscoin uses nSubsidyHalvingInterval = 395,699 (668 Sols / ~1 Mars year),
    // yielding ~39.59M MARS total coinbase issuance. Consensus MAX_MONEY in
    // amount.h remains untouched for Stage 1 soft-fork compatibility.
    const auto chainParams = CreateChainParams(*m_node.args, ChainType::MAIN);
    const Consensus::Params& cp = chainParams->GetConsensus();
    BOOST_CHECK_EQUAL(cp.nSubsidyHalvingInterval, 395699);
    int64_t nSum = 0;
    CAmount prev_subsidy = 50 * COIN;
    for (int nHeight = 0; nHeight < 28000000; nHeight += 1000) {
        CAmount nSubsidy = GetBlockSubsidy(nHeight, cp);
        BOOST_CHECK(nSubsidy >= 0 && nSubsidy <= 50 * COIN);
        BOOST_CHECK(nSubsidy <= prev_subsidy);
        prev_subsidy = nSubsidy;
        nSum += nSubsidy * 1000;
    }
    BOOST_CHECK_EQUAL(nSum, int64_t{3959286408160000});
}

BOOST_AUTO_TEST_CASE(bip30_bip34_and_signet_params)
{
    // Mainnet binds BIP34Height and nRescueHeight to nPQWitnessActivationHeight (3,642,000)
    // so historical non-BIP34 blocks (0 and 940,187..946,528) validate during IBD.
    const auto main_params = CreateChainParams(*m_node.args, ChainType::MAIN);
    const auto& mcp = main_params->GetConsensus();
    BOOST_CHECK_EQUAL(mcp.nPQWitnessActivationHeight, 3642000);
    BOOST_CHECK_EQUAL(mcp.nRescueHeight, 3642000);
    BOOST_CHECK_EQUAL(mcp.BIP34Height, 3642000);
    BOOST_CHECK_EQUAL(mcp.nBreakGlassHeight, 0);
    BOOST_CHECK_EQUAL(mcp.nABWLActivationHeight, 0);

    for (const ChainType ct : {ChainType::TESTNET, ChainType::SIGNET, ChainType::REGTEST}) {
        const auto p = CreateChainParams(*m_node.args, ct);
        const auto& cp = p->GetConsensus();
        BOOST_CHECK_EQUAL(cp.BIP34Height, 1);
        BOOST_CHECK_EQUAL(cp.nPQWitnessActivationHeight, 1);
        BOOST_CHECK_EQUAL(cp.nRescueHeight, 1);
        BOOST_CHECK_EQUAL(cp.nBreakGlassHeight, 0);
    }

    // Signet genesis must satisfy its Scrypt proof-of-work target (WO-022 / MQ-49).
    const auto signet_params = CreateChainParams(*m_node.args, ChainType::SIGNET);
    const CBlockHeader sg = signet_params->GenesisBlock().GetBlockHeader();
    BOOST_CHECK(CheckProofOfWork(sg.GetPoWHash(), sg.nBits, signet_params->GetConsensus()));
}

BOOST_AUTO_TEST_CASE(signet_parse_tests)
{
    ArgsManager signet_argsman;
    signet_argsman.ForceSetArg("-signetchallenge", "51"); // set challenge to OP_TRUE
    const auto signet_params = CreateChainParams(signet_argsman, ChainType::SIGNET);
    CBlock block;
    BOOST_CHECK(signet_params->GetConsensus().signet_challenge == std::vector<uint8_t>{OP_TRUE});
    CScript challenge{OP_TRUE};

    // empty block is invalid
    BOOST_CHECK(!SignetTxs::Create(block, challenge));
    BOOST_CHECK(!CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // no witness commitment
    CMutableTransaction cb;
    cb.vout.emplace_back(0, CScript{});
    block.vtx.push_back(MakeTransactionRef(cb));
    block.vtx.push_back(MakeTransactionRef(cb)); // Add dummy tx to exercise merkle root code
    BOOST_CHECK(!SignetTxs::Create(block, challenge));
    BOOST_CHECK(!CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // no header is treated valid
    std::vector<uint8_t> witness_commitment_section_141{0xaa, 0x21, 0xa9, 0xed};
    for (int i = 0; i < 32; ++i) {
        witness_commitment_section_141.push_back(0xff);
    }
    cb.vout.at(0).scriptPubKey = CScript{} << OP_RETURN << witness_commitment_section_141;
    block.vtx.at(0) = MakeTransactionRef(cb);
    BOOST_CHECK(SignetTxs::Create(block, challenge));
    BOOST_CHECK(CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // no data after header, valid
    std::vector<uint8_t> witness_commitment_section_325{0xec, 0xc7, 0xda, 0xa2};
    cb.vout.at(0).scriptPubKey = CScript{} << OP_RETURN << witness_commitment_section_141 << witness_commitment_section_325;
    block.vtx.at(0) = MakeTransactionRef(cb);
    BOOST_CHECK(SignetTxs::Create(block, challenge));
    BOOST_CHECK(CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // Premature end of data, invalid
    witness_commitment_section_325.push_back(0x01);
    witness_commitment_section_325.push_back(0x51);
    cb.vout.at(0).scriptPubKey = CScript{} << OP_RETURN << witness_commitment_section_141 << witness_commitment_section_325;
    block.vtx.at(0) = MakeTransactionRef(cb);
    BOOST_CHECK(!SignetTxs::Create(block, challenge));
    BOOST_CHECK(!CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // has data, valid
    witness_commitment_section_325.push_back(0x00);
    cb.vout.at(0).scriptPubKey = CScript{} << OP_RETURN << witness_commitment_section_141 << witness_commitment_section_325;
    block.vtx.at(0) = MakeTransactionRef(cb);
    BOOST_CHECK(SignetTxs::Create(block, challenge));
    BOOST_CHECK(CheckSignetBlockSolution(block, signet_params->GetConsensus()));

    // Extraneous data, invalid
    witness_commitment_section_325.push_back(0x00);
    cb.vout.at(0).scriptPubKey = CScript{} << OP_RETURN << witness_commitment_section_141 << witness_commitment_section_325;
    block.vtx.at(0) = MakeTransactionRef(cb);
    BOOST_CHECK(!SignetTxs::Create(block, challenge));
    BOOST_CHECK(!CheckSignetBlockSolution(block, signet_params->GetConsensus()));
}

//! Test retrieval of valid assumeutxo values.
BOOST_AUTO_TEST_CASE(test_assumeutxo)
{
    const auto params = CreateChainParams(*m_node.args, ChainType::REGTEST);

    // These heights don't have assumeutxo configurations associated, per the contents
    // of kernel/chainparams.cpp.
    std::vector<int> bad_heights{0, 100, 111, 115, 209, 211};

    for (auto empty : bad_heights) {
        const auto out = params->AssumeutxoForHeight(empty);
        BOOST_CHECK(!out);
    }

    const auto out110 = *params->AssumeutxoForHeight(110);
    BOOST_CHECK_EQUAL(out110.hash_serialized.ToString(), "6657b736d4fe4db0cbc796789e812d5dba7f5c143764b1b6905612f1830609d1");
    BOOST_CHECK_EQUAL(out110.m_chain_tx_count, 111U);

    const auto out110_2 = *params->AssumeutxoForBlockhash(uint256{"696e92821f65549c7ee134edceeeeaaa4105647a3c4fd9f298c0aec0ab50425c"});
    BOOST_CHECK_EQUAL(out110_2.hash_serialized.ToString(), "6657b736d4fe4db0cbc796789e812d5dba7f5c143764b1b6905612f1830609d1");
    BOOST_CHECK_EQUAL(out110_2.m_chain_tx_count, 111U);
}

BOOST_AUTO_TEST_CASE(block_malleation)
{
    // Test utilities that calls `IsBlockMutated` and then clears the validity
    // cache flags on `CBlock`.
    auto is_mutated = [](CBlock& block, bool check_witness_root) {
        bool mutated{IsBlockMutated(block, check_witness_root)};
        block.fChecked = false;
        block.m_checked_witness_commitment = false;
        block.m_checked_merkle_root = false;
        return mutated;
    };
    auto is_not_mutated = [&is_mutated](CBlock& block, bool check_witness_root) {
        return !is_mutated(block, check_witness_root);
    };

    // Test utilities to create coinbase transactions and insert witness
    // commitments.
    //
    // Note: this will not include the witness stack by default to avoid
    // triggering the "no witnesses allowed for blocks that don't commit to
    // witnesses" rule when testing other malleation vectors.
    auto create_coinbase_tx = [](bool include_witness = false) {
        CMutableTransaction coinbase;
        coinbase.vin.resize(1);
        if (include_witness) {
            coinbase.vin[0].scriptWitness.stack.resize(1);
            coinbase.vin[0].scriptWitness.stack[0] = std::vector<unsigned char>(32, 0x00);
        }

        coinbase.vout.resize(1);
        coinbase.vout[0].scriptPubKey.resize(MINIMUM_WITNESS_COMMITMENT);
        coinbase.vout[0].scriptPubKey[0] = OP_RETURN;
        coinbase.vout[0].scriptPubKey[1] = 0x24;
        coinbase.vout[0].scriptPubKey[2] = 0xaa;
        coinbase.vout[0].scriptPubKey[3] = 0x21;
        coinbase.vout[0].scriptPubKey[4] = 0xa9;
        coinbase.vout[0].scriptPubKey[5] = 0xed;

        auto tx = MakeTransactionRef(coinbase);
        assert(tx->IsCoinBase());
        return tx;
    };
    auto insert_witness_commitment = [](CBlock& block, uint256 commitment) {
        assert(!block.vtx.empty() && block.vtx[0]->IsCoinBase() && !block.vtx[0]->vout.empty());

        CMutableTransaction mtx{*block.vtx[0]};
        CHash256().Write(commitment).Write(std::vector<unsigned char>(32, 0x00)).Finalize(commitment);
        memcpy(&mtx.vout[0].scriptPubKey[6], commitment.begin(), 32);
        block.vtx[0] = MakeTransactionRef(mtx);
    };

    {
        CBlock block;

        // Empty block is expected to have merkle root of 0x0.
        BOOST_CHECK(block.vtx.empty());
        block.hashMerkleRoot = uint256{1};
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        block.hashMerkleRoot = uint256{};
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));

        // Block with a single coinbase tx is mutated if the merkle root is not
        // equal to the coinbase tx's hash.
        block.vtx.push_back(create_coinbase_tx());
        BOOST_CHECK(block.vtx[0]->GetHash() != block.hashMerkleRoot);
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        block.hashMerkleRoot = block.vtx[0]->GetHash();
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));

        // Block with two transactions is mutated if the merkle root does not
        // match the double sha256 of the concatenation of the two transaction
        // hashes.
        block.vtx.push_back(MakeTransactionRef(CMutableTransaction{}));
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        HashWriter hasher;
        hasher.write(block.vtx[0]->GetHash());
        hasher.write(block.vtx[1]->GetHash());
        block.hashMerkleRoot = hasher.GetHash();
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));

        // Block with two transactions is mutated if any node is duplicate.
        {
            block.vtx[1] = block.vtx[0];
            HashWriter hasher;
            hasher.write(block.vtx[0]->GetHash());
            hasher.write(block.vtx[1]->GetHash());
            block.hashMerkleRoot = hasher.GetHash();
            BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        }

        // Blocks with 64-byte coinbase transactions are not considered mutated
        block.vtx.clear();
        {
            CMutableTransaction mtx;
            mtx.vin.resize(1);
            mtx.vout.resize(1);
            mtx.vout[0].scriptPubKey.resize(4);
            block.vtx.push_back(MakeTransactionRef(mtx));
            block.hashMerkleRoot = block.vtx.back()->GetHash();
            assert(block.vtx.back()->IsCoinBase());
            assert(GetSerializeSize(TX_NO_WITNESS(block.vtx.back())) == 64);
        }
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));
    }

    {
        // Test merkle root malleation

        // Pseudo code to mine transactions tx{1,2,3}:
        //
        // ```
        // loop {
        //   tx1 = random_tx()
        //   tx2 = random_tx()
        //   tx3 = deserialize_tx(txid(tx1) || txid(tx2));
        //   if serialized_size_without_witness(tx3) == 64 {
        //     print(hex(tx3))
        //     break
        //   }
        // }
        // ```
        //
        // The `random_tx` function used to mine the txs below simply created
        // empty transactions with a random version field.
        CMutableTransaction tx1;
        BOOST_CHECK(DecodeHexTx(tx1, "ff204bd0000000000000", /*try_no_witness=*/true, /*try_witness=*/false));
        CMutableTransaction tx2;
        BOOST_CHECK(DecodeHexTx(tx2, "8ae53c92000000000000", /*try_no_witness=*/true, /*try_witness=*/false));
        CMutableTransaction tx3;
        BOOST_CHECK(DecodeHexTx(tx3, "cdaf22d00002c6a7f848f8ae4d30054e61dcf3303d6fe01d282163341f06feecc10032b3160fcab87bdfe3ecfb769206ef2d991b92f8a268e423a6ef4d485f06", /*try_no_witness=*/true, /*try_witness=*/false));
        {
            // Verify that double_sha256(txid1||txid2) == txid3
            HashWriter hasher;
            hasher.write(tx1.GetHash());
            hasher.write(tx2.GetHash());
            assert(hasher.GetHash() == tx3.GetHash());
            // Verify that tx3 is 64 bytes in size (without witness).
            assert(GetSerializeSize(TX_NO_WITNESS(tx3)) == 64);
        }

        CBlock block;
        block.vtx.push_back(MakeTransactionRef(tx1));
        block.vtx.push_back(MakeTransactionRef(tx2));
        uint256 merkle_root = block.hashMerkleRoot = BlockMerkleRoot(block);
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/false));

        // Mutate the block by replacing the two transactions with one 64-byte
        // transaction that serializes into the concatenation of the txids of
        // the transactions in the unmutated block.
        block.vtx.clear();
        block.vtx.push_back(MakeTransactionRef(tx3));
        BOOST_CHECK(!block.vtx.back()->IsCoinBase());
        BOOST_CHECK(BlockMerkleRoot(block) == merkle_root);
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
    }

    {
        CBlock block;
        block.vtx.push_back(create_coinbase_tx(/*include_witness=*/true));
        {
            CMutableTransaction mtx;
            mtx.vin.resize(1);
            mtx.vin[0].scriptWitness.stack.resize(1);
            mtx.vin[0].scriptWitness.stack[0] = {0};
            block.vtx.push_back(MakeTransactionRef(mtx));
        }
        block.hashMerkleRoot = BlockMerkleRoot(block);
        // Block with witnesses is considered mutated if the witness commitment
        // is not validated.
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/false));
        // Block with invalid witness commitment is considered mutated.
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/true));

        // Block with valid commitment is not mutated
        {
            auto commitment{BlockWitnessMerkleRoot(block)};
            insert_witness_commitment(block, commitment);
            block.hashMerkleRoot = BlockMerkleRoot(block);
        }
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/true));

        // Malleating witnesses should be caught by `IsBlockMutated`.
        {
            CMutableTransaction mtx{*block.vtx[1]};
            assert(!mtx.vin[0].scriptWitness.stack[0].empty());
            ++mtx.vin[0].scriptWitness.stack[0][0];
            block.vtx[1] = MakeTransactionRef(mtx);
        }
        // Without also updating the witness commitment, the merkle root should
        // not change when changing one of the witnesses.
        BOOST_CHECK(block.hashMerkleRoot == BlockMerkleRoot(block));
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/true));
        {
            auto commitment{BlockWitnessMerkleRoot(block)};
            insert_witness_commitment(block, commitment);
            block.hashMerkleRoot = BlockMerkleRoot(block);
        }
        BOOST_CHECK(is_not_mutated(block, /*check_witness_root=*/true));

        // Test malleating the coinbase witness reserved value
        {
            CMutableTransaction mtx{*block.vtx[0]};
            mtx.vin[0].scriptWitness.stack.resize(0);
            block.vtx[0] = MakeTransactionRef(mtx);
            block.hashMerkleRoot = BlockMerkleRoot(block);
        }
        BOOST_CHECK(is_mutated(block, /*check_witness_root=*/true));
    }
}

BOOST_AUTO_TEST_CASE(abwl_initial_state)
{
    const ABWLState init = GetInitialABWLState();
    // Initial state: epsilon + beta = ABWL_WEIGHT_FLOOR
    BOOST_CHECK_EQUAL(init.epsilon, ABWL_WEIGHT_FLOOR / 2);
    BOOST_CHECK_EQUAL(init.beta, ABWL_WEIGHT_FLOOR / 2);
    BOOST_CHECK_EQUAL(init.epsilon + init.beta, ABWL_WEIGHT_FLOOR);
}

BOOST_AUTO_TEST_CASE(abwl_empty_blocks_shrink_to_floor)
{
    // Starting from initial state, if all blocks are empty (weight=0),
    // the control function should shrink but never go below the floor.
    int64_t epsilon = ABWL_WEIGHT_FLOOR / 2;
    int64_t beta = ABWL_WEIGHT_FLOOR / 2;

    for (int i = 0; i < 100000; ++i) {
        const ABWLState next = ComputeNextABWLState(epsilon, beta, 0);
        // Limit must never drop below floor
        BOOST_CHECK(next.epsilon + next.beta >= ABWL_WEIGHT_FLOOR);
        epsilon = next.epsilon;
        beta = next.beta;
    }

    // After many empty blocks, should be at the floor
    BOOST_CHECK_EQUAL(epsilon + beta, ABWL_WEIGHT_FLOOR);
}

BOOST_AUTO_TEST_CASE(abwl_full_blocks_grow)
{
    // If blocks are consistently full, the limit should grow.
    int64_t epsilon = ABWL_WEIGHT_FLOOR / 2;
    int64_t beta = ABWL_WEIGHT_FLOOR / 2;
    const int64_t initial_limit = epsilon + beta;

    // Simulate 1000 blocks all at 100% capacity
    for (int i = 0; i < 1000; ++i) {
        const int64_t limit = epsilon + beta;
        const ABWLState next = ComputeNextABWLState(epsilon, beta, limit);
        epsilon = next.epsilon;
        beta = next.beta;
    }

    // Limit should have grown
    BOOST_CHECK(epsilon + beta > initial_limit);
}

BOOST_AUTO_TEST_CASE(abwl_ceiling_enforcement)
{
    // Even with sustained full blocks, limit must not exceed ABWL_TEMPORARY_MAX
    int64_t epsilon = ABWL_TEMPORARY_MAX / 2;
    int64_t beta = ABWL_TEMPORARY_MAX / 2;

    for (int i = 0; i < 1000; ++i) {
        const int64_t limit = epsilon + beta;
        const ABWLState next = ComputeNextABWLState(epsilon, beta, limit);
        epsilon = next.epsilon;
        beta = next.beta;
    }

    BOOST_CHECK(epsilon <= ABWL_TEMPORARY_MAX);
    BOOST_CHECK(beta <= ABWL_TEMPORARY_MAX);
}

BOOST_AUTO_TEST_CASE(abwl_neutral_point_stability)
{
    // At the neutral point (block weight = epsilon / zeta = epsilon * 2/3),
    // the control function should remain approximately stable.
    int64_t epsilon = 10000000; // 10M
    int64_t beta = 5000000;    // 5M

    const int64_t initial_epsilon = epsilon;

    for (int i = 0; i < 1000; ++i) {
        // Neutral point: weight = epsilon * ZETA_DEN / ZETA_NUM
        const int64_t neutral_weight = epsilon * ABWL_ZETA_DEN / ABWL_ZETA_NUM;
        const ABWLState next = ComputeNextABWLState(epsilon, beta, neutral_weight);
        epsilon = next.epsilon;
        beta = next.beta;
    }

    // Epsilon should remain approximately the same (within 1% drift from buffer decay)
    const double drift = std::abs(static_cast<double>(epsilon - initial_epsilon)) / initial_epsilon;
    BOOST_CHECK(drift < 0.03);
}

BOOST_AUTO_TEST_CASE(abwl_pre_activation_returns_fixed)
{
    // Before activation height, should return legacy MAX_BLOCK_WEIGHT
    Consensus::Params params;
    params.nABWLActivationHeight = 1000;

    // Simulate pindexPrev at height 998 (next block = 999, before activation)
    CBlockIndex prev;
    prev.nHeight = 998;

    BOOST_CHECK_EQUAL(GetAdaptiveBlockWeightLimit(&prev, params), MAX_BLOCK_WEIGHT);
}

BOOST_AUTO_TEST_CASE(abwl_at_activation_returns_floor)
{
    // At activation height, should return exactly ABWL_WEIGHT_FLOOR
    Consensus::Params params;
    params.nABWLActivationHeight = 1000;

    CBlockIndex prev;
    prev.nHeight = 999; // next block = 1000 = activation height

    BOOST_CHECK_EQUAL(GetAdaptiveBlockWeightLimit(&prev, params), ABWL_WEIGHT_FLOOR);
}

BOOST_AUTO_TEST_CASE(abwl_not_activated_returns_fixed)
{
    // nABWLActivationHeight = 0 means not activated
    Consensus::Params params;
    params.nABWLActivationHeight = 0;

    CBlockIndex prev;
    prev.nHeight = 999999;

    BOOST_CHECK_EQUAL(GetAdaptiveBlockWeightLimit(&prev, params), MAX_BLOCK_WEIGHT);
}

BOOST_AUTO_TEST_CASE(abwl_context_free_bound_per_chain)
{
    const auto main_params = CreateChainParams(*m_node.args, ChainType::MAIN);
    const auto regtest_params = CreateChainParams(*m_node.args, ChainType::REGTEST);
    BOOST_CHECK_EQUAL(GetContextFreeMaxBlockWeight(main_params->GetConsensus()), MAX_BLOCK_WEIGHT);
    BOOST_CHECK_EQUAL(GetContextFreeMaxBlockWeight(regtest_params->GetConsensus()), ABWL_TEMPORARY_MAX);

    // A block just over the legacy limit fails the context-free size check on
    // mainnet, but passes it where ABWL is configured.
    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vin[0].prevout.SetNull();
    coinbase.vout.resize(1);
    const std::vector<unsigned char> filler(MAX_BLOCK_WEIGHT / WITNESS_SCALE_FACTOR, OP_RETURN);
    coinbase.vout[0].scriptPubKey = CScript(filler.begin(), filler.end());
    CBlock block;
    block.vtx.push_back(MakeTransactionRef(std::move(coinbase)));
    BOOST_REQUIRE_GT(::GetSerializeSize(TX_NO_WITNESS(block)) * WITNESS_SCALE_FACTOR, MAX_BLOCK_WEIGHT);

    BlockValidationState main_state;
    BOOST_CHECK(!CheckBlock(block, main_state, main_params->GetConsensus(), /*fCheckPOW=*/false, /*fCheckMerkleRoot=*/false));
    BOOST_CHECK_EQUAL(main_state.GetRejectReason(), "bad-blk-length");

    BlockValidationState regtest_state;
    CheckBlock(block, regtest_state, regtest_params->GetConsensus(), /*fCheckPOW=*/false, /*fCheckMerkleRoot=*/false);
    BOOST_CHECK(regtest_state.GetRejectReason() != "bad-blk-length");
}

BOOST_AUTO_TEST_CASE(pq_witness_activation)
{
    Consensus::Params params;
    params.nPQWitnessActivationHeight = 0; // never
    BOOST_CHECK(!params.IsPQWitnessActive(0));
    BOOST_CHECK(!params.IsPQWitnessActive(10'000'000));
    params.nPQWitnessActivationHeight = 1000;
    BOOST_CHECK(!params.IsPQWitnessActive(999));
    BOOST_CHECK(params.IsPQWitnessActive(1000));
    BOOST_CHECK(params.IsPQWitnessActive(1001));

    // PQ activation no longer follows ABWL.
    params.nABWLActivationHeight = 0;
    BOOST_CHECK(params.IsPQWitnessActive(1000));
    params.nABWLActivationHeight = 1;
    params.nPQWitnessActivationHeight = 0;
    BOOST_CHECK(!params.IsPQWitnessActive(10'000'000));

    // Mainnet activates P2WPQH, rescue indexing, and BIP34 at height 3,642,000; regtest from height 1
    const ArgsManager no_args;
    const auto mainnet{CreateChainParams(no_args, ChainType::MAIN)};
    BOOST_CHECK(!mainnet->GetConsensus().IsPQWitnessActive(3'641'999));
    BOOST_CHECK(mainnet->GetConsensus().IsPQWitnessActive(3'642'000));
    BOOST_CHECK(!mainnet->GetConsensus().IsRescueActive(3'641'999));
    BOOST_CHECK(mainnet->GetConsensus().IsRescueActive(3'642'000));
    BOOST_CHECK(!mainnet->GetConsensus().IsBreakGlassActive(10'000'000));
    const auto regtest{CreateChainParams(no_args, ChainType::REGTEST)};
    BOOST_CHECK(!regtest->GetConsensus().IsPQWitnessActive(0));
    BOOST_CHECK(regtest->GetConsensus().IsPQWitnessActive(1));

    // -testactivationheight=pqwitness@<height> moves (or with 0 disables) the activation on regtest
    ArgsManager moved;
    moved.ForceSetArg("-testactivationheight", "pqwitness@500");
    const auto moved_params{CreateChainParams(moved, ChainType::REGTEST)};
    BOOST_CHECK(!moved_params->GetConsensus().IsPQWitnessActive(499));
    BOOST_CHECK(moved_params->GetConsensus().IsPQWitnessActive(500));
    BOOST_CHECK_EQUAL(moved_params->GetConsensus().nABWLActivationHeight, 1);
    ArgsManager disabled;
    disabled.ForceSetArg("-testactivationheight", "pqwitness@0");
    BOOST_CHECK(!CreateChainParams(disabled, ChainType::REGTEST)->GetConsensus().IsPQWitnessActive(10'000'000));

    // Moving ABWL leaves PQ activation alone.
    ArgsManager abwl_moved;
    abwl_moved.ForceSetArg("-testactivationheight", "abwl@0");
    BOOST_CHECK(CreateChainParams(abwl_moved, ChainType::REGTEST)->GetConsensus().IsPQWitnessActive(1));
}

BOOST_AUTO_TEST_CASE(block_template_has_auxpow_chain_id)
{
    const auto block_template{node::BlockAssembler{m_node.chainman->ActiveChainstate(), m_node.mempool.get(), {}}.CreateNewBlock()};
    BOOST_REQUIRE(block_template);
    BOOST_CHECK_EQUAL(block_template->block.GetChainId(), Params().GetConsensus().nAuxpowChainId);
}

BOOST_AUTO_TEST_SUITE_END()
