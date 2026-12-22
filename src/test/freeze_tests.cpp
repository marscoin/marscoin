// Copyright (c) 2026 The Marscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <consensus/freeze.h>
#include <kernel/freeze_list.h>
#include <primitives/transaction.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

#include <limits>

BOOST_FIXTURE_TEST_SUITE(freeze_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(mainnet_list)
{
    const auto params{CreateChainParams(*m_node.args, ChainType::MAIN)};
    const Consensus::Params& consensus{params->GetConsensus()};
    BOOST_CHECK_EQUAL(consensus.FreezeHeight, 3618000);
    BOOST_CHECK_EQUAL(consensus.DeploymentHeight(Consensus::DEPLOYMENT_FREEZE), 3618000);
    BOOST_CHECK_EQUAL(consensus.frozen_outpoints.size(), 1112U);
    // The hash contrib/freeze/gen_freeze_list.py printed for the list.
    BOOST_CHECK_EQUAL(kernel::FreezeListSha256(consensus.frozen_outpoints),
                      "9c5f1691097b1b73fd0c9547f647ce0bf15b07920d04139e8108cd8b67a03289");

    // An output of the November 2026 theft is frozen; another output of the
    // same transaction is not.
    const Txid stolen{Txid::FromHex("061c033a009a289254d94fc61e94386cb6c674bf882902f208767124c33cfabe").value()};
    BOOST_CHECK(Consensus::IsFrozenOutpoint(COutPoint{stolen, 0}, consensus));
    BOOST_CHECK(!Consensus::IsFrozenOutpoint(COutPoint{stolen, 1}, consensus));
}

BOOST_AUTO_TEST_CASE(other_networks_freeze_nothing)
{
    for (const auto chain : {ChainType::TESTNET, ChainType::TESTNET4, ChainType::SIGNET, ChainType::REGTEST, ChainType::MARSQNET}) {
        const auto params{CreateChainParams(*m_node.args, chain)};
        BOOST_CHECK(params->GetConsensus().frozen_outpoints.empty());
        BOOST_CHECK_EQUAL(params->GetConsensus().FreezeHeight, std::numeric_limits<int>::max());
    }
}

BOOST_AUTO_TEST_CASE(regtest_options)
{
    CChainParams::RegTestOptions options;
    options.activation_heights[Consensus::DEPLOYMENT_FREEZE] = 150;
    options.frozen_outpoints.emplace(uint256::ONE, 3);
    const auto params{CChainParams::RegTest(options)};
    BOOST_CHECK_EQUAL(params->GetConsensus().FreezeHeight, 150);
    BOOST_CHECK(Consensus::IsFrozenOutpoint(COutPoint{Txid::FromUint256(uint256::ONE), 3}, params->GetConsensus()));
}

BOOST_AUTO_TEST_CASE(spends_frozen_outpoint)
{
    Consensus::Params consensus{};
    const Txid txid{Txid::FromUint256(uint256::ONE)};
    consensus.frozen_outpoints.emplace(txid.ToUint256(), 2);

    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{txid, 1});
    BOOST_CHECK(!Consensus::SpendsFrozenOutpoint(CTransaction{tx}, consensus));
    // Any one frozen input is enough.
    tx.vin.emplace_back(COutPoint{txid, 2});
    BOOST_CHECK(Consensus::SpendsFrozenOutpoint(CTransaction{tx}, consensus));
    BOOST_CHECK(!Consensus::SpendsFrozenOutpoint(CTransaction{tx}, Consensus::Params{}));
}

BOOST_AUTO_TEST_CASE(published_form)
{
    // One "txid:n" line per outpoint, sorted by txid and then by n as a number.
    const kernel::FrozenOutpoints outpoints{{uint256::ONE, 10}, {uint256::ONE, 2}, {uint256::ZERO, 7}};
    BOOST_CHECK_EQUAL(kernel::FreezeListSha256(outpoints),
                      "654707622b3d10e529088de0bd3818bc0d03f8e5784e67ec416794729c236147");
}

BOOST_AUTO_TEST_SUITE_END()
