// Copyright (c) 2026 The Marscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/params.h>
#include <consensus/rescue.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <key.h>
#include <node/rescue_db.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/script.h>
#include <test/data/pq_rescue_vectors.json.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <cstring>
#include <map>
#include <optional>
#include <string>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(pq_rescue_tests, BasicTestingSetup)

namespace {

UniValue LoadVectors()
{
    UniValue data;
    BOOST_REQUIRE(data.read(json_tests::pq_rescue_vectors));
    return data;
}

uint256 ParseRawHex256(const std::string& hex)
{
    const auto bytes = ParseHex(hex);
    BOOST_REQUIRE_EQUAL(bytes.size(), 32U);
    uint256 out;
    std::memcpy(out.data(), bytes.data(), 32);
    return out;
}

CMutableTransaction TxFromVector(const UniValue& obj)
{
    CMutableTransaction mtx;
    mtx.version = obj["version"].getInt<uint32_t>();
    mtx.nLockTime = obj["locktime"].getInt<uint32_t>();
    for (size_t i = 0; i < obj["inputs"].size(); ++i) {
        const auto& inp = obj["inputs"][i];
        const auto txid = uint256::FromHex(inp["txid_display"].get_str());
        BOOST_REQUIRE(txid.has_value());
        mtx.vin.emplace_back(COutPoint{Txid::FromUint256(*txid), inp["vout"].getInt<uint32_t>()}, CScript{}, inp["sequence"].getInt<uint32_t>());
    }
    for (size_t i = 0; i < obj["outputs"].size(); ++i) {
        const auto& out = obj["outputs"][i];
        const auto spk_bytes = ParseHex(out["script_pubkey_hex"].get_str());
        mtx.vout.emplace_back(out["value_sats"].getInt<CAmount>(), CScript{spk_bytes.begin(), spk_bytes.end()});
    }
    return mtx;
}

CScript MakeP2WPQHScript(unsigned char fill = 0xab)
{
    std::vector<unsigned char> prog(32, fill);
    return CScript{} << OP_2 << prog;
}

Consensus::Params MakeTestParams(int h_r, int h_bg, int d = 720, int e = 63000, int w = 10080, int l = 1440)
{
    Consensus::Params p;
    p.nRescueHeight = h_r;
    p.nBreakGlassHeight = h_bg;
    p.nRescueRevealDelay = d;
    p.nRescueCommitLifetime = e;
    p.nRescueKeyGracePeriod = w;
    p.nRescueBreakGlassLead = l;
    p.nRescueCommitBurn = rescue::DEFAULT_COMMIT_BURN;
    return p;
}

} // namespace

BOOST_AUTO_TEST_CASE(rescue_reference_vectors)
{
    const UniValue vec = LoadVectors();

    // Locked mainnet constants (D-08)
    const UniValue& mp = vec["mainnet_params"];
    BOOST_CHECK_EQUAL(mp["D_reveal_delay_blocks"].getInt<int>(), rescue::DEFAULT_REVEAL_DELAY);
    BOOST_CHECK_EQUAL(mp["E_commitment_lifetime_blocks"].getInt<int>(), rescue::DEFAULT_COMMIT_LIFETIME);
    BOOST_CHECK_EQUAL(mp["W_key_secret_grace_blocks"].getInt<int>(), rescue::DEFAULT_KEY_GRACE_PERIOD);
    BOOST_CHECK_EQUAL(mp["L_break_glass_lead_blocks"].getInt<int>(), rescue::DEFAULT_BREAK_GLASS_LEAD);
    BOOST_CHECK_EQUAL(mp["commit_burn_sats"].getInt<CAmount>(), rescue::DEFAULT_COMMIT_BURN);
    BOOST_CHECK_EQUAL(mp["max_reveal_set_leaves"].getInt<size_t>(), rescue::MAX_REVEAL_SET_LEAVES);
    BOOST_CHECK_EQUAL(mp["max_merkle_depth"].getInt<size_t>(), rescue::MAX_MERKLE_DEPTH);
    BOOST_CHECK_EQUAL(mp["max_bip32_path_depth"].getInt<size_t>(), rescue::MAX_BIP32_PATH_DEPTH);

    // Tagged hash domain separation
    const UniValue& th = vec["tagged_hashes"];
    BOOST_CHECK_EQUAL(HexStr(TaggedHash("Marscoin/Rescue/leaf").GetSHA256()), th["leaf_empty"].get_str());
    BOOST_CHECK_EQUAL(HexStr(TaggedHash("Marscoin/Rescue/node").GetSHA256()), th["node_empty"].get_str());
    BOOST_CHECK_EQUAL(HexStr(TaggedHash("Marscoin/Rescue/aid").GetSHA256()), th["aid_empty"].get_str());
    BOOST_CHECK_EQUAL(HexStr(TaggedHash("Marscoin/Rescue/sdp").GetSHA256()), th["sdp_empty"].get_str());

    // Transaction reveal digests (and invariance to scriptSig, witness, and MRR output)
    std::map<std::string, uint256> digests;
    for (size_t i = 0; i < vec["transactions"].size(); ++i) {
        const auto& entry = vec["transactions"][i];
        CMutableTransaction mtx = TxFromVector(entry["tx"]);
        const uint256 d = rescue::ComputeRevealDigest(CTransaction{mtx}, mtx.vout.size());
        BOOST_CHECK_EQUAL(HexStr(d), entry["reveal_digest"].get_str());

        // Appending an MRR output, scriptSig, and witness must leave digest identical.
        mtx.vin[0].scriptSig = CScript{} << std::vector<unsigned char>{0x01, 0x02, 0x03};
        mtx.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>(64, 0x42));
        mtx.vout.emplace_back(0, rescue::BuildRevealScript(ParseHex("4d52520100")));
        const uint256 d_with_mrr = rescue::ComputeRevealDigest(CTransaction{mtx}, mtx.vout.size() - 1);
        BOOST_CHECK_EQUAL(HexStr(d_with_mrr), entry["reveal_digest"].get_str());

        digests.emplace(entry["name"].get_str(), d);
    }

    // Case 1: type 0x01 single-tx key secret
    {
        const auto& c = vec["cases"][0];
        const auto secret = ParseHex(c["secret_hex"].get_str());
        const auto tree = rescue::BuildSortedMerkleTree({digests.at("tx1_fee_low")});
        BOOST_REQUIRE(tree.has_value());
        BOOST_CHECK_EQUAL(HexStr(tree->root), c["reveal_set_root"].get_str());

        const uint256 aid = rescue::ComputeAid(rescue::SECRET_KEY, secret);
        const uint256 sdp = rescue::ComputeSdp(rescue::SECRET_KEY, secret, tree->root);
        BOOST_CHECK_EQUAL(HexStr(aid), c["aid"].get_str());
        BOOST_CHECK_EQUAL(HexStr(sdp), c["sdp"].get_str());

        const CScript mrc = rescue::BuildCommitmentScript(aid, sdp, tree->root);
        BOOST_CHECK_EQUAL(HexStr(mrc), c["mrc_script_hex"].get_str());

        uint256 parsed_aid, parsed_sdp, parsed_root;
        BOOST_CHECK(!rescue::ParseCommitmentOutput(CTxOut{rescue::DEFAULT_COMMIT_BURN - 1, mrc}, rescue::DEFAULT_COMMIT_BURN, parsed_aid, parsed_sdp, parsed_root));
        BOOST_CHECK(rescue::ParseCommitmentOutput(CTxOut{rescue::DEFAULT_COMMIT_BURN, mrc}, rescue::DEFAULT_COMMIT_BURN, parsed_aid, parsed_sdp, parsed_root));
        BOOST_CHECK(parsed_aid == aid);
        BOOST_CHECK(parsed_sdp == sdp);
        BOOST_CHECK(parsed_root == tree->root);

        rescue::RescueClaim cl;
        cl.type = rescue::SECRET_KEY;
        cl.secret = secret;
        cl.input_indices = {0};
        const auto payload = rescue::EncodeRevealPayload(Span<const rescue::RescueClaim>{&cl, 1});
        BOOST_CHECK_EQUAL(HexStr(payload), c["mrr_payload_hex"].get_str());
        const CScript mrr = rescue::BuildRevealScript(payload);
        BOOST_CHECK_EQUAL(HexStr(mrr), c["mrr_script_hex"].get_str());

        std::vector<unsigned char> extracted;
        BOOST_REQUIRE(rescue::ExtractRevealPayload(mrr, extracted));
        BOOST_CHECK(extracted == payload);
        std::vector<rescue::RescueClaim> decoded;
        std::string err;
        BOOST_REQUIRE_MESSAGE(rescue::DecodeRevealPayload(extracted, decoded, err), err);
        BOOST_REQUIRE_EQUAL(decoded.size(), 1U);
        BOOST_CHECK_EQUAL(decoded[0].type, rescue::SECRET_KEY);
        BOOST_CHECK(decoded[0].secret == secret);
        BOOST_CHECK(decoded[0].merkle_proof.empty());
        BOOST_CHECK(decoded[0].input_indices == std::vector<uint32_t>{0});
    }

    // Case 2: type 0x02 BIP32 hardened node, 3-tx sorted Merkle tree
    {
        const auto& c = vec["cases"][1];
        const auto secret = ParseHex(c["secret_hex"].get_str());
        const auto tree = rescue::BuildSortedMerkleTree({
            digests.at("tx1_fee_low"),
            digests.at("tx2_fee_high"),
            digests.at("tx3_two_inputs"),
        });
        BOOST_REQUIRE(tree.has_value());
        BOOST_CHECK_EQUAL(HexStr(tree->root), c["reveal_set_root"].get_str());

        auto find_proof = [&](const uint256& leaf) -> std::vector<uint256> {
            for (const auto& [l, pf] : tree->proofs) {
                if (l == leaf) return pf;
            }
            BOOST_FAIL("leaf not found in tree");
            return {};
        };

        for (const std::string& name : {"tx1_fee_low", "tx2_fee_high", "tx3_two_inputs"}) {
            const auto pf = find_proof(digests.at(name));
            const auto& exp_pf = c["proofs"][name];
            BOOST_REQUIRE_EQUAL(pf.size(), exp_pf.size());
            for (size_t j = 0; j < pf.size(); ++j) {
                BOOST_CHECK_EQUAL(HexStr(pf[j]), exp_pf[j].get_str());
            }
            BOOST_CHECK(rescue::ComputeMerkleRootFromProof(digests.at(name), pf) == tree->root);
        }

        const uint256 aid = rescue::ComputeAid(rescue::SECRET_BIP32_NODE, secret);
        const uint256 sdp = rescue::ComputeSdp(rescue::SECRET_BIP32_NODE, secret, tree->root);
        BOOST_CHECK_EQUAL(HexStr(aid), c["aid"].get_str());
        BOOST_CHECK_EQUAL(HexStr(sdp), c["sdp"].get_str());
        BOOST_CHECK_EQUAL(HexStr(rescue::BuildCommitmentScript(aid, sdp, tree->root)), c["mrc_script_hex"].get_str());

        rescue::RescueClaim cl;
        cl.type = rescue::SECRET_BIP32_NODE;
        cl.secret = secret;
        cl.merkle_proof = find_proof(digests.at("tx3_two_inputs"));
        cl.input_indices = {0, 1};
        cl.paths = {
            {0U | rescue::BIP32_HARDENED_BIT, 0U, 0U},
            {0U | rescue::BIP32_HARDENED_BIT, 1U, 5U},
        };
        const auto payload = rescue::EncodeRevealPayload(Span<const rescue::RescueClaim>{&cl, 1});
        BOOST_CHECK_EQUAL(HexStr(payload), c["mrr_payload_hex"].get_str());
        BOOST_CHECK_EQUAL(HexStr(rescue::BuildRevealScript(payload)), c["mrr_script_hex"].get_str());

        // Cross-check CKey::Derive against vector's derived_account_0h_key
        CKey k_par, k_child;
        ChainCode cc_par, cc_child;
        k_par.Set(secret.begin(), secret.begin() + 32, true);
        std::memcpy(cc_par.data(), secret.data() + 32, 32);
        BOOST_REQUIRE(k_par.Derive(k_child, cc_child, 0U | rescue::BIP32_HARDENED_BIT, cc_par));
        BOOST_CHECK_EQUAL(HexStr(k_child), c["derived_account_0h_key"].get_str());
    }

    // Case 3: type 0x03 BIP32 seed, 2-tx fee-variant set
    {
        const auto& c = vec["cases"][2];
        const auto seed = ParseHex(c["secret_hex"].get_str());
        CExtKey master;
        master.SetSeed(MakeByteSpan(seed));
        BOOST_REQUIRE(master.key.IsValid());
        BOOST_CHECK_EQUAL(HexStr(master.key), c["master_key_hex"].get_str());
        BOOST_CHECK_EQUAL(HexStr(master.chaincode), c["master_chain_code_hex"].get_str());

        const auto tree = rescue::BuildSortedMerkleTree({
            digests.at("tx1_fee_low"),
            digests.at("tx2_fee_high"),
        });
        BOOST_REQUIRE(tree.has_value());
        BOOST_CHECK_EQUAL(HexStr(tree->root), c["reveal_set_root"].get_str());
        const uint256 aid = rescue::ComputeAid(rescue::SECRET_BIP32_SEED, seed);
        const uint256 sdp = rescue::ComputeSdp(rescue::SECRET_BIP32_SEED, seed, tree->root);
        BOOST_CHECK_EQUAL(HexStr(aid), c["aid"].get_str());
        BOOST_CHECK_EQUAL(HexStr(sdp), c["sdp"].get_str());
        BOOST_CHECK_EQUAL(HexStr(rescue::BuildCommitmentScript(aid, sdp, tree->root)), c["mrc_script_hex"].get_str());
    }
}

BOOST_AUTO_TEST_CASE(rescue_db_ordering_expiry_and_deep_reorg)
{
    node::RescueDB db{DBParams{
        .path = "",
        .cache_bytes = 1 << 20,
        .memory_only = true,
        .wipe_data = true,
        .obfuscate = false,
    }};

    const uint256 aid = ParseRawHex256("aa" + std::string(62, '1'));
    const uint256 sdp_owner = ParseRawHex256("bb" + std::string(62, '2'));
    const uint256 root_owner = ParseRawHex256("dd" + std::string(62, '4'));
    const uint256 sdp_attacker = ParseRawHex256("cc" + std::string(62, '3'));
    const uint256 root_attacker = ParseRawHex256("ee" + std::string(62, '5'));
    const uint256 sdp_attacker2 = ParseRawHex256("c2" + std::string(62, '3'));
    const uint256 root_attacker2 = ParseRawHex256("e2" + std::string(62, '5'));

    BOOST_CHECK_EQUAL(db.GetSchemaVersion(), node::RescueDB::SCHEMA_VERSION);

    auto make_bhash = [](int h) {
        HashWriter hw;
        hw << std::string{"blk"} << h;
        return hw.GetSHA256();
    };

    // Pre-emptive commitment at height 100 while H_bg == 0 (first rescue block -> prev = uint256{}).
    {
        rescue::RescueBlockDelta d;
        d.appended.push_back({aid, rescue::RescueCommitment{100, 1, 0, sdp_owner, root_owner}});
        // Tip mismatch must fail closed without mutating DB (WO-026 P1-H3).
        BOOST_CHECK(!db.ApplyBlock(make_bhash(100), make_bhash(99), 100, d));
        BOOST_CHECK(!db.ReadAidState(aid).has_value());
        BOOST_REQUIRE(db.ApplyBlock(make_bhash(100), uint256{}, 100, d));
    }

    // While H_bg == 0, pre-emptive commitment never expires even 500,000 blocks later.
    const auto p_pre = MakeTestParams(/*h_r=*/1, /*h_bg=*/0);
    auto st = db.ReadAidState(aid);
    BOOST_REQUIRE(st.has_value());
    BOOST_CHECK(!rescue::CommitmentExpiryHeight(100, p_pre).has_value());
    BOOST_CHECK(!rescue::IsCommitmentExpired(100, 600000, p_pre));

    // Later distinct attacker commitments at height 500 (including two distinct ones in the same block)
    // are both stored (H1: same-block commitments must all be retained so squatting at lower tx_pos cannot
    // erase an owner's commitment at higher tx_pos), while an exact duplicate triple in the same block is
    // deduplicated (F2), and neither displaces owner's commitment at 100.
    {
        rescue::RescueBlockDelta d;
        d.appended.push_back({aid, rescue::RescueCommitment{500, 0, 0, sdp_attacker, root_attacker}});
        d.appended.push_back({aid, rescue::RescueCommitment{500, 1, 0, sdp_attacker, root_attacker}}); // exact duplicate -> ignored
        d.appended.push_back({aid, rescue::RescueCommitment{500, 2, 0, sdp_attacker2, root_attacker2}});
        BOOST_REQUIRE(db.ApplyBlock(make_bhash(500), make_bhash(100), 500, d));
    }

    // Break-glass activates at height 1000: pre-emptive commit at 100 stays alive until 1000 + 63000 = 64000.
    const auto p_bg = MakeTestParams(/*h_r=*/1, /*h_bg=*/1000);
    BOOST_CHECK_EQUAL(rescue::CommitmentExpiryHeight(100, p_bg).value(), 64000);
    st = db.ReadAidState(aid);
    BOOST_REQUIRE(st.has_value());
    BOOST_CHECK_EQUAL(st->commitments.size(), 3U);
    size_t active_idx = 99;
    auto active = rescue::FindActiveCommitment(*st, 1000, p_bg, &active_idx);
    BOOST_REQUIRE(active.has_value());
    BOOST_CHECK_EQUAL(active_idx, 0U);
    BOOST_CHECK(active->sdp == sdp_owner);
    BOOST_CHECK(active->root == root_owner);
    // O(log N) DB lookup matches FindActiveCommitment identically.
    const auto db_active = db.LookupActiveCommitment(aid, 1000, p_bg);
    BOOST_REQUIRE(db_active.found && !db_active.consumed_in_db && db_active.active.has_value());
    BOOST_CHECK_EQUAL(db_active.active_index, 0U);
    BOOST_CHECK(db_active.active->sdp == sdp_owner);
    BOOST_CHECK(db_active.active->root == root_owner);

    // Simulate consuming index 0 at height 1200, plus a post-consumption commitment at 1300.
    {
        rescue::RescueBlockDelta d;
        d.newly_consumed.emplace(aid, 0U);
        BOOST_REQUIRE(db.ApplyBlock(make_bhash(1200), make_bhash(500), 1200, d));
    }
    {
        rescue::RescueBlockDelta d;
        d.appended.push_back({aid, rescue::RescueCommitment{1300, 2, 1, sdp_attacker, root_attacker}});
        BOOST_REQUIRE(db.ApplyBlock(make_bhash(1300), make_bhash(1200), 1300, d));
    }

    // Post-consumption commitments do NOT grow DB state (WO-026 P1-H4).
    st = db.ReadAidState(aid);
    BOOST_REQUIRE(st.has_value());
    BOOST_CHECK(st->consumed);
    BOOST_CHECK_EQUAL(st->commitments.size(), 3U);
    active = rescue::FindActiveCommitment(*st, 63999, p_bg);
    BOOST_REQUIRE(active.has_value());
    BOOST_CHECK(active->sdp == sdp_owner);
    const auto db_consumed_active = db.LookupActiveCommitment(aid, 63999, p_bg);
    BOOST_REQUIRE(db_consumed_active.found && db_consumed_active.consumed_in_db && db_consumed_active.active.has_value());
    BOOST_CHECK(db_consumed_active.active->sdp == sdp_owner);

    // At 64000 (expired), AID is permanently closed even though commit at 1300 would expire at 64300!
    BOOST_CHECK(!rescue::FindActiveCommitment(*st, 64000, p_bg).has_value());
    const auto db_closed = db.LookupActiveCommitment(aid, 64000, p_bg);
    BOOST_CHECK(db_closed.found && db_closed.consumed_in_db && !db_closed.active.has_value());

    // Deep reorg (> D = 720 blocks): connect empty/non-empty blocks 1301..2100 then revert back to null.
    for (int h = 1301; h <= 2100; ++h) {
        rescue::RescueBlockDelta d;
        if (h == 1800) {
            d.appended.push_back({aid, rescue::RescueCommitment{h, 0, 0, sdp_attacker, root_attacker}});
        }
        BOOST_REQUIRE(db.ApplyBlock(make_bhash(h), make_bhash(h - 1), h, d));
    }
    // Out-of-order revert must fail closed without mutating DB (WO-026 P1-H3).
    BOOST_CHECK(!db.RevertBlock(make_bhash(2099), make_bhash(2098)));
    BOOST_CHECK(db.GetBestBlock() == make_bhash(2100));
    for (int h = 2100; h >= 1301; --h) {
        BOOST_REQUIRE(db.RevertBlock(make_bhash(h), make_bhash(h - 1)));
    }
    BOOST_REQUIRE(db.RevertBlock(make_bhash(1300), make_bhash(1200)));
    BOOST_REQUIRE(db.RevertBlock(make_bhash(1200), make_bhash(500)));
    st = db.ReadAidState(aid);
    BOOST_REQUIRE(st.has_value());
    BOOST_CHECK(!st->consumed);
    BOOST_CHECK_EQUAL(st->commitments.size(), 3U);

    BOOST_REQUIRE(db.RevertBlock(make_bhash(500), make_bhash(100)));
    st = db.ReadAidState(aid);
    BOOST_REQUIRE(st.has_value());
    BOOST_CHECK_EQUAL(st->commitments.size(), 1U);
    BOOST_CHECK(st->commitments[0].sdp == sdp_owner);

    BOOST_REQUIRE(db.RevertBlock(make_bhash(100), uint256{}));
    BOOST_CHECK(!db.ReadAidState(aid).has_value());
    BOOST_CHECK(db.GetBestBlock().IsNull());
    BOOST_CHECK(db.Sync());
}

BOOST_AUTO_TEST_CASE(rescue_break_glass_validation_rules)
{
    const auto params = MakeTestParams(/*h_r=*/10, /*h_bg=*/1000, /*d=*/720, /*e=*/63000, /*w=*/10080, /*l=*/1440);
    const CScript pq_dest = MakeP2WPQHScript(0x55);

    // Derive deterministic HD wallet keys: seed -> m/44h/2h (type 0x02 node) -> 0h/0/0 and 0h/0/1
    const auto seed = ParseHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    CExtKey master, purpose, coin, acct, branch, leaf0, leaf1;
    master.SetSeed(MakeByteSpan(seed));
    BOOST_REQUIRE(master.Derive(purpose, 44U | rescue::BIP32_HARDENED_BIT));
    BOOST_REQUIRE(purpose.Derive(coin, 2U | rescue::BIP32_HARDENED_BIT));
    BOOST_REQUIRE(coin.Derive(acct, 0U | rescue::BIP32_HARDENED_BIT));
    BOOST_REQUIRE(acct.Derive(branch, 0U));
    BOOST_REQUIRE(branch.Derive(leaf0, 0U));
    BOOST_REQUIRE(branch.Derive(leaf1, 1U));

    std::vector<unsigned char> node_secret(64);
    std::memcpy(node_secret.data(), coin.key.begin(), 32);
    std::memcpy(node_secret.data() + 32, coin.chaincode.data(), 32);

    const CPubKey pk0 = leaf0.key.GetPubKey();
    const CPubKey pk1 = leaf1.key.GetPubKey();
    const CScript p2pkh0 = CScript{} << OP_DUP << OP_HASH160 << ToByteVector(pk0.GetID()) << OP_EQUALVERIFY << OP_CHECKSIG;
    const CScript p2wpkh1 = CScript{} << OP_0 << ToByteVector(pk1.GetID());
    const CScript p2pk0 = CScript{} << ToByteVector(pk0) << OP_CHECKSIG;
    const auto tweaked0 = XOnlyPubKey{pk0}.CreateTapTweak(nullptr);
    BOOST_REQUIRE(tweaked0.has_value());
    const CScript p2tr0 = CScript{} << OP_1 << ToByteVector(tweaked0->first);

    // P2SH & P2WSH for type 0x01 key/script secret tests
    const CScript redeem = CScript{} << OP_1 << ToByteVector(pk0) << OP_1 << OP_CHECKMULTISIG;
    const CScript p2sh_spk = CScript{} << OP_HASH160 << ToByteVector(CScriptID{redeem}) << OP_EQUAL;
    uint256 wsh_hash;
    CSHA256().Write(redeem.data(), redeem.size()).Finalize(wsh_hash.data());
    const CScript p2wsh_spk = CScript{} << OP_0 << std::vector<unsigned char>(wsh_hash.begin(), wsh_hash.end());

    // Direct secret matching checks
    BOOST_CHECK(rescue::VerifyKeySecretMatch(ToByteVector(pk0), p2pkh0));
    BOOST_CHECK(rescue::VerifyKeySecretMatch(ToByteVector(pk1), p2wpkh1));
    BOOST_CHECK(rescue::VerifyKeySecretMatch(std::vector<unsigned char>(redeem.begin(), redeem.end()), p2sh_spk));
    BOOST_CHECK(rescue::VerifyKeySecretMatch(std::vector<unsigned char>(redeem.begin(), redeem.end()), p2wsh_spk));
    BOOST_CHECK(!rescue::VerifyKeySecretMatch(ToByteVector(pk0), p2pk0));   // exposed at rest
    BOOST_CHECK(!rescue::VerifyKeySecretMatch(ToByteVector(pk0), p2tr0));   // exposed at rest

    // BIP49 nested SegWit P2SH-P2WPKH output for leaf0
    const CScript bip49_redeem = CScript{} << OP_0 << ToByteVector(pk0.GetID());
    const CScript p2sh_p2wpkh0 = CScript{} << OP_HASH160 << ToByteVector(CScriptID{bip49_redeem}) << OP_EQUAL;

    size_t steps = 0;
    const std::vector<uint32_t> path0{0U | rescue::BIP32_HARDENED_BIT, 0U, 0U};
    const std::vector<uint32_t> path_non_hardened{0U, 0U};
    const std::vector<uint32_t> path_two_hardened{2U | rescue::BIP32_HARDENED_BIT, 0U | rescue::BIP32_HARDENED_BIT, 0U, 0U};
    const std::vector<uint32_t> path_late_hardened{0U, 0U | rescue::BIP32_HARDENED_BIT};
    BOOST_CHECK(rescue::VerifyDerivationSecretMatch(rescue::SECRET_BIP32_NODE, node_secret, path0, p2pk0, steps));
    BOOST_CHECK(rescue::VerifyDerivationSecretMatch(rescue::SECRET_BIP32_NODE, node_secret, path0, p2pkh0, steps));
    BOOST_CHECK(rescue::VerifyDerivationSecretMatch(rescue::SECRET_BIP32_NODE, node_secret, path0, p2sh_p2wpkh0, steps));
    BOOST_CHECK(rescue::VerifyDerivationSecretMatch(rescue::SECRET_BIP32_NODE, node_secret, path0, p2tr0, steps));
    BOOST_CHECK(!rescue::VerifyDerivationSecretMatch(rescue::SECRET_BIP32_NODE, node_secret, path0, p2sh_spk, steps));
    BOOST_CHECK(!rescue::VerifyDerivationSecretMatch(rescue::SECRET_BIP32_NODE, node_secret, path_non_hardened, p2pkh0, steps));
    // H4: type 0x02 rejects multi-hardened paths and paths where index 0 is unhardened!
    std::vector<unsigned char> purpose_secret(64);
    std::memcpy(purpose_secret.data(), purpose.key.begin(), 32);
    std::memcpy(purpose_secret.data() + 32, purpose.chaincode.data(), 32);
    BOOST_CHECK(!rescue::VerifyDerivationSecretMatch(rescue::SECRET_BIP32_NODE, purpose_secret, path_two_hardened, p2pkh0, steps));
    BOOST_CHECK(!rescue::VerifyDerivationSecretMatch(rescue::SECRET_BIP32_NODE, node_secret, path_late_hardened, p2pkh0, steps));
    // Derivation step cap guard
    size_t near_cap = rescue::MAX_BLOCK_RESCUE_DERIVATIONS - 1;
    BOOST_CHECK(!rescue::VerifyDerivationSecretMatch(rescue::SECRET_BIP32_NODE, node_secret, path0, p2pkh0, near_cap));

    // H4: Type 0x03 seed derivation rejects hardened steps (blocking child-node AID bypass)
    // and accepts strictly unhardened Electrum-style paths (master -> 0 -> 1).
    const std::vector<uint32_t> hardened_seed_path{
        44U | rescue::BIP32_HARDENED_BIT,
        2U | rescue::BIP32_HARDENED_BIT,
        0U | rescue::BIP32_HARDENED_BIT,
        0U,
        1U,
    };
    steps = 0;
    BOOST_CHECK(!rescue::VerifyDerivationSecretMatch(rescue::SECRET_BIP32_SEED, seed, hardened_seed_path, p2wpkh1, steps));
    CExtKey unhardened_branch, unhardened_leaf;
    BOOST_REQUIRE(master.Derive(unhardened_branch, 0U));
    BOOST_REQUIRE(unhardened_branch.Derive(unhardened_leaf, 1U));
    const CScript unhardened_p2wpkh = CScript{} << OP_0 << ToByteVector(unhardened_leaf.key.GetPubKey().GetID());
    steps = 0;
    BOOST_CHECK(rescue::VerifyDerivationSecretMatch(rescue::SECRET_BIP32_SEED, seed, std::vector<uint32_t>{0U, 1U}, unhardened_p2wpkh, steps));
    // DecodeRevealPayload also enforces H4 canonical path rules on wire bytes!
    {
        rescue::RescueClaim bad_02;
        bad_02.type = rescue::SECRET_BIP32_NODE;
        bad_02.secret = purpose_secret;
        bad_02.input_indices = {0};
        bad_02.paths = {path_two_hardened};
        std::vector<rescue::RescueClaim> dec;
        std::string derr;
        BOOST_CHECK(!rescue::DecodeRevealPayload(rescue::EncodeRevealPayload(Span<const rescue::RescueClaim>{&bad_02, 1}), dec, derr));

        rescue::RescueClaim bad_03;
        bad_03.type = rescue::SECRET_BIP32_SEED;
        bad_03.secret = seed;
        bad_03.input_indices = {0};
        bad_03.paths = {hardened_seed_path};
        BOOST_CHECK(!rescue::DecodeRevealPayload(rescue::EncodeRevealPayload(Span<const rescue::RescueClaim>{&bad_03, 1}), dec, derr));
    }

    // Rule B2 on coinbase
    std::string reason, dbg;
    std::map<uint256, rescue::RescueAidState> db;
    auto lookup = [&](const uint256& a) -> std::optional<rescue::RescueAidState> {
        auto it = db.find(a);
        if (it == db.end()) return std::nullopt;
        return it->second;
    };
    auto no_prev = [&](size_t) -> const CTxOut& {
        static const CTxOut dummy;
        return dummy;
    };

    {
        CMutableTransaction cb;
        cb.vin.emplace_back(COutPoint{}, CScript{} << 1000);
        cb.vout.emplace_back(50 * COIN, p2pkh0);
        steps = 0;
        BOOST_CHECK(!rescue::ValidateBreakGlassTx(CTransaction{cb}, no_prev, 1000, params, lookup, nullptr, steps, reason, dbg));
        BOOST_CHECK_EQUAL(reason, "bad-txns-breakglass-output");

        cb.vout[0].scriptPubKey = pq_dest;
        cb.vout.emplace_back(0, CScript{} << OP_RETURN << std::vector<unsigned char>(36, 0xaa)); // SegWit commitment
        BOOST_CHECK(rescue::ValidateBreakGlassTx(CTransaction{cb}, no_prev, 1000, params, lookup, nullptr, steps, reason, dbg));
    }

    // Rule B1: non-rescue legacy spend rejected; pure PQ spend accepted
    {
        CMutableTransaction tx;
        tx.version = 2;
        tx.vin.emplace_back(COutPoint{Txid::FromUint256(ParseRawHex256(std::string(64, 'a'))), 0});
        tx.vout.emplace_back(1 * COIN, pq_dest);
        const CTxOut prev_legacy{2 * COIN, p2pkh0};
        const CTxOut prev_pq{2 * COIN, pq_dest};
        steps = 0;
        BOOST_CHECK(!rescue::ValidateBreakGlassTx(CTransaction{tx}, [&](size_t) -> const CTxOut& { return prev_legacy; }, 1000, params, lookup, nullptr, steps, reason, dbg));
        BOOST_CHECK_EQUAL(reason, "bad-txns-breakglass-rescue-required");
        BOOST_CHECK(rescue::ValidateBreakGlassTx(CTransaction{tx}, [&](size_t) -> const CTxOut& { return prev_pq; }, 1000, params, lookup, nullptr, steps, reason, dbg));
    }

    // Multi-tx batch + fee variants under type 0x02 (valid DURING grace period [1000, 11080))
    {
        CMutableTransaction tx_low, tx_high, tx_batch2;
        tx_low.version = tx_high.version = tx_batch2.version = 2;
        const auto txid_a = Txid::FromUint256(ParseRawHex256(std::string(64, '1')));
        const auto txid_b = Txid::FromUint256(ParseRawHex256(std::string(64, '2')));
        tx_low.vin.emplace_back(COutPoint{txid_a, 0});
        tx_low.vout.emplace_back(99 * COIN, pq_dest);
        tx_high.vin.emplace_back(COutPoint{txid_a, 0});
        tx_high.vout.emplace_back(98 * COIN, pq_dest);
        tx_batch2.vin.emplace_back(COutPoint{txid_b, 1});
        tx_batch2.vout.emplace_back(49 * COIN, pq_dest);

        const uint256 d_low = rescue::ComputeRevealDigest(CTransaction{tx_low}, 1);
        const uint256 d_high = rescue::ComputeRevealDigest(CTransaction{tx_high}, 1);
        const uint256 d_b2 = rescue::ComputeRevealDigest(CTransaction{tx_batch2}, 1);
        const auto tree = rescue::BuildSortedMerkleTree({d_low, d_high, d_b2});
        BOOST_REQUIRE(tree.has_value());

        auto proof_for = [&](const uint256& d) {
            for (const auto& [l, pf] : tree->proofs) {
                if (l == d) return pf;
            }
            return std::vector<uint256>{};
        };

        const uint256 aid = rescue::ComputeAid(rescue::SECRET_BIP32_NODE, node_secret);
        const uint256 sdp = rescue::ComputeSdp(rescue::SECRET_BIP32_NODE, node_secret, tree->root);
        const uint256 junk_root = ParseRawHex256(std::string(64, 'e'));
        const uint256 junk_sdp = ParseRawHex256(std::string(64, 'd')); // squatter lacks X
        const uint256 frontrun_root = ParseRawHex256(std::string(64, 'f'));
        const uint256 sdp_frontrun = rescue::ComputeSdp(rescue::SECRET_BIP32_NODE, node_secret, frontrun_root);
        // H1 anti-squatting: earlier-block AND same-block lower-tx_pos junk commitments for
        // the copied AID are skipped cleanly so owner's authentic commitment at index 2 wins!
        db[aid] = rescue::RescueAidState{
            .commitments = {
                rescue::RescueCommitment{299, 0, 0, junk_sdp, junk_root},       // earlier-block squatter
                rescue::RescueCommitment{300, 0, 0, junk_sdp, junk_root},       // same-block lower-tx_pos squatter
                rescue::RescueCommitment{300, 1, 0, sdp, tree->root},           // owner earliest authentic (mature at 1020)
                rescue::RescueCommitment{301, 0, 0, sdp_frontrun, frontrun_root}, // later authentic commitment
            },
        };

        auto attach_claim = [&](CMutableTransaction& mtx, const uint256& d, const std::vector<uint32_t>& path) {
            rescue::RescueClaim cl;
            cl.type = rescue::SECRET_BIP32_NODE;
            cl.secret = node_secret;
            cl.merkle_proof = proof_for(d);
            cl.input_indices = {0};
            cl.paths = {path};
            mtx.vout.emplace_back(0, rescue::BuildRevealScript(rescue::EncodeRevealPayload(Span<const rescue::RescueClaim>{&cl, 1})));
        };
        attach_claim(tx_high, d_high, {0U | rescue::BIP32_HARDENED_BIT, 0U, 0U});
        attach_claim(tx_batch2, d_b2, {0U | rescue::BIP32_HARDENED_BIT, 0U, 1U});

        const CTxOut prev0{100 * COIN, p2pkh0};
        const CTxOut prev1{50 * COIN, p2wpkh1};
        std::map<uint256, uint32_t> newly_consumed;

        // Immature at 1019 (300 + 720 = 1020)
        steps = 0;
        BOOST_CHECK(!rescue::ValidateBreakGlassTx(CTransaction{tx_high}, [&](size_t) -> const CTxOut& { return prev0; }, 1019, params, lookup, &newly_consumed, steps, reason, dbg));
        BOOST_CHECK_EQUAL(reason, "bad-txns-rescue-commitment-immature");

        // Valid at 1020 (even inside grace period!) and consumes AID in-block
        BOOST_CHECK_MESSAGE(rescue::ValidateBreakGlassTx(CTransaction{tx_high}, [&](size_t) -> const CTxOut& { return prev0; }, 1020, params, lookup, &newly_consumed, steps, reason, dbg), dbg);
        BOOST_CHECK_EQUAL(newly_consumed.size(), 1U);

        // Second tx in the SAME Merkle root R also validates in the SAME block!
        BOOST_CHECK_MESSAGE(rescue::ValidateBreakGlassTx(CTransaction{tx_batch2}, [&](size_t) -> const CTxOut& { return prev1; }, 1020, params, lookup, &newly_consumed, steps, reason, dbg), dbg);

        // Non-zero MRR value rejected
        CMutableTransaction bad_val = tx_high;
        bad_val.vout.back().nValue = 1;
        BOOST_CHECK(!rescue::ValidateBreakGlassTx(CTransaction{bad_val}, [&](size_t) -> const CTxOut& { return prev0; }, 1020, params, lookup, nullptr, steps, reason, dbg));
        BOOST_CHECK_EQUAL(reason, "bad-txns-rescue-mrr-value");

        // Extra non-PQ OP_RETURN output in reveal tx rejected
        CMutableTransaction bad_out = tx_high;
        bad_out.vout.emplace_back(0, CScript{} << OP_RETURN << std::vector<unsigned char>{0xde, 0xad});
        BOOST_CHECK(!rescue::ValidateBreakGlassTx(CTransaction{bad_out}, [&](size_t) -> const CTxOut& { return prev0; }, 1020, params, lookup, nullptr, steps, reason, dbg));
        BOOST_CHECK_EQUAL(reason, "bad-txns-rescue-non-pq-output");

        // Uncommitted transaction rejected (attacker front-run SDP cannot win)
        CMutableTransaction tx_evil = tx_low;
        tx_evil.vout[0].scriptPubKey = MakeP2WPQHScript(0x99);
        attach_claim(tx_evil, d_low, {0U | rescue::BIP32_HARDENED_BIT, 0U, 0U});
        BOOST_CHECK(!rescue::ValidateBreakGlassTx(CTransaction{tx_evil}, [&](size_t) -> const CTxOut& { return prev0; }, 1020, params, lookup, nullptr, steps, reason, dbg));
        BOOST_CHECK_EQUAL(reason, "bad-txns-rescue-sdp-mismatch");
    }

    // Type 0x01 grace period gate: rejected at H_bg + W - 1, accepted at H_bg + W
    {
        const auto pk_bytes = ToByteVector(pk0);
        CMutableTransaction tx;
        tx.version = 2;
        tx.vin.emplace_back(COutPoint{Txid::FromUint256(ParseRawHex256(std::string(64, '7'))), 0});
        tx.vout.emplace_back(9 * COIN, pq_dest);
        const uint256 leaf = rescue::ComputeRevealDigest(CTransaction{tx}, 1);
        const uint256 aid = rescue::ComputeAid(rescue::SECRET_KEY, pk_bytes);
        const uint256 sdp = rescue::ComputeSdp(rescue::SECRET_KEY, pk_bytes, leaf);
        db[aid] = rescue::RescueAidState{
            .commitments = {rescue::RescueCommitment{500, 0, 0, sdp, leaf}},
        };
        rescue::RescueClaim cl;
        cl.type = rescue::SECRET_KEY;
        cl.secret = pk_bytes;
        cl.input_indices = {0};
        tx.vout.emplace_back(0, rescue::BuildRevealScript(rescue::EncodeRevealPayload(Span<const rescue::RescueClaim>{&cl, 1})));

        const CTxOut prev{10 * COIN, p2pkh0};
        steps = 0;
        BOOST_CHECK(!rescue::ValidateBreakGlassTx(CTransaction{tx}, [&](size_t) -> const CTxOut& { return prev; }, 1000 + 10080 - 1, params, lookup, nullptr, steps, reason, dbg));
        BOOST_CHECK_EQUAL(reason, "bad-txns-rescue-key-grace");
        BOOST_CHECK_MESSAGE(rescue::ValidateBreakGlassTx(CTransaction{tx}, [&](size_t) -> const CTxOut& { return prev; }, 1000 + 10080, params, lookup, nullptr, steps, reason, dbg), dbg);
    }
}

BOOST_AUTO_TEST_CASE(rescue_mrr_chunking_and_standardness_policy)
{
    // Multi-chunk MRR payload > 520B (520 + 520 + 260 = 1300 bytes)
    std::vector<unsigned char> big_payload(1300, 0x33);
    std::memcpy(big_payload.data(), rescue::REVEAL_MAGIC.data(), 4);
    const CScript big_mrr = rescue::BuildRevealScript(big_payload);
    BOOST_CHECK(rescue::IsRevealScript(big_mrr));
    std::vector<unsigned char> extracted;
    BOOST_REQUIRE(rescue::ExtractRevealPayload(big_mrr, extracted));
    BOOST_CHECK(extracted == big_payload);

    // Non-canonical short intermediate chunk rejected
    CScript bad_chunks;
    std::vector<unsigned char> c1(100, 0x11);
    std::memcpy(c1.data(), rescue::REVEAL_MAGIC.data(), 4);
    bad_chunks << OP_RETURN << c1 << std::vector<unsigned char>(100, 0x22);
    BOOST_CHECK(!rescue::IsRevealScript(bad_chunks));

    // Standardness policy: rescue_active allows batched MRC aggregator txs and >256B MRR reveals
    const CFeeRate dust{DUST_RELAY_TX_FEE};
    std::string reason;

    CMutableTransaction agg_tx;
    agg_tx.version = 2;
    agg_tx.vin.emplace_back(COutPoint{Txid::FromUint256(ParseRawHex256(std::string(64, '4'))), 0});
    for (int i = 0; i < 10; ++i) {
        const uint256 a = ParseRawHex256(strprintf("%064x", i + 1));
        const uint256 s = ParseRawHex256(strprintf("%064x", i + 101));
        const uint256 r = ParseRawHex256(strprintf("%064x", i + 201));
        agg_tx.vout.emplace_back(rescue::DEFAULT_COMMIT_BURN, rescue::BuildCommitmentScript(a, s, r));
    }
    agg_tx.vout.emplace_back(1 * COIN, MakeP2WPQHScript(0x22));
    BOOST_CHECK(!IsStandardTx(CTransaction{agg_tx}, MAX_OP_RETURN_RELAY, true, dust, reason));
    BOOST_CHECK_EQUAL(reason, "multi-op-return");
    BOOST_CHECK_MESSAGE(IsStandardTx(CTransaction{agg_tx}, MAX_OP_RETURN_RELAY, true, dust, reason, /*rescue_active=*/true), reason);

    // Under-burned MRC outputs are NOT exempted from multi-op-return (2 under-burned -> nDataOut == 2)
    agg_tx.vout[0].nValue = rescue::DEFAULT_COMMIT_BURN - 1;
    agg_tx.vout[1].nValue = rescue::DEFAULT_COMMIT_BURN - 1;
    BOOST_CHECK(!IsStandardTx(CTransaction{agg_tx}, MAX_OP_RETURN_RELAY, true, dust, reason, /*rescue_active=*/true));
    BOOST_CHECK_EQUAL(reason, "multi-op-return");

    // Large valid decodable MRR reveal (> 256B, e.g. depth-10 Merkle proof = ~360B) is rejected
    // when breakglass_active=false (even if rescue_active=true — WO-026 P2-4 / P1-M3),
    // and exempted ONLY when breakglass_active=true AND payload decodes cleanly.
    rescue::RescueClaim valid_big_claim;
    valid_big_claim.type = rescue::SECRET_KEY;
    valid_big_claim.secret.assign(33, 0x02);
    valid_big_claim.merkle_proof.assign(10, ParseRawHex256(std::string(64, 'a')));
    valid_big_claim.input_indices = {0};
    const auto valid_big_payload = rescue::EncodeRevealPayload(Span<const rescue::RescueClaim>{&valid_big_claim, 1});
    BOOST_REQUIRE_GT(valid_big_payload.size(), size_t{MAX_OP_RETURN_RELAY});
    const CScript valid_big_mrr = rescue::BuildRevealScript(valid_big_payload);

    CMutableTransaction mrr_tx;
    mrr_tx.version = 2;
    mrr_tx.vin.emplace_back(COutPoint{Txid::FromUint256(ParseRawHex256(std::string(64, '5'))), 0});
    mrr_tx.vout.emplace_back(1 * COIN, MakeP2WPQHScript(0x33));
    mrr_tx.vout.emplace_back(0, valid_big_mrr);
    BOOST_CHECK(!IsStandardTx(CTransaction{mrr_tx}, MAX_OP_RETURN_RELAY, true, dust, reason));
    BOOST_CHECK_EQUAL(reason, "rescue-reveal-inactive");
    BOOST_CHECK(!IsStandardTx(CTransaction{mrr_tx}, MAX_OP_RETURN_RELAY, true, dust, reason, /*rescue_active=*/true, rescue::DEFAULT_COMMIT_BURN, /*breakglass_active=*/false));
    BOOST_CHECK_EQUAL(reason, "rescue-reveal-inactive");
    BOOST_CHECK_MESSAGE(IsStandardTx(CTransaction{mrr_tx}, MAX_OP_RETURN_RELAY, true, dust, reason, /*rescue_active=*/true, rescue::DEFAULT_COMMIT_BURN, /*breakglass_active=*/true), reason);

    // L1: Even a small (<= 256B) MRR reveal output is rejected by policy while break-glass is inactive
    // so accidental early broadcast cannot leak secret X before H_bg.
    rescue::RescueClaim small_claim;
    small_claim.type = rescue::SECRET_KEY;
    small_claim.secret.assign(33, 0x02);
    small_claim.input_indices = {0};
    CMutableTransaction small_mrr_tx;
    small_mrr_tx.version = 2;
    small_mrr_tx.vin.emplace_back(COutPoint{Txid::FromUint256(ParseRawHex256(std::string(64, '8'))), 0});
    small_mrr_tx.vout.emplace_back(1 * COIN, MakeP2WPQHScript(0x34));
    small_mrr_tx.vout.emplace_back(0, rescue::BuildRevealScript(rescue::EncodeRevealPayload(Span<const rescue::RescueClaim>{&small_claim, 1})));
    BOOST_CHECK(!IsStandardTx(CTransaction{small_mrr_tx}, MAX_OP_RETURN_RELAY, true, dust, reason, /*rescue_active=*/true, rescue::DEFAULT_COMMIT_BURN, /*breakglass_active=*/false));
    BOOST_CHECK_EQUAL(reason, "rescue-reveal-inactive");
    BOOST_CHECK_MESSAGE(IsStandardTx(CTransaction{small_mrr_tx}, MAX_OP_RETURN_RELAY, true, dust, reason, /*rescue_active=*/true, rescue::DEFAULT_COMMIT_BURN, /*breakglass_active=*/true), reason);

    // Unparseable "MRR\x01" + raw garbage (big_mrr) stays rejected even when breakglass_active=true.
    CMutableTransaction bogus_mrr_tx;
    bogus_mrr_tx.version = 2;
    bogus_mrr_tx.vin.emplace_back(COutPoint{Txid::FromUint256(ParseRawHex256(std::string(64, '7'))), 0});
    bogus_mrr_tx.vout.emplace_back(1 * COIN, MakeP2WPQHScript(0x55));
    bogus_mrr_tx.vout.emplace_back(0, big_mrr);
    BOOST_CHECK(!IsStandardTx(CTransaction{bogus_mrr_tx}, MAX_OP_RETURN_RELAY, true, dust, reason, /*rescue_active=*/true, rescue::DEFAULT_COMMIT_BURN, /*breakglass_active=*/true));
    BOOST_CHECK_EQUAL(reason, "scriptpubkey");

    // Non-rescue plain 300B OP_RETURN stays rejected even when rescue_active=true && breakglass_active=true
    CMutableTransaction plain_tx;
    plain_tx.version = 2;
    plain_tx.vin.emplace_back(COutPoint{Txid::FromUint256(ParseRawHex256(std::string(64, '6'))), 0});
    plain_tx.vout.emplace_back(1 * COIN, MakeP2WPQHScript(0x44));
    plain_tx.vout.emplace_back(0, CScript{} << OP_RETURN << std::vector<unsigned char>(300, 0x77));
    BOOST_CHECK(!IsStandardTx(CTransaction{plain_tx}, MAX_OP_RETURN_RELAY, true, dust, reason, /*rescue_active=*/true, rescue::DEFAULT_COMMIT_BURN, /*breakglass_active=*/true));
    BOOST_CHECK_EQUAL(reason, "scriptpubkey");

    // DecodeRevealPayload rejects tiny over-reserving claim counts and clears output on partial error (P1-L2).
    std::vector<rescue::RescueClaim> bad_claims(1);
    std::string bad_err;
    const std::vector<unsigned char> tiny_overreserve{'M', 'R', 'R', 0x01, 0xfd, 0x00, 0x10};
    BOOST_CHECK(!rescue::DecodeRevealPayload(tiny_overreserve, bad_claims, bad_err));
    BOOST_CHECK(bad_claims.empty());
}

BOOST_AUTO_TEST_CASE(rescue_db_triple_dedup_auth_cache_and_schema_version)
{
    auto make_bhash = [](int tag, int h) {
        HashWriter hw;
        hw << std::string{"blk"} << tag << h;
        return hw.GetSHA256();
    };
    auto make_hash = [](const std::string& tag, uint32_t i) {
        HashWriter hw;
        hw << tag << i;
        return hw.GetSHA256();
    };

    // 1) F2: Stale (AID, SDP, R) triple replay deduplication + clean RevertBlock rollback.
    {
        node::RescueDB db{DBParams{
            .path = "",
            .cache_bytes = 1 << 20,
            .memory_only = true,
            .wipe_data = true,
            .obfuscate = false,
        }};
        const auto params = MakeTestParams(/*h_r=*/10, /*h_bg=*/110, /*d=*/5, /*e=*/20, /*w=*/10, /*l=*/10);
        const uint256 aid = make_hash("aid-f2", 1);
        const uint256 sdp_dead = make_hash("sdp-dead", 1);
        const uint256 root_dead = make_hash("root-dead", 1);
        const uint256 sdp_fresh = make_hash("sdp-fresh", 2);
        const uint256 root_fresh = make_hash("root-fresh", 2);

        // Block 100: owner posts (aid, sdp_dead, root_dead). Expires at max(100, 110) + 20 = 130.
        {
            rescue::RescueBlockDelta d;
            d.appended.push_back({aid, rescue::RescueCommitment{100, 1, 0, sdp_dead, root_dead}});
            BOOST_REQUIRE(db.ApplyBlock(make_bhash(1, 100), uint256{}, 100, d));
        }

        // Block 130 (after expiry): attacker replays identical (aid, sdp_dead, root_dead) at tx_pos=0
        // ahead of owner's replacement (aid, sdp_fresh, root_fresh) at tx_pos=1.
        {
            rescue::RescueBlockDelta d;
            d.appended.push_back({aid, rescue::RescueCommitment{130, 0, 0, sdp_dead, root_dead}});
            d.appended.push_back({aid, rescue::RescueCommitment{130, 1, 0, sdp_fresh, root_fresh}});
            BOOST_REQUIRE(db.ApplyBlock(make_bhash(1, 130), make_bhash(1, 100), 130, d));
        }

        // Only 2 total commitments exist (dead@100 + fresh@130); stale replay was ignored!
        auto st = db.ReadAidState(aid);
        BOOST_REQUIRE(st.has_value());
        BOOST_CHECK_EQUAL(st->commitments.size(), 2U);
        BOOST_CHECK(st->commitments[1].sdp == sdp_fresh);
        BOOST_CHECK(st->commitments[1].root == root_fresh);

        // Even though BOTH (sdp_dead, root_dead) and (sdp_fresh, root_fresh) pass is_authentic,
        // active lookup at height 135 selects the fresh replacement at index 1!
        auto auth_both = [&](const rescue::RescueCommitment& c) {
            return (c.sdp == sdp_dead && c.root == root_dead) ||
                   (c.sdp == sdp_fresh && c.root == root_fresh);
        };
        const auto act = db.LookupActiveCommitment(aid, 135, params, std::nullopt, auth_both);
        BOOST_REQUIRE(act.found && act.has_unexpired && act.active.has_value());
        BOOST_CHECK_EQUAL(act.active_index, 1U);
        BOOST_CHECK(act.active->sdp == sdp_fresh);

        // Reorg back past block 100 removes the 'T' dedup marker so a competing fork can index it cleanly.
        BOOST_CHECK(db.HasCommitmentTriple(aid, sdp_dead, root_dead));
        BOOST_CHECK(db.HasCommitmentTriple(aid, sdp_fresh, root_fresh));
        BOOST_REQUIRE(db.RevertBlock(make_bhash(1, 130), make_bhash(1, 100)));
        BOOST_CHECK(!db.HasCommitmentTriple(aid, sdp_fresh, root_fresh));
        BOOST_CHECK(db.HasCommitmentTriple(aid, sdp_dead, root_dead));
        BOOST_REQUIRE(db.RevertBlock(make_bhash(1, 100), uint256{}));
        BOOST_CHECK(!db.HasCommitmentTriple(aid, sdp_dead, root_dead));
        {
            rescue::RescueBlockDelta d;
            d.appended.push_back({aid, rescue::RescueCommitment{100, 0, 0, sdp_dead, root_dead}});
            BOOST_REQUIRE(db.ApplyBlock(make_bhash(2, 100), uint256{}, 100, d));
        }
        st = db.ReadAidState(aid);
        BOOST_REQUIRE(st.has_value());
        BOOST_CHECK_EQUAL(st->commitments.size(), 1U);
    }

    // 2) F1: Per-AID authentic-index cache avoids O(N) re-scans under stacked junk commitments.
    {
        node::RescueDB db{DBParams{
            .path = "",
            .cache_bytes = 1 << 20,
            .memory_only = true,
            .wipe_data = true,
            .obfuscate = false,
        }};
        const auto params = MakeTestParams(/*h_r=*/1, /*h_bg=*/1000, /*d=*/5, /*e=*/63000, /*w=*/10, /*l=*/10);
        const uint256 aid_spam = make_hash("aid-spam", 1);
        const uint256 aid_junk = make_hash("aid-junk", 2);
        const uint256 sdp_real = make_hash("sdp-real", 999);
        const uint256 root_real = make_hash("root-real", 999);

        // Block 10: stack 200 distinct junk commitments on aid_spam, 100 on aid_junk, then 1 real on aid_spam.
        {
            rescue::RescueBlockDelta d;
            for (uint32_t i = 0; i < 200; ++i) {
                d.appended.push_back({aid_spam, rescue::RescueCommitment{10, i, 0, make_hash("jsdp", i), make_hash("jroot", i)}});
            }
            d.appended.push_back({aid_spam, rescue::RescueCommitment{10, 200, 0, sdp_real, root_real}});
            for (uint32_t i = 0; i < 100; ++i) {
                d.appended.push_back({aid_junk, rescue::RescueCommitment{10, 300 + i, 0, make_hash("ksdp", i), make_hash("kroot", i)}});
            }
            BOOST_REQUIRE(db.ApplyBlock(make_bhash(3, 10), uint256{}, 10, d));
        }

        size_t spam_auth_calls = 0;
        auto spam_auth = [&](const rescue::RescueCommitment& c) {
            ++spam_auth_calls;
            return c.sdp == sdp_real && c.root == root_real;
        };
        const auto r0 = db.LookupActiveCommitment(aid_spam, 1005, params, std::nullopt, spam_auth);
        BOOST_REQUIRE(r0.active.has_value());
        BOOST_CHECK_EQUAL(r0.active_index, 200U);
        BOOST_CHECK_EQUAL(spam_auth_calls, 201U);

        // 10 repeated lookups hit the cached authentic index with ZERO additional is_authentic calls!
        for (int h = 1005; h < 1015; ++h) {
            const auto rk = db.LookupActiveCommitment(aid_spam, h, params, std::nullopt, spam_auth);
            BOOST_REQUIRE(rk.active.has_value());
            BOOST_CHECK_EQUAL(rk.active_index, 200U);
        }
        BOOST_CHECK_EQUAL(spam_auth_calls, 201U);

        // Junk-only AID: scans 100 once, then 5 repeated calls execute 0 additional hashes.
        size_t junk_auth_calls = 0;
        auto junk_auth = [&](const rescue::RescueCommitment& c) {
            ++junk_auth_calls;
            return c.sdp == sdp_real && c.root == root_real;
        };
        const auto j0 = db.LookupActiveCommitment(aid_junk, 1005, params, std::nullopt, junk_auth);
        BOOST_CHECK(j0.found && j0.has_unexpired && !j0.active.has_value());
        BOOST_CHECK_EQUAL(junk_auth_calls, 100U);
        for (int k = 0; k < 5; ++k) {
            const auto jk = db.LookupActiveCommitment(aid_junk, 1005 + k, params, std::nullopt, junk_auth);
            BOOST_CHECK(jk.found && jk.has_unexpired && !jk.active.has_value());
        }
        BOOST_CHECK_EQUAL(junk_auth_calls, 100U);

        // Block 11: owner appends authentic commitment at index 100 on aid_junk -> only index 100 is hashed!
        {
            rescue::RescueBlockDelta d;
            d.appended.push_back({aid_junk, rescue::RescueCommitment{11, 0, 0, sdp_real, root_real}});
            BOOST_REQUIRE(db.ApplyBlock(make_bhash(3, 11), make_bhash(3, 10), 11, d));
        }
        const auto j_hit = db.LookupActiveCommitment(aid_junk, 1016, params, std::nullopt, junk_auth);
        BOOST_REQUIRE(j_hit.active.has_value());
        BOOST_CHECK_EQUAL(j_hit.active_index, 100U);
        BOOST_CHECK_EQUAL(junk_auth_calls, 101U);
        const auto j_cached = db.LookupActiveCommitment(aid_junk, 1017, params, std::nullopt, junk_auth);
        BOOST_REQUIRE(j_cached.active.has_value());
        BOOST_CHECK_EQUAL(j_cached.active_index, 100U);
        BOOST_CHECK_EQUAL(junk_auth_calls, 101U);

        // RevertBlock invalidates the cache entry for aid_junk cleanly.
        BOOST_REQUIRE(db.RevertBlock(make_bhash(3, 11), make_bhash(3, 10)));
        const auto j_reverted = db.LookupActiveCommitment(aid_junk, 1017, params, std::nullopt, junk_auth);
        BOOST_CHECK(j_reverted.found && j_reverted.has_unexpired && !j_reverted.active.has_value());
    }

    // 3) F3: Schema version detection distinguishes legacy unversioned DB (v0) from current v2 DB.
    {
        const fs::path db_dir = m_args.GetDataDirNet() / "rescue_schema_v_test";
        {
            // Simulate a legacy unversioned v1 rescue/ DB containing only 'B' (no 'V' key).
            CDBWrapper raw_db{DBParams{
                .path = db_dir,
                .cache_bytes = 1 << 18,
                .memory_only = false,
                .wipe_data = true,
                .obfuscate = false,
            }};
            BOOST_REQUIRE(raw_db.Write(uint8_t{'B'}, make_bhash(9, 42)));
        }
        {
            node::RescueDB legacy_db{DBParams{
                .path = db_dir,
                .cache_bytes = 1 << 18,
                .memory_only = false,
                .wipe_data = false,
                .obfuscate = false,
            }};
            BOOST_CHECK(!legacy_db.GetBestBlock().IsNull());
            BOOST_CHECK_EQUAL(legacy_db.GetSchemaVersion(), 0U);
        }
        {
            node::RescueDB fresh_db{DBParams{
                .path = db_dir,
                .cache_bytes = 1 << 18,
                .memory_only = false,
                .wipe_data = true,
                .obfuscate = false,
            }};
            BOOST_CHECK(fresh_db.GetBestBlock().IsNull());
            BOOST_CHECK_EQUAL(fresh_db.GetSchemaVersion(), node::RescueDB::SCHEMA_VERSION);
        }
    }

    // 4) R2-2: SdpHasher prefix pre-hashing matches ComputeSdp bit-for-bit (including 10 KB secrets),
    // and span-based cache eviction prevents 4096+ cheap 1-junk throwaway AIDs from evicting a heavy AID.
    {
        std::vector<unsigned char> big_secret(rescue::MAX_MRR_PAYLOAD_SIZE, 0xA5);
        rescue::SdpHasher hasher{rescue::SECRET_KEY, big_secret};
        for (uint32_t i = 0; i < 8; ++i) {
            const uint256 r = make_hash("sdp-root", i);
            BOOST_CHECK(hasher.Finalize(r) == rescue::ComputeSdp(rescue::SECRET_KEY, big_secret, r));
        }

        node::RescueDB db{DBParams{
            .path = "",
            .cache_bytes = 2 << 20,
            .memory_only = true,
            .wipe_data = true,
            .obfuscate = false,
        }};
        const auto params = MakeTestParams(/*h_r=*/1, /*h_bg=*/1000, /*d=*/5, /*e=*/63000, /*w=*/10, /*l=*/10);
        const uint256 aid_heavy = make_hash("aid-heavy", 0);
        const uint256 sdp_heavy = make_hash("sdp-heavy-real", 0);
        const uint256 root_heavy = make_hash("root-heavy-real", 0);
        const size_t flood_count = node::RescueDB::MAX_AUTH_CACHE_AIDS + 128;

        {
            rescue::RescueBlockDelta d;
            d.appended.reserve(51 + flood_count);
            for (uint32_t i = 0; i < 50; ++i) {
                d.appended.push_back({aid_heavy, rescue::RescueCommitment{10, i, 0, make_hash("hsdp", i), make_hash("hroot", i)}});
            }
            d.appended.push_back({aid_heavy, rescue::RescueCommitment{10, 50, 0, sdp_heavy, root_heavy}});
            for (uint32_t i = 0; i < flood_count; ++i) {
                d.appended.push_back({make_hash("aid-flood", i), rescue::RescueCommitment{10, 100 + i, 0, make_hash("fsdp", i), make_hash("froot", i)}});
            }
            BOOST_REQUIRE(db.ApplyBlock(make_bhash(7, 10), uint256{}, 10, d));
        }

        size_t heavy_calls = 0;
        auto heavy_auth = [&](const rescue::RescueCommitment& c) {
            ++heavy_calls;
            return c.sdp == sdp_heavy && c.root == root_heavy;
        };
        const auto h0 = db.LookupActiveCommitment(aid_heavy, 1005, params, std::nullopt, heavy_auth);
        BOOST_REQUIRE(h0.active.has_value());
        BOOST_CHECK_EQUAL(h0.active_index, 50U);
        BOOST_CHECK_EQUAL(heavy_calls, 51U);

        // Flood cache past MAX_AUTH_CACHE_AIDS with cheap 1-entry throwaway AIDs.
        auto never_auth = [](const rescue::RescueCommitment&) { return false; };
        for (uint32_t i = 0; i < flood_count; ++i) {
            const auto fl = db.LookupActiveCommitment(make_hash("aid-flood", i), 1005, params, std::nullopt, never_auth);
            BOOST_CHECK(fl.found && fl.has_unexpired && !fl.active.has_value());
        }

        // Heavy AID (span=51) must survive eviction with ZERO rescan calls!
        const auto h1 = db.LookupActiveCommitment(aid_heavy, 1006, params, std::nullopt, heavy_auth);
        BOOST_REQUIRE(h1.active.has_value());
        BOOST_CHECK_EQUAL(h1.active_index, 50U);
        BOOST_CHECK_EQUAL(heavy_calls, 51U);
    }
}

BOOST_AUTO_TEST_SUITE_END()
