// Copyright (c) 2026 The Marscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <config/bitcoin-config.h> // IWYU pragma: keep

#include <coins.h>
#include <consensus/amount.h>
#include <core_io.h>
#include <crypto/pq_sphincs.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sigcache.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <test/data/p2wpqh_sighash_vectors.json.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <util/translation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <functional>
#include <map>
#include <string>
#include <vector>

using pq::sphincs::ParameterSet;

BOOST_FIXTURE_TEST_SUITE(pq_sighash_tests, BasicTestingSetup)

namespace {

constexpr uint8_t PARAM_SET_ID{static_cast<uint8_t>(ParameterSet::SLH_DSA_SHA2_128S)};

struct VectorData {
    CMutableTransaction tx;
    std::vector<CTxOut> spent;
    UniValue vectors;
};

VectorData LoadVectors()
{
    UniValue data;
    BOOST_REQUIRE(data.read(json_tests::p2wpqh_sighash_vectors));
    VectorData out;
    BOOST_REQUIRE(DecodeHexTx(out.tx, data["tx"].get_str()));
    for (const UniValue& s : data["spent_outputs"].getValues()) {
        const std::vector<unsigned char> script{ParseHex(s["scriptPubKey"].get_str())};
        out.spent.emplace_back(s["amount"].getInt<int64_t>(), CScript(script.begin(), script.end()));
    }
    out.vectors = data["vectors"];
    return out;
}

} // namespace

BOOST_AUTO_TEST_CASE(p2wpqh_sighash_vectors)
{
    // The vectors come from an independent Python implementation of the spec
    // (contrib/devtools/gen-p2wpqh-sighash-vectors.py).
    const VectorData data{LoadVectors()};
    PrecomputedTransactionData txdata;
    txdata.Init(data.tx, std::vector<CTxOut>{data.spent}, /*force=*/true);

    size_t defined{0};
    for (const UniValue& v : data.vectors.getValues()) {
        const std::string& comment{v["comment"].get_str()};
        const auto in_pos{v["input_index"].getInt<uint32_t>()};
        const auto hash_type{static_cast<uint8_t>(v["hash_type"].getInt<int>())};
        const auto param_set_id{static_cast<uint8_t>(v["param_set_id"].getInt<int>())};
        const std::vector<unsigned char> pubkey{ParseHex(v["pubkey"].get_str())};

        uint256 sighash;
        const bool ok{SignatureHashPQ(sighash, data.tx, in_pos, hash_type, param_set_id, pubkey, txdata, MissingDataBehavior::FAIL)};
        if (v["sighash"].isNull()) {
            BOOST_CHECK_MESSAGE(!ok, comment);
        } else {
            BOOST_REQUIRE_MESSAGE(ok, comment);
            BOOST_CHECK_MESSAGE(HexStr(sighash) == v["sighash"].get_str(), comment);
            ++defined;
        }
        BOOST_CHECK_EQUAL(IsValidPQHashType(hash_type), hash_type != 0x04 && hash_type != 0x84);
    }
    BOOST_CHECK_EQUAL(defined, 9U);

    // Without spent outputs the signature hash is unavailable.
    PrecomputedTransactionData no_spent;
    no_spent.Init(data.tx, {}, /*force=*/true);
    uint256 sighash;
    BOOST_CHECK(!SignatureHashPQ(sighash, data.tx, 0, SIGHASH_DEFAULT, PARAM_SET_ID, std::vector<unsigned char>(32, 0), no_spent, MissingDataBehavior::FAIL));
}

BOOST_AUTO_TEST_CASE(p2wpqh_precomputation_detects_spends)
{
    const VectorData data{LoadVectors()};

    // A witness-bearing input that spends a P2WPQH output needs the BIP341-style hashes.
    CMutableTransaction pq_spend{data.tx};
    pq_spend.vin[0].scriptWitness.stack = {{0x01}};
    PrecomputedTransactionData pq_txdata;
    pq_txdata.Init(pq_spend, std::vector<CTxOut>{data.spent});
    BOOST_CHECK(pq_txdata.m_bip341_taproot_ready);
    BOOST_CHECK(pq_txdata.m_spent_outputs_ready);

    // A witness-bearing input that spends P2WPKH does not.
    CMutableTransaction v0_spend{data.tx};
    v0_spend.vin[1].scriptWitness.stack = {{0x01}};
    PrecomputedTransactionData v0_txdata;
    v0_txdata.Init(v0_spend, std::vector<CTxOut>{data.spent});
    BOOST_CHECK(!v0_txdata.m_bip341_taproot_ready);
    BOOST_CHECK(v0_txdata.m_bip143_segwit_ready);
}

namespace {

constexpr unsigned int PQ_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_WITNESS_V2};

uint256 Program(const std::vector<unsigned char>& pubkey)
{
    uint256 program;
    CSHA256().Write(&PARAM_SET_ID, 1).Write(pubkey.data(), pubkey.size()).Finalize(program.begin());
    return program;
}

CScript P2WPQHScript(const std::vector<unsigned char>& pubkey)
{
    const uint256 program{Program(pubkey)};
    return CScript() << OP_2 << std::vector<unsigned char>(program.begin(), program.end());
}

std::vector<unsigned char> SignInput0(const CMutableTransaction& tx, const std::vector<CTxOut>& spent, uint8_t hash_type,
                                      const std::vector<unsigned char>& pubkey, const std::vector<unsigned char>& privkey)
{
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true);
    uint256 sighash;
    BOOST_REQUIRE(SignatureHashPQ(sighash, tx, 0, hash_type, PARAM_SET_ID, pubkey, txdata, MissingDataBehavior::FAIL));
    std::vector<unsigned char> payload;
    std::string error;
    BOOST_REQUIRE_MESSAGE(pq::sphincs::SignMessage(ParameterSet::SLH_DSA_SHA2_128S, privkey,
                                                   Span<const unsigned char>(sighash.begin(), sighash.size()), payload, error),
                          error);
    if (hash_type != SIGHASH_DEFAULT) payload.push_back(hash_type);
    return payload;
}

void SetWitness(CMutableTransaction& tx, const std::vector<unsigned char>& payload, const std::vector<unsigned char>& pubkey)
{
    tx.vin[0].scriptWitness.stack = {payload, {PARAM_SET_ID}, pubkey};
}

bool VerifyInput0(const CMutableTransaction& tx, const std::vector<CTxOut>& spent, ScriptError& error, bool with_spent_outputs = true)
{
    PrecomputedTransactionData txdata;
    txdata.Init(tx, with_spent_outputs ? std::vector<CTxOut>{spent} : std::vector<CTxOut>{});
    const MutableTransactionSignatureChecker checker{&tx, 0, spent[0].nValue, txdata, MissingDataBehavior::FAIL};
    return VerifyScript(tx.vin[0].scriptSig, spent[0].scriptPubKey, &tx.vin[0].scriptWitness, PQ_FLAGS, checker, &error);
}

struct Spend {
    CMutableTransaction tx;
    std::vector<CTxOut> spent;
};

Spend MakeSpend(const std::vector<unsigned char>& pubkey)
{
    Spend s;
    s.tx.version = 2;
    s.tx.nLockTime = 0;
    s.tx.vin = {CTxIn{COutPoint{Txid::FromUint256(uint256{1}), 0}}, CTxIn{COutPoint{Txid::FromUint256(uint256{2}), 3}}};
    s.tx.vout = {CTxOut{1 * COIN, CScript() << OP_TRUE}, CTxOut{2 * COIN, CScript() << OP_TRUE << OP_TRUE}};
    s.spent = {CTxOut{3 * COIN, P2WPQHScript(pubkey)}, CTxOut{1 * COIN, CScript() << OP_0 << std::vector<unsigned char>(20, 0x11)}};
    return s;
}

} // namespace

BOOST_AUTO_TEST_CASE(p2wpqh_spend_hash_types)
{
    std::string error;
    std::vector<unsigned char> pubkey, privkey;
    BOOST_REQUIRE(pq::sphincs::GenerateKeypair(ParameterSet::SLH_DSA_SHA2_128S, pubkey, privkey, error));
    const Spend base{MakeSpend(pubkey)};

    const uint8_t DEFAULT{SIGHASH_DEFAULT}, ALL{SIGHASH_ALL}, NONE{SIGHASH_NONE}, SINGLE{SIGHASH_SINGLE};
    const uint8_t ACP{SIGHASH_ANYONECANPAY};
    const std::vector<uint8_t> hash_types{DEFAULT, ALL, NONE, SINGLE, uint8_t(ALL | ACP), uint8_t(NONE | ACP), uint8_t(SINGLE | ACP)};

    // Each mutation lists the hash types under which the signature stays valid.
    struct Mutation {
        std::string name;
        std::function<void(CMutableTransaction&, std::vector<CTxOut>&)> apply;
        std::vector<uint8_t> still_valid;
    };
    const std::vector<Mutation> mutations{
        {"other output value", [](auto& tx, auto&) { tx.vout[1].nValue += 1; }, {NONE, SINGLE, uint8_t(NONE | ACP), uint8_t(SINGLE | ACP)}},
        {"same-index output value", [](auto& tx, auto&) { tx.vout[0].nValue += 1; }, {NONE, uint8_t(NONE | ACP)}},
        {"other input amount", [](auto&, auto& spent) { spent[1].nValue += 1; }, {uint8_t(ALL | ACP), uint8_t(NONE | ACP), uint8_t(SINGLE | ACP)}},
        {"other input scriptPubKey", [](auto&, auto& spent) { spent[1].scriptPubKey = CScript() << OP_1; }, {uint8_t(ALL | ACP), uint8_t(NONE | ACP), uint8_t(SINGLE | ACP)}},
        {"other input sequence", [](auto& tx, auto&) { tx.vin[1].nSequence -= 1; }, {uint8_t(ALL | ACP), uint8_t(NONE | ACP), uint8_t(SINGLE | ACP)}},
        {"own input amount", [](auto&, auto& spent) { spent[0].nValue += 1; }, {}},
        {"locktime", [](auto& tx, auto&) { tx.nLockTime += 1; }, {}},
    };

    for (const uint8_t hash_type : hash_types) {
        Spend signed_spend{base};
        SetWitness(signed_spend.tx, SignInput0(base.tx, base.spent, hash_type, pubkey, privkey), pubkey);

        ScriptError err;
        BOOST_CHECK_MESSAGE(VerifyInput0(signed_spend.tx, signed_spend.spent, err), "hash type " << int{hash_type} << ": " << ScriptErrorString(err));

        for (const Mutation& m : mutations) {
            Spend mutated{signed_spend};
            m.apply(mutated.tx, mutated.spent);
            const bool expect_valid{std::find(m.still_valid.begin(), m.still_valid.end(), hash_type) != m.still_valid.end()};
            const bool valid{VerifyInput0(mutated.tx, mutated.spent, err)};
            BOOST_CHECK_MESSAGE(valid == expect_valid, "hash type " << int{hash_type} << ", " << m.name << ": expected " << expect_valid);
            if (!expect_valid && !valid) BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQ_SIG_VERIFY);
        }
    }
}

BOOST_AUTO_TEST_CASE(p2wpqh_payload_rules)
{
    std::string error;
    std::vector<unsigned char> pubkey, privkey;
    BOOST_REQUIRE(pq::sphincs::GenerateKeypair(ParameterSet::SLH_DSA_SHA2_128S, pubkey, privkey, error));
    const Spend base{MakeSpend(pubkey)};
    const std::vector<unsigned char> default_payload{SignInput0(base.tx, base.spent, SIGHASH_DEFAULT, pubkey, privkey)};
    const std::vector<unsigned char> all_payload{SignInput0(base.tx, base.spent, SIGHASH_ALL, pubkey, privkey)};
    BOOST_CHECK_EQUAL(default_payload.size(), 1 + pq::sphincs::SPHINCS_SIGNATURE_SIZE_SHA2_128S);
    BOOST_CHECK_EQUAL(all_payload.size(), 2 + pq::sphincs::SPHINCS_SIGNATURE_SIZE_SHA2_128S);

    const auto check = [&](std::vector<unsigned char> payload, bool expect_valid, ScriptError expect_error, const std::string& what) {
        Spend s{base};
        SetWitness(s.tx, payload, pubkey);
        ScriptError err;
        const bool valid{VerifyInput0(s.tx, s.spent, err)};
        BOOST_CHECK_MESSAGE(valid == expect_valid, what);
        if (!expect_valid) BOOST_CHECK_MESSAGE(err == expect_error, what << ": got " << ScriptErrorString(err));
    };

    check(default_payload, true, SCRIPT_ERR_OK, "SIGHASH_DEFAULT payload");
    check(all_payload, true, SCRIPT_ERR_OK, "SIGHASH_ALL payload");

    // An explicit SIGHASH_DEFAULT byte is invalid.
    auto explicit_default{default_payload};
    explicit_default.push_back(SIGHASH_DEFAULT);
    check(explicit_default, false, SCRIPT_ERR_PQ_SIG_HASHTYPE, "explicit 0x00 hash type");

    // Undefined hash types are invalid.
    for (const uint8_t bad : {uint8_t{0x04}, uint8_t{0x80}, uint8_t{0x84}, uint8_t{0xff}}) {
        auto payload{default_payload};
        payload.push_back(bad);
        check(payload, false, SCRIPT_ERR_PQ_SIG_HASHTYPE, "hash type " + std::to_string(bad));
    }

    // The hash type is committed: relabeling a signature breaks it, and
    // SIGHASH_DEFAULT and SIGHASH_ALL signatures are not interchangeable.
    auto relabeled{all_payload};
    relabeled.back() = SIGHASH_NONE;
    check(relabeled, false, SCRIPT_ERR_PQ_SIG_VERIFY, "SIGHASH_ALL signature relabeled as SIGHASH_NONE");
    auto default_as_all{default_payload};
    default_as_all.push_back(SIGHASH_ALL);
    check(default_as_all, false, SCRIPT_ERR_PQ_SIG_VERIFY, "SIGHASH_DEFAULT signature labeled SIGHASH_ALL");
    check(std::vector<unsigned char>(all_payload.begin(), all_payload.end() - 1), false, SCRIPT_ERR_PQ_SIG_VERIFY, "SIGHASH_ALL signature without its byte");

    // Wrong lengths are format errors.
    check(std::vector<unsigned char>(default_payload.begin(), default_payload.end() - 1), false, SCRIPT_ERR_PQ_SIG_FORMAT, "truncated payload");
    auto too_long{all_payload};
    too_long.push_back(SIGHASH_ALL);
    check(too_long, false, SCRIPT_ERR_PQ_SIG_FORMAT, "payload with two hash type bytes");

    // Verification fails cleanly when spent outputs are unknown.
    {
        Spend s{base};
        SetWitness(s.tx, default_payload, pubkey);
        ScriptError err;
        BOOST_CHECK(!VerifyInput0(s.tx, s.spent, err, /*with_spent_outputs=*/false));
    }

    // SIGHASH_SINGLE without a matching output is undefined: it can't be signed or verified.
    {
        Spend no_outputs{base};
        no_outputs.tx.vout.clear();
        PrecomputedTransactionData txdata;
        txdata.Init(no_outputs.tx, std::vector<CTxOut>{no_outputs.spent}, /*force=*/true);
        uint256 sighash;
        BOOST_CHECK(!SignatureHashPQ(sighash, no_outputs.tx, 0, SIGHASH_SINGLE, PARAM_SET_ID, pubkey, txdata, MissingDataBehavior::FAIL));
        auto payload{SignInput0(no_outputs.tx, no_outputs.spent, SIGHASH_DEFAULT, pubkey, privkey)};
        payload.push_back(SIGHASH_SINGLE);
        SetWitness(no_outputs.tx, payload, pubkey);
        ScriptError err;
        BOOST_CHECK(!VerifyInput0(no_outputs.tx, no_outputs.spent, err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQ_SIG_HASHTYPE);
    }
}

BOOST_AUTO_TEST_CASE(p2wpqh_sign_transaction_hash_types)
{
    std::string error;
    std::vector<unsigned char> pubkey, privkey;
    BOOST_REQUIRE(pq::sphincs::GenerateKeypair(ParameterSet::SLH_DSA_SHA2_128S, pubkey, privkey, error));
    const Spend base{MakeSpend(pubkey)};

    FlatSigningProvider provider;
    provider.pq_keys[Program(pubkey)] = PQKeyData{PARAM_SET_ID, pubkey, privkey};
    std::map<COutPoint, Coin> coins;
    coins[base.tx.vin[0].prevout] = Coin{base.spent[0], /*nHeightIn=*/1, /*fCoinBaseIn=*/false};
    coins[base.tx.vin[1].prevout] = Coin{base.spent[1], /*nHeightIn=*/1, /*fCoinBaseIn=*/false};

    for (const int hash_type : {int{SIGHASH_DEFAULT}, int{SIGHASH_ALL}, int{SIGHASH_SINGLE | SIGHASH_ANYONECANPAY}}) {
        CMutableTransaction tx{base.tx};
        std::map<int, bilingual_str> input_errors;
        // Input 1 has no key in the provider, so the call reports it; input 0 is signed.
        ::SignTransaction(tx, &provider, coins, hash_type, input_errors);
        BOOST_CHECK(!input_errors.count(0));
        BOOST_REQUIRE_EQUAL(tx.vin[0].scriptWitness.stack.size(), 3U);
        const auto& payload{tx.vin[0].scriptWitness.stack[0]};
        if (hash_type == SIGHASH_DEFAULT) {
            BOOST_CHECK_EQUAL(payload.size(), 1 + pq::sphincs::SPHINCS_SIGNATURE_SIZE_SHA2_128S);
        } else {
            BOOST_CHECK_EQUAL(payload.size(), 2 + pq::sphincs::SPHINCS_SIGNATURE_SIZE_SHA2_128S);
            BOOST_CHECK_EQUAL(int{payload.back()}, hash_type);
        }
        ScriptError err;
        BOOST_CHECK_MESSAGE(VerifyInput0(tx, base.spent, err), "hash type " << hash_type << ": " << ScriptErrorString(err));
    }

    // An invalid hash type is refused at signing time.
    CMutableTransaction tx{base.tx};
    std::map<int, bilingual_str> input_errors;
    ::SignTransaction(tx, &provider, coins, 0x04, input_errors);
    BOOST_CHECK(tx.vin[0].scriptWitness.IsNull());
}

BOOST_AUTO_TEST_CASE(p2wpqh_verify_witness_program_exhaustive)
{
    // Exhaustive sweep of GetParamSetInfo across 0x00..0xff (D-04 / MQ-14 / WO-020):
    // only 0x01 (SLH-DSA-SHA2-128s) is active; 0x00 (retired) and 0x02..0xff return nullptr.
    for (int id = 0; id <= 0xff; ++id) {
        const auto* info = pq::sphincs::GetParamSetInfo(static_cast<uint8_t>(id));
        if (id == PARAM_SET_ID) {
            BOOST_REQUIRE(info != nullptr);
            BOOST_CHECK(info->id == ParameterSet::SLH_DSA_SHA2_128S);
            BOOST_CHECK_EQUAL(info->public_key_size, 32U);
            BOOST_CHECK_EQUAL(info->secret_key_size, 64U);
            BOOST_CHECK_EQUAL(info->signature_size, 7856U);
            BOOST_CHECK_EQUAL(info->seed_size, 16U);
        } else {
            BOOST_CHECK_MESSAGE(info == nullptr, "unexpected param set id " << id);
        }
    }

    std::string error;
    std::vector<unsigned char> pubkey, privkey, other_pk, other_sk;
    BOOST_REQUIRE(pq::sphincs::GenerateKeypair(ParameterSet::SLH_DSA_SHA2_128S, pubkey, privkey, error));
    BOOST_REQUIRE(pq::sphincs::GenerateKeypair(ParameterSet::SLH_DSA_SHA2_128S, other_pk, other_sk, error));

    const Spend base{MakeSpend(pubkey)};
    const std::vector<unsigned char> valid_payload{SignInput0(base.tx, base.spent, SIGHASH_DEFAULT, pubkey, privkey)};

    auto run_flags = [](const CMutableTransaction& tx, const std::vector<CTxOut>& spent, unsigned int flags, ScriptError& err) {
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true);
        const MutableTransactionSignatureChecker checker{&tx, 0, spent[0].nValue, txdata, MissingDataBehavior::FAIL};
        return VerifyScript(tx.vin[0].scriptSig, spent[0].scriptPubKey, &tx.vin[0].scriptWitness, flags, checker, &err);
    };

    // Valid baseline
    {
        Spend s{base};
        SetWitness(s.tx, valid_payload, pubkey);
        ScriptError err;
        BOOST_CHECK(run_flags(s.tx, s.spent, PQ_FLAGS, err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);
    }

    // Wrong pubkey -> SCRIPT_ERR_PQ_PROGRAM_MISMATCH
    {
        Spend s{base};
        SetWitness(s.tx, valid_payload, other_pk);
        ScriptError err;
        BOOST_CHECK(!run_flags(s.tx, s.spent, PQ_FLAGS, err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQ_PROGRAM_MISMATCH);
    }

    // Retired 0x00 and unknown 0x02 / 0xff param set IDs -> SCRIPT_ERR_PQ_UNSUPPORTED_PARAM_SET
    for (const uint8_t bad_id : {uint8_t{0x00}, uint8_t{0x02}, uint8_t{0xff}}) {
        Spend s{base};
        s.tx.vin[0].scriptWitness.stack = {valid_payload, {bad_id}, pubkey};
        ScriptError err;
        BOOST_CHECK(!run_flags(s.tx, s.spent, PQ_FLAGS, err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQ_UNSUPPORTED_PARAM_SET);
    }

    // 0-byte and 2-byte param ID stack items -> SCRIPT_ERR_PQ_UNSUPPORTED_PARAM_SET
    for (const std::vector<unsigned char>& bad_raw : {std::vector<unsigned char>{}, std::vector<unsigned char>{0x01, 0x01}}) {
        Spend s{base};
        s.tx.vin[0].scriptWitness.stack = {valid_payload, bad_raw, pubkey};
        ScriptError err;
        BOOST_CHECK(!run_flags(s.tx, s.spent, PQ_FLAGS, err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQ_UNSUPPORTED_PARAM_SET);
    }

    // Mismatched param set byte inside sig_payload[0] -> SCRIPT_ERR_PQ_SIG_FORMAT
    for (const uint8_t bad_sig_id : {uint8_t{0x00}, uint8_t{0x02}, uint8_t{0xff}}) {
        Spend s{base};
        auto bad_payload = valid_payload;
        bad_payload[0] = bad_sig_id;
        SetWitness(s.tx, bad_payload, pubkey);
        ScriptError err;
        BOOST_CHECK(!run_flags(s.tx, s.spent, PQ_FLAGS, err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQ_SIG_FORMAT);
    }

    // Wrong pubkey lengths (0, 31, 33) -> SCRIPT_ERR_PQ_PUBKEY_SIZE
    for (const size_t bad_pk_len : {size_t{0}, size_t{31}, size_t{33}}) {
        Spend s{base};
        s.tx.vin[0].scriptWitness.stack = {valid_payload, {PARAM_SET_ID}, std::vector<unsigned char>(bad_pk_len, 0x42)};
        ScriptError err;
        BOOST_CHECK(!run_flags(s.tx, s.spent, PQ_FLAGS, err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQ_PUBKEY_SIZE);
    }

    // Bit-flipped signatures (first sig byte, middle byte, last byte) -> SCRIPT_ERR_PQ_SIG_VERIFY
    for (const size_t flip_pos : {size_t{1}, valid_payload.size() / 2, valid_payload.size() - 1}) {
        Spend s{base};
        auto flipped = valid_payload;
        flipped[flip_pos] ^= 0x01;
        SetWitness(s.tx, flipped, pubkey);
        ScriptError err;
        BOOST_CHECK(!run_flags(s.tx, s.spent, PQ_FLAGS, err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQ_SIG_VERIFY);
    }

    // Wrong payload lengths (0, 1, 7856, 7859) -> SCRIPT_ERR_PQ_SIG_FORMAT
    for (const size_t bad_len : {size_t{0}, size_t{1}, size_t{7856}, size_t{7859}}) {
        Spend s{base};
        std::vector<unsigned char> bad(bad_len, 0x00);
        if (!bad.empty()) bad[0] = PARAM_SET_ID;
        SetWitness(s.tx, bad, pubkey);
        ScriptError err;
        BOOST_CHECK(!run_flags(s.tx, s.spent, PQ_FLAGS, err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQ_SIG_FORMAT);
    }

    // Stack sizes 0, 1, 2, 4 -> SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH (interpreter.cpp:2067)
    for (const size_t stack_sz : {size_t{0}, size_t{1}, size_t{2}, size_t{4}}) {
        Spend s{base};
        s.tx.vin[0].scriptWitness.stack.assign(stack_sz, {PARAM_SET_ID});
        ScriptError err;
        BOOST_CHECK(!run_flags(s.tx, s.spent, PQ_FLAGS, err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH);
    }

    // Non-empty scriptSig on native witness v2 -> SCRIPT_ERR_WITNESS_MALLEATED
    {
        Spend s{base};
        s.tx.vin[0].scriptSig = CScript() << OP_0;
        SetWitness(s.tx, valid_payload, pubkey);
        ScriptError err;
        BOOST_CHECK(!run_flags(s.tx, s.spent, PQ_FLAGS, err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_WITNESS_MALLEATED);
    }

    // Program lengths 31 and 33 fall through to unknown witness program rule:
    // valid under consensus flags, rejected under DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM.
    for (const size_t prog_len : {size_t{31}, size_t{33}}) {
        Spend s{base};
        s.spent[0].scriptPubKey = CScript() << OP_2 << std::vector<unsigned char>(prog_len, 0xaa);
        s.tx.vin[0].scriptWitness.stack = {{0x01}};
        ScriptError err;
        BOOST_CHECK(run_flags(s.tx, s.spent, PQ_FLAGS, err));
        BOOST_CHECK(!run_flags(s.tx, s.spent, PQ_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM, err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
    }

    // P2SH-wrapped witness v2 (D-05 / BIP341-style): not enforced as P2WPQH; treated as
    // unknown witness program (discouraged in standardness, passes consensus flags).
    {
        Spend s{base};
        const CScript redeem = P2WPQHScript(pubkey);
        const uint160 h160 = Hash160(redeem);
        s.spent[0].scriptPubKey = CScript() << OP_HASH160 << std::vector<unsigned char>(h160.begin(), h160.end()) << OP_EQUAL;
        s.tx.vin[0].scriptSig = CScript() << std::vector<unsigned char>(redeem.begin(), redeem.end());
        s.tx.vin[0].scriptWitness.stack = {{0x01}};
        ScriptError err;
        BOOST_CHECK(run_flags(s.tx, s.spent, PQ_FLAGS, err));
        BOOST_CHECK(!run_flags(s.tx, s.spent, PQ_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM, err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
    }

    // Pre-activation (SCRIPT_VERIFY_WITNESS_V2 inactive): witness v2 passes consensus as
    // anyone-can-spend, but MUST be rejected under DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM
    // even when carrying a valid SLH-DSA signature (P0-M1).
    {
        Spend s{base};
        s.tx.vin[0].scriptWitness.stack = {{0xde, 0xad}};
        ScriptError err;
        BOOST_CHECK(run_flags(s.tx, s.spent, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS, err));
        BOOST_CHECK(!run_flags(s.tx, s.spent, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM, err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
    }
    {
        Spend s{base};
        SetWitness(s.tx, valid_payload, pubkey);
        ScriptError err;
        BOOST_CHECK(!run_flags(s.tx, s.spent, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM, err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM);
    }
}

BOOST_AUTO_TEST_CASE(p2wpqh_signature_cache)
{
    // Verify SignatureCache PQ entry population, hit, consume-on-block-connect,
    // and domain separation (P0-M2).
    std::string error;
    std::vector<unsigned char> pubkey, privkey;
    BOOST_REQUIRE(pq::sphincs::GenerateKeypair(ParameterSet::SLH_DSA_SHA2_128S, pubkey, privkey, error));

    Spend s{MakeSpend(pubkey)};
    const auto valid_payload = SignInput0(s.tx, s.spent, SIGHASH_DEFAULT, pubkey, privkey);
    SetWitness(s.tx, valid_payload, pubkey);

    const CTransaction tx{s.tx};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{s.spent}, /*force=*/true);

    uint256 sighash;
    BOOST_REQUIRE(SignatureHashPQ(sighash, tx, 0, SIGHASH_DEFAULT, PARAM_SET_ID, pubkey, txdata, MissingDataBehavior::FAIL));

    SignatureCache sigcache{1 << 20};
    uint256 entry;
    sigcache.ComputeEntryPQ(entry, sighash, PARAM_SET_ID, pubkey, valid_payload);
    BOOST_CHECK(!sigcache.Get(entry, /*erase=*/false));

    // Mempool path (store=true) verifies via slh_verify and inserts into SignatureCache.
    {
        CachingTransactionSignatureChecker checker{&tx, 0, s.spent[0].nValue, /*storeIn=*/true, sigcache, txdata};
        ScriptError err;
        BOOST_CHECK(VerifyScript(tx.vin[0].scriptSig, s.spent[0].scriptPubKey, &tx.vin[0].scriptWitness, PQ_FLAGS, checker, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);
    }
    BOOST_CHECK(sigcache.Get(entry, /*erase=*/false));

    // Block-connect path (store=false) succeeds via cached entry.
    {
        CachingTransactionSignatureChecker checker{&tx, 0, s.spent[0].nValue, /*storeIn=*/false, sigcache, txdata};
        ScriptError err;
        BOOST_CHECK(VerifyScript(tx.vin[0].scriptSig, s.spent[0].scriptPubKey, &tx.vin[0].scriptWitness, PQ_FLAGS, checker, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);
    }

    // Invalid signature must NEVER be inserted into SignatureCache.
    auto bad_payload = valid_payload;
    bad_payload[1] ^= 0x01;
    Spend s_bad{MakeSpend(pubkey)};
    SetWitness(s_bad.tx, bad_payload, pubkey);
    const CTransaction tx_bad{s_bad.tx};
    PrecomputedTransactionData txdata_bad;
    txdata_bad.Init(tx_bad, std::vector<CTxOut>{s_bad.spent}, /*force=*/true);
    {
        CachingTransactionSignatureChecker checker{&tx_bad, 0, s_bad.spent[0].nValue, /*storeIn=*/true, sigcache, txdata_bad};
        ScriptError err;
        BOOST_CHECK(!VerifyScript(tx_bad.vin[0].scriptSig, s_bad.spent[0].scriptPubKey, &tx_bad.vin[0].scriptWitness, PQ_FLAGS, checker, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQ_SIG_VERIFY);
    }
    uint256 bad_entry;
    sigcache.ComputeEntryPQ(bad_entry, sighash, PARAM_SET_ID, pubkey, bad_payload);
    BOOST_CHECK(!sigcache.Get(bad_entry, /*erase=*/false));
    BOOST_CHECK(bad_entry != entry);

    // Pre-populating bad_entry proves VerifyPQSignature short-circuits slh_verify on cache hit.
    sigcache.Set(bad_entry);
    {
        CachingTransactionSignatureChecker checker{&tx_bad, 0, s_bad.spent[0].nValue, /*storeIn=*/false, sigcache, txdata_bad};
        ScriptError err;
        BOOST_CHECK(VerifyScript(tx_bad.vin[0].scriptSig, s_bad.spent[0].scriptPubKey, &tx_bad.vin[0].scriptWitness, PQ_FLAGS, checker, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);
    }
}

BOOST_AUTO_TEST_SUITE_END()
