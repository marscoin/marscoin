// Copyright (c) 2026 The Marscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <config/bitcoin-config.h> // IWYU pragma: keep

#include <consensus/amount.h>
#include <crypto/pq_sphincs.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <uint256.h>

#include <cassert>
#include <cstdint>
#include <string>
#include <vector>

FUZZ_TARGET(pq_witness)
{
    FuzzedDataProvider fdp(buffer.data(), buffer.size());

    // 1. Fuzz parameter-set table lookup and signature encoding validator.
    const uint8_t param_id = fdp.ConsumeIntegral<uint8_t>();
    const auto* info = pq::sphincs::GetParamSetInfo(param_id);
    if (info != nullptr) {
        assert(param_id == static_cast<uint8_t>(pq::sphincs::ParameterSet::SLH_DSA_SHA2_128S));
    }

    const uint8_t hash_type = fdp.ConsumeIntegral<uint8_t>();
    (void)IsValidPQHashType(hash_type);

    const bool is_p2sh = fdp.ConsumeBool();
    const bool enable_v2 = fdp.ConsumeBool();
    const bool discourage_up = fdp.ConsumeBool();
    const bool bind_program = fdp.ConsumeBool();
    const bool with_spent = fdp.ConsumeBool();

    const size_t stack_count = fdp.ConsumeIntegralInRange<size_t>(0, 5);
    CScriptWitness witness;
    witness.stack.reserve(stack_count);
    for (size_t i = 0; i < stack_count; ++i) {
        // Cap individual items slightly above SLH-DSA-SHA2-128s payload (7,858 B)
        const size_t max_len = (i == 0) ? 8192 : 128;
        witness.stack.push_back(fdp.ConsumeBytes<unsigned char>(fdp.ConsumeIntegralInRange<size_t>(0, max_len)));
    }
    if (!witness.stack.empty()) {
        (void)pq::sphincs::ValidateSignatureEncoding(witness.stack[0]);
    }

    std::vector<unsigned char> program;
    if (bind_program && witness.stack.size() == 3 && witness.stack[1].size() == 1 && !witness.stack[2].empty()) {
        uint256 h;
        CSHA256().Write(witness.stack[1].data(), 1).Write(witness.stack[2].data(), witness.stack[2].size()).Finalize(h.begin());
        program.assign(h.begin(), h.end());
    } else {
        program = fdp.ConsumeBytes<unsigned char>(fdp.ConsumeIntegralInRange<size_t>(0, 40));
    }

    const CScript wit_script = CScript() << OP_2 << program;
    CScript script_sig;
    CScript script_pubkey;
    if (is_p2sh) {
        const uint160 h160 = Hash160(wit_script);
        script_pubkey = CScript() << OP_HASH160 << std::vector<unsigned char>(h160.begin(), h160.end()) << OP_EQUAL;
        script_sig = CScript() << std::vector<unsigned char>(wit_script.begin(), wit_script.end());
    } else {
        script_pubkey = wit_script;
        if (fdp.ConsumeBool() && fdp.remaining_bytes() > 0) {
            script_sig = ConsumeScript(fdp);
        }
    }

    CMutableTransaction tx;
    tx.version = fdp.ConsumeIntegral<int32_t>();
    tx.nLockTime = fdp.ConsumeIntegral<uint32_t>();
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), fdp.ConsumeIntegral<uint32_t>()}, script_sig, fdp.ConsumeIntegral<uint32_t>());
    tx.vin[0].scriptWitness = std::move(witness);

    const size_t n_out = fdp.ConsumeIntegralInRange<size_t>(0, 3);
    for (size_t o = 0; o < n_out; ++o) {
        tx.vout.emplace_back(fdp.ConsumeIntegralInRange<CAmount>(0, 50 * COIN), CScript() << OP_TRUE);
    }

    std::vector<CTxOut> spent{CTxOut{fdp.ConsumeIntegralInRange<CAmount>(0, 50 * COIN), script_pubkey}};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, with_spent ? std::vector<CTxOut>{spent} : std::vector<CTxOut>{}, /*force=*/with_spent);

    // 2. Fuzz SignatureHashPQ directly.
    if (with_spent) {
        uint256 sh;
        const std::vector<unsigned char> pk = tx.vin[0].scriptWitness.stack.size() >= 3 ? tx.vin[0].scriptWitness.stack[2] : std::vector<unsigned char>{};
        (void)SignatureHashPQ(sh, tx, 0, hash_type, param_id, pk, txdata, MissingDataBehavior::FAIL);
    }

    // 3. Fuzz VerifyScript across witness v2 paths.
    unsigned int flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS;
    if (enable_v2) flags |= SCRIPT_VERIFY_WITNESS_V2;
    if (discourage_up) flags |= SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM;
    ScriptError serror{SCRIPT_ERR_UNKNOWN_ERROR};
    const MutableTransactionSignatureChecker checker{&tx, 0, spent[0].nValue, txdata, MissingDataBehavior::FAIL};
    const bool ok = VerifyScript(tx.vin[0].scriptSig, spent[0].scriptPubKey, &tx.vin[0].scriptWitness, flags, checker, &serror);
    if (ok) {
        assert(serror == SCRIPT_ERR_OK);
    }
}
