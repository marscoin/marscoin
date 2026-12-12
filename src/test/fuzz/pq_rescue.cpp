// Copyright (c) 2026 The Marscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <config/bitcoin-config.h> // IWYU pragma: keep

#include <chainparams.h>
#include <consensus/amount.h>
#include <consensus/rescue.h>
#include <key.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <uint256.h>
#include <util/chaintype.h>

#include <cassert>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace {
void initialize_pq_rescue()
{
    static ECC_Context ecc_context{};
    SelectParams(ChainType::REGTEST);
}
} // namespace

FUZZ_TARGET(pq_rescue, .init = initialize_pq_rescue)
{
    FuzzedDataProvider fdp(buffer.data(), buffer.size());

    // 1. Commitment script parsing and canonical round-trip.
    const CScript maybe_mrc = ConsumeScript(fdp);
    const CAmount val = fdp.ConsumeIntegralInRange<CAmount>(0, 10 * COIN);
    uint256 aid_out, sdp_out, root_out;
    if (rescue::ParseCommitmentOutput(CTxOut{val, maybe_mrc}, rescue::DEFAULT_COMMIT_BURN, aid_out, sdp_out, root_out)) {
        assert(rescue::IsCommitmentScript(maybe_mrc));
        assert(val >= rescue::DEFAULT_COMMIT_BURN);
        assert(rescue::BuildCommitmentScript(aid_out, sdp_out, root_out) == maybe_mrc);
    }

    // 2. Chunked MRR OP_RETURN script extraction + payload decode/re-encode canonical invariant.
    const CScript maybe_mrr = ConsumeScript(fdp);
    std::vector<unsigned char> extracted;
    if (rescue::ExtractRevealPayload(maybe_mrr, extracted)) {
        assert(rescue::IsRevealScript(maybe_mrr));
        std::vector<rescue::RescueClaim> claims;
        std::string err;
        if (rescue::DecodeRevealPayload(extracted, claims, err)) {
            const auto reencoded = rescue::EncodeRevealPayload(claims);
            assert(reencoded == extracted);
        }
    }

    // 3. Direct MRR payload decoding (bypasses script push framing to stress binary parser).
    const auto raw_payload = fdp.ConsumeBytes<unsigned char>(fdp.ConsumeIntegralInRange<size_t>(0, 4096));
    {
        std::vector<rescue::RescueClaim> claims;
        std::string err;
        if (rescue::DecodeRevealPayload(raw_payload, claims, err)) {
            const auto reencoded = rescue::EncodeRevealPayload(claims);
            assert(reencoded == raw_payload);
            const CScript built = rescue::BuildRevealScript(reencoded);
            std::vector<unsigned char> roundtrip;
            const bool ok = rescue::ExtractRevealPayload(built, roundtrip);
            assert(ok && roundtrip == raw_payload);
        }
    }

    // 4. Sorted Merkle tree build + inclusion proof verification (bounded for fast fuzzing).
    const size_t n_leaves = fdp.ConsumeIntegralInRange<size_t>(0, 32);
    std::vector<uint256> leaves;
    leaves.reserve(n_leaves);
    for (size_t i = 0; i < n_leaves; ++i) {
        leaves.push_back(ConsumeUInt256(fdp));
    }
    const auto tree = rescue::BuildSortedMerkleTree(leaves);
    if (n_leaves == 0) {
        assert(!tree.has_value());
    } else {
        assert(tree.has_value());
        for (const auto& [leaf, proof] : tree->proofs) {
            assert(rescue::ComputeMerkleRootFromProof(leaf, proof) == tree->root);
        }
    }

    // 5. Key/derivation secret matchers (strictly capped derivation budget).
    const auto secret = fdp.ConsumeBytes<unsigned char>(fdp.ConsumeIntegralInRange<size_t>(0, 80));
    const CScript prev_spk = ConsumeScript(fdp);
    (void)rescue::IsLegacyScriptRequiringRescue(prev_spk);
    (void)rescue::IsP2WPQHScript(prev_spk);
    (void)rescue::VerifyKeySecretMatch(secret, prev_spk);
    const size_t path_len = fdp.ConsumeIntegralInRange<size_t>(0, 10);
    std::vector<uint32_t> path;
    path.reserve(path_len);
    for (size_t i = 0; i < path_len; ++i) {
        path.push_back(fdp.ConsumeIntegral<uint32_t>());
    }
    size_t deriv_steps = 0;
    const uint8_t stype = fdp.ConsumeIntegral<uint8_t>();
    (void)rescue::VerifyDerivationSecretMatch(stype, secret, path, prev_spk, deriv_steps, /*max_derivation_steps=*/16);
    assert(deriv_steps <= 16);

    // 6. ValidateBreakGlassTx over arbitrary 1-input transaction with synthetic commitment lookup.
    Consensus::Params cp = Params().GetConsensus();
    cp.nRescueHeight = 1;
    cp.nBreakGlassHeight = 100;
    cp.nRescueRevealDelay = 10;
    cp.nRescueCommitLifetime = 100;
    cp.nRescueKeyGracePeriod = 20;

    CMutableTransaction mtx;
    mtx.version = 2;
    mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    mtx.vout.emplace_back(1 * COIN, CScript() << OP_2 << std::vector<unsigned char>(32, 0x22));
    if (!raw_payload.empty()) {
        mtx.vout.emplace_back(0, rescue::BuildRevealScript(raw_payload));
    }
    const CTransaction tx{mtx};
    const CTxOut spent_out{2 * COIN, prev_spk};
    auto get_prev = [&](size_t) -> const CTxOut& { return spent_out; };
    const int spend_height = fdp.ConsumeIntegralInRange<int>(95, 250);
    const uint256 known_aid = rescue::ComputeAid(stype, secret);
    const uint256 known_root = tree ? tree->root : uint256{};
    const uint256 known_sdp = rescue::ComputeSdp(stype, secret, known_root);
    auto lookup_aid = [&](const uint256& aid) -> std::optional<rescue::RescueAidState> {
        if (aid != known_aid) return std::nullopt;
        rescue::RescueAidState st;
        st.commitments.push_back(rescue::RescueCommitment{50, 0, 0, known_sdp, known_root});
        return st;
    };
    std::map<uint256, uint32_t> newly_consumed;
    size_t tx_steps = 0;
    std::string reason, dbg;
    (void)rescue::ValidateBreakGlassTx(tx, get_prev, spend_height, cp, lookup_aid, &newly_consumed, tx_steps, reason, dbg);
}
