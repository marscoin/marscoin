// Copyright (c) 2026 The Marscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <chainparams.h>
#include <consensus/rescue.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <crypto/pq_hd.h>
#include <hash.h>
#include <key.h>
#include <key_io.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <random.h>
#include <rpc/server.h>
#include <rpc/util.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <support/cleanse.h>
#include <util/moneystr.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/translation.h>
#include <wallet/coincontrol.h>
#include <wallet/context.h>
#include <wallet/fees.h>
#include <wallet/rpc/util.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/spend.h>
#include <wallet/wallet.h>

#include <algorithm>
#include <cstring>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace wallet {

namespace {

struct ScopedVecCleanse {
    std::vector<unsigned char>& v;
    ~ScopedVecCleanse()
    {
        if (!v.empty()) memory_cleanse(v.data(), v.size());
    }
};

struct ScopedStrCleanse {
    std::string& s;
    ~ScopedStrCleanse()
    {
        if (!s.empty()) memory_cleanse(s.data(), s.size());
    }
};

uint256 ParseWireHex256(const std::string& hex, const std::string& field_name)
{
    if (hex.size() != 64 || !IsHex(hex)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, field_name + " must be a 64-character hex string");
    }
    const auto bytes = ParseHex(hex);
    uint256 out;
    std::memcpy(out.data(), bytes.data(), 32);
    return out;
}

//! Check whether `seed` matches any wpq() descriptor node ID held by `wallet`
//! (checking root, m/coin', m/coin'/acct' for acct 0..15, and m/coin'/acct'/ch').
//! Used to block type 0x03 seed rescues from paying back into a PQ wallet
//! derived from the same seed (D-08).
bool SeedMatchesWalletPQDescriptors(const CWallet& wallet, Span<const unsigned char> seed) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    const auto root = pq::hd::RootFromSeed(seed);
    if (!root) return false;

    std::vector<std::string> candidate_ids;
    auto push_id = [&](const pq::hd::Node& n) {
        candidate_ids.push_back(pq::hd::EncodeNodeId(pq::hd::NodeId(n)));
    };
    push_id(*root);
    for (uint32_t coin_type : {107U, 1U, 2U, 0U}) {
        if (const auto coin = pq::hd::DeriveChild(*root, coin_type | rescue::BIP32_HARDENED_BIT)) {
            push_id(*coin);
            for (uint32_t acct = 0; acct < 16; ++acct) {
                if (const auto a = pq::hd::DeriveChild(*coin, acct | rescue::BIP32_HARDENED_BIT)) {
                    push_id(*a);
                    for (uint32_t ch : {0U, 1U}) {
                        if (const auto b = pq::hd::DeriveChild(*a, ch | rescue::BIP32_HARDENED_BIT)) {
                            push_id(*b);
                        }
                    }
                }
            }
        }
    }

    for (ScriptPubKeyMan* spkm : wallet.GetAllScriptPubKeyMans()) {
        auto* desc_spkm = dynamic_cast<DescriptorScriptPubKeyMan*>(spkm);
        if (!desc_spkm) continue;
        std::string desc_str;
        if (!desc_spkm->GetDescriptorString(desc_str, /*priv=*/false)) continue;
        if (desc_str.find("wpq(") == std::string::npos) continue;
        for (const std::string& id : candidate_ids) {
            if (desc_str.find(id) != std::string::npos) {
                return true;
            }
        }
    }
    return false;
}

//! Extract the key/script preimage X for a type 0x01 hashed output from wallet metadata.
std::optional<std::vector<unsigned char>> ExtractType01Secret(const CWallet& wallet, const CScript& prev_spk) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    const auto provider = wallet.GetSolvingProvider(prev_spk);
    if (!provider) return std::nullopt;

    std::vector<std::vector<unsigned char>> solutions;
    const TxoutType kind = Solver(prev_spk, solutions);
    if (kind == TxoutType::PUBKEYHASH || kind == TxoutType::WITNESS_V0_KEYHASH) {
        if (solutions.size() != 1 || solutions[0].size() != 20) return std::nullopt;
        CKeyID id{uint160{solutions[0]}};
        CPubKey pk;
        if (!provider->GetPubKey(id, pk) || !pk.IsValid()) return std::nullopt;
        if (kind == TxoutType::WITNESS_V0_KEYHASH && !pk.IsCompressed()) return std::nullopt;
        return std::vector<unsigned char>(pk.begin(), pk.end());
    }
    if (kind == TxoutType::SCRIPTHASH) {
        if (solutions.size() != 1 || solutions[0].size() != 20) return std::nullopt;
        CScriptID id{uint160{solutions[0]}};
        CScript redeem;
        if (!provider->GetCScript(id, redeem) || redeem.empty() || redeem.size() > MAX_SCRIPT_ELEMENT_SIZE) return std::nullopt;
        return std::vector<unsigned char>(redeem.begin(), redeem.end());
    }
    if (kind == TxoutType::WITNESS_V0_SCRIPTHASH) {
        if (solutions.size() != 1 || solutions[0].size() != 32) return std::nullopt;
        CScript redeem;
        // Witness scripts are indexed in SigningProvider under RIPEMD160(SHA256(script)) == RIPEMD160(witness_program).
        if (!provider->GetCScript(CScriptID{RIPEMD160(solutions[0])}, redeem) ||
            redeem.empty() || redeem.size() > MAX_SCRIPT_SIZE) {
            return std::nullopt;
        }
        uint256 h;
        CSHA256().Write(redeem.data(), redeem.size()).Finalize(h.data());
        if (std::memcmp(h.data(), solutions[0].data(), 32) != 0) return std::nullopt;
        return std::vector<unsigned char>(redeem.begin(), redeem.end());
    }
    return std::nullopt;
}

//! Check whether `dest_spk` matches derived P2WPQH addresses of `seed` (guards
//! even when dest belongs to an external/unloaded wallet).
bool DestMatchesSeedPQAddresses(Span<const unsigned char> seed, const CScript& dest_spk)
{
    std::vector<std::vector<unsigned char>> sols;
    if (Solver(dest_spk, sols) != TxoutType::WITNESS_V2_PQ || sols.size() != 1 || sols[0].size() != 32) {
        return false;
    }
    const auto root = pq::hd::RootFromSeed(seed);
    if (!root) return false;
    const uint8_t param_id = static_cast<uint8_t>(pq::sphincs::ParameterSet::SLH_DSA_SHA2_128S);
    const uint32_t primary_coin = (Params().GetChainType() == ChainType::MAIN) ? 107U : 1U;
    const uint32_t alt_coin = (primary_coin == 107U) ? 1U : 107U;
    const std::pair<uint32_t, uint32_t> coin_lookaheads[] = {
        {primary_coin, 16U},
        {alt_coin, 4U},
    };
    for (const auto& [coin_type, lookahead] : coin_lookaheads) {
        for (bool change : {false, true}) {
            for (uint32_t idx = 0; idx < lookahead; ++idx) {
                const auto path = pq::hd::KeyPath(coin_type, 0U, change, idx);
                const auto leaf = pq::hd::DerivePath(*root, path);
                if (!leaf) continue;
                std::vector<unsigned char> pk, sk;
                ScopedVecCleanse sk_guard{sk};
                std::string err;
                if (!pq::hd::DeriveKeypair(*leaf, pq::sphincs::ParameterSet::SLH_DSA_SHA2_128S, pk, sk, err)) {
                    continue;
                }
                uint256 prog;
                CSHA256().Write(&param_id, 1).Write(pk.data(), pk.size()).Finalize(prog.data());
                if (std::memcmp(prog.data(), sols[0].data(), 32) == 0) {
                    return true;
                }
            }
        }
    }
    return false;
}

std::set<CScript> CollectWalletSpentScripts(const CWallet& wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    std::set<CScript> spent;
    for (const auto& [txid, wtx] : wallet.mapWallet) {
        if (wtx.isAbandoned() || wallet.GetTxDepthInMainChain(wtx) < 0) continue;
        for (const CTxIn& in : wtx.tx->vin) {
            const auto prev_it = wallet.mapWallet.find(in.prevout.hash);
            if (prev_it != wallet.mapWallet.end() && in.prevout.n < prev_it->second.tx->vout.size()) {
                spent.insert(prev_it->second.tx->vout[in.prevout.n].scriptPubKey);
            }
        }
    }
    return spent;
}

//! Collect all type-0x01 preimages and underlying EC pubkeys associated with `spk`
//! (e.g., P2PKH, P2WPKH, P2SH-P2WPKH, and P2PK forms of the same key in a combo() wallet)
//! so H3 and duplicate-AID guards match across script forms of the same key.
void CollectScriptKeyIdentifiers(const CWallet& wallet, const CScript& spk, std::set<std::vector<unsigned char>>& ids_out) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    if (const auto sec = ExtractType01Secret(wallet, spk)) {
        ids_out.insert(*sec);
        if (sec->size() == 22 && (*sec)[0] == OP_0 && (*sec)[1] == 20) {
            if (const auto provider = wallet.GetSolvingProvider(spk)) {
                CKeyID id{uint160{Span<const unsigned char>{sec->data() + 2, 20}}};
                CPubKey pk;
                if (provider->GetPubKey(id, pk) && pk.IsValid()) {
                    ids_out.emplace(pk.begin(), pk.end());
                }
            }
        }
    }
    std::vector<std::vector<unsigned char>> sols;
    if (Solver(spk, sols) == TxoutType::PUBKEY && sols.size() == 1 && !sols[0].empty()) {
        ids_out.insert(sols[0]);
    }
}

bool SharesLockedKeyOrScript(
    const CWallet& wallet,
    const CScript& spk,
    const std::set<CScript>& locked_spks,
    const std::set<std::vector<unsigned char>>& locked_key_ids) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    if (locked_spks.count(spk) > 0) return true;
    if (locked_key_ids.empty()) return false;
    std::set<std::vector<unsigned char>> cand_ids;
    CollectScriptKeyIdentifiers(wallet, spk, cand_ids);
    for (const auto& id : cand_ids) {
        if (locked_key_ids.count(id) > 0) return true;
    }
    return false;
}

} // namespace

RPCHelpMan postrescuecommitment()
{
    return RPCHelpMan{"postrescuecommitment",
        "Creates, signs, and broadcasts a canonical MRC v1 Emergency Rescue commitment transaction\n"
        "(OP_RETURN <\"MRC\\x01\" || AID || SDP || R>) burning at least COMMIT_BURN (default 0.01 MARS)\n"
        "(WO-015 / MQ-36..38). AID, SDP, and R are 64-char raw wire-order hex strings.\n"
        "Locked rescue-plan inputs are never spent to fund commitments; P2WPQH UTXOs are preferred\n"
        "when available to avoid exposing additional legacy public keys.\n"
        + HELP_REQUIRING_PASSPHRASE,
        {
            {"aid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "32-byte AID in raw wire-order hex"},
            {"sdp", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "32-byte SDP in raw wire-order hex"},
            {"root", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "32-byte reveal-set Merkle root R in raw wire-order hex"},
            {"burn_amount", RPCArg::Type::AMOUNT, RPCArg::DefaultHint{"0.01 MARS (minimum COMMIT_BURN)"}, "Amount in MARS to burn in the MRC commitment output (max 10 MARS safety cap)"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::STR_HEX, "txid", "broadcast transaction ID"},
                {RPCResult::Type::STR_HEX, "aid", "committed AID (wire-order hex)"},
                {RPCResult::Type::STR_HEX, "sdp", "committed SDP (wire-order hex)"},
                {RPCResult::Type::STR_HEX, "root", "committed reveal-set root R (wire-order hex)"},
                {RPCResult::Type::STR_AMOUNT, "burn_amount", "burned commitment amount"},
                {RPCResult::Type::STR_AMOUNT, "fee", "transaction fee paid"},
                {RPCResult::Type::STR_HEX, "script_pubkey_hex", "canonical 103-byte MRC v1 OP_RETURN script"},
            }
        },
        RPCExamples{
            HelpExampleCli("postrescuecommitment", "\"<aid_hex>\" \"<sdp_hex>\" \"<root_hex>\"")
            + HelpExampleCli("postrescuecommitment", "\"<aid_hex>\" \"<sdp_hex>\" \"<root_hex>\" 0.01")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            const uint256 aid = ParseWireHex256(request.params[0].get_str(), "aid");
            const uint256 sdp = ParseWireHex256(request.params[1].get_str(), "sdp");
            const uint256 root = ParseWireHex256(request.params[2].get_str(), "root");

            const Consensus::Params& cp = Params().GetConsensus();
            const CAmount min_burn = cp.nRescueCommitBurn;
            const CAmount max_burn = std::max<CAmount>(10 * COIN, min_burn * 1000);
            const CAmount burn_amount = request.params[3].isNull() ? min_burn : AmountFromValue(request.params[3]);
            if (burn_amount < min_burn) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                    strprintf("burn_amount (%s) is below minimum COMMIT_BURN (%s)",
                              FormatMoney(burn_amount), FormatMoney(min_burn)));
            }
            if (burn_amount > max_burn) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                    strprintf("burn_amount (%s) exceeds safety cap (%s); refusing accidental excessive burn",
                              FormatMoney(burn_amount), FormatMoney(max_burn)));
            }

            pwallet->BlockUntilSyncedToCurrentChain();
            LOCK(pwallet->cs_wallet);

            const int next_height = pwallet->GetLastBlockHeight() + 1;
            if (!cp.IsRescueActive(next_height)) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Emergency rescue commitment indexing (H_r) is not active on this chain yet");
            }
            if (pwallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Private keys are disabled for this wallet");
            }
            EnsureWalletIsUnlocked(*pwallet);

            // Commitment triples (AID, SDP, R) are single-use in RescueDB; refuse re-posting
            // an already-indexed (active or expired) triple so users never burn COMMIT_BURN
            // on a commitment that RescueDB::ApplyBlock would silently ignore.
            if (pwallet->chain().hasRescueCommitmentTriple(aid, sdp, root)) {
                throw JSONRPCError(RPC_WALLET_ERROR,
                    "REFUSED: rescue commitment triple (aid, sdp, root) is already indexed on-chain. "
                    "Commitment triples are single-use; rebuild your plan with buildrescueplan to generate "
                    "a fresh reveal_set_root (R) and SDP before re-committing.");
            }

            const CScript mrc_script = rescue::BuildCommitmentScript(aid, sdp, root);
            const bool pq_active = pwallet->IsPQActive();
            const bool pq_only = cp.IsBreakGlassActive(next_height) || cp.IsBreakGlassMempoolCutoff(next_height);

            // Gather unlocked safe P2WPQH UTXOs. After H_bg (or during pre-H_bg cutoff),
            // commitments MUST be funded from P2WPQH UTXOs. Before H_bg, prefer P2WPQH
            // UTXOs when available to avoid exposing another legacy pubkey (H3).
            // Locked coins (including rescue-plan inputs locked by buildrescueplan) are
            // skipped both here and in CreateTransaction's default coin selection.
            std::vector<COutput> pq_candidates;
            if (pq_only || pq_active) {
                CoinFilterParams filter;
                filter.only_spendable = true;
                filter.skip_locked = true;
                const auto avail = AvailableCoins(*pwallet, nullptr, std::nullopt, filter);
                for (const COutput& out : avail.All()) {
                    if (out.safe && rescue::IsP2WPQHScript(out.txout.scriptPubKey)) {
                        pq_candidates.push_back(out);
                    }
                }
                std::sort(pq_candidates.begin(), pq_candidates.end(),
                          [](const COutput& a, const COutput& b) { return a.txout.nValue > b.txout.nValue; });
            }
            if (pq_only && pq_candidates.empty()) {
                throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS,
                    "Break-glass active/imminent and wallet has no unlocked spendable P2WPQH UTXOs to fund commitment; "
                    "submit (aid, sdp, root) to a stateless rescue aggregator instead");
            }

            std::vector<CRecipient> recipients{
                CRecipient{CNoDestination{mrc_script}, burn_amount, /*fSubtractFeeFromAmount=*/false},
            };
            auto build_pq_commit_tx = [&]() -> util::Result<CreatedTransactionResult> {
                CCoinControl pq_cc;
                if (pq_active) {
                    pq_cc.m_change_type = OutputType::BECH32_PQ;
                }
                pq_cc.m_allow_other_inputs = false;
                const CFeeRate min_rate = GetMinimumFeeRate(*pwallet, pq_cc, /*feeCalc=*/nullptr);
                // ~2,015 vB per P2WPQH input (SLH-DSA-SHA2-128s); keep tx under MAX_STANDARD_TX_WEIGHT (400,000 WU).
                constexpr int64_t EST_PQ_INPUT_VB = 2050;
                constexpr size_t MAX_PQ_INPUTS = 48;
                CAmount selected_val = 0;
                size_t selected_cnt = 0;
                const size_t limit = std::min(pq_candidates.size(), MAX_PQ_INPUTS);
                bilingual_str last_err{_("Insufficient P2WPQH funds")};
                for (size_t i = 0; i < limit; ++i) {
                    pq_cc.Select(pq_candidates[i].outpoint);
                    selected_val += pq_candidates[i].txout.nValue;
                    ++selected_cnt;
                    const CAmount est_fee = min_rate.GetFee(static_cast<int64_t>(selected_cnt) * EST_PQ_INPUT_VB + 200);
                    if (selected_val < burn_amount + est_fee && i + 1 < limit) {
                        continue;
                    }
                    auto attempt = CreateTransaction(*pwallet, recipients, /*change_pos=*/std::nullopt, pq_cc, /*sign=*/true);
                    if (attempt) return attempt;
                    last_err = util::ErrorString(attempt);
                }
                return util::Error{last_err};
            };
            auto build_commit_tx = [&]() -> util::Result<CreatedTransactionResult> {
                if (!pq_candidates.empty()) {
                    auto pq_attempt = build_pq_commit_tx();
                    if (pq_attempt || pq_only) {
                        return pq_attempt;
                    }
                }
                // H3 residual guard: collect scriptPubKeys and key identifiers of all locked coins
                // (including rescue-plan inputs and sibling script forms of the same key in combo()
                // wallets) so legacy fallback never exposes a rescue-plan key's type 0x01 pubkey.
                std::vector<COutPoint> locked_ops;
                pwallet->ListLockedCoins(locked_ops);
                std::set<CScript> locked_spks;
                std::set<std::vector<unsigned char>> locked_key_ids;
                for (const COutPoint& op : locked_ops) {
                    if (const CWalletTx* wtx = pwallet->GetWalletTx(op.hash)) {
                        if (op.n < wtx->tx->vout.size()) {
                            const CScript& lspk = wtx->tx->vout[op.n].scriptPubKey;
                            locked_spks.insert(lspk);
                            CollectScriptKeyIdentifiers(*pwallet, lspk, locked_key_ids);
                        }
                    }
                }
                CCoinControl cc;
                if (pq_active) {
                    cc.m_change_type = OutputType::BECH32_PQ;
                }
                if (locked_spks.empty()) {
                    return CreateTransaction(*pwallet, recipients, /*change_pos=*/std::nullopt, cc, /*sign=*/true);
                }

                CoinFilterParams fb_filter;
                fb_filter.only_spendable = true;
                fb_filter.skip_locked = true;
                const auto fb_avail = AvailableCoins(*pwallet, nullptr, std::nullopt, fb_filter);
                std::vector<COutput> safe_candidates;
                bool skipped_locked_addr_coin = false;
                for (const COutput& out : fb_avail.All()) {
                    if (SharesLockedKeyOrScript(*pwallet, out.txout.scriptPubKey, locked_spks, locked_key_ids)) {
                        skipped_locked_addr_coin = true;
                        continue;
                    }
                    if (!out.safe) continue;
                    safe_candidates.push_back(out);
                }
                if (!skipped_locked_addr_coin) {
                    return CreateTransaction(*pwallet, recipients, /*change_pos=*/std::nullopt, cc, /*sign=*/true);
                }
                if (safe_candidates.empty()) {
                    return util::Error{_(
                        "Insufficient funds: refused to spend unlocked coin(s) sharing a locked rescue-plan address "
                        "(spending them would publish that address's pubkey / type 0x01 secret). "
                        "Fund a separate address or P2WPQH address instead.")};
                }
                std::sort(safe_candidates.begin(), safe_candidates.end(),
                          [](const COutput& a, const COutput& b) { return a.txout.nValue > b.txout.nValue; });
                cc.m_allow_other_inputs = false;
                const CFeeRate min_rate = GetMinimumFeeRate(*pwallet, cc, /*feeCalc=*/nullptr);
                constexpr size_t MAX_FALLBACK_INPUTS = 250;
                CAmount selected_val = 0;
                int64_t selected_vb = 200;
                const size_t limit = std::min(safe_candidates.size(), MAX_FALLBACK_INPUTS);
                bilingual_str last_err{_(
                    "Insufficient funds outside locked rescue-plan addresses; "
                    "fund a separate address or P2WPQH address to post the commitment.")};
                for (size_t i = 0; i < limit; ++i) {
                    cc.Select(safe_candidates[i].outpoint);
                    selected_val += safe_candidates[i].txout.nValue;
                    selected_vb += safe_candidates[i].input_bytes > 0
                        ? safe_candidates[i].input_bytes
                        : (rescue::IsP2WPQHScript(safe_candidates[i].txout.scriptPubKey) ? 2050 : 150);
                    const CAmount est_fee = min_rate.GetFee(selected_vb);
                    if (selected_val < burn_amount + est_fee && i + 1 < limit) {
                        continue;
                    }
                    auto attempt = CreateTransaction(*pwallet, recipients, /*change_pos=*/std::nullopt, cc, /*sign=*/true);
                    if (attempt) return attempt;
                    last_err = util::ErrorString(attempt);
                }
                return util::Error{last_err};
            };
            auto created = build_commit_tx();
            if (!created) {
                throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, util::ErrorString(created).original);
            }
            const CTransactionRef& tx = created->tx;
            mapValue_t mv;
            mv["comment"] = "rescue-commitment:" + HexStr(aid);
            pwallet->CommitTransaction(tx, std::move(mv), /*orderForm=*/{});

            UniValue res(UniValue::VOBJ);
            res.pushKV("txid", tx->GetHash().GetHex());
            res.pushKV("aid", HexStr(aid));
            res.pushKV("sdp", HexStr(sdp));
            res.pushKV("root", HexStr(root));
            res.pushKV("burn_amount", ValueFromAmount(burn_amount));
            res.pushKV("fee", ValueFromAmount(created->fee));
            res.pushKV("script_pubkey_hex", HexStr(mrc_script));
            return res;
        },
    };
}

RPCHelpMan buildrescueplan()
{
    return RPCHelpMan{"buildrescueplan",
        "Builds commit-delay-reveal Quantum Emergency Rescue plans with multi-tier fee variants\n"
        "(no-RBF resilience) targeting a native P2WPQH (mars1z...) destination (WO-015 / MQ-38).\n"
        "Requires BOTH P2WPQH (H_pq) and emergency rescue (H_r) to be active on this chain.\n"
        "WARNING: KEEP THE RETURNED PLAN SECRET until commitment maturity (commit_height + D);\n"
        "the signed reveal tx hex embeds the rescue secret X.\n"
        "By default, persistently locks all plan inputs so postrescuecommitment and normal spends\n"
        "cannot invalidate the reveal set (H3).\n"
        "Strictly REFUSES type 0x03 (raw BIP32 seed) if dest_pq_address belongs to a wpq()\n"
        "wallet derived from the same seed (D-08) or without explicit acknowledge_seed_reveal=true (M1).\n"
        + HELP_REQUIRING_PASSPHRASE,
        {
            {"dest_pq_address", RPCArg::Type::STR, RPCArg::Optional::NO, "Destination native P2WPQH (witness v2) address"},
            {"options", RPCArg::Type::OBJ_NAMED_PARAMS, RPCArg::Optional::OMITTED, "Optional plan configuration", {
                {"secret_type", RPCArg::Type::STR, RPCArg::Default{"key"}, "Rescue secret mode: \"key\" (0x01 hashed outputs), \"node\" (0x02 64B BIP32 hardened node; path must have exactly 1 hardened step at index 0), or \"seed\" (0x03 16..64B BIP32 seed; all path steps unhardened)"},
                {"secret_hex", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Required for secret_type=\"node\" (64B key||chaincode) or \"seed\" (16..64B BIP32 seed)"},
                {"input_paths", RPCArg::Type::OBJ_USER_KEYS, RPCArg::Optional::OMITTED, "For \"node\"/\"seed\": map of \"txid:vout\" -> array of uint32 BIP32 path indices (hardened = index | 0x80000000)", {
                    {"txid:vout", RPCArg::Type::ARR, RPCArg::Optional::OMITTED, "BIP32 derivation path steps", {
                        {"step", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "uint32 child index (add 0x80000000 for hardened)"},
                    }},
                }},
                {"fee_rates", RPCArg::Type::ARR, RPCArg::DefaultHint{"[1, 2, 5]"}, "Fee-rate tiers in sat/vB committed into the same sorted Merkle root R", {
                    {"rate", RPCArg::Type::AMOUNT, RPCArg::Optional::OMITTED, "Fee rate in sat/vB"},
                }},
                {"lock_inputs", RPCArg::Type::BOOL, RPCArg::Default{true}, "Persistently lock all inputs included in the plan so normal spends and postrescuecommitment cannot invalidate the reveal set"},
                {"acknowledge_seed_reveal", RPCArg::Type::BOOL, RPCArg::Default{false}, "Required (true) for secret_type=\"seed\" to acknowledge on-chain master seed disclosure and confirm dest_pq_address uses a completely independent seed"},
                {"allow_duplicate_aid", RPCArg::Type::BOOL, RPCArg::Default{false}, "Allow creating a plan for an AID that already has locked plan inputs or an unexpired/pending commitment (still refuses consumed AIDs)"},
                {"salt_hex", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Optional 32-byte (64-hex-char) plan salt returned by a prior buildrescueplan call to deterministically reproduce the exact same reveal_set_root (R) and SDP (omit to generate a fresh random salt)"},
            }},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::NUM, "version", "plan format version (1)"},
                {RPCResult::Type::STR, "destination", "destination P2WPQH address"},
                {RPCResult::Type::STR, "secret_type", "effective secret mode (key, node, or seed)"},
                {RPCResult::Type::STR_HEX, "salt_hex", "32-byte plan salt (wire-order hex); save securely offline to reproduce this exact reveal_set_root (R) if the plan JSON is lost"},
                {RPCResult::Type::STR, "warning", "secrecy and operational guidance"},
                {RPCResult::Type::NUM, "locked_inputs", "number of plan inputs persistently locked in the wallet"},
                {RPCResult::Type::NUM, "exposed_input_count", "number of key-mode inputs whose pubkey/script was already seen spent by this wallet"},
                {RPCResult::Type::ARR, "existing_commitment_aids", "AIDs for which an existing unexpired/pending commitment or prior locked plan was detected (only populated when allow_duplicate_aid=true)", {
                    {RPCResult::Type::STR_HEX, "", "32-byte AID (wire-order hex)"},
                }},
                {RPCResult::Type::ARR, "fee_rates_sat_vb", "committed fee tiers", {
                    {RPCResult::Type::NUM, "", "fee rate in sat/vB"},
                }},
                {RPCResult::Type::ARR, "plans", "one commitment/reveal plan per distinct AID", {
                    {RPCResult::Type::OBJ, "", "", {
                        {RPCResult::Type::NUM, "secret_type_id", "1 (key), 2 (node), or 3 (seed)"},
                        {RPCResult::Type::STR_HEX, "aid", "32-byte AID (wire-order hex)"},
                        {RPCResult::Type::STR_HEX, "sdp", "32-byte SDP (wire-order hex)"},
                        {RPCResult::Type::STR_HEX, "reveal_set_root", "32-byte sorted Merkle root R"},
                        {RPCResult::Type::STR_HEX, "mrc_script_hex", "103-byte canonical MRC v1 OP_RETURN script"},
                        {RPCResult::Type::STR_AMOUNT, "min_burn", "minimum burn required (0.01 MARS)"},
                        {RPCResult::Type::NUM, "input_count", "number of legacy UTXOs covered"},
                        {RPCResult::Type::NUM, "batch_count", "number of reveal transactions per fee tier committed under R"},
                        {RPCResult::Type::STR_AMOUNT, "input_value", "sum of covered input values"},
                        {RPCResult::Type::ARR, "variants", "signed fee-variant reveal transactions committed to R", {
                            {RPCResult::Type::OBJ, "", "", {
                                {RPCResult::Type::NUM, "batch", "zero-based batch index within this AID"},
                                {RPCResult::Type::NUM, "tier", "zero-based fee tier index"},
                                {RPCResult::Type::NUM, "fee_rate_sat_vb", "fee rate in sat/vB"},
                                {RPCResult::Type::STR_AMOUNT, "fee", "transaction fee"},
                                {RPCResult::Type::STR_AMOUNT, "output_value", "P2WPQH output amount"},
                                {RPCResult::Type::STR_HEX, "reveal_digest", "leaf digest committed in R"},
                                {RPCResult::Type::BOOL, "complete", "whether all input signatures succeeded"},
                                {RPCResult::Type::STR_HEX, "hex", "signed reveal transaction hex (CONTAINS SECRET X!)"},
                            }},
                        }},
                    }},
                }},
            }
        },
        RPCExamples{
            HelpExampleCli("buildrescueplan", "\"mars1z...\"")
            + HelpExampleCli("buildrescueplan", "\"mars1z...\" '{\"fee_rates\":[2,5,10]}'")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            const std::string dest_str = request.params[0].get_str();
            const CTxDestination dest = DecodeDestination(dest_str);
            if (!std::holds_alternative<WitnessV2PQ>(dest)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "dest_pq_address must be a valid native P2WPQH (witness v2) address");
            }
            const CScript dest_spk = GetScriptForDestination(dest);

            const UniValue options = request.params[1].isNull() ? UniValue{UniValue::VOBJ} : request.params[1].get_obj();
            const std::string stype_str = options.exists("secret_type") ? options["secret_type"].get_str() : "key";
            if (stype_str != "key" && stype_str != "node" && stype_str != "seed") {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "secret_type must be \"key\", \"node\", or \"seed\"");
            }
            const bool lock_inputs = options.exists("lock_inputs") ? options["lock_inputs"].get_bool() : true;
            const bool ack_seed_reveal = options.exists("acknowledge_seed_reveal") ? options["acknowledge_seed_reveal"].get_bool() : false;
            const bool allow_duplicate_aid = options.exists("allow_duplicate_aid") ? options["allow_duplicate_aid"].get_bool() : false;
            uint256 plan_salt;
            if (options.exists("salt_hex")) {
                plan_salt = ParseWireHex256(options["salt_hex"].get_str(), "salt_hex");
            } else {
                GetStrongRandBytes(Span<unsigned char>{plan_salt.data(), 32});
            }

            // Fail closed before doing any key derivation or signing if PQ or rescue is inactive (H2).
            const Consensus::Params& cp = Params().GetConsensus();
            pwallet->BlockUntilSyncedToCurrentChain();
            {
                LOCK(pwallet->cs_wallet);
                const int next_height = pwallet->GetLastBlockHeight() + 1;
                if (!pwallet->IsPQActive() || !cp.IsRescueActive(next_height)) {
                    throw JSONRPCError(RPC_WALLET_ERROR,
                        "Rescue plan creation is disabled: both P2WPQH (H_pq) and emergency rescue (H_r) must be active on this chain");
                }
            }

            std::vector<CFeeRate> fee_rates;
            UniValue rates_out(UniValue::VARR);
            if (options.exists("fee_rates")) {
                const auto& arr = options["fee_rates"].get_array();
                if (arr.empty() || arr.size() >= rescue::MAX_REVEAL_SET_LEAVES) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "fee_rates must contain 1..4095 entries (1 leaf slot reserved for random root salt)");
                }
                for (size_t i = 0; i < arr.size(); ++i) {
                    const CFeeRate r{AmountFromValue(arr[i], /*decimals=*/3)};
                    if (r.GetFeePerK() <= 0 || r.GetFeePerK() > COIN) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "fee_rates entries must be positive and at most 100000 sat/vB (1 MARS/kvB)");
                    }
                    fee_rates.push_back(r);
                    rates_out.push_back(static_cast<double>(r.GetFeePerK()) / 1000.0);
                }
            } else {
                for (CAmount sat_vb : {1, 2, 5}) {
                    fee_rates.emplace_back(sat_vb * 1000);
                    rates_out.push_back(static_cast<double>(sat_vb));
                }
            }

            // Validate node/seed secret and run the cross-wallet D-08 guard BEFORE acquiring
            // pwallet->cs_wallet so we never nest multiple wallet locks and always cleanse
            // secret material via RAII on all exit paths.
            uint8_t parsed_sid = rescue::SECRET_KEY;
            std::vector<unsigned char> parsed_secret;
            ScopedVecCleanse parsed_secret_guard{parsed_secret};
            if (stype_str != "key") {
                if (!options.exists("secret_hex")) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "secret_hex is required for secret_type=\"" + stype_str + "\"");
                }
                std::string shex = options["secret_hex"].get_str();
                ScopedStrCleanse shex_guard{shex};
                if (!IsHex(shex)) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "secret_hex must be valid hex");
                }
                parsed_secret = ParseHex(shex);
                parsed_sid = (stype_str == "node") ? rescue::SECRET_BIP32_NODE : rescue::SECRET_BIP32_SEED;
                if (parsed_sid == rescue::SECRET_BIP32_NODE && parsed_secret.size() != rescue::BIP32_NODE_SECRET_SIZE) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "type 0x02 node secret_hex must be exactly 64 bytes (key || chaincode)");
                }
                if (parsed_sid == rescue::SECRET_BIP32_SEED) {
                    if (parsed_secret.size() < rescue::MIN_SEED_SIZE || parsed_secret.size() > rescue::MAX_SEED_SIZE) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "type 0x03 seed secret_hex must be 16..64 bytes");
                    }
                    // CRITICAL SAFETY GUARD (D-08 / WO-015 / M1):
                    // Revealing a BIP32 seed exposes wpq() PQ HD keys derived from that same seed!
                    // Inspect ALL loaded wallets as well as direct key derivation for unloaded/external
                    // destinations, AND require explicit acknowledge_seed_reveal=true because an
                    // unloaded wallet at an arbitrary account/index cannot be checked exhaustively.
                    bool same_seed_wallet = false;
                    WalletContext& wallet_ctx = EnsureWalletContext(request.context);
                    for (const std::shared_ptr<CWallet>& w : GetWallets(wallet_ctx)) {
                        LOCK(w->cs_wallet);
                        if (w->IsMine(dest_spk) != ISMINE_NO && SeedMatchesWalletPQDescriptors(*w, parsed_secret)) {
                            same_seed_wallet = true;
                            break;
                        }
                    }
                    if (same_seed_wallet || DestMatchesSeedPQAddresses(parsed_secret, dest_spk)) {
                        throw JSONRPCError(RPC_WALLET_ERROR,
                            "REFUSED: type 0x03 seed rescue reveals your master seed and compromises wpq() addresses "
                            "derived from the same seed. Provide a dest_pq_address from a DIFFERENT-SEED wallet, "
                            "or use secret_type=\"node\" (0x02) instead.");
                    }
                    if (!ack_seed_reveal) {
                        throw JSONRPCError(RPC_WALLET_ERROR,
                            "REFUSED: type 0x03 seed rescue publishes your raw master seed on-chain and cannot "
                            "exhaustively verify unloaded wallets at arbitrary accounts/indices. Pass "
                            "\"acknowledge_seed_reveal\": true only after confirming dest_pq_address belongs to a "
                            "completely separate seed (or prefer secret_type=\"node\" for hardened BIP32 wallets).");
                    }
                }
                if (!options.exists("input_paths") || !options["input_paths"].isObject()) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "input_paths object mapping \"txid:vout\" -> [uint32...] is required for node/seed rescue");
                }
            }

            LOCK(pwallet->cs_wallet);
            const int next_height = pwallet->GetLastBlockHeight() + 1;
            if (!pwallet->IsPQActive() || !cp.IsRescueActive(next_height)) {
                throw JSONRPCError(RPC_WALLET_ERROR,
                    "Rescue plan creation is disabled: both P2WPQH (H_pq) and emergency rescue (H_r) must be active on this chain");
            }
            EnsureWalletIsUnlocked(*pwallet);

            const CAmount pq_dust = std::max(
                GetDustThreshold(CTxOut{0, dest_spk}, pwallet->chain().relayDustFee()),
                pwallet->chain().relayMinFee().GetFee(2016) + 1);

            CoinFilterParams filter;
            filter.only_spendable = true;
            filter.include_immature_coinbase = false;
            filter.skip_locked = true;
            const auto avail = AvailableCoins(*pwallet, nullptr, std::nullopt, filter);

            struct PlanGroup {
                uint8_t secret_type{0};
                std::vector<unsigned char> secret;
                std::vector<COutput> inputs;
                std::vector<std::vector<uint32_t>> paths;
                PlanGroup() = default;
                PlanGroup(PlanGroup&&) noexcept = default;
                PlanGroup& operator=(PlanGroup&&) noexcept = default;
                ~PlanGroup()
                {
                    if (!secret.empty()) memory_cleanse(secret.data(), secret.size());
                }
            };
            std::vector<PlanGroup> groups;
            bool warn_derivation_scope = (stype_str != "key");
            int64_t exposed_input_count = 0;

            if (stype_str == "key") {
                const std::set<CScript> spent_scripts = CollectWalletSpentScripts(*pwallet);
                std::map<std::vector<unsigned char>, PlanGroup> by_secret;
                for (const COutput& out : avail.All()) {
                    if (!out.safe) continue;
                    if (!rescue::IsLegacyScriptRequiringRescue(out.txout.scriptPubKey)) continue;
                    const auto sec = ExtractType01Secret(*pwallet, out.txout.scriptPubKey);
                    if (!sec) continue;
                    if (spent_scripts.count(out.txout.scriptPubKey) > 0 || pwallet->IsSpentKey(out.txout.scriptPubKey)) {
                        ++exposed_input_count;
                    }
                    auto& g = by_secret[*sec];
                    if (g.secret.empty()) {
                        g.secret_type = rescue::SECRET_KEY;
                        g.secret = *sec;
                    }
                    g.inputs.push_back(out);
                }
                for (auto& [_, g] : by_secret) {
                    groups.push_back(std::move(g));
                }
            } else {
                const UniValue& ipaths = options["input_paths"];
                PlanGroup g;
                g.secret_type = parsed_sid;
                g.secret = std::move(parsed_secret);
                size_t dummy_steps = 0;
                std::set<std::string> matched_keys;
                for (const COutput& out : avail.All()) {
                    if (!out.safe) continue;
                    const std::string key = strprintf("%s:%u", out.outpoint.hash.GetHex(), out.outpoint.n);
                    if (!ipaths.exists(key)) continue;
                    const auto& parr = ipaths[key].get_array();
                    std::vector<uint32_t> path;
                    path.reserve(parr.size());
                    for (size_t k = 0; k < parr.size(); ++k) {
                        path.push_back(parr[k].getInt<uint32_t>());
                    }
                    if (!rescue::VerifyDerivationSecretMatch(parsed_sid, g.secret, path, out.txout.scriptPubKey, dummy_steps)) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER,
                            parsed_sid == rescue::SECRET_BIP32_NODE
                                ? "path for " + key + " does not derive the spent output or violates unique-path rule (type 0x02 requires exactly one hardened step, in first position)"
                                : "path for " + key + " does not derive the spent output or violates unique-path rule (type 0x03 requires all unhardened steps)");
                    }
                    if (path.size() > 1) {
                        warn_derivation_scope = true;
                    }
                    matched_keys.insert(key);
                    g.inputs.push_back(out);
                    g.paths.push_back(std::move(path));
                }
                std::vector<std::string> unmatched_keys;
                for (const std::string& k : ipaths.getKeys()) {
                    if (matched_keys.find(k) == matched_keys.end()) {
                        unmatched_keys.push_back(k);
                    }
                }
                if (!unmatched_keys.empty()) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER,
                        "input_paths contained outpoint(s) that are not available safe spendable UTXOs in this wallet: " +
                        util::Join(unmatched_keys, ", "));
                }
                if (!g.inputs.empty()) {
                    groups.push_back(std::move(g));
                }
            }

            // Collect locked coin scriptPubKeys/key identifiers and pending unconfirmed rescue
            // commitments so buildrescueplan warns/refuses when creating a second plan for an
            // AID that already has a locked plan or active commitment.
            std::vector<COutPoint> existing_locked_ops;
            pwallet->ListLockedCoins(existing_locked_ops);
            std::set<CScript> locked_spks;
            std::set<std::vector<unsigned char>> locked_key_ids;
            for (const COutPoint& op : existing_locked_ops) {
                if (const CWalletTx* wtx = pwallet->GetWalletTx(op.hash)) {
                    if (op.n < wtx->tx->vout.size()) {
                        const CScript& lspk = wtx->tx->vout[op.n].scriptPubKey;
                        locked_spks.insert(lspk);
                        CollectScriptKeyIdentifiers(*pwallet, lspk, locked_key_ids);
                    }
                }
            }
            std::set<std::string> pending_commit_aids;
            const std::string commit_prefix{"rescue-commitment:"};
            for (const auto& [_, wtx] : pwallet->mapWallet) {
                if (wtx.isAbandoned() || pwallet->GetTxDepthInMainChain(wtx) != 0) continue;
                auto it = wtx.mapValue.find("comment");
                if (it != wtx.mapValue.end() && it->second.rfind(commit_prefix, 0) == 0) {
                    pending_commit_aids.insert(it->second.substr(commit_prefix.size()));
                }
            }

            UniValue plans_arr(UniValue::VARR);
            std::vector<COutPoint> outpoints_to_lock;
            std::vector<std::string> existing_commitment_aids;
            for (PlanGroup& g : groups) {
                const uint256 aid = rescue::ComputeAid(g.secret_type, g.secret);
                const std::string aid_hex = HexStr(aid);
                const rescue::SdpHasher sdp_hasher{g.secret_type, g.secret};
                const auto aid_status = pwallet->chain().getRescueAidStatus(
                    aid,
                    [&sdp_hasher](const uint256& sdp_c, const uint256& root_c) {
                        return sdp_hasher.Finalize(root_c) == sdp_c;
                    });
                if (aid_status == interfaces::Chain::RescueAidStatus::CONSUMED) {
                    throw JSONRPCError(RPC_WALLET_ERROR,
                        "REFUSED: AID " + aid_hex + " is already consumed on-chain; a second commitment for this AID can never become active.");
                }
                bool has_locked_same_key = false;
                if (g.secret_type == rescue::SECRET_KEY) {
                    if (locked_key_ids.count(g.secret) > 0) {
                        has_locked_same_key = true;
                    } else {
                        for (const COutput& out : g.inputs) {
                            if (SharesLockedKeyOrScript(*pwallet, out.txout.scriptPubKey, locked_spks, locked_key_ids)) {
                                has_locked_same_key = true;
                                break;
                            }
                        }
                    }
                }
                const bool has_onchain_active = (aid_status == interfaces::Chain::RescueAidStatus::UNEXPIRED_AUTHENTIC);
                const bool has_pending_commit = (pending_commit_aids.count(aid_hex) > 0);
                const bool is_duplicate_aid = has_onchain_active || has_pending_commit || has_locked_same_key;
                if (is_duplicate_aid && !allow_duplicate_aid) {
                    const std::string cause = has_onchain_active
                        ? "already has an unexpired authentic commitment on-chain"
                        : (has_pending_commit
                            ? "already has an unconfirmed commitment transaction in this wallet"
                            : "already has locked coins from an earlier rescue plan in this wallet");
                    throw JSONRPCError(RPC_WALLET_ERROR,
                        "REFUSED: AID " + aid_hex + " " + cause + ". "
                        "A second commitment for the same AID cannot become active until the existing one expires. "
                        "If uncommitted, unlock prior plan inputs with lockunspent to rebuild a single combined plan, "
                        "or pass \"allow_duplicate_aid\": true only if intentionally preparing a post-expiry replacement.");
                }

                // Partition large input sets for a single AID into multiple reveal transactions
                // committed into ONE shared sorted Merkle root R (M5) so all batches share the
                // same AID commitment without conflicting commitments.
                struct BatchChunk {
                    std::vector<COutput> inputs;
                    std::vector<std::vector<uint32_t>> paths;
                    std::map<COutPoint, Coin> coins_map;
                    std::vector<uint32_t> indices;
                    CAmount total_in{0};
                    int64_t inputs_vb{0};
                    size_t path_bytes{0};
                };
                // Worst-case proof depth is 12 (log2(4096) == 12 -> 384 bytes).
                constexpr size_t MAX_PROOF_BYTES = 12 * 32;
                constexpr int64_t SAFE_WEIGHT_BUDGET = MAX_STANDARD_TX_WEIGHT - 8000;
                const size_t base_payload_bytes = 4 + 3 + 1 + 3 + g.secret.size() + 1 + MAX_PROOF_BYTES + 3;

                std::vector<BatchChunk> chunks;
                BatchChunk cur;
                for (size_t i = 0; i < g.inputs.size(); ++i) {
                    const COutput& out = g.inputs[i];
                    const int64_t in_vb = (out.input_bytes > 0 ? out.input_bytes : 150);
                    const size_t in_pbytes = g.paths.empty() ? 0 : (1 + 4 * g.paths[i].size());

                    const size_t next_cnt = cur.inputs.size() + 1;
                    const size_t next_payload = base_payload_bytes + next_cnt * 4 + cur.path_bytes + in_pbytes;
                    const size_t next_chunks = (next_payload + MAX_SCRIPT_ELEMENT_SIZE - 1) / MAX_SCRIPT_ELEMENT_SIZE;
                    const size_t next_mrr_out = 8 + 3 + 1 + next_payload + next_chunks * 3;
                    const int64_t next_weight = (12 + cur.inputs_vb + in_vb + 43 + static_cast<int64_t>(next_mrr_out)) * WITNESS_SCALE_FACTOR + static_cast<int64_t>(next_cnt) * 16;

                    if (!cur.inputs.empty() &&
                        (next_cnt > rescue::MAX_CLAIMS_PER_TX ||
                         next_payload > rescue::MAX_MRR_PAYLOAD_SIZE ||
                         next_weight > SAFE_WEIGHT_BUDGET)) {
                        chunks.push_back(std::move(cur));
                        cur = BatchChunk{};
                    }
                    const uint32_t idx = static_cast<uint32_t>(cur.inputs.size());
                    cur.inputs.push_back(out);
                    if (!g.paths.empty()) cur.paths.push_back(g.paths[i]);
                    cur.coins_map.emplace(out.outpoint, Coin{out.txout, /*nHeightIn=*/1, /*fCoinBaseIn=*/false});
                    cur.indices.push_back(idx);
                    cur.total_in += out.txout.nValue;
                    cur.inputs_vb += in_vb;
                    cur.path_bytes += in_pbytes;
                }
                if (!cur.inputs.empty()) {
                    chunks.push_back(std::move(cur));
                }

                // Reserve 1 leaf slot for a random 32-byte salt leaf so rebuilding a plan after
                // expiry always yields a fresh (AID, SDP, R) triple.
                const size_t max_leaves = chunks.size() * fee_rates.size() + 1;
                if (max_leaves > rescue::MAX_REVEAL_SET_LEAVES) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER,
                        strprintf("Rescue plan requires %u reveal leaves (%u batch(es) x %u fee tier(s) + 1 salt leaf), exceeding MAX_REVEAL_SET_LEAVES (%u); reduce the number of fee_rates tiers",
                                  max_leaves, chunks.size(), fee_rates.size(), rescue::MAX_REVEAL_SET_LEAVES));
                }

                size_t est_depth = 0;
                while ((size_t{1} << est_depth) < max_leaves) ++est_depth;

                struct Draft {
                    size_t batch_idx;
                    size_t tier;
                    CFeeRate rate;
                    CAmount fee;
                    CAmount out_val;
                    CMutableTransaction mtx;
                    uint256 digest;
                };
                std::vector<Draft> drafts;
                std::vector<uint256> leaves;
                CAmount group_total_in = 0;
                size_t group_input_count = 0;
                for (size_t bi = 0; bi < chunks.size(); ++bi) {
                    const BatchChunk& ch = chunks[bi];
                    const size_t est_payload_bytes =
                        4 + 3 + 1 + 3 + g.secret.size() + 1 + est_depth * 32 + 3 + ch.inputs.size() * 4 + ch.path_bytes;
                    if (est_payload_bytes > rescue::MAX_MRR_PAYLOAD_SIZE) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER,
                            strprintf("Estimated MRR reveal payload (%u B) exceeds MAX_MRR_PAYLOAD_SIZE (%u B) for batch %u",
                                      est_payload_bytes, rescue::MAX_MRR_PAYLOAD_SIZE, bi));
                    }
                    const size_t est_chunks = (est_payload_bytes + MAX_SCRIPT_ELEMENT_SIZE - 1) / MAX_SCRIPT_ELEMENT_SIZE;
                    const size_t est_mrr_script = 1 + est_payload_bytes + est_chunks * 3;
                    const size_t est_mrr_out_bytes = 8 + 3 + est_mrr_script;
                    const int64_t est_tx_vb = 12 + ch.inputs_vb + 43 + static_cast<int64_t>(est_mrr_out_bytes);

                    bool batch_has_draft = false;
                    for (size_t ti = 0; ti < fee_rates.size(); ++ti) {
                        const CAmount fee = fee_rates[ti].GetFee(est_tx_vb);
                        if (ch.total_in <= fee + pq_dust) continue;
                        CMutableTransaction mtx;
                        mtx.version = 2;
                        mtx.nLockTime = 0;
                        for (const COutput& out : ch.inputs) {
                            mtx.vin.emplace_back(out.outpoint, CScript{}, 0xFFFFFFFE);
                        }
                        const CAmount out_val = ch.total_in - fee;
                        mtx.vout.emplace_back(out_val, dest_spk);
                        const uint256 d = rescue::ComputeRevealDigest(CTransaction{mtx}, mtx.vout.size());
                        drafts.push_back(Draft{bi, ti, fee_rates[ti], fee, out_val, std::move(mtx), d});
                        leaves.push_back(d);
                        batch_has_draft = true;
                    }
                    if (batch_has_draft) {
                        group_total_in += ch.total_in;
                        group_input_count += ch.inputs.size();
                    }
                }
                if (drafts.empty()) {
                    continue;
                }

                // Derive one per-AID salted dummy leaf from (plan_salt, aid) so rebuilding a
                // plan after expiry without salt_hex always produces a fresh (SDP, R) triple,
                // passing salt_hex deterministically reproduces the exact same R across all
                // AIDs, and separate AIDs remain unlinkable on-chain.
                auto derive_salt_leaf = [&](uint32_t ctr) {
                    HashWriter hw{TaggedHash("Marscoin/Rescue/salt")};
                    hw << plan_salt << aid;
                    if (ctr > 0) hw << ctr;
                    return hw.GetSHA256();
                };
                uint32_t salt_ctr = 0;
                uint256 salt_leaf = derive_salt_leaf(salt_ctr);
                while (std::find(leaves.begin(), leaves.end(), salt_leaf) != leaves.end()) {
                    salt_leaf = derive_salt_leaf(++salt_ctr);
                }
                leaves.push_back(salt_leaf);

                const auto tree = rescue::BuildSortedMerkleTree(leaves);
                CHECK_NONFATAL(tree.has_value());
                const uint256 sdp = sdp_hasher.Finalize(tree->root);
                const CScript mrc = rescue::BuildCommitmentScript(aid, sdp, tree->root);

                UniValue variants(UniValue::VARR);
                std::set<size_t> included_batches;
                for (Draft& dr : drafts) {
                    const BatchChunk& ch = chunks[dr.batch_idx];
                    std::vector<uint256> proof;
                    for (const auto& [leaf, pf] : tree->proofs) {
                        if (leaf == dr.digest) {
                            proof = pf;
                            break;
                        }
                    }
                    rescue::RescueClaim cl;
                    cl.type = g.secret_type;
                    cl.secret = g.secret;
                    ScopedVecCleanse cl_sec_guard{cl.secret};
                    cl.merkle_proof = proof;
                    cl.input_indices = ch.indices;
                    cl.paths = ch.paths;
                    auto payload = rescue::EncodeRevealPayload(Span<const rescue::RescueClaim>{&cl, 1});
                    ScopedVecCleanse payload_guard{payload};
                    if (payload.size() > rescue::MAX_MRR_PAYLOAD_SIZE) {
                        throw JSONRPCError(RPC_WALLET_ERROR,
                            strprintf("Encoded MRR reveal payload (%u B) exceeds MAX_MRR_PAYLOAD_SIZE (%u B) for batch %u",
                                      payload.size(), rescue::MAX_MRR_PAYLOAD_SIZE, dr.batch_idx));
                    }
                    dr.mtx.vout.emplace_back(0, rescue::BuildRevealScript(payload));
                    struct ScopedScriptCleanse {
                        CScript& s;
                        ~ScopedScriptCleanse()
                        {
                            if (!s.empty()) memory_cleanse(s.data(), s.size());
                        }
                    } mrr_script_guard{dr.mtx.vout.back().scriptPubKey};

                    std::map<int, bilingual_str> input_errors;
                    const bool complete = pwallet->SignTransaction(dr.mtx, ch.coins_map, SIGHASH_ALL, input_errors);
                    const CTransaction signed_tx{dr.mtx};
                    const int64_t tx_weight = GetTransactionWeight(signed_tx);
                    if (tx_weight > MAX_STANDARD_TX_WEIGHT) {
                        throw JSONRPCError(RPC_WALLET_ERROR,
                            strprintf("Signed rescue reveal transaction weight (%lld WU) exceeds MAX_STANDARD_TX_WEIGHT (%d WU) for batch %u",
                                      tx_weight, MAX_STANDARD_TX_WEIGHT, dr.batch_idx));
                    }

                    included_batches.insert(dr.batch_idx);
                    UniValue vobj(UniValue::VOBJ);
                    vobj.pushKV("batch", static_cast<int64_t>(dr.batch_idx));
                    vobj.pushKV("tier", static_cast<int64_t>(dr.tier));
                    vobj.pushKV("fee_rate_sat_vb", static_cast<double>(dr.rate.GetFeePerK()) / 1000.0);
                    vobj.pushKV("fee", ValueFromAmount(dr.fee));
                    vobj.pushKV("output_value", ValueFromAmount(dr.out_val));
                    vobj.pushKV("reveal_digest", HexStr(dr.digest));
                    vobj.pushKV("complete", complete);
                    vobj.pushKV("hex", EncodeHexTx(signed_tx));
                    variants.push_back(std::move(vobj));
                }

                for (size_t bi : included_batches) {
                    for (const COutput& out : chunks[bi].inputs) {
                        outpoints_to_lock.push_back(out.outpoint);
                    }
                }

                UniValue pobj(UniValue::VOBJ);
                pobj.pushKV("secret_type_id", static_cast<int>(g.secret_type));
                pobj.pushKV("aid", HexStr(aid));
                pobj.pushKV("sdp", HexStr(sdp));
                pobj.pushKV("reveal_set_root", HexStr(tree->root));
                pobj.pushKV("mrc_script_hex", HexStr(mrc));
                pobj.pushKV("min_burn", ValueFromAmount(cp.nRescueCommitBurn));
                pobj.pushKV("input_count", static_cast<int64_t>(group_input_count));
                pobj.pushKV("batch_count", static_cast<int64_t>(included_batches.size()));
                pobj.pushKV("input_value", ValueFromAmount(group_total_in));
                pobj.pushKV("variants", std::move(variants));
                if (is_duplicate_aid) {
                    existing_commitment_aids.push_back(aid_hex);
                }
                plans_arr.push_back(std::move(pobj));
            }

            int64_t locked_count = 0;
            if (lock_inputs && !outpoints_to_lock.empty()) {
                WalletBatch batch(pwallet->GetDatabase());
                for (const COutPoint& op : outpoints_to_lock) {
                    if (pwallet->LockCoin(op, &batch)) {
                        ++locked_count;
                    }
                }
            }

            std::string warning_msg =
                "KEEP THIS PLAN SECRET until commitment reaches maturity (commit_height + D); signed reveal hex embeds secret X. "
                "SAVE THIS PLAN JSON (AND salt_hex) SECURELY OFFLINE; the random salt is not stored in the wallet and is required to reproduce the exact same reveal_set_root (R).";
            if (exposed_input_count > 0) {
                warning_msg += strprintf(" WARNING: %lld key-mode input(s) appear already exposed on-chain (reused address) and are vulnerable after H_bg + W; prefer migratetopq before H_bg or secret_type=\"node\" if HD-derived.", exposed_input_count);
            }
            if (!existing_commitment_aids.empty()) {
                warning_msg += strprintf(" WARNING: %zu plan AID(s) already have an existing commitment or locked plan; a new commitment for the same AID will NOT become active until the earlier one expires.", existing_commitment_aids.size());
            }
            if (warn_derivation_scope) {
                warning_msg += " Ensure all reveal transactions committed under this AID confirm before max(H_bg + W, first_reveal_height + D) and before commitment expiry; after that deadline, unspent keys below the revealed secret can be claimed via type 0x01 key secrets.";
            }

            UniValue existing_aids_out(UniValue::VARR);
            for (const std::string& a : existing_commitment_aids) {
                existing_aids_out.push_back(a);
            }

            UniValue res(UniValue::VOBJ);
            res.pushKV("version", 1);
            res.pushKV("destination", dest_str);
            res.pushKV("secret_type", stype_str);
            res.pushKV("salt_hex", HexStr(plan_salt));
            res.pushKV("warning", warning_msg);
            res.pushKV("locked_inputs", locked_count);
            res.pushKV("exposed_input_count", exposed_input_count);
            res.pushKV("existing_commitment_aids", std::move(existing_aids_out));
            res.pushKV("fee_rates_sat_vb", std::move(rates_out));
            res.pushKV("plans", std::move(plans_arr));
            return res;
        },
    };
}

RPCHelpMan broadcastrescuereveal()
{
    return RPCHelpMan{"broadcastrescuereveal",
        "Broadcasts the selected fee-tier reveal transaction(s) from a buildrescueplan JSON object\n"
        "(WO-015 / MQ-38). Refuses to broadcast before break-glass (H_bg) is active to prevent\n"
        "accidentally leaking rescue secret X in a plain pre-break-glass transaction. Once H_bg is\n"
        "active, MemPoolAccept enforces commitment maturity (D) and grace period (W) before relay.\n",
        {
            {"plan", RPCArg::Type::OBJ, RPCArg::Optional::NO, "Full buildrescueplan result object (or a single plan entry containing \"variants\")", {}, RPCArgOptions{.skip_type_check = true}},
            {"fee_tier", RPCArg::Type::NUM, RPCArg::Default{0}, "Zero-based fee tier index to broadcast from each plan's variants array"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::NUM, "fee_tier", "selected fee tier index"},
                {RPCResult::Type::ARR, "txids", "broadcast reveal transaction IDs", {
                    {RPCResult::Type::STR_HEX, "", "txid"},
                }},
            }
        },
        RPCExamples{
            HelpExampleCli("broadcastrescuereveal", "'<plan_json>' 0")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            const UniValue& plan_arg = request.params[0].get_obj();
            const int64_t fee_tier = request.params[1].isNull() ? 0 : request.params[1].getInt<int64_t>();
            if (fee_tier < 0) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "fee_tier must be non-negative");
            }

            pwallet->BlockUntilSyncedToCurrentChain();
            int next_height = 0;
            {
                LOCK(pwallet->cs_wallet);
                next_height = pwallet->GetLastBlockHeight() + 1;
            }
            const Consensus::Params& cp = Params().GetConsensus();
            if (!cp.IsBreakGlassActive(next_height)) {
                throw JSONRPCError(RPC_WALLET_ERROR,
                    "Refusing to broadcast rescue reveal before break-glass (H_bg) is active; "
                    "revealing early leaks your rescue secret X without commit-delay protection.");
            }

            std::vector<const UniValue*> entries;
            if (plan_arg.exists("plans") && plan_arg["plans"].isArray()) {
                for (size_t i = 0; i < plan_arg["plans"].size(); ++i) {
                    entries.push_back(&plan_arg["plans"][i]);
                }
            } else if (plan_arg.exists("variants") && plan_arg["variants"].isArray()) {
                entries.push_back(&plan_arg);
            } else {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "plan must contain a \"plans\" or \"variants\" array");
            }

            // Pre-validate and decode ALL reveal transactions before broadcasting the first one
            // so a malformed later entry never causes partial reveal broadcast (P1-L1).
            std::vector<CTransactionRef> txs;
            txs.reserve(entries.size());
            for (const UniValue* entry : entries) {
                if (!entry->isObject() || !entry->exists("variants") || !(*entry)["variants"].isArray()) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "each plan entry must be an object containing a \"variants\" array");
                }
                const UniValue& vars = (*entry)["variants"];
                std::vector<const UniValue*> chosen_list;
                for (size_t i = 0; i < vars.size(); ++i) {
                    if (vars[i].isObject() && vars[i].exists("tier") && vars[i]["tier"].isNum() &&
                        vars[i]["tier"].getInt<int64_t>() == fee_tier) {
                        chosen_list.push_back(&vars[i]);
                    }
                }
                if (chosen_list.empty()) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("fee_tier %lld not found in plan variants", fee_tier));
                }
                for (const UniValue* chosen : chosen_list) {
                    if (!chosen->exists("hex") || !(*chosen)["hex"].isStr()) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "selected variant is missing a \"hex\" string");
                    }
                    CMutableTransaction mtx;
                    if (!DecodeHexTx(mtx, (*chosen)["hex"].get_str())) {
                        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "Failed to decode reveal transaction hex");
                    }
                    txs.push_back(MakeTransactionRef(std::move(mtx)));
                }
            }

            UniValue txids(UniValue::VARR);
            std::vector<std::string> broadcast_txids;
            for (const CTransactionRef& tx : txs) {
                std::string err_str;
                if (!pwallet->chain().broadcastTransaction(tx, DEFAULT_TRANSACTION_MAXFEE, /*relay=*/true, err_str)) {
                    if (!broadcast_txids.empty()) {
                        err_str += strprintf(" (already broadcast %u/%u tx(s): %s)",
                                             broadcast_txids.size(), txs.size(), util::Join(broadcast_txids, ", "));
                    }
                    throw JSONRPCError(RPC_VERIFY_REJECTED, err_str);
                }
                const std::string txid_hex = tx->GetHash().GetHex();
                broadcast_txids.push_back(txid_hex);
                txids.push_back(txid_hex);
            }

            UniValue res(UniValue::VOBJ);
            res.pushKV("fee_tier", fee_tier);
            res.pushKV("txids", std::move(txids));
            return res;
        },
    };
}

} // namespace wallet
