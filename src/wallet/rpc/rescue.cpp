// Copyright (c) 2026 The Marscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <chainparams.h>
#include <consensus/rescue.h>
#include <core_io.h>
#include <crypto/pq_hd.h>
#include <key.h>
#include <key_io.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <rpc/server.h>
#include <rpc/util.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <support/cleanse.h>
#include <util/moneystr.h>
#include <util/strencodings.h>
#include <util/translation.h>
#include <wallet/coincontrol.h>
#include <wallet/fees.h>
#include <wallet/rpc/util.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/spend.h>
#include <wallet/wallet.h>

#include <algorithm>
#include <cstring>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace wallet {

namespace {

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
//! (checking root, m/107', m/107'/0', m/1', m/1'/0'). Used to block type 0x03
//! seed rescues from paying back into a PQ wallet derived from the same seed (D-08).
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
            for (uint32_t acct = 0; acct < 4; ++acct) {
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
        if (!provider->GetCScript(CScriptID{uint160{Hash160(solutions[0])}}, redeem)) {
            return std::nullopt;
        }
        uint256 h;
        CSHA256().Write(redeem.data(), redeem.size()).Finalize(h.data());
        if (std::memcmp(h.data(), solutions[0].data(), 32) != 0) return std::nullopt;
        return std::vector<unsigned char>(redeem.begin(), redeem.end());
    }
    return std::nullopt;
}

//! Check whether `dest_spk` matches any of the first `lookahead` derived P2WPQH
//! addresses of `seed` (guards even when dest belongs to an external wallet object!).
bool DestMatchesSeedPQAddresses(Span<const unsigned char> seed, const CScript& dest_spk, uint32_t lookahead = 4)
{
    std::vector<std::vector<unsigned char>> sols;
    if (Solver(dest_spk, sols) != TxoutType::WITNESS_V2_PQ || sols.size() != 1 || sols[0].size() != 32) {
        return false;
    }
    const auto root = pq::hd::RootFromSeed(seed);
    if (!root) return false;
    const uint8_t param_id = static_cast<uint8_t>(pq::sphincs::ParameterSet::SLH_DSA_SHA2_128S);
    for (uint32_t coin_type : {107U, 1U}) {
        for (bool change : {false, true}) {
            for (uint32_t idx = 0; idx < lookahead; ++idx) {
                const auto path = pq::hd::KeyPath(coin_type, 0U, change, idx);
                const auto leaf = pq::hd::DerivePath(*root, path);
                if (!leaf) continue;
                std::vector<unsigned char> pk, sk;
                std::string err;
                if (!pq::hd::DeriveKeypair(*leaf, pq::sphincs::ParameterSet::SLH_DSA_SHA2_128S, pk, sk, err)) {
                    continue;
                }
                memory_cleanse(sk.data(), sk.size());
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

} // namespace

RPCHelpMan postrescuecommitment()
{
    return RPCHelpMan{"postrescuecommitment",
        "Creates, signs, and broadcasts a canonical MRC v1 Emergency Rescue commitment transaction\n"
        "(OP_RETURN <\"MRC\\x01\" || AID || SDP>) burning at least COMMIT_BURN (default 0.01 MARS)\n"
        "(WO-015 / MQ-36..38). AID and SDP are 64-char raw wire-order hex strings.\n"
        + HELP_REQUIRING_PASSPHRASE,
        {
            {"aid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "32-byte AID in raw wire-order hex"},
            {"sdp", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "32-byte SDP in raw wire-order hex"},
            {"burn_amount", RPCArg::Type::AMOUNT, RPCArg::DefaultHint{"0.01 MARS (minimum COMMIT_BURN)"}, "Amount in MARS to burn in the MRC commitment output"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::STR_HEX, "txid", "broadcast transaction ID"},
                {RPCResult::Type::STR_HEX, "aid", "committed AID (wire-order hex)"},
                {RPCResult::Type::STR_HEX, "sdp", "committed SDP (wire-order hex)"},
                {RPCResult::Type::STR_AMOUNT, "burn_amount", "burned commitment amount"},
                {RPCResult::Type::STR_AMOUNT, "fee", "transaction fee paid"},
                {RPCResult::Type::STR_HEX, "script_pubkey_hex", "canonical 70-byte MRC v1 OP_RETURN script"},
            }
        },
        RPCExamples{
            HelpExampleCli("postrescuecommitment", "\"<aid_hex>\" \"<sdp_hex>\"")
            + HelpExampleCli("postrescuecommitment", "\"<aid_hex>\" \"<sdp_hex>\" 0.01")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            const uint256 aid = ParseWireHex256(request.params[0].get_str(), "aid");
            const uint256 sdp = ParseWireHex256(request.params[1].get_str(), "sdp");

            const Consensus::Params& cp = Params().GetConsensus();
            const CAmount min_burn = cp.nRescueCommitBurn;
            const CAmount burn_amount = request.params[2].isNull() ? min_burn : AmountFromValue(request.params[2]);
            if (burn_amount < min_burn) {
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                    strprintf("burn_amount (%s) is below minimum COMMIT_BURN (%s)",
                              FormatMoney(burn_amount), FormatMoney(min_burn)));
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

            const CScript mrc_script = rescue::BuildCommitmentScript(aid, sdp);
            CCoinControl cc;
            if (pwallet->IsPQActive()) {
                cc.m_change_type = OutputType::BECH32_PQ;
            }
            // After H_bg (or during pre-H_bg mempool cutoff), commitments can only be funded
            // from P2WPQH UTXOs. Pick the minimum number of largest safe PQ inputs needed to
            // cover burn_amount + estimated fee so we never sign the entire wallet or exceed
            // MAX_STANDARD_TX_WEIGHT.
            std::vector<COutput> pq_candidates;
            const bool pq_only = cp.IsBreakGlassActive(next_height) || cp.IsBreakGlassMempoolCutoff(next_height);
            if (pq_only) {
                CoinFilterParams filter;
                filter.only_spendable = true;
                const auto avail = AvailableCoins(*pwallet, nullptr, std::nullopt, filter);
                for (const COutput& out : avail.All()) {
                    if (out.safe && rescue::IsP2WPQHScript(out.txout.scriptPubKey)) {
                        pq_candidates.push_back(out);
                    }
                }
                if (pq_candidates.empty()) {
                    throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS,
                        "Break-glass active/imminent and wallet has no spendable P2WPQH UTXOs to fund commitment; "
                        "submit (aid, sdp) to a stateless rescue aggregator instead");
                }
                std::sort(pq_candidates.begin(), pq_candidates.end(),
                          [](const COutput& a, const COutput& b) { return a.txout.nValue > b.txout.nValue; });
                cc.m_allow_other_inputs = false;
            }

            std::vector<CRecipient> recipients{
                CRecipient{CNoDestination{mrc_script}, burn_amount, /*fSubtractFeeFromAmount=*/false},
            };
            auto build_commit_tx = [&]() -> util::Result<CreatedTransactionResult> {
                if (!pq_only) {
                    return CreateTransaction(*pwallet, recipients, /*change_pos=*/std::nullopt, cc, /*sign=*/true);
                }
                const CFeeRate min_rate = GetMinimumFeeRate(*pwallet, cc, /*feeCalc=*/nullptr);
                // ~2,015 vB per P2WPQH input (SLH-DSA-SHA2-128s); keep tx under MAX_STANDARD_TX_WEIGHT (400,000 WU).
                constexpr int64_t EST_PQ_INPUT_VB = 2050;
                constexpr size_t MAX_PQ_INPUTS = 48;
                CAmount selected_val = 0;
                size_t selected_cnt = 0;
                const size_t limit = std::min(pq_candidates.size(), MAX_PQ_INPUTS);
                bilingual_str last_err;
                for (size_t i = 0; i < limit; ++i) {
                    cc.Select(pq_candidates[i].outpoint);
                    selected_val += pq_candidates[i].txout.nValue;
                    ++selected_cnt;
                    const CAmount est_fee = min_rate.GetFee(static_cast<int64_t>(selected_cnt) * EST_PQ_INPUT_VB + 200);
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
        "WARNING: KEEP THE RETURNED PLAN SECRET until commitment maturity (commit_height + D);\n"
        "the signed reveal tx hex embeds the rescue secret X.\n"
        "Strictly REFUSES type 0x03 (raw BIP32 seed) if dest_pq_address belongs to a wpq()\n"
        "wallet derived from the same seed (decision D-08).\n"
        + HELP_REQUIRING_PASSPHRASE,
        {
            {"dest_pq_address", RPCArg::Type::STR, RPCArg::Optional::NO, "Destination native P2WPQH (witness v2) address"},
            {"options", RPCArg::Type::OBJ_NAMED_PARAMS, RPCArg::Optional::OMITTED, "Optional plan configuration", {
                {"secret_type", RPCArg::Type::STR, RPCArg::Default{"key"}, "Rescue secret mode: \"key\" (0x01 hashed outputs), \"node\" (0x02 64B BIP32 hardened node), or \"seed\" (0x03 16..64B BIP32 seed)"},
                {"secret_hex", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Required for secret_type=\"node\" (64B key||chaincode) or \"seed\" (16..64B BIP32 seed)"},
                {"input_paths", RPCArg::Type::OBJ_USER_KEYS, RPCArg::Optional::OMITTED, "For \"node\"/\"seed\": map of \"txid:vout\" -> array of uint32 BIP32 path indices (hardened = index | 0x80000000)", {
                    {"txid:vout", RPCArg::Type::ARR, RPCArg::Optional::OMITTED, "BIP32 derivation path steps", {
                        {"step", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "uint32 child index (add 0x80000000 for hardened)"},
                    }},
                }},
                {"fee_rates", RPCArg::Type::ARR, RPCArg::DefaultHint{"[1, 2, 5]"}, "Fee-rate tiers in sat/vB committed into the same sorted Merkle root R", {
                    {"rate", RPCArg::Type::AMOUNT, RPCArg::Optional::OMITTED, "Fee rate in sat/vB"},
                }},
            }},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::NUM, "version", "plan format version (1)"},
                {RPCResult::Type::STR, "destination", "destination P2WPQH address"},
                {RPCResult::Type::STR, "secret_type", "effective secret mode (key, node, or seed)"},
                {RPCResult::Type::STR, "warning", "secrecy reminder"},
                {RPCResult::Type::ARR, "fee_rates_sat_vb", "committed fee tiers", {
                    {RPCResult::Type::NUM, "", "fee rate in sat/vB"},
                }},
                {RPCResult::Type::ARR, "plans", "one commitment/reveal plan per distinct AID", {
                    {RPCResult::Type::OBJ, "", "", {
                        {RPCResult::Type::NUM, "secret_type_id", "1 (key), 2 (node), or 3 (seed)"},
                        {RPCResult::Type::STR_HEX, "aid", "32-byte AID (wire-order hex)"},
                        {RPCResult::Type::STR_HEX, "sdp", "32-byte SDP (wire-order hex)"},
                        {RPCResult::Type::STR_HEX, "reveal_set_root", "32-byte sorted Merkle root R"},
                        {RPCResult::Type::STR_HEX, "mrc_script_hex", "70-byte canonical MRC v1 OP_RETURN script"},
                        {RPCResult::Type::STR_AMOUNT, "min_burn", "minimum burn required (0.01 MARS)"},
                        {RPCResult::Type::NUM, "input_count", "number of legacy UTXOs covered"},
                        {RPCResult::Type::STR_AMOUNT, "input_value", "sum of covered input values"},
                        {RPCResult::Type::ARR, "variants", "signed fee-variant reveal transactions committed to R", {
                            {RPCResult::Type::OBJ, "", "", {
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

            std::vector<CFeeRate> fee_rates;
            UniValue rates_out(UniValue::VARR);
            if (options.exists("fee_rates")) {
                const auto& arr = options["fee_rates"].get_array();
                if (arr.empty() || arr.size() > rescue::MAX_REVEAL_SET_LEAVES) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "fee_rates must contain 1..4096 entries");
                }
                for (size_t i = 0; i < arr.size(); ++i) {
                    const CFeeRate r{AmountFromValue(arr[i], /*decimals=*/3)};
                    if (r.GetFeePerK() <= 0) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "fee_rates entries must be positive");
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

            pwallet->BlockUntilSyncedToCurrentChain();
            LOCK(pwallet->cs_wallet);
            EnsureWalletIsUnlocked(*pwallet);

            const Consensus::Params& cp = Params().GetConsensus();
            const CAmount pq_dust = GetDustThreshold(CTxOut{0, dest_spk}, CFeeRate{DUST_RELAY_TX_FEE});

            CoinFilterParams filter;
            filter.only_spendable = true;
            filter.include_immature_coinbase = false;
            filter.skip_locked = true;
            const auto avail = AvailableCoins(*pwallet, nullptr, std::nullopt, filter);

            struct PlanGroup {
                uint8_t secret_type;
                std::vector<unsigned char> secret;
                std::vector<COutput> inputs;
                std::vector<std::vector<uint32_t>> paths;
            };
            std::vector<PlanGroup> groups;

            if (stype_str == "key") {
                std::map<std::vector<unsigned char>, PlanGroup> by_secret;
                for (const COutput& out : avail.All()) {
                    if (!rescue::IsLegacyScriptRequiringRescue(out.txout.scriptPubKey)) continue;
                    const auto sec = ExtractType01Secret(*pwallet, out.txout.scriptPubKey);
                    if (!sec) continue;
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
                if (!options.exists("secret_hex")) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "secret_hex is required for secret_type=\"" + stype_str + "\"");
                }
                const std::string shex = options["secret_hex"].get_str();
                if (!IsHex(shex)) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "secret_hex must be valid hex");
                }
                std::vector<unsigned char> secret = ParseHex(shex);
                const uint8_t sid = (stype_str == "node") ? rescue::SECRET_BIP32_NODE : rescue::SECRET_BIP32_SEED;
                if (sid == rescue::SECRET_BIP32_NODE && secret.size() != rescue::BIP32_NODE_SECRET_SIZE) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "type 0x02 node secret_hex must be exactly 64 bytes (key || chaincode)");
                }
                if (sid == rescue::SECRET_BIP32_SEED) {
                    if (secret.size() < rescue::MIN_SEED_SIZE || secret.size() > rescue::MAX_SEED_SIZE) {
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "type 0x03 seed secret_hex must be 16..64 bytes");
                    }
                    // CRITICAL SAFETY GUARD (D-08 / WO-015):
                    // Revealing a BIP32 seed exposes wpq() PQ HD keys derived from that same seed!
                    const bool same_wallet_dest = pwallet->IsMine(dest_spk) != ISMINE_NO;
                    if ((same_wallet_dest && SeedMatchesWalletPQDescriptors(*pwallet, secret)) ||
                        DestMatchesSeedPQAddresses(secret, dest_spk)) {
                        memory_cleanse(secret.data(), secret.size());
                        throw JSONRPCError(RPC_WALLET_ERROR,
                            "REFUSED: type 0x03 seed rescue reveals your master seed and compromises wpq() addresses "
                            "derived from the same seed. Provide a dest_pq_address from a DIFFERENT-SEED wallet, "
                            "or use secret_type=\"node\" (0x02) instead.");
                    }
                }
                if (!options.exists("input_paths") || !options["input_paths"].isObject()) {
                    memory_cleanse(secret.data(), secret.size());
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "input_paths object mapping \"txid:vout\" -> [uint32...] is required for node/seed rescue");
                }
                const UniValue& ipaths = options["input_paths"];
                PlanGroup g;
                g.secret_type = sid;
                g.secret = std::move(secret);
                size_t dummy_steps = 0;
                for (const COutput& out : avail.All()) {
                    const std::string key = strprintf("%s:%u", out.outpoint.hash.GetHex(), out.outpoint.n);
                    if (!ipaths.exists(key)) continue;
                    const auto& parr = ipaths[key].get_array();
                    std::vector<uint32_t> path;
                    path.reserve(parr.size());
                    for (size_t k = 0; k < parr.size(); ++k) {
                        path.push_back(parr[k].getInt<uint32_t>());
                    }
                    if (!rescue::VerifyDerivationSecretMatch(sid, g.secret, path, out.txout.scriptPubKey, dummy_steps)) {
                        memory_cleanse(g.secret.data(), g.secret.size());
                        throw JSONRPCError(RPC_INVALID_PARAMETER, "path for " + key + " does not derive the spent output (or lacks a hardened step for type 0x02)");
                    }
                    g.inputs.push_back(out);
                    g.paths.push_back(std::move(path));
                }
                if (!g.inputs.empty()) {
                    groups.push_back(std::move(g));
                } else {
                    memory_cleanse(g.secret.data(), g.secret.size());
                }
            }

            UniValue plans_arr(UniValue::VARR);
            for (PlanGroup& g : groups) {
                CAmount total_in = 0;
                int64_t inputs_vb = 0;
                std::map<COutPoint, Coin> coins_map;
                std::vector<uint32_t> indices;
                for (size_t i = 0; i < g.inputs.size(); ++i) {
                    const COutput& out = g.inputs[i];
                    total_in += out.txout.nValue;
                    inputs_vb += (out.input_bytes > 0 ? out.input_bytes : 150);
                    coins_map.emplace(out.outpoint, Coin{out.txout, /*nHeightIn=*/1, /*fCoinBaseIn=*/false});
                    indices.push_back(static_cast<uint32_t>(i));
                }

                // Estimate MRR output byte size with worst-case proof depth for fee_rates.size().
                size_t est_depth = 0;
                while ((size_t{1} << est_depth) < fee_rates.size()) ++est_depth;
                const size_t est_mrr_bytes = 24 + g.secret.size() + est_depth * 32 + g.inputs.size() * (g.secret_type == rescue::SECRET_KEY ? 4 : 36);
                const int64_t est_tx_vb = 12 + inputs_vb + 43 + static_cast<int64_t>(est_mrr_bytes + 16);

                struct Draft {
                    size_t tier;
                    CFeeRate rate;
                    CAmount fee;
                    CAmount out_val;
                    CMutableTransaction mtx;
                    uint256 digest;
                };
                std::vector<Draft> drafts;
                std::vector<uint256> leaves;
                for (size_t ti = 0; ti < fee_rates.size(); ++ti) {
                    const CAmount fee = fee_rates[ti].GetFee(est_tx_vb);
                    if (total_in <= fee + pq_dust) continue;
                    CMutableTransaction mtx;
                    mtx.version = 2;
                    mtx.nLockTime = 0;
                    for (const COutput& out : g.inputs) {
                        mtx.vin.emplace_back(out.outpoint, CScript{}, 0xFFFFFFFE);
                    }
                    const CAmount out_val = total_in - fee;
                    mtx.vout.emplace_back(out_val, dest_spk);
                    const uint256 d = rescue::ComputeRevealDigest(CTransaction{mtx}, mtx.vout.size());
                    drafts.push_back(Draft{ti, fee_rates[ti], fee, out_val, std::move(mtx), d});
                    leaves.push_back(d);
                }
                if (drafts.empty()) {
                    memory_cleanse(g.secret.data(), g.secret.size());
                    continue;
                }

                const auto tree = rescue::BuildSortedMerkleTree(leaves);
                CHECK_NONFATAL(tree.has_value());
                const uint256 aid = rescue::ComputeAid(g.secret_type, g.secret);
                const uint256 sdp = rescue::ComputeSdp(g.secret_type, g.secret, tree->root);
                const CScript mrc = rescue::BuildCommitmentScript(aid, sdp);

                UniValue variants(UniValue::VARR);
                for (Draft& dr : drafts) {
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
                    cl.merkle_proof = proof;
                    cl.input_indices = indices;
                    cl.paths = g.paths;
                    const auto payload = rescue::EncodeRevealPayload(Span<const rescue::RescueClaim>{&cl, 1});
                    dr.mtx.vout.emplace_back(0, rescue::BuildRevealScript(payload));

                    std::map<int, bilingual_str> input_errors;
                    const bool complete = pwallet->SignTransaction(dr.mtx, coins_map, SIGHASH_ALL, input_errors);

                    UniValue vobj(UniValue::VOBJ);
                    vobj.pushKV("tier", static_cast<int64_t>(dr.tier));
                    vobj.pushKV("fee_rate_sat_vb", static_cast<double>(dr.rate.GetFeePerK()) / 1000.0);
                    vobj.pushKV("fee", ValueFromAmount(dr.fee));
                    vobj.pushKV("output_value", ValueFromAmount(dr.out_val));
                    vobj.pushKV("reveal_digest", HexStr(dr.digest));
                    vobj.pushKV("complete", complete);
                    vobj.pushKV("hex", EncodeHexTx(CTransaction{dr.mtx}));
                    variants.push_back(std::move(vobj));
                }

                memory_cleanse(g.secret.data(), g.secret.size());

                UniValue pobj(UniValue::VOBJ);
                pobj.pushKV("secret_type_id", static_cast<int>(g.secret_type));
                pobj.pushKV("aid", HexStr(aid));
                pobj.pushKV("sdp", HexStr(sdp));
                pobj.pushKV("reveal_set_root", HexStr(tree->root));
                pobj.pushKV("mrc_script_hex", HexStr(mrc));
                pobj.pushKV("min_burn", ValueFromAmount(cp.nRescueCommitBurn));
                pobj.pushKV("input_count", static_cast<int64_t>(g.inputs.size()));
                pobj.pushKV("input_value", ValueFromAmount(total_in));
                pobj.pushKV("variants", std::move(variants));
                plans_arr.push_back(std::move(pobj));
            }

            UniValue res(UniValue::VOBJ);
            res.pushKV("version", 1);
            res.pushKV("destination", dest_str);
            res.pushKV("secret_type", stype_str);
            res.pushKV("warning", "KEEP THIS PLAN SECRET until commitment reaches maturity (commit_height + D); signed reveal hex embeds secret X.");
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

            UniValue txids(UniValue::VARR);
            for (const UniValue* entry : entries) {
                const UniValue& vars = (*entry)["variants"];
                const UniValue* chosen = nullptr;
                for (size_t i = 0; i < vars.size(); ++i) {
                    if (vars[i].exists("tier") && vars[i]["tier"].getInt<int64_t>() == fee_tier) {
                        chosen = &vars[i];
                        break;
                    }
                }
                if (!chosen) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("fee_tier %lld not found in plan variants", fee_tier));
                }
                CMutableTransaction mtx;
                if (!DecodeHexTx(mtx, (*chosen)["hex"].get_str())) {
                    throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "Failed to decode reveal transaction hex");
                }
                const CTransactionRef tx = MakeTransactionRef(std::move(mtx));
                std::string err_str;
                if (!pwallet->chain().broadcastTransaction(tx, DEFAULT_TRANSACTION_MAXFEE, /*relay=*/true, err_str)) {
                    throw JSONRPCError(RPC_VERIFY_REJECTED, err_str);
                }
                txids.push_back(tx->GetHash().GetHex());
            }

            UniValue res(UniValue::VOBJ);
            res.pushKV("fee_tier", fee_tier);
            res.pushKV("txids", std::move(txids));
            return res;
        },
    };
}

} // namespace wallet
