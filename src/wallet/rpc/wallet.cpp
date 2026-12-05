// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <config/bitcoin-config.h> // IWYU pragma: keep

#include <consensus/validation.h>
#include <core_io.h>
#include <crypto/pq_sphincs.h>
#include <crypto/sha256.h>
#include <key_io.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <rpc/server.h>
#include <rpc/util.h>
#include <script/solver.h>
#include <support/cleanse.h>
#include <util/translation.h>
#include <wallet/coincontrol.h>
#include <wallet/context.h>
#include <wallet/fees.h>
#include <wallet/receive.h>
#include <wallet/rpc/wallet.h>
#include <wallet/rpc/util.h>
#include <wallet/spend.h>
#include <wallet/wallet.h>
#include <wallet/walletutil.h>

#include <algorithm>
#include <cmath>
#include <optional>
#include <set>

#include <univalue.h>


namespace wallet {

static const std::map<uint64_t, std::string> WALLET_FLAG_CAVEATS{
    {WALLET_FLAG_AVOID_REUSE,
     "You need to rescan the blockchain in order to correctly mark used "
     "destinations in the past. Until this is done, some destinations may "
     "be considered unused, even if the opposite is the case."},
};

/** Checks if a CKey is in the given CWallet compressed or otherwise*/
bool HaveKey(const SigningProvider& wallet, const CKey& key)
{
    CKey key2;
    key2.Set(key.begin(), key.end(), !key.IsCompressed());
    return wallet.HaveKey(key.GetPubKey().GetID()) || wallet.HaveKey(key2.GetPubKey().GetID());
}

static RPCHelpMan getwalletinfo()
{
    return RPCHelpMan{"getwalletinfo",
                "Returns an object containing various wallet state info.\n",
                {},
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {
                        {RPCResult::Type::STR, "walletname", "the wallet name"},
                        {RPCResult::Type::NUM, "walletversion", "the wallet version"},
                        {RPCResult::Type::STR, "format", "the database format (bdb or sqlite)"},
                        {RPCResult::Type::STR_AMOUNT, "balance", "DEPRECATED. Identical to getbalances().mine.trusted"},
                        {RPCResult::Type::STR_AMOUNT, "unconfirmed_balance", "DEPRECATED. Identical to getbalances().mine.untrusted_pending"},
                        {RPCResult::Type::STR_AMOUNT, "immature_balance", "DEPRECATED. Identical to getbalances().mine.immature"},
                        {RPCResult::Type::NUM, "txcount", "the total number of transactions in the wallet"},
                        {RPCResult::Type::NUM_TIME, "keypoololdest", /*optional=*/true, "the " + UNIX_EPOCH_TIME + " of the oldest pre-generated key in the key pool. Legacy wallets only."},
                        {RPCResult::Type::NUM, "keypoolsize", "how many new keys are pre-generated (only counts external keys)"},
                        {RPCResult::Type::NUM, "keypoolsize_hd_internal", /*optional=*/true, "how many new keys are pre-generated for internal use (used for change outputs, only appears if the wallet is using this feature, otherwise external keys are used)"},
                        {RPCResult::Type::NUM_TIME, "unlocked_until", /*optional=*/true, "the " + UNIX_EPOCH_TIME + " until which the wallet is unlocked for transfers, or 0 if the wallet is locked (only present for passphrase-encrypted wallets)"},
                        {RPCResult::Type::STR_AMOUNT, "paytxfee", "the transaction fee configuration, set in " + CURRENCY_UNIT + "/kvB"},
                        {RPCResult::Type::STR_HEX, "hdseedid", /*optional=*/true, "the Hash160 of the HD seed (only present when HD is enabled)"},
                        {RPCResult::Type::BOOL, "private_keys_enabled", "false if privatekeys are disabled for this wallet (enforced watch-only wallet)"},
                        {RPCResult::Type::BOOL, "avoid_reuse", "whether this wallet tracks clean/dirty coins in terms of reuse"},
                        {RPCResult::Type::OBJ, "scanning", "current scanning details, or false if no scan is in progress",
                        {
                            {RPCResult::Type::NUM, "duration", "elapsed seconds since scan start"},
                            {RPCResult::Type::NUM, "progress", "scanning progress percentage [0.0, 1.0]"},
                        }, /*skip_type_check=*/true},
                        {RPCResult::Type::BOOL, "descriptors", "whether this wallet uses descriptors for output script management"},
                        {RPCResult::Type::BOOL, "external_signer", "whether this wallet is configured to use an external signer such as a hardware wallet"},
                        {RPCResult::Type::BOOL, "blank", "Whether this wallet intentionally does not contain any keys, scripts, or descriptors"},
                        {RPCResult::Type::NUM_TIME, "birthtime", /*optional=*/true, "The start time for blocks scanning. It could be modified by (re)importing any descriptor with an earlier timestamp."},
                        RESULT_LAST_PROCESSED_BLOCK,
                    }},
                },
                RPCExamples{
                    HelpExampleCli("getwalletinfo", "")
            + HelpExampleRpc("getwalletinfo", "")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const std::shared_ptr<const CWallet> pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    // Make sure the results are valid at least up to the most recent block
    // the user could have gotten from another RPC command prior to now
    pwallet->BlockUntilSyncedToCurrentChain();

    LOCK(pwallet->cs_wallet);

    UniValue obj(UniValue::VOBJ);

    size_t kpExternalSize = pwallet->KeypoolCountExternalKeys();
    const auto bal = GetBalance(*pwallet);
    obj.pushKV("walletname", pwallet->GetName());
    obj.pushKV("walletversion", pwallet->GetVersion());
    obj.pushKV("format", pwallet->GetDatabase().Format());
    obj.pushKV("balance", ValueFromAmount(bal.m_mine_trusted));
    obj.pushKV("unconfirmed_balance", ValueFromAmount(bal.m_mine_untrusted_pending));
    obj.pushKV("immature_balance", ValueFromAmount(bal.m_mine_immature));
    obj.pushKV("txcount",       (int)pwallet->mapWallet.size());
    const auto kp_oldest = pwallet->GetOldestKeyPoolTime();
    if (kp_oldest.has_value()) {
        obj.pushKV("keypoololdest", kp_oldest.value());
    }
    obj.pushKV("keypoolsize", (int64_t)kpExternalSize);

    LegacyScriptPubKeyMan* spk_man = pwallet->GetLegacyScriptPubKeyMan();
    if (spk_man) {
        CKeyID seed_id = spk_man->GetHDChain().seed_id;
        if (!seed_id.IsNull()) {
            obj.pushKV("hdseedid", seed_id.GetHex());
        }
    }

    if (pwallet->CanSupportFeature(FEATURE_HD_SPLIT)) {
        obj.pushKV("keypoolsize_hd_internal",   (int64_t)(pwallet->GetKeyPoolSize() - kpExternalSize));
    }
    if (pwallet->IsCrypted()) {
        obj.pushKV("unlocked_until", pwallet->nRelockTime);
    }
    obj.pushKV("paytxfee", ValueFromAmount(pwallet->m_pay_tx_fee.GetFeePerK()));
    obj.pushKV("private_keys_enabled", !pwallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS));
    obj.pushKV("avoid_reuse", pwallet->IsWalletFlagSet(WALLET_FLAG_AVOID_REUSE));
    if (pwallet->IsScanning()) {
        UniValue scanning(UniValue::VOBJ);
        scanning.pushKV("duration", Ticks<std::chrono::seconds>(pwallet->ScanningDuration()));
        scanning.pushKV("progress", pwallet->ScanningProgress());
        obj.pushKV("scanning", std::move(scanning));
    } else {
        obj.pushKV("scanning", false);
    }
    obj.pushKV("descriptors", pwallet->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS));
    obj.pushKV("external_signer", pwallet->IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER));
    obj.pushKV("blank", pwallet->IsWalletFlagSet(WALLET_FLAG_BLANK_WALLET));
    if (int64_t birthtime = pwallet->GetBirthTime(); birthtime != UNKNOWN_TIME) {
        obj.pushKV("birthtime", birthtime);
    }

    AppendLastProcessedBlock(obj, *pwallet);
    return obj;
},
    };
}

namespace {

enum class UtxoExposure {
    PQ,
    LEGACY_EXPOSED,
    LEGACY_HASHED,
    OTHER,
};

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

UtxoExposure ClassifyUtxoExposure(const CWallet& wallet, const CScript& spk, const std::set<CScript>& spent_scripts) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    std::vector<std::vector<unsigned char>> solutions;
    switch (Solver(spk, solutions)) {
    case TxoutType::WITNESS_V2_PQ:
        return UtxoExposure::PQ;
    case TxoutType::PUBKEY:
    case TxoutType::MULTISIG:
    case TxoutType::WITNESS_V1_TAPROOT:
        return UtxoExposure::LEGACY_EXPOSED;
    case TxoutType::PUBKEYHASH:
    case TxoutType::WITNESS_V0_KEYHASH:
    case TxoutType::SCRIPTHASH:
    case TxoutType::WITNESS_V0_SCRIPTHASH: {
        if (spent_scripts.count(spk) > 0) {
            return UtxoExposure::LEGACY_EXPOSED;
        }
        CTxDestination dest;
        if (ExtractDestination(spk, dest) && wallet.IsAddressPreviouslySpent(dest)) {
            return UtxoExposure::LEGACY_EXPOSED;
        }
        return UtxoExposure::LEGACY_HASHED;
    }
    default:
        return UtxoExposure::OTHER;
    }
}

} // namespace

static RPCHelpMan getquantummigrationstatus()
{
    return RPCHelpMan{"getquantummigrationstatus",
                "Returns real-time post-quantum UTXO migration accounting for this wallet (WO-017 / MQ-24b).\n"
                "Classifies spendable (and immature coinbase) wallet outputs into post-quantum (P2WPQH),\n"
                "legacy exposed (P2PK, bare multisig, P2TR, or reused hashed scripts seen spent by this wallet),\n"
                "and legacy hashed (never seen spent by this wallet). This RPC is read-only.\n",
                {},
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR, "walletname", "the wallet name"},
                        {RPCResult::Type::BOOL, "migration_enabled", "whether P2WPQH witness v2 consensus is active at tip"},
                        {RPCResult::Type::BOOL, "is_descriptor_wallet", "whether this wallet supports wpq() HD descriptors"},
                        {RPCResult::Type::STR, "phase", "\"inactive\", \"active\", or \"migrated\""},
                        {RPCResult::Type::NUM, "txcount", "wallet transaction count"},
                        {RPCResult::Type::OBJ, "balances", "balance snapshot", {
                            {RPCResult::Type::STR_AMOUNT, "trusted", "trusted spendable balance"},
                            {RPCResult::Type::STR_AMOUNT, "untrusted_pending", "pending balance"},
                            {RPCResult::Type::STR_AMOUNT, "immature", "immature coinbase balance"},
                            {RPCResult::Type::STR_AMOUNT, "watchonly_trusted", "trusted watch-only balance"},
                        }},
                        {RPCResult::Type::STR_AMOUNT, "pq_balance", "total balance in P2WPQH (witness v2) outputs"},
                        {RPCResult::Type::NUM, "pq_utxo_count", "number of P2WPQH outputs"},
                        {RPCResult::Type::STR_AMOUNT, "legacy_exposed_balance", "balance in legacy outputs known exposed at rest or via reuse"},
                        {RPCResult::Type::NUM, "legacy_exposed_utxo_count", "number of legacy exposed outputs"},
                        {RPCResult::Type::STR_AMOUNT, "legacy_hashed_balance", "balance in legacy hashed outputs with no prior spend known to this wallet"},
                        {RPCResult::Type::NUM, "legacy_hashed_utxo_count", "number of legacy hashed outputs"},
                        {RPCResult::Type::BOOL, "exposure_is_lower_bound", "always true: externally spent or leaked-xpub addresses may also be exposed"},
                        {RPCResult::Type::STR_AMOUNT, "migrated_balance", "alias for pq_balance"},
                        {RPCResult::Type::STR_AMOUNT, "remaining_legacy_balance", "legacy_exposed_balance + legacy_hashed_balance"},
                        {RPCResult::Type::STR, "recommended_next_action", "operator guidance for current wallet state"},
                    }
                },
                RPCExamples{
                    HelpExampleCli("getquantummigrationstatus", "")
            + HelpExampleRpc("getquantummigrationstatus", "")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const std::shared_ptr<const CWallet> pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK(pwallet->cs_wallet);

    const bool migration_enabled = pwallet->IsPQActive();
    const bool is_descriptor = pwallet->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS);
    const auto bal = GetBalance(*pwallet);

    const std::set<CScript> spent_scripts = CollectWalletSpentScripts(*pwallet);
    CoinFilterParams filter;
    filter.include_immature_coinbase = true;
    filter.skip_locked = false;
    filter.only_spendable = true;
    const auto coins = AvailableCoins(*pwallet, /*coinControl=*/nullptr, /*feerate=*/std::nullopt, filter);

    CAmount pq_balance{0}, exposed_balance{0}, hashed_balance{0};
    int64_t pq_count{0}, exposed_count{0}, hashed_count{0};
    for (const COutput& out : coins.All()) {
        switch (ClassifyUtxoExposure(*pwallet, out.txout.scriptPubKey, spent_scripts)) {
        case UtxoExposure::PQ:
            pq_balance += out.txout.nValue;
            ++pq_count;
            break;
        case UtxoExposure::LEGACY_EXPOSED:
            exposed_balance += out.txout.nValue;
            ++exposed_count;
            break;
        case UtxoExposure::LEGACY_HASHED:
            hashed_balance += out.txout.nValue;
            ++hashed_count;
            break;
        case UtxoExposure::OTHER:
            break;
        }
    }

    const CAmount remaining_legacy = exposed_balance + hashed_balance;
    std::string phase;
    std::string next_action;
    if (!migration_enabled) {
        phase = "inactive";
        next_action = "Wait for P2WPQH (witness v2) activation on this chain before migrating";
    } else if (!is_descriptor) {
        phase = remaining_legacy > 0 ? "active" : "migrated";
        next_action = "Run `migratewallet` to upgrade this legacy wallet to a descriptor wallet, then run `migratetopq`";
    } else if (remaining_legacy == 0) {
        phase = "migrated";
        next_action = "All wallet outputs are migrated to post-quantum P2WPQH (or wallet balance is zero)";
    } else {
        phase = "active";
        if (exposed_balance > 0) {
            next_action = "Run `migratetopq \"exposed_first\" true` to preview sweeping exposed legacy outputs, then pass false to broadcast";
        } else {
            next_action = "Run `migratetopq \"all\" true` to preview sweeping remaining hashed legacy outputs, then pass false to broadcast";
        }
    }

    UniValue balances(UniValue::VOBJ);
    balances.pushKV("trusted", ValueFromAmount(bal.m_mine_trusted));
    balances.pushKV("untrusted_pending", ValueFromAmount(bal.m_mine_untrusted_pending));
    balances.pushKV("immature", ValueFromAmount(bal.m_mine_immature));
    balances.pushKV("watchonly_trusted", ValueFromAmount(bal.m_watchonly_trusted));

    UniValue result(UniValue::VOBJ);
    result.pushKV("walletname", pwallet->GetName());
    result.pushKV("migration_enabled", migration_enabled);
    result.pushKV("is_descriptor_wallet", is_descriptor);
    result.pushKV("phase", phase);
    result.pushKV("txcount", static_cast<int>(pwallet->mapWallet.size()));
    result.pushKV("balances", std::move(balances));
    result.pushKV("pq_balance", ValueFromAmount(pq_balance));
    result.pushKV("pq_utxo_count", pq_count);
    result.pushKV("legacy_exposed_balance", ValueFromAmount(exposed_balance));
    result.pushKV("legacy_exposed_utxo_count", exposed_count);
    result.pushKV("legacy_hashed_balance", ValueFromAmount(hashed_balance));
    result.pushKV("legacy_hashed_utxo_count", hashed_count);
    result.pushKV("exposure_is_lower_bound", true);
    result.pushKV("migrated_balance", ValueFromAmount(pq_balance));
    result.pushKV("remaining_legacy_balance", ValueFromAmount(remaining_legacy));
    result.pushKV("recommended_next_action", next_action);
    return result;
},
    };
}

static RPCHelpMan migratetopq()
{
    return RPCHelpMan{"migratetopq",
                "Sweeps spendable legacy wallet UTXOs into fresh P2WPQH (witness v2, mars1z...) addresses\n"
                "in auto-batched transactions staying within max_tx_weight (default 400,000 WU) (WO-017 / MQ-24b).\n"
                "Each batch pays to a distinct freshly derived wpq() receiving address (zero address reuse).\n"
                "Defaults to dry_run=true for safe previewing before signing and broadcasting.\n"
                + HELP_REQUIRING_PASSPHRASE,
                {
                    {"mode", RPCArg::Type::STR, RPCArg::Default{"exposed_first"}, "Selection mode: \"exposed_first\" (only exposed UTXOs if any exist), \"all\" (all legacy UTXOs, exposed batches first), or \"hashed_only\"."},
                    {"dry_run", RPCArg::Type::BOOL, RPCArg::Default{true}, "If true, plan batches and estimate fees without deriving addresses, signing, or broadcasting."},
                    {"fee_rate", RPCArg::Type::AMOUNT, RPCArg::DefaultHint{"wallet minimum fee rate"}, "Fee rate in sat/vB."},
                    {"max_tx_weight", RPCArg::Type::NUM, RPCArg::Default{int64_t{MAX_STANDARD_TX_WEIGHT}}, "Maximum transaction weight per batch in weight units (4000..400000)."},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "", {
                        {RPCResult::Type::BOOL, "dry_run", "whether transactions were only planned (not broadcast)"},
                        {RPCResult::Type::STR, "mode", "effective migration mode"},
                        {RPCResult::Type::NUM, "fee_rate_sat_vb", "fee rate applied (sat/vB)"},
                        {RPCResult::Type::NUM, "max_tx_weight", "weight limit per batch (WU)"},
                        {RPCResult::Type::NUM, "tx_count", "number of planned or broadcast batch transactions"},
                        {RPCResult::Type::NUM, "total_inputs", "total legacy inputs included across all batches"},
                        {RPCResult::Type::NUM, "skipped_dust_inputs", "inputs skipped because batch value would not cover fees + dust"},
                        {RPCResult::Type::STR_AMOUNT, "total_input_value", "sum of included input values"},
                        {RPCResult::Type::STR_AMOUNT, "total_fee", "estimated (dry_run) or actual total fee"},
                        {RPCResult::Type::STR_AMOUNT, "total_output_value", "total value arriving in P2WPQH outputs"},
                        {RPCResult::Type::NUM, "estimated_signing_seconds", "rough signing time estimate (~0.01s/legacy input)"},
                        {RPCResult::Type::ARR, "batches", "per-batch details", {
                            {RPCResult::Type::OBJ, "", "", {
                                {RPCResult::Type::STR, "exposure_class", "\"exposed\", \"hashed\", or \"mixed\""},
                                {RPCResult::Type::NUM, "input_count", "number of inputs in this batch"},
                                {RPCResult::Type::STR_AMOUNT, "input_value", "sum of inputs in this batch"},
                                {RPCResult::Type::STR_AMOUNT, "fee", "estimated or actual fee"},
                                {RPCResult::Type::STR_AMOUNT, "output_value", "value sent to fresh P2WPQH address"},
                                {RPCResult::Type::NUM, "weight", "estimated (dry_run) or actual tx weight (WU)"},
                                {RPCResult::Type::STR, "destination", /*optional=*/true, "fresh P2WPQH address (omitted on dry_run)"},
                                {RPCResult::Type::STR_HEX, "txid", /*optional=*/true, "broadcast txid (omitted on dry_run)"},
                            }},
                        }},
                    }
                },
                RPCExamples{
                    HelpExampleCli("migratetopq", "")
            + HelpExampleCli("migratetopq", "\"exposed_first\" false")
            + HelpExampleCli("migratetopq", "\"all\" false 10 400000")
            + HelpExampleRpc("migratetopq", "\"all\", true")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    const std::string mode = request.params[0].isNull() ? "exposed_first" : request.params[0].get_str();
    if (mode != "exposed_first" && mode != "all" && mode != "hashed_only") {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "mode must be \"exposed_first\", \"all\", or \"hashed_only\"");
    }
    const bool dry_run = request.params[1].isNull() ? true : request.params[1].get_bool();
    const int64_t max_tx_weight = request.params[3].isNull() ? int64_t{MAX_STANDARD_TX_WEIGHT} : request.params[3].getInt<int64_t>();
    if (max_tx_weight < 4000 || max_tx_weight > int64_t{MAX_STANDARD_TX_WEIGHT}) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("max_tx_weight must be between 4000 and %u", MAX_STANDARD_TX_WEIGHT));
    }

    pwallet->BlockUntilSyncedToCurrentChain();
    LOCK(pwallet->cs_wallet);

    if (!pwallet->IsPQActive()) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Post-quantum migration disabled: P2WPQH (witness v2) is not active on this chain yet");
    }
    if (!pwallet->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        throw JSONRPCError(RPC_WALLET_ERROR,
            "Legacy wallets cannot run migratetopq (descriptor wallet required). "
            "Run `migratewallet` first to upgrade this wallet to a descriptor wallet, then retry `migratetopq`.");
    }
    if (pwallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Private keys are disabled for this wallet");
    }

    if (!dry_run) {
        EnsureWalletIsUnlocked(*pwallet);
        if (!pwallet->GetScriptPubKeyMan(OutputType::BECH32_PQ, /*internal=*/false)) {
            if (const auto res{pwallet->SetupMissingPQDescriptors()}; !res) {
                throw JSONRPCError(RPC_WALLET_ERROR, util::ErrorString(res).original);
            }
        }
    }

    CCoinControl base_cc;
    CFeeRate fee_rate = GetMinimumFeeRate(*pwallet, base_cc, /*feeCalc=*/nullptr);
    if (!request.params[2].isNull()) {
        const CFeeRate user_rate{AmountFromValue(request.params[2], /*decimals=*/3)};
        if (user_rate < fee_rate) {
            throw JSONRPCError(RPC_INVALID_PARAMETER,
                strprintf("fee_rate (%s) is below wallet minimum (%s)",
                          user_rate.ToString(FeeEstimateMode::SAT_VB),
                          fee_rate.ToString(FeeEstimateMode::SAT_VB)));
        }
        fee_rate = user_rate;
    }

    struct Candidate {
        COutPoint outpoint;
        CAmount value;
        int64_t est_weight;
        bool exposed;
    };

    const std::set<CScript> spent_scripts = CollectWalletSpentScripts(*pwallet);
    CoinFilterParams filter;
    filter.only_spendable = true;
    filter.include_immature_coinbase = false;
    filter.skip_locked = true;
    const auto avail = AvailableCoins(*pwallet, /*coinControl=*/nullptr, fee_rate, filter);

    std::vector<Candidate> exposed_cands, hashed_cands;
    for (const COutput& out : avail.All()) {
        if (!out.safe) continue;
        const auto cls = ClassifyUtxoExposure(*pwallet, out.txout.scriptPubKey, spent_scripts);
        if (cls != UtxoExposure::LEGACY_EXPOSED && cls != UtxoExposure::LEGACY_HASHED) continue;
        const int vbytes = out.input_bytes > 0 ? out.input_bytes : 150;
        // Conservative 4x weight factor plus small margin for DER signature variance (2 bytes = 8 WU)
        const int64_t est_w = int64_t{vbytes} * WITNESS_SCALE_FACTOR + 8;
        Candidate c{out.outpoint, out.txout.nValue, est_w, cls == UtxoExposure::LEGACY_EXPOSED};
        if (c.exposed) {
            exposed_cands.push_back(c);
        } else {
            hashed_cands.push_back(c);
        }
    }

    auto by_value_desc = [](const Candidate& a, const Candidate& b) {
        if (a.value != b.value) return a.value > b.value;
        return a.outpoint < b.outpoint;
    };
    std::sort(exposed_cands.begin(), exposed_cands.end(), by_value_desc);
    std::sort(hashed_cands.begin(), hashed_cands.end(), by_value_desc);

    std::vector<Candidate> selected;
    if (mode == "exposed_first") {
        selected = std::move(exposed_cands);
    } else if (mode == "hashed_only") {
        selected = std::move(hashed_cands);
    } else {
        selected.reserve(exposed_cands.size() + hashed_cands.size());
        selected.insert(selected.end(), exposed_cands.begin(), exposed_cands.end());
        selected.insert(selected.end(), hashed_cands.begin(), hashed_cands.end());
    }

    // Reserve header + SegWit marker + 1 P2WPQH output (43B * 4 = 172 WU) + CompactSize safety margin.
    constexpr int64_t BASE_TX_OVERHEAD_WU{512};
    const CScript sample_pq_spk = CScript{} << OP_2 << std::vector<unsigned char>(32, 0x00);
    const CAmount pq_dust = GetDustThreshold(CTxOut{0, sample_pq_spk}, CFeeRate{DUST_RELAY_TX_FEE});

    std::vector<std::vector<Candidate>> batches;
    std::vector<Candidate> cur;
    int64_t cur_weight = BASE_TX_OVERHEAD_WU;
    for (const Candidate& c : selected) {
        if (!cur.empty() && cur_weight + c.est_weight > max_tx_weight) {
            batches.push_back(std::move(cur));
            cur.clear();
            cur_weight = BASE_TX_OVERHEAD_WU;
        }
        cur.push_back(c);
        cur_weight += c.est_weight;
    }
    if (!cur.empty()) {
        batches.push_back(std::move(cur));
    }

    UniValue batches_arr(UniValue::VARR);
    int64_t tx_count{0}, total_inputs{0}, skipped_dust{0};
    CAmount total_in{0}, total_fee{0}, total_out{0};

    for (const auto& batch : batches) {
        CAmount batch_in{0};
        int64_t batch_w{BASE_TX_OVERHEAD_WU};
        bool has_exp{false}, has_hash{false};
        for (const Candidate& c : batch) {
            batch_in += c.value;
            batch_w += c.est_weight;
            if (c.exposed) has_exp = true; else has_hash = true;
        }
        const std::string cls_str = (has_exp && has_hash) ? "mixed" : (has_exp ? "exposed" : "hashed");
        const int64_t est_vb = (batch_w + WITNESS_SCALE_FACTOR - 1) / WITNESS_SCALE_FACTOR;
        const CAmount est_fee = fee_rate.GetFee(est_vb);
        if (batch_in <= est_fee + pq_dust) {
            skipped_dust += static_cast<int64_t>(batch.size());
            continue;
        }

        UniValue bobj(UniValue::VOBJ);
        bobj.pushKV("exposure_class", cls_str);
        bobj.pushKV("input_count", static_cast<int64_t>(batch.size()));
        bobj.pushKV("input_value", ValueFromAmount(batch_in));

        if (dry_run) {
            const CAmount out_val = batch_in - est_fee;
            bobj.pushKV("fee", ValueFromAmount(est_fee));
            bobj.pushKV("output_value", ValueFromAmount(out_val));
            bobj.pushKV("weight", batch_w);
            total_fee += est_fee;
            total_out += out_val;
        } else {
            const auto op_dest = pwallet->GetNewDestination(OutputType::BECH32_PQ, "pq-migration");
            if (!op_dest) {
                throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, util::ErrorString(op_dest).original);
            }
            CCoinControl cc;
            cc.m_allow_other_inputs = false;
            cc.m_feerate = fee_rate;
            cc.m_change_type = OutputType::BECH32_PQ;
            for (const Candidate& c : batch) {
                cc.Select(c.outpoint);
            }
            std::vector<CRecipient> recipients{
                CRecipient{*op_dest, batch_in, /*fSubtractFeeFromAmount=*/true},
            };
            auto created = CreateTransaction(*pwallet, recipients, /*change_pos=*/std::nullopt, cc, /*sign=*/true);
            if (!created) {
                throw JSONRPCError(RPC_WALLET_INSUFFICIENT_FUNDS, util::ErrorString(created).original);
            }
            const CTransactionRef& tx = created->tx;
            const int64_t actual_w = GetTransactionWeight(*tx);
            if (actual_w > max_tx_weight) {
                throw JSONRPCError(RPC_WALLET_ERROR,
                    strprintf("Signed migration batch weight (%lld WU) exceeds max_tx_weight (%lld WU)", actual_w, max_tx_weight));
            }
            const CAmount actual_fee = created->fee;
            const CAmount actual_out = batch_in - actual_fee;
            mapValue_t map_value;
            map_value["comment"] = "quantum-migration:" + cls_str;
            pwallet->CommitTransaction(tx, std::move(map_value), /*orderForm=*/{});

            bobj.pushKV("fee", ValueFromAmount(actual_fee));
            bobj.pushKV("output_value", ValueFromAmount(actual_out));
            bobj.pushKV("weight", actual_w);
            bobj.pushKV("destination", EncodeDestination(*op_dest));
            bobj.pushKV("txid", tx->GetHash().GetHex());
            total_fee += actual_fee;
            total_out += actual_out;
        }

        total_in += batch_in;
        total_inputs += static_cast<int64_t>(batch.size());
        ++tx_count;
        batches_arr.push_back(std::move(bobj));
    }

    UniValue res(UniValue::VOBJ);
    res.pushKV("dry_run", dry_run);
    res.pushKV("mode", mode);
    res.pushKV("fee_rate_sat_vb", static_cast<double>(fee_rate.GetFeePerK()) / 1000.0);
    res.pushKV("max_tx_weight", max_tx_weight);
    res.pushKV("tx_count", tx_count);
    res.pushKV("total_inputs", total_inputs);
    res.pushKV("skipped_dust_inputs", skipped_dust);
    res.pushKV("total_input_value", ValueFromAmount(total_in));
    res.pushKV("total_fee", ValueFromAmount(total_fee));
    res.pushKV("total_output_value", ValueFromAmount(total_out));
    res.pushKV("estimated_signing_seconds", std::round(total_inputs * 1.0) / 100.0);
    res.pushKV("batches", std::move(batches_arr));
    return res;
},
    };
}

static RPCHelpMan getnewpqaddress()
{
    return RPCHelpMan{"getnewpqaddress",
                "Returns a new mars1z... (witness v2) address with an SLH-DSA (FIPS 205) post-quantum key.\n"
                "Descriptor wallets derive the key from their wpq() descriptor (doc/quantum-pq-key-derivation-v1.md),\n"
                "so a backup of the descriptors restores it. A wallet created before it had wpq() descriptors\n"
                "gets them on the first call, which needs the wallet unlocked; back it up again afterwards.\n"
                "A locked wallet hands out keys derived earlier but can't derive more.\n"
                "Only available on chains where consensus verifies witness v2 spends; elsewhere\n"
                "coins sent to such an address could be spent by anyone.\n"
                + HELP_REQUIRING_PASSPHRASE,
                {
                    {"label", RPCArg::Type::STR, RPCArg::Default{""}, "An optional label for the address."},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR, "address", "the new mars1z... post-quantum address"},
                        {RPCResult::Type::STR_HEX, "pubkey", "the SPHINCS+ public key (hex)"},
                        {RPCResult::Type::STR, "parameter_set", "the SPHINCS+ parameter set name"},
                        {RPCResult::Type::STR_HEX, "program", "the witness v2 program (SHA256 commitment)"},
                        {RPCResult::Type::STR, "warning", /*optional=*/true, "set when this call added the wallet's wpq() descriptors: earlier backups don't contain them"},
                    }
                },
                RPCExamples{
                    HelpExampleCli("getnewpqaddress", "")
            + HelpExampleCli("getnewpqaddress", "\"my-pq-label\"")
            + HelpExampleRpc("getnewpqaddress", "")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    // Make sure the activation check below sees the current tip
    pwallet->BlockUntilSyncedToCurrentChain();

    const std::string label{LabelFromValue(request.params[0])};
    {
        LOCK(pwallet->cs_wallet);
        if (!pwallet->IsPQActive()) {
            throw JSONRPCError(RPC_WALLET_ERROR, "Post-quantum addresses are disabled: witness v2 spends are not enforced by consensus on this chain yet, so coins sent to them could be spent by anyone");
        }
        if (pwallet->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
            bool added_descriptors{false};
            if (!pwallet->GetScriptPubKeyMan(OutputType::BECH32_PQ, /*internal=*/false)) {
                EnsureWalletIsUnlocked(*pwallet);
                if (const auto res{pwallet->SetupMissingPQDescriptors()}; !res) {
                    throw JSONRPCError(RPC_WALLET_ERROR, util::ErrorString(res).original);
                }
                added_descriptors = true;
            }
            const auto op_dest{pwallet->GetNewDestination(OutputType::BECH32_PQ, label)};
            if (!op_dest) {
                // The keys derived ahead are used up, and deriving more needs the PQ HD node.
                if (pwallet->IsLocked()) EnsureWalletIsUnlocked(*pwallet);
                throw JSONRPCError(RPC_WALLET_KEYPOOL_RAN_OUT, util::ErrorString(op_dest).original);
            }
            const WitnessV2PQ* pq_dest{std::get_if<WitnessV2PQ>(&*op_dest)};
            CHECK_NONFATAL(pq_dest);
            uint256 program;
            std::copy(pq_dest->begin(), pq_dest->end(), program.begin());
            uint8_t param_set_id;
            std::vector<unsigned char> pubkey, privkey;
            const auto provider{pwallet->GetSolvingProvider(GetScriptForDestination(*op_dest))};
            CHECK_NONFATAL(provider && provider->GetPQKey(program, param_set_id, pubkey, privkey));
            CHECK_NONFATAL(pq::sphincs::IsSupportedParameterSet(param_set_id));

            UniValue result(UniValue::VOBJ);
            result.pushKV("address", EncodeDestination(*op_dest));
            result.pushKV("pubkey", HexStr(pubkey));
            result.pushKV("parameter_set", pq::sphincs::ParameterSetName(static_cast<pq::sphincs::ParameterSet>(param_set_id)));
            result.pushKV("program", HexStr(program));
            if (added_descriptors) {
                result.pushKV("warning", "Post-quantum keys were added to this wallet. Back it up again: earlier backups don't contain them.");
            }
            return result;
        }
        // Legacy (BDB) wallets cannot derive backed-up wpq() HD keys (D-11 / WO-019 / MQ-23).
        // Existing pre-upgrade standalone pqkey/cpqkey records remain spendable.
        throw JSONRPCError(RPC_WALLET_ERROR,
            "Legacy wallets cannot generate new post-quantum addresses (descriptor wallet required). "
            "Run `migratewallet` to convert this wallet to a descriptor wallet, then call `getnewpqaddress` again. "
            "Any existing pre-upgrade standalone PQ keys remain spendable.");
    }
},
    };
}

static RPCHelpMan listwalletdir()
{
    return RPCHelpMan{"listwalletdir",
                "Returns a list of wallets in the wallet directory.\n",
                {},
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::ARR, "wallets", "",
                        {
                            {RPCResult::Type::OBJ, "", "",
                            {
                                {RPCResult::Type::STR, "name", "The wallet name"},
                            }},
                        }},
                    }
                },
                RPCExamples{
                    HelpExampleCli("listwalletdir", "")
            + HelpExampleRpc("listwalletdir", "")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    UniValue wallets(UniValue::VARR);
    for (const auto& [path, _] : ListDatabases(GetWalletDir())) {
        UniValue wallet(UniValue::VOBJ);
        wallet.pushKV("name", path.utf8string());
        wallets.push_back(std::move(wallet));
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("wallets", std::move(wallets));
    return result;
},
    };
}

static RPCHelpMan listwallets()
{
    return RPCHelpMan{"listwallets",
                "Returns a list of currently loaded wallets.\n"
                "For full information on the wallet, use \"getwalletinfo\"\n",
                {},
                RPCResult{
                    RPCResult::Type::ARR, "", "",
                    {
                        {RPCResult::Type::STR, "walletname", "the wallet name"},
                    }
                },
                RPCExamples{
                    HelpExampleCli("listwallets", "")
            + HelpExampleRpc("listwallets", "")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    UniValue obj(UniValue::VARR);

    WalletContext& context = EnsureWalletContext(request.context);
    for (const std::shared_ptr<CWallet>& wallet : GetWallets(context)) {
        LOCK(wallet->cs_wallet);
        obj.push_back(wallet->GetName());
    }

    return obj;
},
    };
}

static RPCHelpMan loadwallet()
{
    return RPCHelpMan{"loadwallet",
                "\nLoads a wallet from a wallet file or directory."
                "\nNote that all wallet command-line options used when starting marscoind will be"
                "\napplied to the new wallet.\n",
                {
                    {"filename", RPCArg::Type::STR, RPCArg::Optional::NO, "The wallet directory or .dat file."},
                    {"load_on_startup", RPCArg::Type::BOOL, RPCArg::Optional::OMITTED, "Save wallet name to persistent settings and load on startup. True to add wallet to startup list, false to remove, null to leave unchanged."},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR, "name", "The wallet name if loaded successfully."},
                        {RPCResult::Type::ARR, "warnings", /*optional=*/true, "Warning messages, if any, related to loading the wallet.",
                        {
                            {RPCResult::Type::STR, "", ""},
                        }},
                    }
                },
                RPCExamples{
                    HelpExampleCli("loadwallet", "\"test.dat\"")
            + HelpExampleRpc("loadwallet", "\"test.dat\"")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    WalletContext& context = EnsureWalletContext(request.context);
    const std::string name(request.params[0].get_str());

    DatabaseOptions options;
    DatabaseStatus status;
    ReadDatabaseArgs(*context.args, options);
    options.require_existing = true;
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    std::optional<bool> load_on_start = request.params[1].isNull() ? std::nullopt : std::optional<bool>(request.params[1].get_bool());

    {
        LOCK(context.wallets_mutex);
        if (std::any_of(context.wallets.begin(), context.wallets.end(), [&name](const auto& wallet) { return wallet->GetName() == name; })) {
            throw JSONRPCError(RPC_WALLET_ALREADY_LOADED, "Wallet \"" + name + "\" is already loaded.");
        }
    }

    std::shared_ptr<CWallet> const wallet = LoadWallet(context, name, load_on_start, options, status, error, warnings);

    HandleWalletError(wallet, status, error);

    UniValue obj(UniValue::VOBJ);
    obj.pushKV("name", wallet->GetName());
    PushWarnings(warnings, obj);

    return obj;
},
    };
}

static RPCHelpMan setwalletflag()
{
            std::string flags;
            for (auto& it : WALLET_FLAG_MAP)
                if (it.second & MUTABLE_WALLET_FLAGS)
                    flags += (flags == "" ? "" : ", ") + it.first;

    return RPCHelpMan{"setwalletflag",
                "\nChange the state of the given wallet flag for a wallet.\n",
                {
                    {"flag", RPCArg::Type::STR, RPCArg::Optional::NO, "The name of the flag to change. Current available flags: " + flags},
                    {"value", RPCArg::Type::BOOL, RPCArg::Default{true}, "The new state."},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR, "flag_name", "The name of the flag that was modified"},
                        {RPCResult::Type::BOOL, "flag_state", "The new state of the flag"},
                        {RPCResult::Type::STR, "warnings", /*optional=*/true, "Any warnings associated with the change"},
                    }
                },
                RPCExamples{
                    HelpExampleCli("setwalletflag", "avoid_reuse")
                  + HelpExampleRpc("setwalletflag", "\"avoid_reuse\"")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    std::string flag_str = request.params[0].get_str();
    bool value = request.params[1].isNull() || request.params[1].get_bool();

    if (!WALLET_FLAG_MAP.count(flag_str)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Unknown wallet flag: %s", flag_str));
    }

    auto flag = WALLET_FLAG_MAP.at(flag_str);

    if (!(flag & MUTABLE_WALLET_FLAGS)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Wallet flag is immutable: %s", flag_str));
    }

    UniValue res(UniValue::VOBJ);

    if (pwallet->IsWalletFlagSet(flag) == value) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Wallet flag is already set to %s: %s", value ? "true" : "false", flag_str));
    }

    res.pushKV("flag_name", flag_str);
    res.pushKV("flag_state", value);

    if (value) {
        pwallet->SetWalletFlag(flag);
    } else {
        pwallet->UnsetWalletFlag(flag);
    }

    if (flag && value && WALLET_FLAG_CAVEATS.count(flag)) {
        res.pushKV("warnings", WALLET_FLAG_CAVEATS.at(flag));
    }

    return res;
},
    };
}

static RPCHelpMan createwallet()
{
    return RPCHelpMan{
        "createwallet",
        "\nCreates and loads a new wallet.\n",
        {
            {"wallet_name", RPCArg::Type::STR, RPCArg::Optional::NO, "The name for the new wallet. If this is a path, the wallet will be created at the path location."},
            {"disable_private_keys", RPCArg::Type::BOOL, RPCArg::Default{false}, "Disable the possibility of private keys (only watchonlys are possible in this mode)."},
            {"blank", RPCArg::Type::BOOL, RPCArg::Default{false}, "Create a blank wallet. A blank wallet has no keys or HD seed. One can be set using sethdseed."},
            {"passphrase", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "Encrypt the wallet with this passphrase."},
            {"avoid_reuse", RPCArg::Type::BOOL, RPCArg::Default{false}, "Keep track of coin reuse, and treat dirty and clean coins differently with privacy considerations in mind."},
            {"descriptors", RPCArg::Type::BOOL, RPCArg::Default{true}, "Create a native descriptor wallet. The wallet will use descriptors internally to handle address creation."
                                                                       " Setting to \"false\" will create a legacy wallet; This is only possible with the -deprecatedrpc=create_bdb setting because, the legacy wallet type is being deprecated and"
                                                                       " support for creating and opening legacy wallets will be removed in the future."},
            {"load_on_startup", RPCArg::Type::BOOL, RPCArg::Optional::OMITTED, "Save wallet name to persistent settings and load on startup. True to add wallet to startup list, false to remove, null to leave unchanged."},
            {"external_signer", RPCArg::Type::BOOL, RPCArg::Default{false}, "Use an external signer such as a hardware wallet. Requires -signer to be configured. Wallet creation will fail if keys cannot be fetched. Requires disable_private_keys and descriptors set to true."},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "name", "The wallet name if created successfully. If the wallet was created using a full path, the wallet_name will be the full path."},
                {RPCResult::Type::ARR, "warnings", /*optional=*/true, "Warning messages, if any, related to creating and loading the wallet.",
                {
                    {RPCResult::Type::STR, "", ""},
                }},
            }
        },
        RPCExamples{
            HelpExampleCli("createwallet", "\"testwallet\"")
            + HelpExampleRpc("createwallet", "\"testwallet\"")
            + HelpExampleCliNamed("createwallet", {{"wallet_name", "descriptors"}, {"avoid_reuse", true}, {"descriptors", true}, {"load_on_startup", true}})
            + HelpExampleRpcNamed("createwallet", {{"wallet_name", "descriptors"}, {"avoid_reuse", true}, {"descriptors", true}, {"load_on_startup", true}})
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    WalletContext& context = EnsureWalletContext(request.context);
    uint64_t flags = 0;
    if (!request.params[1].isNull() && request.params[1].get_bool()) {
        flags |= WALLET_FLAG_DISABLE_PRIVATE_KEYS;
    }

    if (!request.params[2].isNull() && request.params[2].get_bool()) {
        flags |= WALLET_FLAG_BLANK_WALLET;
    }
    SecureString passphrase;
    passphrase.reserve(100);
    std::vector<bilingual_str> warnings;
    if (!request.params[3].isNull()) {
        passphrase = std::string_view{request.params[3].get_str()};
        if (passphrase.empty()) {
            // Empty string means unencrypted
            warnings.emplace_back(Untranslated("Empty string given as passphrase, wallet will not be encrypted."));
        }
    }

    if (!request.params[4].isNull() && request.params[4].get_bool()) {
        flags |= WALLET_FLAG_AVOID_REUSE;
    }
    if (self.Arg<bool>("descriptors")) {
#ifndef USE_SQLITE
        throw JSONRPCError(RPC_WALLET_ERROR, "Compiled without sqlite support (required for descriptor wallets)");
#endif
        flags |= WALLET_FLAG_DESCRIPTORS;
    } else {
//      if (!context.chain->rpcEnableDeprecated("create_bdb")) {
//          throw JSONRPCError(RPC_WALLET_ERROR, "BDB wallet creation is deprecated and will be removed in a future release."
//                                               " In this release it can be re-enabled temporarily with the -deprecatedrpc=create_bdb setting.");
//      }
    }
    if (!request.params[7].isNull() && request.params[7].get_bool()) {
#ifdef ENABLE_EXTERNAL_SIGNER
        flags |= WALLET_FLAG_EXTERNAL_SIGNER;
#else
        throw JSONRPCError(RPC_WALLET_ERROR, "Compiled without external signing support (required for external signing)");
#endif
    }

// #ifndef USE_BDB
//     if (!(flags & WALLET_FLAG_DESCRIPTORS)) {
//         throw JSONRPCError(RPC_WALLET_ERROR, "Compiled without bdb support (required for legacy wallets)");
//     }
// #endif

    DatabaseOptions options;
    DatabaseStatus status;
    ReadDatabaseArgs(*context.args, options);
    options.require_create = true;
    options.create_flags = flags;
    options.create_passphrase = passphrase;
    bilingual_str error;
    std::optional<bool> load_on_start = request.params[6].isNull() ? std::nullopt : std::optional<bool>(request.params[6].get_bool());
    const std::shared_ptr<CWallet> wallet = CreateWallet(context, request.params[0].get_str(), load_on_start, options, status, error, warnings);
    if (!wallet) {
        RPCErrorCode code = status == DatabaseStatus::FAILED_ENCRYPT ? RPC_WALLET_ENCRYPTION_FAILED : RPC_WALLET_ERROR;
        throw JSONRPCError(code, error.original);
    }

    UniValue obj(UniValue::VOBJ);
    obj.pushKV("name", wallet->GetName());
    PushWarnings(warnings, obj);

    return obj;
},
    };
}

static RPCHelpMan unloadwallet()
{
    return RPCHelpMan{"unloadwallet",
                "Unloads the wallet referenced by the request endpoint, otherwise unloads the wallet specified in the argument.\n"
                "Specifying the wallet name on a wallet endpoint is invalid.",
                {
                    {"wallet_name", RPCArg::Type::STR, RPCArg::DefaultHint{"the wallet name from the RPC endpoint"}, "The name of the wallet to unload. If provided both here and in the RPC endpoint, the two must be identical."},
                    {"load_on_startup", RPCArg::Type::BOOL, RPCArg::Optional::OMITTED, "Save wallet name to persistent settings and load on startup. True to add wallet to startup list, false to remove, null to leave unchanged."},
                },
                RPCResult{RPCResult::Type::OBJ, "", "", {
                    {RPCResult::Type::ARR, "warnings", /*optional=*/true, "Warning messages, if any, related to unloading the wallet.",
                    {
                        {RPCResult::Type::STR, "", ""},
                    }},
                }},
                RPCExamples{
                    HelpExampleCli("unloadwallet", "wallet_name")
            + HelpExampleRpc("unloadwallet", "wallet_name")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::string wallet_name;
    if (GetWalletNameFromJSONRPCRequest(request, wallet_name)) {
        if (!(request.params[0].isNull() || request.params[0].get_str() == wallet_name)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "RPC endpoint wallet and wallet_name parameter specify different wallets");
        }
    } else {
        wallet_name = request.params[0].get_str();
    }

    WalletContext& context = EnsureWalletContext(request.context);
    std::shared_ptr<CWallet> wallet = GetWallet(context, wallet_name);
    if (!wallet) {
        throw JSONRPCError(RPC_WALLET_NOT_FOUND, "Requested wallet does not exist or is not loaded");
    }

    std::vector<bilingual_str> warnings;
    {
        WalletRescanReserver reserver(*wallet);
        if (!reserver.reserve()) {
            throw JSONRPCError(RPC_WALLET_ERROR, "Wallet is currently rescanning. Abort existing rescan or wait.");
        }

        // Release the "main" shared pointer and prevent further notifications.
        // Note that any attempt to load the same wallet would fail until the wallet
        // is destroyed (see CheckUniqueFileid).
        std::optional<bool> load_on_start{self.MaybeArg<bool>("load_on_startup")};
        if (!RemoveWallet(context, wallet, load_on_start, warnings)) {
            throw JSONRPCError(RPC_MISC_ERROR, "Requested wallet already unloaded");
        }
    }

    WaitForDeleteWallet(std::move(wallet));

    UniValue result(UniValue::VOBJ);
    PushWarnings(warnings, result);

    return result;
},
    };
}

static RPCHelpMan sethdseed()
{
    return RPCHelpMan{"sethdseed",
                "\nSet or generate a new HD wallet seed. Non-HD wallets will not be upgraded to being a HD wallet. Wallets that are already\n"
                "HD will have a new HD seed set so that new keys added to the keypool will be derived from this new seed.\n"
                "\nNote that you will need to MAKE A NEW BACKUP of your wallet after setting the HD wallet seed." + HELP_REQUIRING_PASSPHRASE +
                "Note: This command is only compatible with legacy wallets.\n",
                {
                    {"newkeypool", RPCArg::Type::BOOL, RPCArg::Default{true}, "Whether to flush old unused addresses, including change addresses, from the keypool and regenerate it.\n"
                                         "If true, the next address from getnewaddress and change address from getrawchangeaddress will be from this new seed.\n"
                                         "If false, addresses (including change addresses if the wallet already had HD Chain Split enabled) from the existing\n"
                                         "keypool will be used until it has been depleted."},
                    {"seed", RPCArg::Type::STR, RPCArg::DefaultHint{"random seed"}, "The WIF private key to use as the new HD seed.\n"
                                         "The seed value can be retrieved using the dumpwallet command. It is the private key marked hdseed=1"},
                },
                RPCResult{RPCResult::Type::NONE, "", ""},
                RPCExamples{
                    HelpExampleCli("sethdseed", "")
            + HelpExampleCli("sethdseed", "false")
            + HelpExampleCli("sethdseed", "true \"wifkey\"")
            + HelpExampleRpc("sethdseed", "true, \"wifkey\"")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    LegacyScriptPubKeyMan& spk_man = EnsureLegacyScriptPubKeyMan(*pwallet, true);

    if (pwallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Cannot set a HD seed to a wallet with private keys disabled");
    }

    LOCK2(pwallet->cs_wallet, spk_man.cs_KeyStore);

    // Do not do anything to non-HD wallets
    if (!pwallet->CanSupportFeature(FEATURE_HD)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Cannot set an HD seed on a non-HD wallet. Use the upgradewallet RPC in order to upgrade a non-HD wallet to HD");
    }

    EnsureWalletIsUnlocked(*pwallet);

    bool flush_key_pool = true;
    if (!request.params[0].isNull()) {
        flush_key_pool = request.params[0].get_bool();
    }

    CPubKey master_pub_key;
    if (request.params[1].isNull()) {
        master_pub_key = spk_man.GenerateNewSeed();
    } else {
        CKey key = DecodeSecret(request.params[1].get_str());
        if (!key.IsValid()) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid private key");
        }

        if (HaveKey(spk_man, key)) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Already have this key (either as an HD seed or as a loose private key)");
        }

        master_pub_key = spk_man.DeriveNewSeed(key);
    }

    spk_man.SetHDSeed(master_pub_key);
    if (flush_key_pool) spk_man.NewKeyPool();

    return UniValue::VNULL;
},
    };
}

static RPCHelpMan upgradewallet()
{
    return RPCHelpMan{"upgradewallet",
        "\nUpgrade the wallet. Upgrades to the latest version if no version number is specified.\n"
        "New keys may be generated and a new wallet backup will need to be made.",
        {
            {"version", RPCArg::Type::NUM, RPCArg::Default{int{FEATURE_LATEST}}, "The version number to upgrade to. Default is the latest wallet version."}
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "wallet_name", "Name of wallet this operation was performed on"},
                {RPCResult::Type::NUM, "previous_version", "Version of wallet before this operation"},
                {RPCResult::Type::NUM, "current_version", "Version of wallet after this operation"},
                {RPCResult::Type::STR, "result", /*optional=*/true, "Description of result, if no error"},
                {RPCResult::Type::STR, "error", /*optional=*/true, "Error message (if there is one)"}
            },
        },
        RPCExamples{
            HelpExampleCli("upgradewallet", "169900")
            + HelpExampleRpc("upgradewallet", "169900")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return UniValue::VNULL;

    EnsureWalletIsUnlocked(*pwallet);

    int version = 0;
    if (!request.params[0].isNull()) {
        version = request.params[0].getInt<int>();
    }
    bilingual_str error;
    const int previous_version{pwallet->GetVersion()};
    const bool wallet_upgraded{pwallet->UpgradeWallet(version, error)};
    const int current_version{pwallet->GetVersion()};
    std::string result;

    if (wallet_upgraded) {
        if (previous_version == current_version) {
            result = "Already at latest version. Wallet version unchanged.";
        } else {
            result = strprintf("Wallet upgraded successfully from version %i to version %i.", previous_version, current_version);
        }
    }

    UniValue obj(UniValue::VOBJ);
    obj.pushKV("wallet_name", pwallet->GetName());
    obj.pushKV("previous_version", previous_version);
    obj.pushKV("current_version", current_version);
    if (!result.empty()) {
        obj.pushKV("result", result);
    } else {
        CHECK_NONFATAL(!error.empty());
        obj.pushKV("error", error.original);
    }
    return obj;
},
    };
}

RPCHelpMan simulaterawtransaction()
{
    return RPCHelpMan{"simulaterawtransaction",
        "\nCalculate the balance change resulting in the signing and broadcasting of the given transaction(s).\n",
        {
            {"rawtxs", RPCArg::Type::ARR, RPCArg::Optional::OMITTED, "An array of hex strings of raw transactions.\n",
                {
                    {"rawtx", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, ""},
                },
            },
            {"options", RPCArg::Type::OBJ_NAMED_PARAMS, RPCArg::Optional::OMITTED, "",
                {
                    {"include_watchonly", RPCArg::Type::BOOL, RPCArg::DefaultHint{"true for watch-only wallets, otherwise false"}, "Whether to include watch-only addresses (see RPC importaddress)"},
                },
            },
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR_AMOUNT, "balance_change", "The wallet balance change (negative means decrease)."},
            }
        },
        RPCExamples{
            HelpExampleCli("simulaterawtransaction", "[\"myhex\"]")
            + HelpExampleRpc("simulaterawtransaction", "[\"myhex\"]")
        },
    [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const std::shared_ptr<const CWallet> rpc_wallet = GetWalletForJSONRPCRequest(request);
    if (!rpc_wallet) return UniValue::VNULL;
    const CWallet& wallet = *rpc_wallet;

    LOCK(wallet.cs_wallet);

    UniValue include_watchonly(UniValue::VNULL);
    if (request.params[1].isObject()) {
        UniValue options = request.params[1];
        RPCTypeCheckObj(options,
            {
                {"include_watchonly", UniValueType(UniValue::VBOOL)},
            },
            true, true);

        include_watchonly = options["include_watchonly"];
    }

    isminefilter filter = ISMINE_SPENDABLE;
    if (ParseIncludeWatchonly(include_watchonly, wallet)) {
        filter |= ISMINE_WATCH_ONLY;
    }

    const auto& txs = request.params[0].get_array();
    CAmount changes{0};
    std::map<COutPoint, CAmount> new_utxos; // UTXO:s that were made available in transaction array
    std::set<COutPoint> spent;

    for (size_t i = 0; i < txs.size(); ++i) {
        CMutableTransaction mtx;
        if (!DecodeHexTx(mtx, txs[i].get_str(), /* try_no_witness */ true, /* try_witness */ true)) {
            throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "Transaction hex string decoding failure.");
        }

        // Fetch previous transactions (inputs)
        std::map<COutPoint, Coin> coins;
        for (const CTxIn& txin : mtx.vin) {
            coins[txin.prevout]; // Create empty map entry keyed by prevout.
        }
        wallet.chain().findCoins(coins);

        // Fetch debit; we are *spending* these; if the transaction is signed and
        // broadcast, we will lose everything in these
        for (const auto& txin : mtx.vin) {
            const auto& outpoint = txin.prevout;
            if (spent.count(outpoint)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Transaction(s) are spending the same output more than once");
            }
            if (new_utxos.count(outpoint)) {
                changes -= new_utxos.at(outpoint);
                new_utxos.erase(outpoint);
            } else {
                if (coins.at(outpoint).IsSpent()) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "One or more transaction inputs are missing or have been spent already");
                }
                changes -= wallet.GetDebit(txin, filter);
            }
            spent.insert(outpoint);
        }

        // Iterate over outputs; we are *receiving* these, if the wallet considers
        // them "mine"; if the transaction is signed and broadcast, we will receive
        // everything in these
        // Also populate new_utxos in case these are spent in later transactions

        const auto& hash = mtx.GetHash();
        for (size_t i = 0; i < mtx.vout.size(); ++i) {
            const auto& txout = mtx.vout[i];
            bool is_mine = 0 < (wallet.IsMine(txout) & filter);
            changes += new_utxos[COutPoint(hash, i)] = is_mine ? txout.nValue : 0;
        }
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("balance_change", ValueFromAmount(changes));

    return result;
}
    };
}

static RPCHelpMan migratewallet()
{
    return RPCHelpMan{"migratewallet",
        "\nMigrate the wallet to a descriptor wallet.\n"
        "A new wallet backup will need to be made.\n"
        "\nThe migration process will create a backup of the wallet before migrating. This backup\n"
        "file will be named <wallet name>-<timestamp>.legacy.bak and can be found in the directory\n"
        "for this wallet. In the event of an incorrect migration, the backup can be restored using restorewallet."
        "\nEncrypted wallets must have the passphrase provided as an argument to this call.\n"
        "\nThis RPC may take a long time to complete. Increasing the RPC client timeout is recommended.",
        {
            {"wallet_name", RPCArg::Type::STR, RPCArg::DefaultHint{"the wallet name from the RPC endpoint"}, "The name of the wallet to migrate. If provided both here and in the RPC endpoint, the two must be identical."},
            {"passphrase", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "The wallet passphrase"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "wallet_name", "The name of the primary migrated wallet"},
                {RPCResult::Type::STR, "watchonly_name", /*optional=*/true, "The name of the migrated wallet containing the watchonly scripts"},
                {RPCResult::Type::STR, "solvables_name", /*optional=*/true, "The name of the migrated wallet containing solvable but not watched scripts"},
                {RPCResult::Type::STR, "backup_path", "The location of the backup of the original wallet"},
            }
        },
        RPCExamples{
            HelpExampleCli("migratewallet", "")
            + HelpExampleRpc("migratewallet", "")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            std::string wallet_name;
            if (GetWalletNameFromJSONRPCRequest(request, wallet_name)) {
                if (!(request.params[0].isNull() || request.params[0].get_str() == wallet_name)) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "RPC endpoint wallet and wallet_name parameter specify different wallets");
                }
            } else {
                if (request.params[0].isNull()) {
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "Either RPC endpoint wallet or wallet_name parameter must be provided");
                }
                wallet_name = request.params[0].get_str();
            }

            SecureString wallet_pass;
            wallet_pass.reserve(100);
            if (!request.params[1].isNull()) {
                wallet_pass = std::string_view{request.params[1].get_str()};
            }

            WalletContext& context = EnsureWalletContext(request.context);
            util::Result<MigrationResult> res = MigrateLegacyToDescriptor(wallet_name, wallet_pass, context);
            if (!res) {
                throw JSONRPCError(RPC_WALLET_ERROR, util::ErrorString(res).original);
            }

            UniValue r{UniValue::VOBJ};
            r.pushKV("wallet_name", res->wallet_name);
            if (res->watchonly_wallet) {
                r.pushKV("watchonly_name", res->watchonly_wallet->GetName());
            }
            if (res->solvables_wallet) {
                r.pushKV("solvables_name", res->solvables_wallet->GetName());
            }
            r.pushKV("backup_path", res->backup_path.utf8string());

            return r;
        },
    };
}

RPCHelpMan gethdkeys()
{
    return RPCHelpMan{
        "gethdkeys",
        "\nList all BIP 32 HD keys in the wallet and which descriptors use them.\n",
        {
            {"options", RPCArg::Type::OBJ_NAMED_PARAMS, RPCArg::Optional::OMITTED, "", {
                {"active_only", RPCArg::Type::BOOL, RPCArg::Default{false}, "Show the keys for only active descriptors"},
                {"private", RPCArg::Type::BOOL, RPCArg::Default{false}, "Show private keys"}
            }},
        },
        RPCResult{RPCResult::Type::ARR, "", "", {
            {
                {RPCResult::Type::OBJ, "", "", {
                    {RPCResult::Type::STR, "xpub", "The extended public key"},
                    {RPCResult::Type::BOOL, "has_private", "Whether the wallet has the private key for this xpub"},
                    {RPCResult::Type::STR, "xprv", /*optional=*/true, "The extended private key if \"private\" is true"},
                    {RPCResult::Type::ARR, "descriptors", "Array of descriptor objects that use this HD key",
                    {
                        {RPCResult::Type::OBJ, "", "", {
                            {RPCResult::Type::STR, "desc", "Descriptor string representation"},
                            {RPCResult::Type::BOOL, "active", "Whether this descriptor is currently used to generate new addresses"},
                        }},
                    }},
                }},
            }
        }},
        RPCExamples{
            HelpExampleCli("gethdkeys", "") + HelpExampleRpc("gethdkeys", "")
            + HelpExampleCliNamed("gethdkeys", {{"active_only", "true"}, {"private", "true"}}) + HelpExampleRpcNamed("gethdkeys", {{"active_only", "true"}, {"private", "true"}})
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            const std::shared_ptr<const CWallet> wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;

            if (!wallet->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
                throw JSONRPCError(RPC_WALLET_ERROR, "gethdkeys is not available for non-descriptor wallets");
            }

            LOCK(wallet->cs_wallet);

            UniValue options{request.params[0].isNull() ? UniValue::VOBJ : request.params[0]};
            const bool active_only{options.exists("active_only") ? options["active_only"].get_bool() : false};
            const bool priv{options.exists("private") ? options["private"].get_bool() : false};
            if (priv) {
                EnsureWalletIsUnlocked(*wallet);
            }


            std::set<ScriptPubKeyMan*> spkms;
            if (active_only) {
                spkms = wallet->GetActiveScriptPubKeyMans();
            } else {
                spkms = wallet->GetAllScriptPubKeyMans();
            }

            std::map<CExtPubKey, std::set<std::tuple<std::string, bool, bool>>> wallet_xpubs;
            std::map<CExtPubKey, CExtKey> wallet_xprvs;
            for (auto* spkm : spkms) {
                auto* desc_spkm{dynamic_cast<DescriptorScriptPubKeyMan*>(spkm)};
                CHECK_NONFATAL(desc_spkm);
                LOCK(desc_spkm->cs_desc_man);
                WalletDescriptor w_desc = desc_spkm->GetWalletDescriptor();

                // Retrieve the pubkeys from the descriptor
                std::set<CPubKey> desc_pubkeys;
                std::set<CExtPubKey> desc_xpubs;
                w_desc.descriptor->GetPubKeys(desc_pubkeys, desc_xpubs);
                for (const CExtPubKey& xpub : desc_xpubs) {
                    std::string desc_str;
                    bool ok = desc_spkm->GetDescriptorString(desc_str, false);
                    CHECK_NONFATAL(ok);
                    wallet_xpubs[xpub].emplace(desc_str, wallet->IsActiveScriptPubKeyMan(*spkm), desc_spkm->HasPrivKey(xpub.pubkey.GetID()));
                    if (std::optional<CKey> key = priv ? desc_spkm->GetKey(xpub.pubkey.GetID()) : std::nullopt) {
                        wallet_xprvs[xpub] = CExtKey(xpub, *key);
                    }
                }
            }

            UniValue response(UniValue::VARR);
            for (const auto& [xpub, descs] : wallet_xpubs) {
                bool has_xprv = false;
                UniValue descriptors(UniValue::VARR);
                for (const auto& [desc, active, has_priv] : descs) {
                    UniValue d(UniValue::VOBJ);
                    d.pushKV("desc", desc);
                    d.pushKV("active", active);
                    has_xprv |= has_priv;

                    descriptors.push_back(std::move(d));
                }
                UniValue xpub_info(UniValue::VOBJ);
                xpub_info.pushKV("xpub", EncodeExtPubKey(xpub));
                xpub_info.pushKV("has_private", has_xprv);
                if (priv) {
                    xpub_info.pushKV("xprv", EncodeExtKey(wallet_xprvs.at(xpub)));
                }
                xpub_info.pushKV("descriptors", std::move(descriptors));

                response.push_back(std::move(xpub_info));
            }

            return response;
        },
    };
}

static RPCHelpMan createwalletdescriptor()
{
    return RPCHelpMan{"createwalletdescriptor",
        "Creates the wallet's descriptor for the given address type. "
        "The address type must be one that the wallet does not already have a descriptor for."
        + HELP_REQUIRING_PASSPHRASE,
        {
            {"type", RPCArg::Type::STR, RPCArg::Optional::NO, "The address type the descriptor will produce. Options are \"legacy\", \"p2sh-segwit\", \"bech32\", and \"bech32m\"."},
            {"options", RPCArg::Type::OBJ_NAMED_PARAMS, RPCArg::Optional::OMITTED, "", {
                {"internal", RPCArg::Type::BOOL, RPCArg::DefaultHint{"Both external and internal will be generated unless this parameter is specified"}, "Whether to only make one descriptor that is internal (if parameter is true) or external (if parameter is false)"},
                {"hdkey", RPCArg::Type::STR, RPCArg::DefaultHint{"The HD key used by all other active descriptors"}, "The HD key that the wallet knows the private key of, listed using 'gethdkeys', to use for this descriptor's key"},
            }},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::ARR, "descs", "The public descriptors that were added to the wallet",
                    {{RPCResult::Type::STR, "", ""}}
                }
            },
        },
        RPCExamples{
            HelpExampleCli("createwalletdescriptor", "bech32m")
            + HelpExampleRpc("createwalletdescriptor", "bech32m")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            //  Make sure wallet is a descriptor wallet
            if (!pwallet->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
                throw JSONRPCError(RPC_WALLET_ERROR, "createwalletdescriptor is not available for non-descriptor wallets");
            }

            std::optional<OutputType> output_type = ParseOutputType(request.params[0].get_str());
            if (!output_type) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("Unknown address type '%s'", request.params[0].get_str()));
            }

            UniValue options{request.params[1].isNull() ? UniValue::VOBJ : request.params[1]};
            UniValue internal_only{options["internal"]};
            UniValue hdkey{options["hdkey"]};

            std::vector<bool> internals;
            if (internal_only.isNull()) {
                internals.push_back(false);
                internals.push_back(true);
            } else {
                internals.push_back(internal_only.get_bool());
            }

            LOCK(pwallet->cs_wallet);
            EnsureWalletIsUnlocked(*pwallet);

            CExtPubKey xpub;
            if (hdkey.isNull()) {
                std::set<CExtPubKey> active_xpubs = pwallet->GetActiveHDPubKeys();
                if (active_xpubs.size() != 1) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unable to determine which HD key to use from active descriptors. Please specify with 'hdkey'");
                }
                xpub = *active_xpubs.begin();
            } else {
                xpub = DecodeExtPubKey(hdkey.get_str());
                if (!xpub.pubkey.IsValid()) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unable to parse HD key. Please provide a valid xpub");
                }
            }

            std::optional<CKey> key = pwallet->GetKey(xpub.pubkey.GetID());
            if (!key) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, strprintf("Private key for %s is not known", EncodeExtPubKey(xpub)));
            }
            CExtKey active_hdkey(xpub, *key);

            std::vector<std::reference_wrapper<DescriptorScriptPubKeyMan>> spkms;
            WalletBatch batch{pwallet->GetDatabase()};
            for (bool internal : internals) {
                WalletDescriptor w_desc = GenerateWalletDescriptor(xpub, *output_type, internal);
                uint256 w_id = DescriptorID(*w_desc.descriptor);
                if (!pwallet->GetScriptPubKeyMan(w_id)) {
                    spkms.emplace_back(pwallet->SetupDescriptorScriptPubKeyMan(batch, active_hdkey, *output_type, internal));
                }
            }
            if (spkms.empty()) {
                throw JSONRPCError(RPC_WALLET_ERROR, "Descriptor already exists");
            }

            // Fetch each descspkm from the wallet in order to get the descriptor strings
            UniValue descs{UniValue::VARR};
            for (const auto& spkm : spkms) {
                std::string desc_str;
                bool ok = spkm.get().GetDescriptorString(desc_str, false);
                CHECK_NONFATAL(ok);
                descs.push_back(desc_str);
            }
            UniValue out{UniValue::VOBJ};
            out.pushKV("descs", std::move(descs));
            return out;
        }
    };
}

// addresses
RPCHelpMan getaddressinfo();
RPCHelpMan getnewaddress();
RPCHelpMan getrawchangeaddress();
RPCHelpMan setlabel();
RPCHelpMan listaddressgroupings();
RPCHelpMan addmultisigaddress();
RPCHelpMan keypoolrefill();
RPCHelpMan newkeypool();
RPCHelpMan getaddressesbylabel();
RPCHelpMan listlabels();
#ifdef ENABLE_EXTERNAL_SIGNER
RPCHelpMan walletdisplayaddress();
#endif // ENABLE_EXTERNAL_SIGNER

// backup
RPCHelpMan dumpprivkey();
RPCHelpMan importprivkey();
RPCHelpMan importaddress();
RPCHelpMan importpubkey();
RPCHelpMan dumpwallet();
RPCHelpMan importwallet();
RPCHelpMan importprunedfunds();
RPCHelpMan removeprunedfunds();
RPCHelpMan importmulti();
RPCHelpMan importdescriptors();
RPCHelpMan listdescriptors();
RPCHelpMan backupwallet();
RPCHelpMan restorewallet();

// coins
RPCHelpMan getreceivedbyaddress();
RPCHelpMan getreceivedbylabel();
RPCHelpMan getbalance();
RPCHelpMan getunconfirmedbalance();
RPCHelpMan lockunspent();
RPCHelpMan listlockunspent();
RPCHelpMan getbalances();
RPCHelpMan listunspent();

// encryption
RPCHelpMan walletpassphrase();
RPCHelpMan walletpassphrasechange();
RPCHelpMan walletlock();
RPCHelpMan encryptwallet();

// spend
RPCHelpMan sendtoaddress();
RPCHelpMan sendmany();
RPCHelpMan settxfee();
RPCHelpMan fundrawtransaction();
RPCHelpMan bumpfee();
RPCHelpMan psbtbumpfee();
RPCHelpMan send();
RPCHelpMan sendall();
RPCHelpMan walletprocesspsbt();
RPCHelpMan walletcreatefundedpsbt();
RPCHelpMan signrawtransactionwithwallet();

// signmessage
RPCHelpMan signmessage();

// transactions
RPCHelpMan listreceivedbyaddress();
RPCHelpMan listreceivedbylabel();
RPCHelpMan listtransactions();
RPCHelpMan listsinceblock();
RPCHelpMan gettransaction();
RPCHelpMan abandontransaction();
RPCHelpMan rescanblockchain();
RPCHelpMan abortrescan();

// auxpow
RPCHelpMan getauxblock();

// rescue (WO-015)
RPCHelpMan buildrescueplan();
RPCHelpMan postrescuecommitment();
RPCHelpMan broadcastrescuereveal();

Span<const CRPCCommand> GetWalletRPCCommands()
{
    static const CRPCCommand commands[]{
        {"rawtransactions", &fundrawtransaction},
        {"wallet", &abandontransaction},
        {"wallet", &abortrescan},
        {"wallet", &addmultisigaddress},
        {"wallet", &backupwallet},
        {"wallet", &bumpfee},
        {"wallet", &psbtbumpfee},
        {"wallet", &createwallet},
        {"wallet", &createwalletdescriptor},
        {"wallet", &restorewallet},
        {"wallet", &dumpprivkey},
        {"wallet", &dumpwallet},
        {"wallet", &encryptwallet},
        {"wallet", &getaddressesbylabel},
        {"wallet", &getaddressinfo},
        {"wallet", &getbalance},
        {"wallet", &gethdkeys},
        {"wallet", &getnewaddress},
        {"wallet", &getrawchangeaddress},
        {"wallet", &getreceivedbyaddress},
        {"wallet", &getreceivedbylabel},
        {"wallet", &gettransaction},
        {"wallet", &getunconfirmedbalance},
        {"wallet", &getbalances},
        {"wallet", &getnewpqaddress},
        {"wallet", &getquantummigrationstatus},
        {"wallet", &migratetopq},
        {"wallet", &buildrescueplan},
        {"wallet", &postrescuecommitment},
        {"wallet", &broadcastrescuereveal},
        {"wallet", &getwalletinfo},
        {"wallet", &importaddress},
        {"wallet", &importdescriptors},
        {"wallet", &importmulti},
        {"wallet", &importprivkey},
        {"wallet", &importprunedfunds},
        {"wallet", &importpubkey},
        {"wallet", &importwallet},
        {"wallet", &keypoolrefill},
        {"wallet", &listaddressgroupings},
        {"wallet", &listdescriptors},
        {"wallet", &listlabels},
        {"wallet", &listlockunspent},
        {"wallet", &listreceivedbyaddress},
        {"wallet", &listreceivedbylabel},
        {"wallet", &listsinceblock},
        {"wallet", &listtransactions},
        {"wallet", &listunspent},
        {"wallet", &listwalletdir},
        {"wallet", &listwallets},
        {"wallet", &loadwallet},
        {"wallet", &lockunspent},
        {"wallet", &migratewallet},
        {"wallet", &newkeypool},
        {"wallet", &removeprunedfunds},
        {"wallet", &rescanblockchain},
        {"wallet", &send},
        {"wallet", &sendmany},
        {"wallet", &sendtoaddress},
        {"wallet", &sethdseed},
        {"wallet", &setlabel},
        {"wallet", &settxfee},
        {"wallet", &setwalletflag},
        {"wallet", &signmessage},
        {"wallet", &signrawtransactionwithwallet},
        {"wallet", &simulaterawtransaction},
        {"wallet", &sendall},
        {"wallet", &unloadwallet},
        {"wallet", &upgradewallet},
        {"wallet", &walletcreatefundedpsbt},
#ifdef ENABLE_EXTERNAL_SIGNER
        {"wallet", &walletdisplayaddress},
#endif // ENABLE_EXTERNAL_SIGNER
        {"wallet", &walletlock},
        {"wallet", &walletpassphrase},
        {"wallet", &walletpassphrasechange},
        {"wallet", &walletprocesspsbt},
        /** Auxpow wallet functions */
        {"wallet", &getauxblock},
    };
    return commands;
}
} // namespace wallet
