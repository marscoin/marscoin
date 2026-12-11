// Copyright (c) 2026 The Marscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/quantum_migration.h>

#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <key_io.h>
#include <outputtype.h>
#include <policy/policy.h>
#include <script/script.h>
#include <script/solver.h>
#include <tinyformat.h>
#include <util/moneystr.h>
#include <util/translation.h>
#include <wallet/coincontrol.h>
#include <wallet/fees.h>
#include <wallet/receive.h>
#include <wallet/spend.h>

#include <algorithm>
#include <cmath>
#include <set>
#include <utility>
#include <vector>

namespace wallet {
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

UtxoExposure ClassifyUtxoExposure(const CWallet& wallet, const CScript& spk, const std::set<CScript>& spent_scripts)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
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

QuantumMigrationOutcome MakeError(QuantumMigrationError code, std::string msg)
{
    QuantumMigrationOutcome out;
    out.error = code;
    out.error_message = std::move(msg);
    return out;
}

} // namespace

interfaces::QuantumMigrationStatus GetQuantumMigrationStatus(const CWallet& wallet)
{
    AssertLockHeld(wallet.cs_wallet);

    interfaces::QuantumMigrationStatus status;
    status.wallet_name = wallet.GetName();
    status.migration_enabled = wallet.IsPQActive();
    status.is_descriptor_wallet = wallet.IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS);
    status.has_pq_descriptors =
        wallet.GetScriptPubKeyMan(OutputType::BECH32_PQ, /*internal=*/false) != nullptr &&
        wallet.GetScriptPubKeyMan(OutputType::BECH32_PQ, /*internal=*/true) != nullptr;
    status.private_keys_disabled = wallet.IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
    status.tx_count = static_cast<int>(wallet.mapWallet.size());

    const auto bal = GetBalance(wallet);
    status.balance_trusted = bal.m_mine_trusted;
    status.balance_untrusted_pending = bal.m_mine_untrusted_pending;
    status.balance_immature = bal.m_mine_immature;
    status.balance_watchonly_trusted = bal.m_watchonly_trusted;

    const std::set<CScript> spent_scripts = CollectWalletSpentScripts(wallet);
    CoinFilterParams filter;
    filter.include_immature_coinbase = true;
    filter.skip_locked = false;
    filter.only_spendable = true;
    const auto coins = AvailableCoins(wallet, /*coinControl=*/nullptr, /*feerate=*/std::nullopt, filter);

    for (const COutput& out : coins.All()) {
        switch (ClassifyUtxoExposure(wallet, out.txout.scriptPubKey, spent_scripts)) {
        case UtxoExposure::PQ:
            status.pq_balance += out.txout.nValue;
            ++status.pq_utxo_count;
            break;
        case UtxoExposure::LEGACY_EXPOSED:
            status.legacy_exposed_balance += out.txout.nValue;
            ++status.legacy_exposed_utxo_count;
            break;
        case UtxoExposure::LEGACY_HASHED:
            status.legacy_hashed_balance += out.txout.nValue;
            ++status.legacy_hashed_utxo_count;
            break;
        case UtxoExposure::OTHER:
            break;
        }
    }

    status.exposure_is_lower_bound = true;
    status.remaining_legacy_balance = status.legacy_exposed_balance + status.legacy_hashed_balance;

    CCoinControl base_cc;
    const CFeeRate min_rate = GetMinimumFeeRate(wallet, base_cc, /*feeCalc=*/nullptr);
    status.min_fee_rate_sat_vb = static_cast<double>(min_rate.GetFeePerK()) / 1000.0;

    if (!status.migration_enabled) {
        status.phase = "inactive";
        status.recommended_next_action = "Wait for P2WPQH (witness v2) activation on this chain before migrating";
    } else if (!status.is_descriptor_wallet) {
        status.phase = status.remaining_legacy_balance > 0 ? "active" : "migrated";
        status.recommended_next_action = "Run `migratewallet` to upgrade this legacy wallet to a descriptor wallet, then run `migratetopq`";
    } else if (status.remaining_legacy_balance == 0) {
        status.phase = "migrated";
        status.recommended_next_action = "All wallet outputs are migrated to post-quantum P2WPQH (or wallet balance is zero)";
    } else {
        status.phase = "active";
        if (status.legacy_exposed_balance > 0) {
            status.recommended_next_action = "Run `migratetopq \"exposed_first\" true` to preview sweeping exposed legacy outputs, then pass false to broadcast";
        } else {
            status.recommended_next_action = "Run `migratetopq \"all\" true` to preview sweeping remaining hashed legacy outputs, then pass false to broadcast";
        }
    }

    return status;
}

QuantumMigrationOutcome ExecuteQuantumMigration(
    CWallet& wallet,
    const std::string& mode,
    bool dry_run,
    std::optional<CFeeRate> custom_fee_rate,
    int64_t max_tx_weight)
{
    AssertLockHeld(wallet.cs_wallet);

    if (mode != "exposed_first" && mode != "all" && mode != "hashed_only") {
        return MakeError(QuantumMigrationError::INVALID_PARAMETER,
                         "mode must be \"exposed_first\", \"all\", or \"hashed_only\"");
    }
    if (max_tx_weight < 4000 || max_tx_weight > int64_t{MAX_STANDARD_TX_WEIGHT}) {
        return MakeError(QuantumMigrationError::INVALID_PARAMETER,
                         strprintf("max_tx_weight must be between 4000 and %u", MAX_STANDARD_TX_WEIGHT));
    }
    if (!wallet.IsPQActive()) {
        return MakeError(QuantumMigrationError::WALLET_ERROR,
                         "Post-quantum migration disabled: P2WPQH (witness v2) is not active on this chain yet");
    }
    if (!wallet.IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        return MakeError(QuantumMigrationError::WALLET_ERROR,
                         "Legacy wallets cannot run migratetopq (descriptor wallet required). "
                         "Run `migratewallet` first to upgrade this wallet to a descriptor wallet, then retry `migratetopq`.");
    }
    if (wallet.IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        return MakeError(QuantumMigrationError::WALLET_ERROR,
                         "Private keys are disabled for this wallet");
    }

    bool created_new_pq_root = false;
    if (!dry_run) {
        if (wallet.IsLocked()) {
            return MakeError(QuantumMigrationError::UNLOCK_NEEDED,
                             "Error: Please enter the wallet passphrase with walletpassphrase first.");
        }
        if (!wallet.GetScriptPubKeyMan(OutputType::BECH32_PQ, /*internal=*/false) ||
            !wallet.GetScriptPubKeyMan(OutputType::BECH32_PQ, /*internal=*/true)) {
            if (const auto res{wallet.SetupMissingPQDescriptors(&created_new_pq_root)}; !res) {
                return MakeError(QuantumMigrationError::WALLET_ERROR, util::ErrorString(res).original);
            }
        }
    }

    CCoinControl base_cc;
    CFeeRate fee_rate = GetMinimumFeeRate(wallet, base_cc, /*feeCalc=*/nullptr);
    if (custom_fee_rate.has_value()) {
        // Bound fee_rate against signed int64_t overflow in CFeeRate::GetFee (P3-M6)
        // and wallet max tx fee sanity ceiling.
        constexpr CAmount MAX_MIGRATION_FEE_RATE_PER_K{COIN};
        if (custom_fee_rate->GetFeePerK() > MAX_MIGRATION_FEE_RATE_PER_K) {
            return MakeError(QuantumMigrationError::INVALID_PARAMETER,
                             strprintf("fee_rate (%s) exceeds maximum allowed migration fee rate (%s)",
                                       custom_fee_rate->ToString(FeeEstimateMode::SAT_VB),
                                       CFeeRate{MAX_MIGRATION_FEE_RATE_PER_K}.ToString(FeeEstimateMode::SAT_VB)));
        }
        if (*custom_fee_rate < fee_rate) {
            return MakeError(QuantumMigrationError::INVALID_PARAMETER,
                             strprintf("fee_rate (%s) is below wallet minimum (%s)",
                                       custom_fee_rate->ToString(FeeEstimateMode::SAT_VB),
                                       fee_rate.ToString(FeeEstimateMode::SAT_VB)));
        }
        fee_rate = *custom_fee_rate;
    }

    struct Candidate {
        COutPoint outpoint;
        CAmount value;
        int64_t est_weight;
        bool exposed;
    };

    // Reserve header + SegWit marker + 1 P2WPQH output (43B * 4 = 172 WU) + CompactSize safety margin.
    constexpr int64_t BASE_TX_OVERHEAD_WU{512};
    // Spending a P2WPQH output requires ~2,016 vB (7,897 witness bytes + 41 base bytes).
    constexpr int64_t P2WPQH_SPEND_VBYTES{2016};
    const CScript sample_pq_spk = CScript{} << OP_2 << std::vector<unsigned char>(32, 0x00);
    const CAmount pq_dust = std::max(
        GetDustThreshold(CTxOut{0, sample_pq_spk}, wallet.chain().relayDustFee()),
        wallet.chain().relayMinFee().GetFee(P2WPQH_SPEND_VBYTES) + 1);

    QuantumMigrationOutcome outcome;
    auto& res = outcome.result;
    res.dry_run = dry_run;
    res.mode = mode;
    res.fee_rate_sat_vb = static_cast<double>(fee_rate.GetFeePerK()) / 1000.0;
    res.max_tx_weight = max_tx_weight;
    res.created_new_pq_root = created_new_pq_root;
    if (created_new_pq_root) {
        res.backup_warning = "New post-quantum wpq() descriptors were created from a fresh random root; "
                             "back up this wallet immediately because earlier backups do NOT contain these keys.";
    } else if (dry_run &&
               (!wallet.GetScriptPubKeyMan(OutputType::BECH32_PQ, /*internal=*/false) ||
                !wallet.GetScriptPubKeyMan(OutputType::BECH32_PQ, /*internal=*/true))) {
        res.backup_warning = "This wallet does not yet have post-quantum wpq() descriptors. "
                             "Running migratetopq with dry_run=false will generate a fresh random PQ root; "
                             "you MUST create a new wallet backup immediately afterwards.";
    }

    const std::set<CScript> spent_scripts = CollectWalletSpentScripts(wallet);
    CoinFilterParams filter;
    filter.only_spendable = true;
    filter.include_immature_coinbase = false;
    filter.skip_locked = true;
    const auto avail = AvailableCoins(wallet, /*coinControl=*/nullptr, fee_rate, filter);

    std::vector<Candidate> exposed_cands, hashed_cands;
    for (const COutput& out : avail.All()) {
        if (!out.safe) continue;
        const auto cls = ClassifyUtxoExposure(wallet, out.txout.scriptPubKey, spent_scripts);
        if (cls != UtxoExposure::LEGACY_EXPOSED && cls != UtxoExposure::LEGACY_HASHED) continue;
        const bool is_exp = (cls == UtxoExposure::LEGACY_EXPOSED);
        if ((mode == "exposed_first" && !is_exp) || (mode == "hashed_only" && is_exp)) continue;
        const int vbytes = out.input_bytes > 0 ? out.input_bytes : 150;
        // Conservative 4x weight factor plus small margin for DER signature variance (2 bytes = 8 WU)
        const int64_t est_w = int64_t{vbytes} * WITNESS_SCALE_FACTOR + 8;
        const int64_t est_in_vb = (est_w + WITNESS_SCALE_FACTOR - 1) / WITNESS_SCALE_FACTOR;
        // Filter negative-effective-value dust inputs and oversized single inputs upfront (P3-M5)
        // so attacker dust cannot drain fees from profitable batches or stall batching.
        if (out.txout.nValue <= fee_rate.GetFee(est_in_vb) || BASE_TX_OVERHEAD_WU + est_w > max_tx_weight) {
            ++res.skipped_dust_inputs;
            continue;
        }
        Candidate c{out.outpoint, out.txout.nValue, est_w, is_exp};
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

    auto format_broadcast_suffix = [&]() -> std::string {
        if (res.batches.empty()) return {};
        std::string txlist;
        for (const auto& b : res.batches) {
            if (!b.txid) continue;
            if (!txlist.empty()) txlist += ", ";
            txlist += *b.txid;
        }
        return txlist.empty() ? std::string{} : (" (already broadcast txids: " + txlist + ")");
    };

    // Pre-check estimated fees against wallet max tx fee before broadcasting batch 0 (P3-M5).
    for (const auto& batch : batches) {
        CAmount batch_in{0};
        int64_t batch_w{BASE_TX_OVERHEAD_WU};
        for (const Candidate& c : batch) {
            batch_in += c.value;
            batch_w += c.est_weight;
        }
        const int64_t est_vb = (batch_w + WITNESS_SCALE_FACTOR - 1) / WITNESS_SCALE_FACTOR;
        const CAmount est_fee = fee_rate.GetFee(est_vb);
        if (batch_in > est_fee + pq_dust && est_fee > wallet.m_default_max_tx_fee) {
            return MakeError(QuantumMigrationError::WALLET_ERROR,
                             strprintf("Estimated migration batch fee (%s) exceeds -maxtxfee (%s)",
                                       FormatMoney(est_fee), FormatMoney(wallet.m_default_max_tx_fee)));
        }
    }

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
            res.skipped_dust_inputs += static_cast<int64_t>(batch.size());
            continue;
        }

        interfaces::QuantumMigrationBatch binfo;
        binfo.exposure_class = cls_str;
        binfo.input_count = static_cast<int64_t>(batch.size());
        binfo.input_value = batch_in;

        if (dry_run) {
            binfo.fee = est_fee;
            binfo.output_value = batch_in - est_fee;
            binfo.weight = batch_w;
        } else {
            ReserveDestination reservedest(&wallet, OutputType::BECH32_PQ);
            const auto op_dest = reservedest.GetReservedDestination(/*internal=*/false);
            if (!op_dest) {
                return MakeError(QuantumMigrationError::KEYPOOL_RAN_OUT,
                                 util::ErrorString(op_dest).original + format_broadcast_suffix());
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
            auto created = CreateTransaction(wallet, recipients, /*change_pos=*/std::nullopt, cc, /*sign=*/true);
            if (!created) {
                return MakeError(QuantumMigrationError::INSUFFICIENT_FUNDS,
                                 util::ErrorString(created).original + format_broadcast_suffix());
            }
            const CTransactionRef& tx = created->tx;
            const int64_t actual_w = GetTransactionWeight(*tx);
            if (actual_w > max_tx_weight) {
                return MakeError(QuantumMigrationError::WALLET_ERROR,
                                 strprintf("Signed migration batch weight (%lld WU) exceeds max_tx_weight (%lld WU)",
                                           actual_w, max_tx_weight) + format_broadcast_suffix());
            }
            const CAmount actual_fee = created->fee;
            if (batch_in - actual_fee < pq_dust) {
                return MakeError(QuantumMigrationError::INSUFFICIENT_FUNDS,
                                 "Signed migration output value would be below economic P2WPQH dust threshold" + format_broadcast_suffix());
            }
            reservedest.KeepDestination();
            wallet.SetAddressBook(*op_dest, "pq-migration", AddressPurpose::RECEIVE);
            mapValue_t map_value;
            map_value["comment"] = "quantum-migration:" + cls_str;
            wallet.CommitTransaction(tx, std::move(map_value), /*orderForm=*/{});

            binfo.fee = actual_fee;
            binfo.output_value = batch_in - actual_fee;
            binfo.weight = actual_w;
            binfo.destination = EncodeDestination(*op_dest);
            binfo.txid = tx->GetHash().GetHex();
        }

        res.total_input_value += binfo.input_value;
        res.total_fee += binfo.fee;
        res.total_output_value += binfo.output_value;
        res.total_inputs += binfo.input_count;
        ++res.tx_count;
        res.batches.push_back(std::move(binfo));
    }

    res.estimated_signing_seconds = std::round(res.total_inputs * 1.0) / 100.0;
    return outcome;
}

} // namespace wallet
