// Copyright (c) 2026 The Marscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_QUANTUM_MIGRATION_H
#define BITCOIN_WALLET_QUANTUM_MIGRATION_H

#include <interfaces/wallet.h>
#include <policy/feerate.h>
#include <threadsafety.h>
#include <wallet/wallet.h>

#include <cstdint>
#include <optional>
#include <string>

namespace wallet {

enum class QuantumMigrationError {
    NONE,
    INVALID_PARAMETER,
    WALLET_ERROR,
    UNLOCK_NEEDED,
    KEYPOOL_RAN_OUT,
    INSUFFICIENT_FUNDS,
};

struct QuantumMigrationOutcome {
    QuantumMigrationError error{QuantumMigrationError::NONE};
    std::string error_message;
    interfaces::QuantumMigrationResult result;

    explicit operator bool() const noexcept { return error == QuantumMigrationError::NONE; }
};

//! Compute real-time post-quantum UTXO migration accounting for a wallet (WO-017 / MQ-24b).
interfaces::QuantumMigrationStatus GetQuantumMigrationStatus(const CWallet& wallet)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);

//! Plan (dry_run=true) or execute (dry_run=false) a batched sweep of spendable legacy UTXOs
//! into fresh P2WPQH (witness v2, mars1z...) receiving addresses staying within max_tx_weight.
QuantumMigrationOutcome ExecuteQuantumMigration(
    CWallet& wallet,
    const std::string& mode,
    bool dry_run,
    std::optional<CFeeRate> custom_fee_rate,
    int64_t max_tx_weight)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);

} // namespace wallet

#endif // BITCOIN_WALLET_QUANTUM_MIGRATION_H
