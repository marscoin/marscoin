// Copyright (c) 2026 The Marscoin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_FREEZE_H
#define BITCOIN_CONSENSUS_FREEZE_H

#include <consensus/params.h>
#include <primitives/transaction.h>

namespace Consensus {
/** Whether the outpoint is on the network's freeze list (doc/freeze.md). */
inline bool IsFrozenOutpoint(const COutPoint& prevout, const Params& params)
{
    return params.frozen_outpoints.count({prevout.hash.ToUint256(), prevout.n}) > 0;
}

/** Whether the transaction spends an outpoint on the network's freeze list. */
inline bool SpendsFrozenOutpoint(const CTransaction& tx, const Params& params)
{
    if (params.frozen_outpoints.empty()) return false;
    for (const CTxIn& txin : tx.vin) {
        if (IsFrozenOutpoint(txin.prevout, params)) return true;
    }
    return false;
}
} // namespace Consensus

#endif // BITCOIN_CONSENSUS_FREEZE_H
