// Copyright (c) 2026 The Marscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_RESCUE_DB_H
#define BITCOIN_NODE_RESCUE_DB_H

#include <consensus/rescue.h>
#include <dbwrapper.h>
#include <uint256.h>

#include <memory>
#include <optional>

namespace node {

/** Dedicated LevelDB consensus index for Emergency Rescue (MRC/MRR) commitments
 *  and per-block undo records (WO-013 / MQ-36). Stored under <datadir>/rescue/
 *  so CDiskBlockIndex and chainstate/ remain 100% compatible with unmodified
 *  pre-v29 datadirs. */
class RescueDB
{
private:
    std::unique_ptr<CDBWrapper> m_db;

public:
    explicit RescueDB(const DBParams& db_params);

    //! Read persistent commitment/consumption state for an AID.
    std::optional<rescue::RescueAidState> ReadAidState(const uint256& aid) const;

    //! Read per-block undo record (absent if the block had no rescue mutations).
    std::optional<rescue::RescueBlockUndo> ReadBlockUndo(const uint256& block_hash) const;

    //! Return the last block hash recorded by WriteBlockDelta/DisconnectBlock/SetBestBlock.
    uint256 GetBestBlock() const;

    //! Update the persisted best block pointer atomically.
    bool SetBestBlock(const uint256& block_hash);

    //! Atomically apply a validated block's commitments, first-time AID consumptions,
    //! and undo record.
    bool ApplyBlock(const uint256& block_hash, int block_height, const rescue::RescueBlockDelta& delta);

    //! Atomically revert a disconnected block using its stored RescueBlockUndo record.
    bool RevertBlock(const uint256& block_hash, const uint256& prev_block_hash);
};

} // namespace node

#endif // BITCOIN_NODE_RESCUE_DB_H
