// Copyright (c) 2026 The Marscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_RESCUE_DB_H
#define BITCOIN_NODE_RESCUE_DB_H

#include <consensus/params.h>
#include <consensus/rescue.h>
#include <dbwrapper.h>
#include <sync.h>
#include <uint256.h>

#include <cstdint>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <tuple>
#include <vector>

namespace node {

/** Dedicated LevelDB consensus index for Emergency Rescue (MRC/MRR) commitments
 *  and per-block undo records (WO-013 / MQ-36). Stored under <datadir>/rescue/
 *  so CDiskBlockIndex and chainstate/ remain 100% compatible with unmodified
 *  pre-v29 datadirs.
 *
 *  Storage layout (O(1) append/revert, amortized O(log N) active lookup):
 *  - 'V'                    -> uint32_t schema_version (SCHEMA_VERSION)
 *  - ('M', aid)             -> RescueAidMeta (count, consumed, consumed_height, consumed_index, last_height)
 *  - ('C', aid, idx)        -> RescueCommitment (non-decreasing height per AID)
 *  - ('T', aid, sdp, root)  -> uint8_t{1} (triple dedup set preventing stale commitment replay)
 *  - ('U', block_hash)      -> RescueBlockUndo (always written with prev_block_hash for crash rewind)
 *  - 'B'                    -> uint256 best_block_hash
 */
class RescueDB
{
public:
    //! Persistent schema version stored under key 'V'.
    //! Unversioned (0): legacy pre-H1 format without RescueCommitment::root.
    //! Version 2: 100-byte MRC v1 (RescueCommitment::root) + ('T', aid, sdp, root) triple dedup index.
    static constexpr uint32_t SCHEMA_VERSION{2};
    //! Bounded per-AID authentic-index cache capacity (evicts smallest scanned span first).
    static constexpr size_t MAX_AUTH_CACHE_AIDS{4096};

private:
    struct EvictKey {
        uint32_t span{0};
        uint64_t seq{0};
        uint256 aid;

        friend bool operator<(const EvictKey& a, const EvictKey& b)
        {
            return std::tie(a.span, a.seq, a.aid) < std::tie(b.span, b.seq, b.aid);
        }
    };

    struct AuthScanCache {
        uint32_t scanned_start{0};
        uint32_t scanned_end{0};
        std::vector<uint32_t> authentic_indices;
        std::set<EvictKey>::iterator evict_it;
    };

    std::unique_ptr<CDBWrapper> m_db;
    mutable Mutex m_auth_cache_mutex;
    mutable uint64_t m_auth_cache_seq GUARDED_BY(m_auth_cache_mutex){0};
    mutable std::map<uint256, AuthScanCache> m_auth_cache GUARDED_BY(m_auth_cache_mutex);
    mutable std::set<EvictKey> m_auth_cache_evict GUARDED_BY(m_auth_cache_mutex);

public:
    explicit RescueDB(const DBParams& db_params);

    //! Return persisted schema version (0 if absent / legacy unversioned DB).
    uint32_t GetSchemaVersion() const;

    //! Return true iff the exact (aid, sdp, root) triple is already indexed in this DB.
    bool HasCommitmentTriple(const uint256& aid, const uint256& sdp, const uint256& root) const;

    //! Read persistent commitment/consumption state for an AID (capped to max_commitments for RPC safety).
    std::optional<rescue::RescueAidState> ReadAidState(
        const uint256& aid,
        size_t max_commitments = std::numeric_limits<size_t>::max(),
        uint32_t* total_commitments_out = nullptr) const;

    //! O(log N) lookup of the active commitment for an AID at at_height (O(1) if consumed).
    //! When is_authentic is provided, skips junk commitments whose SDP does not match
    //! ComputeSdp(type, X, root), neutralizing blind AID squatting (H1).
    rescue::AidActiveLookupResult LookupActiveCommitment(
        const uint256& aid,
        int at_height,
        const Consensus::Params& params,
        std::optional<uint32_t> override_consumed_index = std::nullopt,
        const rescue::CommitmentAuthFn& is_authentic = nullptr) const;

    //! Read per-block undo record (present for every applied rescue block).
    std::optional<rescue::RescueBlockUndo> ReadBlockUndo(const uint256& block_hash) const;

    //! Return the last block hash recorded by ApplyBlock/RevertBlock/SetBestBlock.
    uint256 GetBestBlock() const;

    //! Update the persisted best block pointer atomically.
    bool SetBestBlock(const uint256& block_hash);

    //! Flush LevelDB WAL to stable storage (called before unlinking pruned block files).
    bool Sync();

    //! Atomically apply a validated block's commitments, first-time AID consumptions,
    //! and undo record. Enforces GetBestBlock() == prev_block_hash continuity.
    bool ApplyBlock(
        const uint256& block_hash,
        const uint256& prev_block_hash,
        int block_height,
        const rescue::RescueBlockDelta& delta);

    //! Atomically revert a disconnected block using its stored RescueBlockUndo record.
    //! Enforces GetBestBlock() == block_hash and never writes partial state on error.
    bool RevertBlock(const uint256& block_hash, const uint256& prev_block_hash);
};

} // namespace node

#endif // BITCOIN_NODE_RESCUE_DB_H
