// Copyright (c) 2026 The Marscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/rescue_db.h>

#include <logging.h>
#include <serialize.h>

#include <algorithm>
#include <map>
#include <tuple>
#include <utility>
#include <vector>

namespace node {

namespace {
constexpr uint8_t DB_RESCUE_META{'M'};
constexpr uint8_t DB_RESCUE_COMMIT{'C'};
constexpr uint8_t DB_RESCUE_UNDO{'U'};
constexpr uint8_t DB_RESCUE_BEST{'B'};

struct RescueAidMeta {
    uint32_t count{0};
    bool consumed{false};
    int32_t consumed_height{0};
    uint32_t consumed_index{0};
    int32_t last_height{0};

    SERIALIZE_METHODS(RescueAidMeta, obj)
    {
        READWRITE(obj.count, obj.consumed, obj.consumed_height, obj.consumed_index, obj.last_height);
    }

    bool Empty() const { return count == 0 && !consumed; }
};

auto MakeCommitKey(const uint256& aid, uint32_t idx)
{
    return std::make_pair(DB_RESCUE_COMMIT, std::make_pair(aid, idx));
}
} // namespace

RescueDB::RescueDB(const DBParams& db_params)
    : m_db{std::make_unique<CDBWrapper>(db_params)}
{
}

std::optional<rescue::RescueAidState> RescueDB::ReadAidState(
    const uint256& aid,
    size_t max_commitments,
    uint32_t* total_commitments_out) const
{
    RescueAidMeta meta;
    if (!m_db->Read(std::make_pair(DB_RESCUE_META, aid), meta)) {
        if (total_commitments_out) *total_commitments_out = 0;
        return std::nullopt;
    }
    if (total_commitments_out) *total_commitments_out = meta.count;

    rescue::RescueAidState state;
    state.consumed = meta.consumed;
    state.consumed_height = meta.consumed_height;
    state.consumed_index = meta.consumed_index;

    const size_t limit = std::min<size_t>(meta.count, max_commitments);
    state.commitments.reserve(limit);
    for (uint32_t i = 0; i < limit; ++i) {
        rescue::RescueCommitment c;
        if (!m_db->Read(MakeCommitKey(aid, i), c)) {
            LogPrintf("ERROR: RescueDB::ReadAidState(): missing commitment %u for AID %s\n", i, aid.GetHex());
            return std::nullopt;
        }
        state.commitments.push_back(std::move(c));
    }
    return state;
}

rescue::AidActiveLookupResult RescueDB::LookupActiveCommitment(
    const uint256& aid,
    int at_height,
    const Consensus::Params& params,
    std::optional<uint32_t> override_consumed_index,
    const rescue::CommitmentAuthFn& is_authentic) const
{
    rescue::AidActiveLookupResult res;
    RescueAidMeta meta;
    if (!m_db->Read(std::make_pair(DB_RESCUE_META, aid), meta)) {
        return res;
    }
    res.found = true;
    res.consumed_in_db = meta.consumed;

    if (meta.consumed || override_consumed_index.has_value()) {
        const uint32_t idx = meta.consumed ? meta.consumed_index : *override_consumed_index;
        if (idx >= meta.count) {
            return res;
        }
        rescue::RescueCommitment c;
        if (!m_db->Read(MakeCommitKey(aid, idx), c)) {
            return res;
        }
        if (!rescue::IsCommitmentExpired(c.height, at_height, params)) {
            res.has_unexpired = true;
            res.active = std::move(c);
            res.active_index = idx;
        }
        return res;
    }

    if (meta.count == 0) {
        return res;
    }

    // Commitments for an AID are ordered by non-decreasing (height, tx_pos, vout_pos),
    // so !IsCommitmentExpired(c.height, at_height, params) is monotone (false..true).
    // Binary search finds the earliest unexpired commitment in O(log count) reads;
    // when is_authentic is provided (H1), scan forward to skip unauthentic junk commitments.
    uint32_t lo = 0;
    uint32_t hi = meta.count;
    while (lo < hi) {
        const uint32_t mid = lo + (hi - lo) / 2;
        rescue::RescueCommitment c;
        if (!m_db->Read(MakeCommitKey(aid, mid), c)) {
            return res;
        }
        if (rescue::IsCommitmentExpired(c.height, at_height, params)) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    for (uint32_t i = lo; i < meta.count; ++i) {
        rescue::RescueCommitment c;
        if (!m_db->Read(MakeCommitKey(aid, i), c)) {
            return res;
        }
        if (rescue::IsCommitmentExpired(c.height, at_height, params)) {
            continue;
        }
        res.has_unexpired = true;
        if (!is_authentic || is_authentic(c)) {
            res.active = std::move(c);
            res.active_index = i;
            break;
        }
    }
    return res;
}

std::optional<rescue::RescueBlockUndo> RescueDB::ReadBlockUndo(const uint256& block_hash) const
{
    rescue::RescueBlockUndo undo;
    if (!m_db->Read(std::make_pair(DB_RESCUE_UNDO, block_hash), undo)) {
        return std::nullopt;
    }
    return undo;
}

uint256 RescueDB::GetBestBlock() const
{
    uint256 best;
    if (!m_db->Read(DB_RESCUE_BEST, best)) {
        return uint256{};
    }
    return best;
}

bool RescueDB::SetBestBlock(const uint256& block_hash)
{
    return m_db->Write(DB_RESCUE_BEST, block_hash);
}

bool RescueDB::Sync()
{
    CDBBatch batch{*m_db};
    return m_db->WriteBatch(batch, /*fSync=*/true);
}

bool RescueDB::ApplyBlock(
    const uint256& block_hash,
    const uint256& prev_block_hash,
    int block_height,
    const rescue::RescueBlockDelta& delta)
{
    const uint256 cur_best = GetBestBlock();
    if (cur_best != prev_block_hash) {
        LogPrintf("ERROR: RescueDB::ApplyBlock(): tip mismatch (db best %s != prev %s for block %s)\n",
                  cur_best.GetHex(), prev_block_hash.GetHex(), block_hash.GetHex());
        return false;
    }

    rescue::RescueBlockUndo undo;
    undo.prev_block_hash = prev_block_hash;

    if (delta.Empty()) {
        CDBBatch batch{*m_db};
        batch.Write(std::make_pair(DB_RESCUE_UNDO, block_hash), undo);
        batch.Write(DB_RESCUE_BEST, block_hash);
        return m_db->WriteBatch(batch);
    }

    std::map<uint256, RescueAidMeta> dirty_meta;
    auto get_or_load = [&](const uint256& aid) -> RescueAidMeta& {
        auto it = dirty_meta.find(aid);
        if (it != dirty_meta.end()) return it->second;
        RescueAidMeta existing;
        const bool found = m_db->Read(std::make_pair(DB_RESCUE_META, aid), existing);
        auto [inserted, _] = dirty_meta.emplace(aid, found ? existing : RescueAidMeta{});
        return inserted->second;
    };

    std::vector<std::tuple<uint256, uint32_t, rescue::RescueCommitment>> new_commits;
    new_commits.reserve(delta.appended.size());
    undo.appended_aids.reserve(delta.appended.size());

    // Apply first-time consumptions BEFORE appending same-block commitments so
    // an AID consumed in this block ignores any post-consumption commitments in
    // the same block, and keep strict monotonic height per AID (same-block
    // duplicate commitments to an identical AID can never win over the first one).
    undo.newly_consumed_aids.reserve(delta.newly_consumed.size());
    for (const auto& [aid, consumed_idx] : delta.newly_consumed) {
        auto& meta = get_or_load(aid);
        if (!meta.consumed) {
            if (consumed_idx >= meta.count) {
                LogPrintf("ERROR: RescueDB::ApplyBlock(): consumed_index %u out of range (%u) for AID %s\n",
                          consumed_idx, meta.count, aid.GetHex());
                return false;
            }
            meta.consumed = true;
            meta.consumed_height = static_cast<int32_t>(block_height);
            meta.consumed_index = consumed_idx;
            undo.newly_consumed_aids.push_back(aid);
        }
    }

    for (const auto& entry : delta.appended) {
        auto& meta = get_or_load(entry.aid);
        // Spec section 3.4: once an AID is consumed, later commitments are ignored forever.
        if (meta.consumed) {
            continue;
        }
        // Keep ALL same-block commitments in exact (height, tx_pos, vout_pos) order
        // so an attacker cannot squat an AID with a junk SDP at lower tx_pos in the
        // same block (H1); heights remain monotonically non-decreasing for binary search.
        const uint32_t idx = meta.count;
        meta.count += 1;
        meta.last_height = entry.commitment.height;
        new_commits.emplace_back(entry.aid, idx, entry.commitment);
        undo.appended_aids.push_back(entry.aid);
    }

    CDBBatch batch{*m_db};
    for (const auto& [aid, idx, commit] : new_commits) {
        batch.Write(MakeCommitKey(aid, idx), commit);
    }
    for (const auto& [aid, meta] : dirty_meta) {
        if (!meta.Empty()) {
            batch.Write(std::make_pair(DB_RESCUE_META, aid), meta);
        }
    }
    batch.Write(std::make_pair(DB_RESCUE_UNDO, block_hash), undo);
    batch.Write(DB_RESCUE_BEST, block_hash);
    return m_db->WriteBatch(batch);
}

bool RescueDB::RevertBlock(const uint256& block_hash, const uint256& prev_block_hash)
{
    const uint256 cur_best = GetBestBlock();
    if (cur_best != block_hash) {
        LogPrintf("ERROR: RescueDB::RevertBlock(): tip mismatch (db best %s != revert %s)\n",
                  cur_best.GetHex(), block_hash.GetHex());
        return false;
    }

    auto undo_opt = ReadBlockUndo(block_hash);
    if (!undo_opt) {
        LogPrintf("ERROR: RescueDB::RevertBlock(): missing undo record for block %s\n", block_hash.GetHex());
        return false;
    }
    if (undo_opt->prev_block_hash != prev_block_hash) {
        LogPrintf("ERROR: RescueDB::RevertBlock(): prev_block_hash mismatch for block %s (%s != %s)\n",
                  block_hash.GetHex(), undo_opt->prev_block_hash.GetHex(), prev_block_hash.GetHex());
        return false;
    }

    std::map<uint256, RescueAidMeta> dirty_meta;
    auto get_or_load = [&](const uint256& aid) -> RescueAidMeta* {
        auto it = dirty_meta.find(aid);
        if (it != dirty_meta.end()) return &it->second;
        RescueAidMeta existing;
        if (!m_db->Read(std::make_pair(DB_RESCUE_META, aid), existing)) {
            return nullptr;
        }
        auto [inserted, _] = dirty_meta.emplace(aid, existing);
        return &inserted->second;
    };

    std::vector<std::pair<uint256, uint32_t>> erased_commits;
    erased_commits.reserve(undo_opt->appended_aids.size());

    // Validate all mutations in memory first; never write partial corruption on failure.
    for (auto rit = undo_opt->appended_aids.rbegin(); rit != undo_opt->appended_aids.rend(); ++rit) {
        auto* meta = get_or_load(*rit);
        if (!meta || meta->count == 0) {
            LogPrintf("ERROR: RescueDB::RevertBlock(): missing commitment to pop for AID %s\n", rit->GetHex());
            return false;
        }
        meta->count -= 1;
        erased_commits.emplace_back(*rit, meta->count);
        if (meta->count == 0) {
            meta->last_height = 0;
        } else {
            rescue::RescueCommitment prev_commit;
            if (!m_db->Read(MakeCommitKey(*rit, meta->count - 1), prev_commit)) {
                LogPrintf("ERROR: RescueDB::RevertBlock(): missing prior commitment %u for AID %s\n",
                          meta->count - 1, rit->GetHex());
                return false;
            }
            meta->last_height = prev_commit.height;
        }
    }

    for (const uint256& aid : undo_opt->newly_consumed_aids) {
        auto* meta = get_or_load(aid);
        if (!meta || !meta->consumed) {
            LogPrintf("ERROR: RescueDB::RevertBlock(): missing consumed AID %s\n", aid.GetHex());
            return false;
        }
        meta->consumed = false;
        meta->consumed_height = 0;
        meta->consumed_index = 0;
    }

    CDBBatch batch{*m_db};
    for (const auto& [aid, idx] : erased_commits) {
        batch.Erase(MakeCommitKey(aid, idx));
    }
    for (const auto& [aid, meta] : dirty_meta) {
        if (meta.Empty()) {
            batch.Erase(std::make_pair(DB_RESCUE_META, aid));
        } else {
            batch.Write(std::make_pair(DB_RESCUE_META, aid), meta);
        }
    }
    batch.Erase(std::make_pair(DB_RESCUE_UNDO, block_hash));
    batch.Write(DB_RESCUE_BEST, prev_block_hash);
    return m_db->WriteBatch(batch);
}

} // namespace node
