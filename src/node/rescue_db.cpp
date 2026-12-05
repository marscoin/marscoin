// Copyright (c) 2026 The Marscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/rescue_db.h>

#include <logging.h>

#include <map>
#include <utility>

namespace node {

namespace {
constexpr uint8_t DB_RESCUE_AID{'A'};
constexpr uint8_t DB_RESCUE_UNDO{'U'};
constexpr uint8_t DB_RESCUE_BEST{'B'};
} // namespace

RescueDB::RescueDB(const DBParams& db_params)
    : m_db{std::make_unique<CDBWrapper>(db_params)}
{
}

std::optional<rescue::RescueAidState> RescueDB::ReadAidState(const uint256& aid) const
{
    rescue::RescueAidState state;
    if (!m_db->Read(std::make_pair(DB_RESCUE_AID, aid), state)) {
        return std::nullopt;
    }
    return state;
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

bool RescueDB::ApplyBlock(const uint256& block_hash, int block_height, const rescue::RescueBlockDelta& delta)
{
    if (delta.Empty()) {
        return m_db->Write(DB_RESCUE_BEST, block_hash);
    }

    std::map<uint256, rescue::RescueAidState> dirty;
    auto get_or_load = [&](const uint256& aid) -> rescue::RescueAidState& {
        auto it = dirty.find(aid);
        if (it != dirty.end()) return it->second;
        auto existing = ReadAidState(aid);
        auto [inserted, _] = dirty.emplace(aid, existing ? std::move(*existing) : rescue::RescueAidState{});
        return inserted->second;
    };

    rescue::RescueBlockUndo undo;
    undo.appended_aids.reserve(delta.appended.size());
    for (const auto& entry : delta.appended) {
        auto& st = get_or_load(entry.aid);
        st.commitments.push_back(entry.commitment);
        undo.appended_aids.push_back(entry.aid);
    }

    undo.newly_consumed_aids.reserve(delta.newly_consumed.size());
    for (const auto& [aid, consumed_idx] : delta.newly_consumed) {
        auto& st = get_or_load(aid);
        if (!st.consumed) {
            if (consumed_idx >= st.commitments.size()) {
                LogPrintf("ERROR: RescueDB::ApplyBlock(): consumed_index %u out of range for AID %s\n",
                          consumed_idx, aid.GetHex());
                return false;
            }
            st.consumed = true;
            st.consumed_height = static_cast<int32_t>(block_height);
            st.consumed_index = consumed_idx;
            undo.newly_consumed_aids.push_back(aid);
        }
    }

    CDBBatch batch{*m_db};
    for (const auto& [aid, st] : dirty) {
        batch.Write(std::make_pair(DB_RESCUE_AID, aid), st);
    }
    if (!undo.Empty()) {
        batch.Write(std::make_pair(DB_RESCUE_UNDO, block_hash), undo);
    }
    batch.Write(DB_RESCUE_BEST, block_hash);
    return m_db->WriteBatch(batch);
}

bool RescueDB::RevertBlock(const uint256& block_hash, const uint256& prev_block_hash)
{
    auto undo_opt = ReadBlockUndo(block_hash);
    if (!undo_opt) {
        return m_db->Write(DB_RESCUE_BEST, prev_block_hash);
    }

    std::map<uint256, rescue::RescueAidState> dirty;
    auto get_or_load = [&](const uint256& aid) -> rescue::RescueAidState* {
        auto it = dirty.find(aid);
        if (it != dirty.end()) return &it->second;
        auto existing = ReadAidState(aid);
        if (!existing) return nullptr;
        auto [inserted, _] = dirty.emplace(aid, std::move(*existing));
        return &inserted->second;
    };

    bool ok = true;
    // Revert consumptions first, then pop appended commitments in reverse connect order.
    for (const uint256& aid : undo_opt->newly_consumed_aids) {
        auto* st = get_or_load(aid);
        if (!st || !st->consumed) {
            LogPrintf("ERROR: RescueDB::RevertBlock(): missing consumed AID %s\n", aid.GetHex());
            ok = false;
            continue;
        }
        st->consumed = false;
        st->consumed_height = 0;
        st->consumed_index = 0;
    }

    for (auto rit = undo_opt->appended_aids.rbegin(); rit != undo_opt->appended_aids.rend(); ++rit) {
        auto* st = get_or_load(*rit);
        if (!st || st->commitments.empty()) {
            LogPrintf("ERROR: RescueDB::RevertBlock(): missing commitment to pop for AID %s\n", rit->GetHex());
            ok = false;
            continue;
        }
        st->commitments.pop_back();
    }

    CDBBatch batch{*m_db};
    for (const auto& [aid, st] : dirty) {
        if (st.Empty()) {
            batch.Erase(std::make_pair(DB_RESCUE_AID, aid));
        } else {
            batch.Write(std::make_pair(DB_RESCUE_AID, aid), st);
        }
    }
    batch.Erase(std::make_pair(DB_RESCUE_UNDO, block_hash));
    batch.Write(DB_RESCUE_BEST, prev_block_hash);
    return m_db->WriteBatch(batch) && ok;
}

} // namespace node
