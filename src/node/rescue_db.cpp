// Copyright (c) 2026 The Marscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/rescue_db.h>

#include <logging.h>
#include <serialize.h>

#include <algorithm>
#include <iterator>
#include <map>
#include <set>
#include <tuple>
#include <utility>
#include <vector>

namespace node {

namespace {
constexpr uint8_t DB_RESCUE_META{'M'};
constexpr uint8_t DB_RESCUE_COMMIT{'C'};
constexpr uint8_t DB_RESCUE_TRIPLE{'T'};
constexpr uint8_t DB_RESCUE_UNDO{'U'};
constexpr uint8_t DB_RESCUE_BEST{'B'};
constexpr uint8_t DB_RESCUE_VERSION{'V'};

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

struct RescueTripleKey {
    uint256 aid;
    uint256 sdp;
    uint256 root;

    SERIALIZE_METHODS(RescueTripleKey, obj)
    {
        READWRITE(obj.aid, obj.sdp, obj.root);
    }

    friend bool operator<(const RescueTripleKey& a, const RescueTripleKey& b)
    {
        return std::tie(a.aid, a.sdp, a.root) < std::tie(b.aid, b.sdp, b.root);
    }
};

auto MakeCommitKey(const uint256& aid, uint32_t idx)
{
    return std::make_pair(DB_RESCUE_COMMIT, std::make_pair(aid, idx));
}

auto MakeTripleKey(const uint256& aid, const uint256& sdp, const uint256& root)
{
    return std::make_pair(DB_RESCUE_TRIPLE, RescueTripleKey{aid, sdp, root});
}
} // namespace

RescueDB::RescueDB(const DBParams& db_params)
    : m_db{std::make_unique<CDBWrapper>(db_params)}
{
    if (GetBestBlock().IsNull() && !m_db->Exists(DB_RESCUE_VERSION)) {
        m_db->Write(DB_RESCUE_VERSION, SCHEMA_VERSION);
    }
}

uint32_t RescueDB::GetSchemaVersion() const
{
    uint32_t version{0};
    if (!m_db->Read(DB_RESCUE_VERSION, version)) {
        return 0;
    }
    return version;
}

bool RescueDB::HasCommitmentTriple(const uint256& aid, const uint256& sdp, const uint256& root) const
{
    return m_db->Exists(MakeTripleKey(aid, sdp, root));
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
    // Binary search finds the earliest unexpired commitment in O(log count) reads.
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
    if (lo >= meta.count) {
        return res;
    }

    if (!is_authentic) {
        rescue::RescueCommitment c;
        if (!m_db->Read(MakeCommitKey(aid, lo), c)) {
            return res;
        }
        if (!rescue::IsCommitmentExpired(c.height, at_height, params)) {
            res.has_unexpired = true;
            res.active = std::move(c);
            res.active_index = lo;
        }
        return res;
    }

    // With is_authentic (H1), consult the per-AID authentic-index cache so stacked
    // junk commitments are scanned at most once per AID (amortized O(log N) lookup).
    // Eviction prefers keeping entries with larger scanned spans so 4,096 cheap 1-junk
    // throwaway AIDs cannot evict a heavy AID's scan cache.
    res.has_unexpired = true;
    std::optional<uint32_t> cached_auth_idx;
    uint32_t scan_start = lo;
    {
        LOCK(m_auth_cache_mutex);
        auto it = m_auth_cache.find(aid);
        if (it != m_auth_cache.end()) {
            AuthScanCache& entry = it->second;
            if (lo >= entry.scanned_start && lo <= entry.scanned_end) {
                auto auth_it = std::lower_bound(entry.authentic_indices.begin(), entry.authentic_indices.end(), lo);
                if (auth_it != entry.authentic_indices.end() && *auth_it < meta.count) {
                    cached_auth_idx = *auth_it;
                } else {
                    scan_start = std::min(entry.scanned_end, meta.count);
                }
                const uint32_t span = entry.scanned_end - entry.scanned_start;
                m_auth_cache_evict.erase(entry.evict_it);
                entry.evict_it = m_auth_cache_evict.emplace(EvictKey{span, ++m_auth_cache_seq, aid}).first;
            }
        }
    }

    if (cached_auth_idx.has_value()) {
        rescue::RescueCommitment c;
        if (!m_db->Read(MakeCommitKey(aid, *cached_auth_idx), c)) {
            return res;
        }
        if (!rescue::IsCommitmentExpired(c.height, at_height, params)) {
            res.active = std::move(c);
            res.active_index = *cached_auth_idx;
            return res;
        }
        // Defensive fallback if heights were non-monotonic.
        scan_start = lo;
    }

    std::optional<uint32_t> found_auth_idx;
    uint32_t scanned_end = scan_start;
    for (uint32_t i = scan_start; i < meta.count; ++i) {
        rescue::RescueCommitment c;
        if (!m_db->Read(MakeCommitKey(aid, i), c)) {
            return res;
        }
        scanned_end = i + 1;
        if (is_authentic(c)) {
            found_auth_idx = i;
            if (!rescue::IsCommitmentExpired(c.height, at_height, params)) {
                res.active = std::move(c);
                res.active_index = i;
            }
            break;
        }
    }

    if (scanned_end > scan_start || scan_start == lo) {
        LOCK(m_auth_cache_mutex);
        auto it = m_auth_cache.find(aid);
        if (scan_start == lo) {
            const uint32_t new_span = scanned_end - lo;
            if (it == m_auth_cache.end()) {
                bool admit = true;
                if (m_auth_cache.size() >= MAX_AUTH_CACHE_AIDS && !m_auth_cache_evict.empty()) {
                    const auto victim_it = m_auth_cache_evict.begin();
                    if (new_span < victim_it->span) {
                        // Refuse to let a cheaper throwaway AID displace a heavier cached scan.
                        admit = false;
                    } else {
                        const uint256 victim_aid = victim_it->aid;
                        m_auth_cache_evict.erase(victim_it);
                        m_auth_cache.erase(victim_aid);
                    }
                }
                if (admit) {
                    AuthScanCache fresh;
                    fresh.scanned_start = lo;
                    fresh.scanned_end = scanned_end;
                    if (found_auth_idx) fresh.authentic_indices.push_back(*found_auth_idx);
                    fresh.evict_it = m_auth_cache_evict.emplace(EvictKey{new_span, ++m_auth_cache_seq, aid}).first;
                    m_auth_cache.emplace(aid, std::move(fresh));
                }
            } else {
                it->second.scanned_start = lo;
                it->second.scanned_end = scanned_end;
                it->second.authentic_indices.clear();
                if (found_auth_idx) it->second.authentic_indices.push_back(*found_auth_idx);
                m_auth_cache_evict.erase(it->second.evict_it);
                it->second.evict_it = m_auth_cache_evict.emplace(EvictKey{new_span, ++m_auth_cache_seq, aid}).first;
            }
        } else if (it != m_auth_cache.end() && it->second.scanned_end == scan_start) {
            it->second.scanned_end = scanned_end;
            if (found_auth_idx) {
                it->second.authentic_indices.push_back(*found_auth_idx);
            }
            const uint32_t updated_span = it->second.scanned_end - it->second.scanned_start;
            m_auth_cache_evict.erase(it->second.evict_it);
            it->second.evict_it = m_auth_cache_evict.emplace(EvictKey{updated_span, ++m_auth_cache_seq, aid}).first;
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
    if (!m_db->Write(DB_RESCUE_BEST, block_hash)) {
        return false;
    }
    LOCK(m_auth_cache_mutex);
    m_auth_cache.clear();
    m_auth_cache_evict.clear();
    return true;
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
        batch.Write(DB_RESCUE_VERSION, SCHEMA_VERSION);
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
    // the same block.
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

    std::set<RescueTripleKey> in_block_triples;
    for (const auto& entry : delta.appended) {
        auto& meta = get_or_load(entry.aid);
        // Spec section 3.4: once an AID is consumed, later commitments are ignored forever.
        if (meta.consumed) {
            continue;
        }
        // Ignore exact (AID, SDP, R) triple replays so an adversary cannot re-submit
        // an owner's expired/dead commitment ahead of a replacement to permanently freeze the AID.
        const RescueTripleKey tkey{entry.aid, entry.commitment.sdp, entry.commitment.root};
        if (in_block_triples.count(tkey) > 0 || m_db->Exists(std::make_pair(DB_RESCUE_TRIPLE, tkey))) {
            continue;
        }
        in_block_triples.insert(tkey);

        // Keep all distinct same-block commitments in exact (height, tx_pos, vout_pos) order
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
        batch.Write(MakeTripleKey(aid, commit.sdp, commit.root), uint8_t{1});
    }
    for (const auto& [aid, meta] : dirty_meta) {
        if (!meta.Empty()) {
            batch.Write(std::make_pair(DB_RESCUE_META, aid), meta);
        }
    }
    batch.Write(std::make_pair(DB_RESCUE_UNDO, block_hash), undo);
    batch.Write(DB_RESCUE_BEST, block_hash);
    batch.Write(DB_RESCUE_VERSION, SCHEMA_VERSION);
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

    std::vector<std::tuple<uint256, uint32_t, uint256, uint256>> erased_commits;
    erased_commits.reserve(undo_opt->appended_aids.size());

    // Validate all mutations in memory first; never write partial corruption on failure.
    for (auto rit = undo_opt->appended_aids.rbegin(); rit != undo_opt->appended_aids.rend(); ++rit) {
        auto* meta = get_or_load(*rit);
        if (!meta || meta->count == 0) {
            LogPrintf("ERROR: RescueDB::RevertBlock(): missing commitment to pop for AID %s\n", rit->GetHex());
            return false;
        }
        meta->count -= 1;
        rescue::RescueCommitment popped_commit;
        if (!m_db->Read(MakeCommitKey(*rit, meta->count), popped_commit)) {
            LogPrintf("ERROR: RescueDB::RevertBlock(): missing popped commitment %u for AID %s\n",
                      meta->count, rit->GetHex());
            return false;
        }
        erased_commits.emplace_back(*rit, meta->count, popped_commit.sdp, popped_commit.root);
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
    for (const auto& [aid, idx, sdp, root] : erased_commits) {
        batch.Erase(MakeCommitKey(aid, idx));
        batch.Erase(MakeTripleKey(aid, sdp, root));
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
    if (!m_db->WriteBatch(batch)) {
        return false;
    }

    if (!dirty_meta.empty()) {
        LOCK(m_auth_cache_mutex);
        for (const auto& [aid, _] : dirty_meta) {
            auto it = m_auth_cache.find(aid);
            if (it != m_auth_cache.end()) {
                m_auth_cache_evict.erase(it->second.evict_it);
                m_auth_cache.erase(it);
            }
        }
    }
    return true;
}

} // namespace node
