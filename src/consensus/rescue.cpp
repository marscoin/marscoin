// Copyright (c) 2026 The Marscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/rescue.h>

#include <crypto/sha256.h>
#include <hash.h>
#include <key.h>
#include <pubkey.h>
#include <script/solver.h>
#include <streams.h>
#include <support/cleanse.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <type_traits>

namespace rescue {

namespace {

int CompareRaw256(const uint256& a, const uint256& b) noexcept
{
    return std::memcmp(a.data(), b.data(), 32);
}

bool Raw256Less(const uint256& a, const uint256& b) noexcept
{
    return CompareRaw256(a, b) < 0;
}

bool IsCanonicalChunkPush(opcodetype opcode, size_t len) noexcept
{
    if (len == 0 || len > MAX_SCRIPT_ELEMENT_SIZE) return false;
    if (len < OP_PUSHDATA1) return opcode == static_cast<opcodetype>(len);
    if (len <= 0xFF) return opcode == OP_PUSHDATA1;
    return opcode == OP_PUSHDATA2;
}

void AppendCanonicalPush(CScript& script, Span<const unsigned char> data)
{
    const size_t n = data.size();
    if (n < OP_PUSHDATA1) {
        script.push_back(static_cast<unsigned char>(n));
    } else if (n <= 0xFF) {
        script.push_back(OP_PUSHDATA1);
        script.push_back(static_cast<unsigned char>(n));
    } else {
        script.push_back(OP_PUSHDATA2);
        script.push_back(static_cast<unsigned char>(n & 0xFF));
        script.push_back(static_cast<unsigned char>((n >> 8) & 0xFF));
    }
    script.insert(script.end(), data.begin(), data.end());
}

const HashWriter HASHER_RESCUE_LEAF{TaggedHash("Marscoin/Rescue/leaf")};
const HashWriter HASHER_RESCUE_NODE{TaggedHash("Marscoin/Rescue/node")};
const HashWriter HASHER_RESCUE_AID{TaggedHash("Marscoin/Rescue/aid")};
const HashWriter HASHER_RESCUE_SDP{TaggedHash("Marscoin/Rescue/sdp")};

} // namespace

uint256 ComputeRevealDigest(const CTransaction& tx, size_t mrr_vout_index)
{
    HashWriter hw{HASHER_RESCUE_LEAF};
    hw << static_cast<int32_t>(tx.version);
    hw << uint32_t{tx.nLockTime};
    WriteCompactSize(hw, tx.vin.size());
    for (const CTxIn& in : tx.vin) {
        hw << in.prevout.hash;
        hw << uint32_t{in.prevout.n};
        hw << uint32_t{in.nSequence};
    }
    const size_t n_out = (mrr_vout_index < tx.vout.size()) ? (tx.vout.size() - 1) : tx.vout.size();
    WriteCompactSize(hw, n_out);
    for (size_t i = 0; i < tx.vout.size(); ++i) {
        if (i == mrr_vout_index) continue;
        hw << int64_t{tx.vout[i].nValue};
        hw << tx.vout[i].scriptPubKey;
    }
    return hw.GetSHA256();
}

uint256 ComputeMerkleNode(const uint256& a, const uint256& b)
{
    HashWriter hw{HASHER_RESCUE_NODE};
    if (CompareRaw256(a, b) <= 0) {
        hw << a << b;
    } else {
        hw << b << a;
    }
    return hw.GetSHA256();
}

uint256 ComputeMerkleRootFromProof(const uint256& leaf, Span<const uint256> proof)
{
    uint256 cur = leaf;
    for (const uint256& sibling : proof) {
        cur = ComputeMerkleNode(cur, sibling);
    }
    return cur;
}

std::optional<MerkleTreeResult> BuildSortedMerkleTree(std::vector<uint256> leaves)
{
    if (leaves.empty() || leaves.size() > MAX_REVEAL_SET_LEAVES) {
        return std::nullopt;
    }
    std::sort(leaves.begin(), leaves.end(), Raw256Less);
    // Reject duplicates? Callers with duplicate leaves get identical sibling paths;
    // keep behavior identical to contrib/devtools/rescue-vectors.py.
    if (leaves.size() == 1) {
        MerkleTreeResult res;
        res.root = leaves[0];
        res.proofs.emplace_back(leaves[0], std::vector<uint256>{});
        return res;
    }

    std::vector<std::vector<uint256>> per_idx(leaves.size());
    struct LevelNode {
        uint256 hash;
        std::vector<size_t> members;
    };
    std::vector<LevelNode> level;
    level.reserve(leaves.size());
    for (size_t i = 0; i < leaves.size(); ++i) {
        level.push_back(LevelNode{leaves[i], {i}});
    }

    while (level.size() > 1) {
        std::vector<LevelNode> next;
        next.reserve((level.size() + 1) / 2);
        for (size_t i = 0; i < level.size(); i += 2) {
            if (i + 1 < level.size()) {
                const auto& left = level[i];
                const auto& right = level[i + 1];
                for (size_t m : left.members) per_idx[m].push_back(right.hash);
                for (size_t m : right.members) per_idx[m].push_back(left.hash);
                LevelNode parent;
                parent.hash = ComputeMerkleNode(left.hash, right.hash);
                parent.members.reserve(left.members.size() + right.members.size());
                parent.members.insert(parent.members.end(), left.members.begin(), left.members.end());
                parent.members.insert(parent.members.end(), right.members.begin(), right.members.end());
                next.push_back(std::move(parent));
            } else {
                next.push_back(std::move(level[i]));
            }
        }
        level = std::move(next);
    }

    MerkleTreeResult res;
    res.root = level[0].hash;
    res.proofs.reserve(leaves.size());
    for (size_t i = 0; i < leaves.size(); ++i) {
        res.proofs.emplace_back(leaves[i], std::move(per_idx[i]));
    }
    return res;
}

uint256 ComputeAid(uint8_t secret_type, Span<const unsigned char> secret)
{
    HashWriter hw{HASHER_RESCUE_AID};
    hw << secret_type;
    hw.write(MakeByteSpan(secret));
    return hw.GetSHA256();
}

SdpHasher::SdpHasher(uint8_t secret_type, Span<const unsigned char> secret)
    : m_prefix{HASHER_RESCUE_SDP}
{
    m_prefix << secret_type;
    m_prefix.write(MakeByteSpan(secret));
}

SdpHasher::~SdpHasher()
{
    static_assert(std::is_trivially_copyable_v<HashWriter>);
    memory_cleanse(&m_prefix, sizeof(m_prefix));
}

uint256 SdpHasher::Finalize(const uint256& root) const
{
    HashWriter hw{m_prefix};
    hw << root;
    return hw.GetSHA256();
}

uint256 ComputeSdp(uint8_t secret_type, Span<const unsigned char> secret, const uint256& root)
{
    return SdpHasher{secret_type, secret}.Finalize(root);
}

CScript BuildCommitmentScript(const uint256& aid, const uint256& sdp, const uint256& root)
{
    std::array<unsigned char, COMMIT_PAYLOAD_SIZE> payload;
    std::memcpy(payload.data(), COMMIT_MAGIC.data(), 4);
    std::memcpy(payload.data() + 4, aid.data(), 32);
    std::memcpy(payload.data() + 36, sdp.data(), 32);
    std::memcpy(payload.data() + 68, root.data(), 32);
    CScript script;
    script.reserve(COMMIT_SCRIPT_SIZE);
    script.push_back(OP_RETURN);
    AppendCanonicalPush(script, payload);
    return script;
}

bool IsCommitmentScript(const CScript& scriptPubKey)
{
    return scriptPubKey.size() == COMMIT_SCRIPT_SIZE &&
           scriptPubKey[0] == OP_RETURN &&
           scriptPubKey[1] == OP_PUSHDATA1 &&
           scriptPubKey[2] == static_cast<unsigned char>(COMMIT_PAYLOAD_SIZE) &&
           std::memcmp(scriptPubKey.data() + 3, COMMIT_MAGIC.data(), 4) == 0;
}

bool ParseCommitmentOutput(const CTxOut& txout, CAmount min_burn, uint256& aid_out, uint256& sdp_out, uint256& root_out)
{
    if (txout.nValue < min_burn) return false;
    if (!IsCommitmentScript(txout.scriptPubKey)) return false;
    std::memcpy(aid_out.data(), txout.scriptPubKey.data() + 7, 32);
    std::memcpy(sdp_out.data(), txout.scriptPubKey.data() + 39, 32);
    std::memcpy(root_out.data(), txout.scriptPubKey.data() + 71, 32);
    return true;
}

bool ExtractRevealPayload(const CScript& scriptPubKey, std::vector<unsigned char>& payload_out)
{
    payload_out.clear();
    if (scriptPubKey.size() < 6 || scriptPubKey[0] != OP_RETURN) {
        return false;
    }

    auto it = scriptPubKey.begin() + 1;
    opcodetype opcode;
    std::vector<unsigned char> chunk;
    bool seen_short_chunk = false;
    while (it != scriptPubKey.end()) {
        if (seen_short_chunk) {
            // Only the final chunk may be shorter than MAX_SCRIPT_ELEMENT_SIZE (520B).
            return false;
        }
        if (!scriptPubKey.GetOp(it, opcode, chunk)) {
            return false;
        }
        if (!IsCanonicalChunkPush(opcode, chunk.size())) {
            return false;
        }
        if (payload_out.size() + chunk.size() > MAX_MRR_PAYLOAD_SIZE) {
            return false;
        }
        payload_out.insert(payload_out.end(), chunk.begin(), chunk.end());
        if (chunk.size() < MAX_SCRIPT_ELEMENT_SIZE) {
            seen_short_chunk = true;
        }
    }

    if (payload_out.size() < REVEAL_MAGIC.size() ||
        std::memcmp(payload_out.data(), REVEAL_MAGIC.data(), REVEAL_MAGIC.size()) != 0) {
        payload_out.clear();
        return false;
    }
    return true;
}

bool IsRevealScript(const CScript& scriptPubKey)
{
    if (scriptPubKey.size() < 6 || scriptPubKey[0] != OP_RETURN) {
        return false;
    }
    auto it = scriptPubKey.begin() + 1;
    opcodetype opcode;
    std::vector<unsigned char> first;
    if (!scriptPubKey.GetOp(it, opcode, first)) return false;
    if (!IsCanonicalChunkPush(opcode, first.size())) return false;
    if (first.size() < REVEAL_MAGIC.size() ||
        std::memcmp(first.data(), REVEAL_MAGIC.data(), REVEAL_MAGIC.size()) != 0) {
        return false;
    }
    // Validate remaining chunks cleanly.
    std::vector<unsigned char> payload;
    return ExtractRevealPayload(scriptPubKey, payload);
}

CScript BuildRevealScript(Span<const unsigned char> payload)
{
    CScript script;
    script.push_back(OP_RETURN);
    for (size_t off = 0; off < payload.size(); off += MAX_SCRIPT_ELEMENT_SIZE) {
        const size_t n = std::min<size_t>(MAX_SCRIPT_ELEMENT_SIZE, payload.size() - off);
        AppendCanonicalPush(script, payload.subspan(off, n));
    }
    return script;
}

std::vector<unsigned char> EncodeRevealPayload(Span<const RescueClaim> claims)
{
    DataStream ds;
    ds.write(MakeByteSpan(REVEAL_MAGIC));
    WriteCompactSize(ds, claims.size());
    for (const RescueClaim& c : claims) {
        ds << c.type;
        WriteCompactSize(ds, c.secret.size());
        ds.write(MakeByteSpan(c.secret));
        WriteCompactSize(ds, c.merkle_proof.size());
        for (const uint256& sib : c.merkle_proof) {
            ds << sib;
        }
        WriteCompactSize(ds, c.input_indices.size());
        for (uint32_t idx : c.input_indices) {
            ds << idx;
        }
        if (c.type == SECRET_BIP32_NODE || c.type == SECRET_BIP32_SEED) {
            for (const auto& path : c.paths) {
                WriteCompactSize(ds, path.size());
                for (uint32_t step : path) {
                    ds << step;
                }
            }
        }
    }
    std::vector<unsigned char> out(ds.size());
    if (!out.empty()) {
        std::memcpy(out.data(), ds.data(), ds.size());
    }
    return out;
}

bool DecodeRevealPayload(Span<const unsigned char> payload, std::vector<RescueClaim>& claims_out, std::string& error)
{
    claims_out.clear();
    if (payload.size() < REVEAL_MAGIC.size() || payload.size() > MAX_MRR_PAYLOAD_SIZE) {
        error = "invalid MRR payload size";
        return false;
    }
    if (std::memcmp(payload.data(), REVEAL_MAGIC.data(), REVEAL_MAGIC.size()) != 0) {
        error = "invalid MRR magic prefix";
        return false;
    }

    auto fail = [&](const char* msg) {
        error = msg;
        claims_out.clear();
        return false;
    };

    try {
        SpanReader sr{payload.subspan(REVEAL_MAGIC.size())};
        const uint64_t num_claims = ReadCompactSize(sr);
        // Minimum possible claim encoding is 9 bytes (1B type + 1B len + 1B secret + 1B depth + 1B n_in + 4B idx).
        if (num_claims == 0 || num_claims > MAX_CLAIMS_PER_TX || num_claims * 9 > sr.size()) {
            return fail("invalid MRR claim count");
        }
        claims_out.reserve(num_claims);
        for (uint64_t ci = 0; ci < num_claims; ++ci) {
            RescueClaim claim;
            sr >> claim.type;
            if (claim.type != SECRET_KEY && claim.type != SECRET_BIP32_NODE && claim.type != SECRET_BIP32_SEED) {
                return fail("unsupported MRR secret type");
            }
            const uint64_t secret_len = ReadCompactSize(sr);
            if (claim.type == SECRET_KEY) {
                if (secret_len == 0 || secret_len > MAX_SCRIPT_SIZE) {
                    return fail("invalid type 0x01 key/script secret length");
                }
            } else if (claim.type == SECRET_BIP32_NODE) {
                if (secret_len != BIP32_NODE_SECRET_SIZE) {
                    return fail("type 0x02 secret must be 64 bytes");
                }
            } else {
                if (secret_len < MIN_SEED_SIZE || secret_len > MAX_SEED_SIZE) {
                    return fail("type 0x03 seed secret must be 16..64 bytes");
                }
            }
            if (secret_len > sr.size()) {
                return fail("truncated MRR secret");
            }
            claim.secret.resize(secret_len);
            sr.read(MakeWritableByteSpan(claim.secret));

            const uint64_t depth = ReadCompactSize(sr);
            if (depth > MAX_MERKLE_DEPTH || depth * 32 > sr.size()) {
                return fail("invalid MRR merkle proof depth");
            }
            claim.merkle_proof.resize(depth);
            for (uint64_t d = 0; d < depth; ++d) {
                sr >> claim.merkle_proof[d];
            }

            const uint64_t n_in = ReadCompactSize(sr);
            if (n_in == 0 || n_in > MAX_CLAIMS_PER_TX || n_in * 4 > sr.size()) {
                return fail("invalid MRR input index count");
            }
            claim.input_indices.resize(n_in);
            for (uint64_t k = 0; k < n_in; ++k) {
                sr >> claim.input_indices[k];
            }

            if (claim.type == SECRET_BIP32_NODE || claim.type == SECRET_BIP32_SEED) {
                claim.paths.resize(n_in);
                for (uint64_t k = 0; k < n_in; ++k) {
                    const uint64_t path_len = ReadCompactSize(sr);
                    if (path_len == 0 || path_len > MAX_BIP32_PATH_DEPTH || path_len * 4 > sr.size()) {
                        return fail("invalid MRR BIP32 path length");
                    }
                    claim.paths[k].resize(path_len);
                    for (uint64_t s = 0; s < path_len; ++s) {
                        uint32_t step{0};
                        sr >> step;
                        claim.paths[k][s] = step;
                    }
                    // H4 canonical unique derivation secret rule:
                    // - type 0x02 (BIP32 node): strictly ONE hardened step, at index 0; remaining steps unhardened.
                    // - type 0x03 (BIP32 seed): ZERO hardened steps (all unhardened).
                    if (claim.type == SECRET_BIP32_NODE) {
                        if ((claim.paths[k][0] & BIP32_HARDENED_BIT) == 0) {
                            return fail("type 0x02 path must begin with a hardened step");
                        }
                        for (uint64_t s = 1; s < path_len; ++s) {
                            if ((claim.paths[k][s] & BIP32_HARDENED_BIT) != 0) {
                                return fail("type 0x02 path must have exactly one hardened step at index 0");
                            }
                        }
                    } else {
                        for (uint64_t s = 0; s < path_len; ++s) {
                            if ((claim.paths[k][s] & BIP32_HARDENED_BIT) != 0) {
                                return fail("type 0x03 seed path must contain only unhardened steps");
                            }
                        }
                    }
                }
            }
            claims_out.push_back(std::move(claim));
        }
        if (!sr.empty()) {
            return fail("trailing bytes in MRR payload");
        }
    } catch (const std::ios_base::failure&) {
        return fail("malformed MRR payload encoding");
    }
    return true;
}

std::optional<int> CommitmentExpiryHeight(int commit_height, const Consensus::Params& params)
{
    if (params.nBreakGlassHeight <= 0) {
        return std::nullopt;
    }
    const int64_t base = std::max<int64_t>(commit_height, params.nBreakGlassHeight);
    const int64_t exp = base + params.nRescueCommitLifetime;
    if (exp > std::numeric_limits<int>::max()) {
        return std::numeric_limits<int>::max();
    }
    return static_cast<int>(exp);
}

bool IsCommitmentExpired(int commit_height, int at_height, const Consensus::Params& params)
{
    const auto exp = CommitmentExpiryHeight(commit_height, params);
    return exp.has_value() && at_height >= *exp;
}

std::optional<RescueCommitment> FindActiveCommitment(
    const RescueAidState& state,
    int at_height,
    const Consensus::Params& params,
    size_t* index_out,
    const CommitmentAuthFn& is_authentic)
{
    if (state.consumed) {
        if (state.consumed_index >= state.commitments.size()) {
            return std::nullopt;
        }
        const RescueCommitment& c = state.commitments[state.consumed_index];
        if (IsCommitmentExpired(c.height, at_height, params)) {
            return std::nullopt;
        }
        if (index_out) *index_out = state.consumed_index;
        return c;
    }
    for (size_t i = 0; i < state.commitments.size(); ++i) {
        if (IsCommitmentExpired(state.commitments[i].height, at_height, params)) {
            continue;
        }
        if (is_authentic && !is_authentic(state.commitments[i])) {
            continue;
        }
        if (index_out) *index_out = i;
        return state.commitments[i];
    }
    return std::nullopt;
}

bool IsLegacyScriptRequiringRescue(const CScript& scriptPubKey)
{
    std::vector<std::vector<unsigned char>> solutions;
    switch (Solver(scriptPubKey, solutions)) {
    case TxoutType::PUBKEY:
    case TxoutType::PUBKEYHASH:
    case TxoutType::MULTISIG:
    case TxoutType::SCRIPTHASH:
    case TxoutType::WITNESS_V0_KEYHASH:
    case TxoutType::WITNESS_V0_SCRIPTHASH:
    case TxoutType::WITNESS_V1_TAPROOT:
        return true;
    case TxoutType::WITNESS_V2_PQ:
    case TxoutType::NULL_DATA:
    case TxoutType::ANCHOR:
    case TxoutType::WITNESS_UNKNOWN:
    case TxoutType::NONSTANDARD:
        return false;
    }
    return false;
}

bool RequiresRescueSpend(const CTxOut& prevout, int spend_height, const Consensus::Params& params)
{
    return params.IsBreakGlassActive(spend_height) && IsLegacyScriptRequiringRescue(prevout.scriptPubKey);
}

bool IsP2WPQHScript(const CScript& scriptPubKey)
{
    std::vector<std::vector<unsigned char>> solutions;
    return Solver(scriptPubKey, solutions) == TxoutType::WITNESS_V2_PQ;
}

bool IsOutputAllowedUnderBreakGlass(const CTxOut& txout)
{
    std::vector<std::vector<unsigned char>> solutions;
    const TxoutType kind = Solver(txout.scriptPubKey, solutions);
    return kind == TxoutType::WITNESS_V2_PQ || kind == TxoutType::NULL_DATA;
}

namespace {
struct ChainCodeCleaner {
    ChainCode& cc;
    ~ChainCodeCleaner() { memory_cleanse(cc.data(), cc.size()); }
};

struct KeySecretHashCache {
    Span<const unsigned char> secret;
    bool computed_hash160{false};
    bool computed_sha256{false};
    uint160 hash160;
    uint256 sha256;

    const uint160& GetHash160()
    {
        if (!computed_hash160) {
            hash160 = Hash160(secret);
            computed_hash160 = true;
        }
        return hash160;
    }

    const uint256& GetSha256()
    {
        if (!computed_sha256) {
            CSHA256().Write(secret.data(), secret.size()).Finalize(sha256.data());
            computed_sha256 = true;
        }
        return sha256;
    }

    bool Match(const CScript& prev_spk)
    {
        std::vector<std::vector<unsigned char>> solutions;
        const TxoutType kind = Solver(prev_spk, solutions);
        if (kind == TxoutType::PUBKEYHASH) {
            const CPubKey pk{secret.begin(), secret.end()};
            if (!pk.IsValid()) return false;
            const uint160& h = GetHash160();
            return solutions.size() == 1 && solutions[0].size() == 20 &&
                   std::memcmp(h.data(), solutions[0].data(), 20) == 0;
        }
        if (kind == TxoutType::WITNESS_V0_KEYHASH) {
            const CPubKey pk{secret.begin(), secret.end()};
            if (!pk.IsCompressed()) return false;
            const uint160& h = GetHash160();
            return solutions.size() == 1 && solutions[0].size() == 20 &&
                   std::memcmp(h.data(), solutions[0].data(), 20) == 0;
        }
        if (kind == TxoutType::SCRIPTHASH) {
            if (secret.empty() || secret.size() > MAX_SCRIPT_ELEMENT_SIZE) return false;
            const uint160& h = GetHash160();
            return solutions.size() == 1 && solutions[0].size() == 20 &&
                   std::memcmp(h.data(), solutions[0].data(), 20) == 0;
        }
        if (kind == TxoutType::WITNESS_V0_SCRIPTHASH) {
            if (secret.empty() || secret.size() > MAX_SCRIPT_SIZE) return false;
            const uint256& h = GetSha256();
            return solutions.size() == 1 && solutions[0].size() == 32 &&
                   std::memcmp(h.data(), solutions[0].data(), 32) == 0;
        }
        return false;
    }
};
} // namespace

bool VerifyKeySecretMatch(Span<const unsigned char> secret, const CScript& prev_spk)
{
    KeySecretHashCache cache{secret};
    return cache.Match(prev_spk);
}

bool VerifyDerivationSecretMatch(
    uint8_t secret_type,
    Span<const unsigned char> secret,
    Span<const uint32_t> path,
    const CScript& prev_spk,
    size_t& derivation_steps_used,
    size_t max_derivation_steps)
{
    if (path.empty() || path.size() > MAX_BIP32_PATH_DEPTH) return false;

    CKey cur_key;
    ChainCode cur_cc;
    ChainCodeCleaner cur_cc_guard{cur_cc};
    if (secret_type == SECRET_BIP32_NODE) {
        if (secret.size() != BIP32_NODE_SECRET_SIZE) return false;
        // H4 canonical uniqueness: exactly one hardened step at path[0]; all subsequent steps unhardened.
        if ((path[0] & BIP32_HARDENED_BIT) == 0) return false;
        for (size_t s = 1; s < path.size(); ++s) {
            if ((path[s] & BIP32_HARDENED_BIT) != 0) return false;
        }
        cur_key.Set(secret.begin(), secret.begin() + 32, /*fCompressedIn=*/true);
        if (!cur_key.IsValid()) return false;
        std::memcpy(cur_cc.data(), secret.data() + 32, 32);
    } else if (secret_type == SECRET_BIP32_SEED) {
        if (secret.size() < MIN_SEED_SIZE || secret.size() > MAX_SEED_SIZE) return false;
        // H4 canonical uniqueness: type 0x03 seed paths have zero hardened steps.
        for (uint32_t step : path) {
            if ((step & BIP32_HARDENED_BIT) != 0) return false;
        }
        if (derivation_steps_used + 1 > max_derivation_steps) return false;
        ++derivation_steps_used;
        CExtKey master;
        ChainCodeCleaner master_cc_guard{master.chaincode};
        master.SetSeed(MakeByteSpan(secret));
        if (!master.key.IsValid()) return false;
        cur_key = master.key;
        cur_cc = master.chaincode;
    } else {
        return false;
    }

    if (derivation_steps_used + path.size() > max_derivation_steps) {
        return false;
    }
    for (uint32_t step : path) {
        CKey next_key;
        ChainCode next_cc;
        ChainCodeCleaner next_cc_guard{next_cc};
        if (!cur_key.Derive(next_key, next_cc, step, cur_cc) || !next_key.IsValid()) {
            return false;
        }
        cur_key = next_key;
        cur_cc = next_cc;
        ++derivation_steps_used;
    }

    const CPubKey derived_pk = cur_key.GetPubKey();
    if (!derived_pk.IsValid()) return false;

    std::vector<std::vector<unsigned char>> solutions;
    const TxoutType kind = Solver(prev_spk, solutions);
    if (kind == TxoutType::PUBKEY) {
        return solutions.size() == 1 &&
               solutions[0].size() == derived_pk.size() &&
               std::memcmp(solutions[0].data(), derived_pk.data(), derived_pk.size()) == 0;
    }
    if (kind == TxoutType::PUBKEYHASH || kind == TxoutType::WITNESS_V0_KEYHASH) {
        const CKeyID id = derived_pk.GetID();
        return solutions.size() == 1 && solutions[0].size() == 20 &&
               std::memcmp(solutions[0].data(), id.data(), 20) == 0;
    }
    if (kind == TxoutType::SCRIPTHASH) {
        // BIP49 nested SegWit: P2SH(OP_0 <Hash160(compressed_pk)>).
        const CKeyID id = derived_pk.GetID();
        const CScript redeem = CScript{} << OP_0 << std::vector<unsigned char>(id.begin(), id.end());
        const CScriptID sid{redeem};
        return solutions.size() == 1 && solutions[0].size() == 20 &&
               std::memcmp(solutions[0].data(), sid.data(), 20) == 0;
    }
    if (kind == TxoutType::WITNESS_V1_TAPROOT) {
        // BIP86 key-path output key (no script tree).
        const XOnlyPubKey internal_key{derived_pk};
        const auto tweaked = internal_key.CreateTapTweak(nullptr);
        if (!tweaked) return false;
        return solutions.size() == 1 && solutions[0].size() == 32 &&
               std::memcmp(solutions[0].data(), tweaked->first.data(), 32) == 0;
    }
    return false;
}

bool ValidateBreakGlassTx(
    const CTransaction& tx,
    const PrevoutLookupFn& get_prevout,
    int spend_height,
    const Consensus::Params& params,
    const ActiveAidLookupFn& lookup_active,
    std::map<uint256, uint32_t>* newly_consumed,
    size_t& derivation_steps_used,
    std::string& reject_reason,
    std::string& debug_message,
    bool skip_secret_verification)
{
    if (!params.IsBreakGlassActive(spend_height)) {
        return true;
    }

    // Rule B2: every newly created output must be P2WPQH or OP_RETURN (NULL_DATA).
    size_t mrr_count = 0;
    size_t mrr_index = tx.vout.size();
    for (size_t o = 0; o < tx.vout.size(); ++o) {
        if (!IsOutputAllowedUnderBreakGlass(tx.vout[o])) {
            reject_reason = "bad-txns-breakglass-output";
            debug_message = "break-glass forbids non-P2WPQH/non-OP_RETURN output";
            return false;
        }
        if (IsRevealScript(tx.vout[o].scriptPubKey)) {
            ++mrr_count;
            mrr_index = o;
        }
    }

    if (tx.IsCoinBase()) {
        return true;
    }

    // Determine which inputs require rescue coverage under rule B1.
    bool any_legacy = false;
    std::vector<bool> needs_rescue(tx.vin.size(), false);
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        if (RequiresRescueSpend(get_prevout(i), spend_height, params)) {
            needs_rescue[i] = true;
            any_legacy = true;
        }
    }

    if (!any_legacy) {
        return true;
    }

    // Rule B1 + spec section 3.5: exactly one value-0 MRR v1 output.
    if (mrr_count != 1) {
        reject_reason = "bad-txns-breakglass-rescue-required";
        debug_message = mrr_count == 0
            ? "legacy spend under break-glass requires an MRR rescue reveal output"
            : "rescue reveal transaction must contain exactly one MRR output";
        return false;
    }
    if (tx.vout[mrr_index].nValue != 0) {
        reject_reason = "bad-txns-rescue-mrr-value";
        debug_message = "MRR rescue-data output must have value 0";
        return false;
    }

    // Spec section 3.5 rule 4: every output other than the rescue-data output must be P2WPQH.
    for (size_t o = 0; o < tx.vout.size(); ++o) {
        if (o == mrr_index) continue;
        if (!IsP2WPQHScript(tx.vout[o].scriptPubKey)) {
            reject_reason = "bad-txns-rescue-non-pq-output";
            debug_message = "all non-MRR outputs of a rescue reveal must be P2WPQH";
            return false;
        }
    }

    std::vector<unsigned char> payload;
    if (!ExtractRevealPayload(tx.vout[mrr_index].scriptPubKey, payload)) {
        reject_reason = "bad-txns-rescue-mrr-script";
        debug_message = "malformed chunked MRR OP_RETURN script";
        return false;
    }

    std::vector<RescueClaim> claims;
    std::string decode_err;
    if (!DecodeRevealPayload(payload, claims, decode_err)) {
        reject_reason = "bad-txns-rescue-mrr-payload";
        debug_message = decode_err;
        return false;
    }

    const uint256 leaf = ComputeRevealDigest(tx, mrr_index);
    std::vector<bool> covered(tx.vin.size(), false);
    std::map<uint256, uint32_t> tx_consumed;
    // Per-tx memoization: each distinct AID is looked up at most once (P1-H4).
    std::map<uint256, AidActiveLookupResult> aid_cache;

    for (const RescueClaim& claim : claims) {
        if (claim.type == SECRET_KEY) {
            const int64_t grace_end = int64_t{params.nBreakGlassHeight} + params.nRescueKeyGracePeriod;
            if (spend_height < grace_end) {
                reject_reason = "bad-txns-rescue-key-grace";
                debug_message = "type 0x01 key-secret reveal rejected during grace period";
                return false;
            }
        }

        const uint256 aid = ComputeAid(claim.type, claim.secret);
        std::optional<uint32_t> override_consumed;
        bool already_consumed_in_block = false;
        if (newly_consumed) {
            if (auto it = newly_consumed->find(aid); it != newly_consumed->end()) {
                override_consumed = it->second;
                already_consumed_in_block = true;
            }
        }
        if (!override_consumed) {
            if (auto it = tx_consumed.find(aid); it != tx_consumed.end()) {
                override_consumed = it->second;
            }
        }

        SdpHasher sdp_hasher{claim.type, claim.secret};
        auto cache_it = aid_cache.find(aid);
        if (cache_it == aid_cache.end()) {
            const CommitmentAuthFn is_authentic = [&sdp_hasher](const RescueCommitment& c) {
                return c.sdp == sdp_hasher.Finalize(c.root);
            };
            cache_it = aid_cache.emplace(aid, lookup_active(aid, override_consumed, is_authentic)).first;
        }
        const AidActiveLookupResult& res = cache_it->second;
        if (!res.found) {
            reject_reason = "bad-txns-rescue-no-commitment";
            debug_message = "no active rescue commitment found for AID";
            return false;
        }
        if (!res.active) {
            if (!res.consumed_in_db && !already_consumed_in_block && res.has_unexpired) {
                reject_reason = "bad-txns-rescue-sdp-mismatch";
                debug_message = "no authentic unexpired rescue commitment matches secret X";
            } else {
                reject_reason = "bad-txns-rescue-commitment-expired";
                debug_message = "rescue commitment expired or AID permanently closed";
            }
            return false;
        }

        if (int64_t{res.active->height} > int64_t{spend_height} - params.nRescueRevealDelay) {
            reject_reason = "bad-txns-rescue-commitment-immature";
            debug_message = "rescue commitment has not reached reveal delay D";
            return false;
        }

        const uint256 root = ComputeMerkleRootFromProof(leaf, claim.merkle_proof);
        const uint256 expected_sdp = sdp_hasher.Finalize(root);
        if (root != res.active->root || expected_sdp != res.active->sdp) {
            reject_reason = "bad-txns-rescue-sdp-mismatch";
            debug_message = "reveal digest/Merkle proof does not match active commitment SDP/root";
            return false;
        }

        KeySecretHashCache key_hash_cache{claim.secret};
        for (size_t k = 0; k < claim.input_indices.size(); ++k) {
            const uint32_t in_idx = claim.input_indices[k];
            if (in_idx >= tx.vin.size()) {
                reject_reason = "bad-txns-rescue-input-index";
                debug_message = "rescue claim references out-of-range input index";
                return false;
            }
            if (!needs_rescue[in_idx]) {
                reject_reason = "bad-txns-rescue-non-legacy-input";
                debug_message = "rescue claim covers input that does not require rescue";
                return false;
            }
            if (covered[in_idx]) {
                reject_reason = "bad-txns-rescue-duplicate-input";
                debug_message = "legacy input covered by more than one rescue claim";
                return false;
            }
            if (!skip_secret_verification) {
                const CScript& prev_spk = get_prevout(in_idx).scriptPubKey;
                bool matched = false;
                if (claim.type == SECRET_KEY) {
                    matched = key_hash_cache.Match(prev_spk);
                } else {
                    matched = VerifyDerivationSecretMatch(
                        claim.type, claim.secret, claim.paths[k], prev_spk, derivation_steps_used);
                }
                if (!matched) {
                    reject_reason = "bad-txns-rescue-secret-mismatch";
                    debug_message = "rescue secret does not match spent output (or derivation cap exceeded)";
                    return false;
                }
            }
            covered[in_idx] = true;
        }

        if (!res.consumed_in_db && !already_consumed_in_block) {
            tx_consumed.emplace(aid, res.active_index);
        }
    }

    for (size_t i = 0; i < tx.vin.size(); ++i) {
        if (needs_rescue[i] && !covered[i]) {
            reject_reason = "bad-txns-rescue-uncovered-input";
            debug_message = "legacy input missing from rescue reveal claims";
            return false;
        }
    }

    if (newly_consumed) {
        for (const auto& [aid, idx] : tx_consumed) {
            newly_consumed->emplace(aid, idx);
        }
    }
    return true;
}

bool ValidateBreakGlassTx(
    const CTransaction& tx,
    const PrevoutLookupFn& get_prevout,
    int spend_height,
    const Consensus::Params& params,
    const AidLookupFn& lookup_aid,
    std::map<uint256, uint32_t>* newly_consumed,
    size_t& derivation_steps_used,
    std::string& reject_reason,
    std::string& debug_message,
    bool skip_secret_verification)
{
    auto adapter = [&](const uint256& aid,
                       std::optional<uint32_t> override_consumed,
                       const CommitmentAuthFn& is_authentic) -> AidActiveLookupResult {
        AidActiveLookupResult out;
        auto st_opt = lookup_aid(aid);
        if (!st_opt) return out;
        out.found = true;
        out.consumed_in_db = st_opt->consumed;
        if (!st_opt->consumed && override_consumed) {
            st_opt->consumed = true;
            st_opt->consumed_index = *override_consumed;
            st_opt->consumed_height = spend_height;
        }
        for (const auto& c : st_opt->commitments) {
            if (!IsCommitmentExpired(c.height, spend_height, params)) {
                out.has_unexpired = true;
                break;
            }
        }
        size_t idx = 0;
        out.active = FindActiveCommitment(*st_opt, spend_height, params, &idx, is_authentic);
        out.active_index = static_cast<uint32_t>(idx);
        return out;
    };
    return ValidateBreakGlassTx(tx, get_prevout, spend_height, params, adapter,
                                newly_consumed, derivation_steps_used, reject_reason, debug_message,
                                skip_secret_verification);
}

void CollectBlockCommitments(
    const std::vector<CTransactionRef>& vtx,
    int block_height,
    CAmount min_burn,
    RescueBlockDelta& delta)
{
    for (size_t tx_pos = 0; tx_pos < vtx.size(); ++tx_pos) {
        const auto& tx = vtx[tx_pos];
        for (size_t vout_pos = 0; vout_pos < tx->vout.size(); ++vout_pos) {
            uint256 aid, sdp, root;
            if (ParseCommitmentOutput(tx->vout[vout_pos], min_burn, aid, sdp, root)) {
                delta.appended.push_back(RescueBlockDelta::AppendedCommitment{
                    .aid = aid,
                    .commitment = RescueCommitment{
                        .height = static_cast<int32_t>(block_height),
                        .tx_pos = static_cast<uint32_t>(tx_pos),
                        .vout_pos = static_cast<uint32_t>(vout_pos),
                        .sdp = sdp,
                        .root = root,
                    },
                });
            }
        }
    }
}

} // namespace rescue
