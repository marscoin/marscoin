// Copyright (c) 2026 The Marscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_RESCUE_H
#define BITCOIN_CONSENSUS_RESCUE_H

#include <consensus/amount.h>
#include <consensus/params.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <span.h>
#include <uint256.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace rescue {

//! Canonical magic prefixes for rescue OP_RETURN outputs (doc/quantum-emergency-rescue-v1.md).
inline constexpr std::array<unsigned char, 4> COMMIT_MAGIC{{'M', 'R', 'C', 0x01}};
inline constexpr std::array<unsigned char, 4> REVEAL_MAGIC{{'M', 'R', 'R', 0x01}};

//! Exact byte sizes of an MRC v1 commitment payload and scriptPubKey.
//! Wire payload: "MRC\x01" (4) || AID (32) || SDP (32) || R (32) = 100 bytes (H1 anti-squatting).
inline constexpr size_t COMMIT_PAYLOAD_SIZE{4 + 32 + 32 + 32}; // 100 bytes
inline constexpr size_t COMMIT_SCRIPT_SIZE{1 + 2 + COMMIT_PAYLOAD_SIZE}; // 103 bytes (OP_RETURN + OP_PUSHDATA1 + len100)

//! Locked mainnet rescue parameters (D-08, doc/quantum-emergency-rescue-v1.md).
inline constexpr int DEFAULT_REVEAL_DELAY{720};          // D: ~24.6 hours at 123s/block
inline constexpr int DEFAULT_COMMIT_LIFETIME{63000};     // E: ~89.7 days (~90 days)
inline constexpr int DEFAULT_KEY_GRACE_PERIOD{10080};    // W: ~14.3 days
inline constexpr int DEFAULT_BREAK_GLASS_LEAD{1440};     // L: ~2 days
inline constexpr CAmount DEFAULT_COMMIT_BURN{1000000};   // 0.01 MARS (burned)

//! Structural bounds against CPU and memory DoS.
inline constexpr size_t MAX_REVEAL_SET_LEAVES{4096};
inline constexpr size_t MAX_MERKLE_DEPTH{12};
inline constexpr size_t MAX_BIP32_PATH_DEPTH{8};
inline constexpr size_t MIN_SEED_SIZE{16};
inline constexpr size_t MAX_SEED_SIZE{64};
inline constexpr size_t BIP32_NODE_SECRET_SIZE{64}; // 32B privkey || 32B chaincode
inline constexpr size_t MAX_CLAIMS_PER_TX{4096};
inline constexpr size_t MAX_MRR_PAYLOAD_SIZE{100000};
inline constexpr size_t MAX_BLOCK_RESCUE_DERIVATIONS{8192};
inline constexpr uint32_t BIP32_HARDENED_BIT{0x80000000U};

//! Rescue secret types (spec section 3.1).
inline constexpr uint8_t SECRET_KEY{0x01};
inline constexpr uint8_t SECRET_BIP32_NODE{0x02};
inline constexpr uint8_t SECRET_BIP32_SEED{0x03};

//! Single indexed MRC commitment entry for an AID.
struct RescueCommitment {
    int32_t height{0};
    uint32_t tx_pos{0};
    uint32_t vout_pos{0};
    uint256 sdp;
    uint256 root;

    SERIALIZE_METHODS(RescueCommitment, obj)
    {
        READWRITE(obj.height, obj.tx_pos, obj.vout_pos, obj.sdp, obj.root);
    }

    bool operator==(const RescueCommitment& other) const = default;
};

//! Persistent consensus state tracked per AID in RescueDB.
struct RescueAidState {
    //! Commitments ordered strictly by (height, tx_pos, vout_pos).
    std::vector<RescueCommitment> commitments;
    //! Once an AID is revealed in a confirmed block, it is bound to
    //! commitments[consumed_index] until that commitment expires, and later
    //! commitments for the same AID are ignored forever.
    bool consumed{false};
    int32_t consumed_height{0};
    uint32_t consumed_index{0};

    SERIALIZE_METHODS(RescueAidState, obj)
    {
        READWRITE(obj.commitments, obj.consumed, obj.consumed_height, obj.consumed_index);
    }

    bool Empty() const { return commitments.empty() && !consumed; }
};

//! Undo record reverting all RescueDB mutations applied by a single block.
//! Always persisted (even for blocks with no commitments/consumptions) so
//! SyncRescueDB can unwind an unindexed tip after an unclean shutdown.
struct RescueBlockUndo {
    //! Logical previous rescue-DB best block hash (uint256{} at min_rescue_height).
    uint256 prev_block_hash;
    //! AIDs that received a commitment append, in exact connect order.
    //! Disconnect pops the tail commitment in reverse order.
    std::vector<uint256> appended_aids;
    //! AIDs that transitioned consumed: false -> true in this block.
    std::vector<uint256> newly_consumed_aids;

    SERIALIZE_METHODS(RescueBlockUndo, obj)
    {
        READWRITE(obj.prev_block_hash, obj.appended_aids, obj.newly_consumed_aids);
    }

    bool Empty() const { return appended_aids.empty() && newly_consumed_aids.empty(); }
};

//! In-memory delta collected while validating a block before committing to RescueDB.
struct RescueBlockDelta {
    struct AppendedCommitment {
        uint256 aid;
        RescueCommitment commitment;
    };
    std::vector<AppendedCommitment> appended;
    //! First-time consumption per AID in this block: aid -> consumed_index.
    std::map<uint256, uint32_t> newly_consumed;

    bool Empty() const { return appended.empty() && newly_consumed.empty(); }
};

//! Decoded claim inside an MRR v1 rescue-data output (spec section 3.5).
struct RescueClaim {
    uint8_t type{0};
    std::vector<unsigned char> secret;
    std::vector<uint256> merkle_proof;
    std::vector<uint32_t> input_indices;
    //! Populated only for types 0x02 and 0x03 (parallel to input_indices).
    std::vector<std::vector<uint32_t>> paths;
};

//! Compute TaggedHash("Marscoin/Rescue/leaf", ...) excluding scriptSig, witnesses,
//! and the MRR rescue-data output at mrr_vout_index (if < tx.vout.size()).
uint256 ComputeRevealDigest(const CTransaction& tx, size_t mrr_vout_index);

//! Compute TaggedHash("Marscoin/Rescue/node", min(a,b) || max(a,b)) comparing raw bytes.
uint256 ComputeMerkleNode(const uint256& a, const uint256& b);

//! Fold a sorted Merkle inclusion proof up to the reveal-set root R.
uint256 ComputeMerkleRootFromProof(const uint256& leaf, Span<const uint256> proof);

//! Build a sorted binary Merkle tree with odd-leaf promotion; returns (root, leaf -> proof).
//! Returns std::nullopt if leaves is empty or exceeds MAX_REVEAL_SET_LEAVES.
struct MerkleTreeResult {
    uint256 root;
    std::vector<std::pair<uint256, std::vector<uint256>>> proofs;
};
std::optional<MerkleTreeResult> BuildSortedMerkleTree(std::vector<uint256> leaves);

//! Compute AID = TaggedHash("Marscoin/Rescue/aid", type || secret).
uint256 ComputeAid(uint8_t secret_type, Span<const unsigned char> secret);

//! Compute SDP = TaggedHash("Marscoin/Rescue/sdp", type || secret || root).
uint256 ComputeSdp(uint8_t secret_type, Span<const unsigned char> secret, const uint256& root);

//! Pre-hashed TaggedHash("Marscoin/Rescue/sdp", type || secret) prefix state so scanning
//! multiple candidate commitments hashes the (up to 10 KB) secret once per lookup instead
//! of once per candidate commitment. Cleanses internal SHA-256 buffer on destruction.
class SdpHasher
{
private:
    HashWriter m_prefix;

public:
    SdpHasher(uint8_t secret_type, Span<const unsigned char> secret);
    ~SdpHasher();
    SdpHasher(const SdpHasher&) = delete;
    SdpHasher& operator=(const SdpHasher&) = delete;

    uint256 Finalize(const uint256& root) const;
};

//! Build canonical 103-byte OP_RETURN <"MRC\x01" || AID || SDP || R>.
CScript BuildCommitmentScript(const uint256& aid, const uint256& sdp, const uint256& root);

//! True iff scriptPubKey is an exact canonical 103-byte MRC v1 output script.
bool IsCommitmentScript(const CScript& scriptPubKey);

//! Parse a valid MRC v1 commitment output (requires txout.nValue >= min_burn).
bool ParseCommitmentOutput(const CTxOut& txout, CAmount min_burn, uint256& aid_out, uint256& sdp_out, uint256& root_out);

//! True iff scriptPubKey is an OP_RETURN carrying minimal <=520B pushes starting with "MRR\x01".
bool IsRevealScript(const CScript& scriptPubKey);

//! Extract the concatenated MRR v1 payload bytes from a canonical chunked OP_RETURN script.
bool ExtractRevealPayload(const CScript& scriptPubKey, std::vector<unsigned char>& payload_out);

//! Build an OP_RETURN script chunking payload into <=520-byte canonical pushes.
CScript BuildRevealScript(Span<const unsigned char> payload);

//! Encode claims into canonical MRR v1 payload bytes.
std::vector<unsigned char> EncodeRevealPayload(Span<const RescueClaim> claims);

//! Strictly decode canonical MRR v1 payload bytes.
bool DecodeRevealPayload(Span<const unsigned char> payload, std::vector<RescueClaim>& claims_out, std::string& error);

//! Expiry height max(commit_height, H_bg) + E, or std::nullopt while H_bg == 0 (pre-emptive).
std::optional<int> CommitmentExpiryHeight(int commit_height, const Consensus::Params& params);

//! True iff a commitment created at commit_height has expired at at_height.
bool IsCommitmentExpired(int commit_height, int at_height, const Consensus::Params& params);

//! Predicate verifying whether a candidate commitment is authentic for the revealed secret X
//! (i.e., c.sdp == ComputeSdp(type, X, c.root)), neutralizing blind AID squatting (H1).
using CommitmentAuthFn = std::function<bool(const RescueCommitment&)>;

//! Return the active commitment for an AID at at_height (spec section 3.4), or std::nullopt.
//! When is_authentic is provided, returns the earliest unexpired commitment satisfying is_authentic.
//! If index_out is non-null and a commitment is returned, writes its index in state.commitments.
std::optional<RescueCommitment> FindActiveCommitment(
    const RescueAidState& state,
    int at_height,
    const Consensus::Params& params,
    size_t* index_out = nullptr,
    const CommitmentAuthFn& is_authentic = nullptr);

//! True iff prev_spk is a legacy script restricted by break-glass rule B1
//! (P2PK, P2PKH, bare multisig, P2SH, P2WPKH, P2WSH, P2TR).
bool IsLegacyScriptRequiringRescue(const CScript& scriptPubKey);

//! Shared predicate reused for break-glass and future scheduled sunset freezes.
bool RequiresRescueSpend(const CTxOut& prevout, int spend_height, const Consensus::Params& params);

//! Break-glass rule B2: true iff a newly created output is P2WPQH or OP_RETURN (NULL_DATA).
bool IsOutputAllowedUnderBreakGlass(const CTxOut& txout);

//! True iff txout.scriptPubKey is native P2WPQH (witness v2, 32-byte program).
bool IsP2WPQHScript(const CScript& scriptPubKey);

//! Verify type 0x01 key/script secret against a hashed prevout scriptPubKey.
bool VerifyKeySecretMatch(Span<const unsigned char> secret, const CScript& prev_spk);

//! Verify type 0x02 (hardened node) or 0x03 (seed) secret along path against prev_spk.
//! Increments derivation_steps_used by the number of BIP32 steps executed and fails if
//! derivation_steps_used would exceed max_derivation_steps.
bool VerifyDerivationSecretMatch(
    uint8_t secret_type,
    Span<const unsigned char> secret,
    Span<const uint32_t> path,
    const CScript& prev_spk,
    size_t& derivation_steps_used,
    size_t max_derivation_steps = MAX_BLOCK_RESCUE_DERIVATIONS);

//! O(log N) lookup result for an AID's active commitment at a given spend height.
struct AidActiveLookupResult {
    bool found{false};
    bool consumed_in_db{false};
    bool has_unexpired{false};
    std::optional<RescueCommitment> active;
    uint32_t active_index{0};
};

using AidLookupFn = std::function<std::optional<RescueAidState>(const uint256& aid)>;
using ActiveAidLookupFn = std::function<AidActiveLookupResult(
    const uint256& aid,
    std::optional<uint32_t> override_consumed_index,
    const CommitmentAuthFn& is_authentic)>;
using PrevoutLookupFn = std::function<const CTxOut&(size_t input_index)>;

//! Validate break-glass rules B1 and B2 (and any MRR v1 reveal claims) for a non-coinbase
//! transaction at spend_height using O(log N) active-commitment lookups.
//! skip_secret_verification may ONLY be set true by post-connect mempool eviction sweeps on
//! transactions whose secrets were already verified on mempool admission (M6).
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
    bool skip_secret_verification = false);

//! Convenience overload using full AidLookupFn (used by unit tests).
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
    bool skip_secret_verification = false);

//! Collect all valid MRC v1 commitment outputs from a block at height >= nRescueHeight.
void CollectBlockCommitments(
    const std::vector<CTransactionRef>& vtx,
    int block_height,
    CAmount min_burn,
    RescueBlockDelta& delta);

} // namespace rescue

#endif // BITCOIN_CONSENSUS_RESCUE_H
