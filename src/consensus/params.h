// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_PARAMS_H
#define BITCOIN_CONSENSUS_PARAMS_H

#include <uint256.h>

#include <chrono>
#include <limits>
#include <map>
#include <set>
#include <utility>
#include <vector>

namespace Consensus {

/**
 * A buried deployment is one where the height of the activation has been hardcoded into
 * the client implementation long after the consensus change has activated. See BIP 90.
 */
enum BuriedDeployment : int16_t {
    // buried deployments get negative values to avoid overlap with DeploymentPos
    DEPLOYMENT_HEIGHTINCB = std::numeric_limits<int16_t>::min(),
    DEPLOYMENT_CLTV,
    DEPLOYMENT_DERSIG,
    DEPLOYMENT_CSV,
    DEPLOYMENT_SEGWIT,
    DEPLOYMENT_FREEZE, // Freeze of the listed stolen and abandoned outpoints (2026)
};
constexpr bool ValidDeployment(BuriedDeployment dep) { return dep <= DEPLOYMENT_FREEZE; }

enum DeploymentPos : uint16_t {
    DEPLOYMENT_TESTDUMMY,
    DEPLOYMENT_TAPROOT, // Deployment of Schnorr/Taproot (BIPs 340-342)
    // NOTE: Also add new deployments to VersionBitsDeploymentInfo in deploymentinfo.cpp
    MAX_VERSION_BITS_DEPLOYMENTS
};
constexpr bool ValidDeployment(DeploymentPos dep) { return dep < MAX_VERSION_BITS_DEPLOYMENTS; }

/**
 * Struct for each individual consensus rule change using BIP9.
 */
struct BIP9Deployment {
    /** Bit position to select the particular bit in nVersion. */
    int bit{28};
    /** Start MedianTime for version bits miner confirmation. Can be a date in the past */
    int64_t nStartTime{NEVER_ACTIVE};
    /** Timeout/expiry MedianTime for the deployment attempt. */
    int64_t nTimeout{NEVER_ACTIVE};
    /** If lock in occurs, delay activation until at least this block
     *  height.  Note that activation will only occur on a retarget
     *  boundary.
     */
    int min_activation_height{0};

    /** Constant for nTimeout very far in the future. */
    static constexpr int64_t NO_TIMEOUT = std::numeric_limits<int64_t>::max();

    /** Special value for nStartTime indicating that the deployment is always active.
     *  This is useful for testing, as it means tests don't need to deal with the activation
     *  process (which takes at least 3 BIP9 intervals). Only tests that specifically test the
     *  behaviour during activation cannot use this. */
    static constexpr int64_t ALWAYS_ACTIVE = -1;

    /** Special value for nStartTime indicating that the deployment is never active.
     *  This is useful for integrating the code changes for a new feature
     *  prior to deploying it on some or all networks. */
    static constexpr int64_t NEVER_ACTIVE = -2;
};

/**
 * Parameters that influence chain consensus.
 */
struct Params {
    uint256 hashGenesisBlock;
    int nSubsidyHalvingInterval;
    /**
     * Hashes of blocks that
     * - are known to be consensus valid, and
     * - buried in the chain, and
     * - fail if the default script verify flags are applied.
     */
    std::map<uint256, uint32_t> script_flag_exceptions;
    /** Block height and hash at which BIP34 becomes active */
    int BIP34Height;
    uint256 BIP34Hash;
    /** Block height at which BIP65 becomes active */
    int BIP65Height;
    /** Block height at which BIP66 becomes active */
    int BIP66Height;
    /** Block height at which CSV (BIP68, BIP112 and BIP113) becomes active */
    int CSVHeight;
    /** Block height at which Segwit (BIP141, BIP143 and BIP147) becomes active.
     * Note that segwit v0 script rules are enforced on all blocks except the
     * BIP 16 exception blocks. */
    int SegwitHeight;
    /** Block height from which a transaction spending an outpoint in
     * frozen_outpoints is invalid. Never on networks without a freeze. */
    int FreezeHeight{std::numeric_limits<int>::max()};
    /** The frozen outpoints as (txid, output index). The list is closed: it is
     * fixed in the release and nothing adds to it at run time. */
    std::set<std::pair<uint256, uint32_t>> frozen_outpoints;
    /** Don't warn about unknown BIP 9 activations below this height.
     * This prevents us from warning about the CSV and segwit activations. */
    int MinBIP9WarningHeight;
    /**
     * Minimum blocks including miner confirmation of the total of 2016 blocks in a retargeting period,
     * (nPowTargetTimespan / nPowTargetSpacing) which is also used for BIP9 deployments.
     * Examples: 1916 for 95%, 1512 for testchains.
     */
    uint32_t nRuleChangeActivationThreshold;
    uint32_t nMinerConfirmationWindow;
    BIP9Deployment vDeployments[MAX_VERSION_BITS_DEPLOYMENTS];
    /** Proof of work parameters */
    uint256 powLimit;
    bool fPowAllowMinDifficultyBlocks;
    int64_t nMinDifficultySince;
    /**
      * Enfore BIP94 timewarp attack mitigation. On testnet4 this also enforces
      * the block storm mitigation.
      */
    bool enforce_BIP94;
    bool fPowNoRetargeting;
    bool fPowUseRandomX{false};
    /**
     * RandomX key binding (doc/quantum-randomx-key-binding-v1.md). From this
     * height on, a RandomX chain keys each block with the hash of an earlier
     * block of its own chain, chosen every nRandomXSeedEpoch blocks with a lag
     * of nRandomXSeedLag, and merged-mined (auxpow) blocks are invalid. Below
     * it the key is the hashed header's hashPrevBlock.
     */
    int nRandomXKeyBindingHeight{std::numeric_limits<int>::max()};
    int nRandomXSeedEpoch{2048};
    int nRandomXSeedLag{64};
    bool IsRandomXKeyBound(int height) const { return fPowUseRandomX && height >= nRandomXKeyBindingHeight; }
    /** Use ASERT (anchored at nASERTAnchor) at every height instead of mainnet's height schedule. */
    bool fPowAlwaysAsert{false};
    int64_t nPowTargetSpacing;
    int64_t nPowTargetTimespan;
    int64_t nASERTAnchor{0};
    int64_t nASERTHalfLife{0};
    int64_t nASERTSpacing{0};
    std::chrono::seconds PowTargetSpacing() const
    {
        return std::chrono::seconds{nPowTargetSpacing};
    }
    int64_t DifficultyAdjustmentInterval() const { return nPowTargetTimespan / nPowTargetSpacing; }
    /** The best chain should have at least this much work */
    uint256 nMinimumChainWork;
    /** By default assume that the signatures in ancestors of this block are valid */
    uint256 defaultAssumeValid;

    /**
     * If true, witness commitments contain a payload equal to a Bitcoin Script solution
     * to the signet challenge. See BIP325.
     */
    bool signet_blocks{false};
    std::vector<uint8_t> signet_challenge;

    int DeploymentHeight(BuriedDeployment dep) const
    {
        switch (dep) {
        case DEPLOYMENT_HEIGHTINCB:
            return BIP34Height;
        case DEPLOYMENT_CLTV:
            return BIP65Height;
        case DEPLOYMENT_DERSIG:
            return BIP66Height;
        case DEPLOYMENT_CSV:
            return CSVHeight;
        case DEPLOYMENT_SEGWIT:
            return SegwitHeight;
        case DEPLOYMENT_FREEZE:
            return FreezeHeight;
        } // no default case, so the compiler can warn about missing cases
        return std::numeric_limits<int>::max();
    }

    /** Adaptive Block Weight Limit activation height. 0 = not activated. */
    int nABWLActivationHeight{0};

    /**
     * Post-quantum witness v2 (P2WPQH) activation height. 0 = not activated.
     * A buried height rather than a BIP9 deployment: the auxpow chain ID
     * occupies the upper version bits, so merged-mined blocks can't signal.
     */
    int nPQWitnessActivationHeight{0};

    /**
     * Whether post-quantum witness v2 (P2WPQH) spends are verified by consensus
     * in a block at the given height. Wallet safety checks use the same
     * function, so changing the activation rule here updates both.
     */
    bool IsPQWitnessActive(int height) const
    {
        return nPQWitnessActivationHeight > 0 && height >= nPQWitnessActivationHeight;
    }

    /**
     * Emergency rescue commitment indexing activation height (H_r, WO-013 / MQ-36).
     * 0 = inactive. Ships alongside nPQWitnessActivationHeight so holders can post
     * pre-emptive MRC commitments before any emergency.
     */
    int nRescueHeight{0};

    /**
     * Break-glass soft-fork activation height (H_bg, WO-014 / MQ-38).
     * ALWAYS 0 in normal releases; set only by an emergency release (tip + L).
     */
    int nBreakGlassHeight{0};

    /** Locked Emergency Rescue timing & burn parameters (doc/quantum-emergency-rescue-v1.md, D-08). */
    int nRescueRevealDelay{720};          //!< D: blocks between commitment and reveal (~24.6 h)
    int nRescueCommitLifetime{63000};     //!< E: blocks after max(c, H_bg) until expiry (~89.7 d)
    int nRescueKeyGracePeriod{10080};     //!< W: grace blocks after H_bg before type 0x01 (~14.3 d)
    int nRescueBreakGlassLead{1440};      //!< L: emergency lead time (~2 d); mempool cutoff = L/10
    int64_t nRescueCommitBurn{1000000};   //!< Minimum burned value per MRC output (0.01 MARS)

    bool IsRescueActive(int height) const
    {
        return nRescueHeight > 0 && height >= nRescueHeight;
    }

    bool IsBreakGlassActive(int height) const
    {
        return nBreakGlassHeight > 0 && height >= nBreakGlassHeight;
    }

    bool IsBreakGlassMempoolCutoff(int next_height) const
    {
        if (nBreakGlassHeight <= 0) return false;
        const int cutoff_lead = nRescueBreakGlassLead / 10;
        return next_height >= nBreakGlassHeight - cutoff_lead;
    }

    /** Auxpow parameters */
    int32_t nAuxpowChainId;
    int nAuxpowStartHeight;
    bool fStrictChainId;
    int nLegacyBlocksBefore; // -1 for "always allow"

    /**
     * Check whether or not minimum difficulty blocks are allowed
     * with the given time stamp.
     * @param nBlockTime Time of the block with minimum difficulty.
     * @return True if it is allowed to have minimum difficulty.
     */
    bool AllowMinDifficultyBlocks(int64_t nBlockTime) const
    {
        if (!fPowAllowMinDifficultyBlocks)
            return false;
        return nBlockTime > nMinDifficultySince;
    }

    /**
     * Check whether or not to allow legacy blocks at the given height.
     * @param nHeight Height of the block to check.
     * @return True if it is allowed to have a legacy version.
     */
    bool AllowLegacyBlocks(unsigned nHeight) const
    {
        if (nLegacyBlocksBefore < 0)
            return true;
        return static_cast<int> (nHeight) < nLegacyBlocksBefore;
    }
};

} // namespace Consensus

#endif // BITCOIN_CONSENSUS_PARAMS_H
