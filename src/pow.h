// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_POW_H
#define BITCOIN_POW_H

#include <consensus/params.h>

#include <optional>
#include <stdint.h>

class CBlockHeader;
class CBlockIndex;
class CPureBlockHeader;
class uint256;

unsigned int GetNextWorkRequired(const CBlockIndex* pindexLast, const CBlockHeader *pblock, const Consensus::Params&);
unsigned int CalculateNextWorkRequired(const CBlockIndex* pindexLast, int64_t nFirstBlockTime, const Consensus::Params&);

/** Check whether a compact target nBits is valid and within params.powLimit. */
bool IsValidCompactTarget(unsigned int nBits, const Consensus::Params& params);
/** Check whether a block hash satisfies the proof-of-work requirement specified by nBits */
bool CheckProofOfWork(uint256 hash, unsigned int nBits, const Consensus::Params&);
bool CheckProofOfWorkImpl(uint256 hash, unsigned int nBits, const Consensus::Params&);
/** Return false if these consensus params need a proof-of-work algorithm this build lacks. */
bool IsProofOfWorkSupported(const Consensus::Params& params);
/** Compute the proof-of-work hash, or std::nullopt if it cannot be computed. */
/** Which RandomX cache to hash with. Local mining has its own, so grinding
 *  never blocks the validation of headers and blocks from peers. */
enum class PowHashCache { VALIDATION, MINING };
std::optional<uint256> GetProofOfWorkHash(const CPureBlockHeader& header, const Consensus::Params& params, PowHashCache cache = PowHashCache::VALIDATION);
/** RandomX hash of a header with an explicit key; nullopt if it can't be computed. */
std::optional<uint256> GetRandomXHash(const CPureBlockHeader& header, const uint256& key, PowHashCache cache = PowHashCache::VALIDATION);
/** Height of the block whose hash keys RandomX for a block at `height` under key binding. */
int RandomXSeedHeight(int height, const Consensus::Params& params);
/** RandomX key, under key binding, for the block that extends `prev`. */
uint256 GetRandomXSeedKey(const CBlockIndex& prev, const Consensus::Params& params);
/** Proof-of-work check of a header's own RandomX hash with an explicit key. */
bool CheckProofOfWorkWithKey(const CPureBlockHeader& header, unsigned int nBits, const uint256& key, const Consensus::Params& params, PowHashCache cache = PowHashCache::VALIDATION);
bool CheckProofOfWork(const CPureBlockHeader& header, unsigned int nBits, const Consensus::Params& params, PowHashCache cache = PowHashCache::VALIDATION);

/**
 * Return false if the proof-of-work requirement specified by new_nbits at a
 * given height is not possible, given the proof-of-work on the prior block as
 * specified by old_nbits.
 *
 * This function only checks that the new value is within a factor of 4 of the
 * old value for blocks at the difficulty adjustment interval, and otherwise
 * requires the values to be the same.
 *
 * Always returns true on networks where min difficulty blocks are allowed,
 * such as regtest/testnet.
 */
bool PermittedDifficultyTransition(const Consensus::Params& params, int64_t height, uint32_t old_nbits, uint32_t new_nbits);

#endif // BITCOIN_POW_H
