// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <script/sigcache.h>

#include <crypto/sha256.h>
#include <logging.h>
#include <pubkey.h>
#include <random.h>
#include <script/interpreter.h>
#include <span.h>
#include <uint256.h>

#include <mutex>
#include <shared_mutex>
#include <vector>

SignatureCache::SignatureCache(const size_t max_size_bytes)
{
    uint256 nonce = GetRandHash();
    // We want the nonce to be 64 bytes long to force the hasher to process
    // this chunk, which makes later hash computations more efficient. We
    // just write our 32-byte entropy, and then pad with 'E' for ECDSA and
    // 'S' for Schnorr (followed by 0 bytes).
    static constexpr unsigned char PADDING_ECDSA[32] = {'E'};
    static constexpr unsigned char PADDING_SCHNORR[32] = {'S'};
    static constexpr unsigned char PADDING_PQ[32] = {'P'};
    m_salted_hasher_ecdsa.Write(nonce.begin(), 32);
    m_salted_hasher_ecdsa.Write(PADDING_ECDSA, 32);
    m_salted_hasher_schnorr.Write(nonce.begin(), 32);
    m_salted_hasher_schnorr.Write(PADDING_SCHNORR, 32);
    m_salted_hasher_pq.Write(nonce.begin(), 32);
    m_salted_hasher_pq.Write(PADDING_PQ, 32);

    const auto [num_elems, approx_size_bytes] = setValid.setup_bytes(max_size_bytes);
    LogPrintf("Using %zu MiB out of %zu MiB requested for signature cache, able to store %zu elements\n",
              approx_size_bytes >> 20, max_size_bytes >> 20, num_elems);
}

void SignatureCache::ComputeEntryECDSA(uint256& entry, const uint256& hash, const std::vector<unsigned char>& vchSig, const CPubKey& pubkey) const
{
    CSHA256 hasher = m_salted_hasher_ecdsa;
    hasher.Write(hash.begin(), 32).Write(pubkey.data(), pubkey.size()).Write(vchSig.data(), vchSig.size()).Finalize(entry.begin());
}

void SignatureCache::ComputeEntrySchnorr(uint256& entry, const uint256& hash, Span<const unsigned char> sig, const XOnlyPubKey& pubkey) const
{
    CSHA256 hasher = m_salted_hasher_schnorr;
    hasher.Write(hash.begin(), 32).Write(pubkey.data(), pubkey.size()).Write(sig.data(), sig.size()).Finalize(entry.begin());
}

void SignatureCache::ComputeEntryPQ(uint256& entry, const uint256& sighash, uint8_t param_set_id, Span<const unsigned char> pubkey, Span<const unsigned char> sig_payload) const
{
    // Length-prefixed domain-separated PQ sigcache key (WO-026 P0-M2).
    const uint32_t pk_len = static_cast<uint32_t>(pubkey.size());
    const uint32_t sig_len = static_cast<uint32_t>(sig_payload.size());
    unsigned char pk_len_le[4] = {
        static_cast<unsigned char>(pk_len & 0xff),
        static_cast<unsigned char>((pk_len >> 8) & 0xff),
        static_cast<unsigned char>((pk_len >> 16) & 0xff),
        static_cast<unsigned char>((pk_len >> 24) & 0xff),
    };
    unsigned char sig_len_le[4] = {
        static_cast<unsigned char>(sig_len & 0xff),
        static_cast<unsigned char>((sig_len >> 8) & 0xff),
        static_cast<unsigned char>((sig_len >> 16) & 0xff),
        static_cast<unsigned char>((sig_len >> 24) & 0xff),
    };
    CSHA256 hasher = m_salted_hasher_pq;
    hasher.Write(sighash.begin(), 32)
          .Write(&param_set_id, 1)
          .Write(pk_len_le, 4)
          .Write(pubkey.data(), pubkey.size())
          .Write(sig_len_le, 4)
          .Write(sig_payload.data(), sig_payload.size())
          .Finalize(entry.begin());
}

bool SignatureCache::Get(const uint256& entry, const bool erase)
{
    std::shared_lock<std::shared_mutex> lock(cs_sigcache);
    return setValid.contains(entry, erase);
}

void SignatureCache::Set(const uint256& entry)
{
    std::unique_lock<std::shared_mutex> lock(cs_sigcache);
    setValid.insert(entry);
}

bool CachingTransactionSignatureChecker::VerifyECDSASignature(const std::vector<unsigned char>& vchSig, const CPubKey& pubkey, const uint256& sighash) const
{
    uint256 entry;
    m_signature_cache.ComputeEntryECDSA(entry, sighash, vchSig, pubkey);
    if (m_signature_cache.Get(entry, !store))
        return true;
    if (!TransactionSignatureChecker::VerifyECDSASignature(vchSig, pubkey, sighash))
        return false;
    if (store)
        m_signature_cache.Set(entry);
    return true;
}

bool CachingTransactionSignatureChecker::VerifySchnorrSignature(Span<const unsigned char> sig, const XOnlyPubKey& pubkey, const uint256& sighash) const
{
    uint256 entry;
    m_signature_cache.ComputeEntrySchnorr(entry, sighash, sig, pubkey);
    if (m_signature_cache.Get(entry, !store)) return true;
    if (!TransactionSignatureChecker::VerifySchnorrSignature(sig, pubkey, sighash)) return false;
    if (store) m_signature_cache.Set(entry);
    return true;
}

bool CachingTransactionSignatureChecker::VerifyPQSignature(const uint256& sighash, uint8_t param_set_id, Span<const unsigned char> pubkey, Span<const unsigned char> sig_payload) const
{
    uint256 entry;
    m_signature_cache.ComputeEntryPQ(entry, sighash, param_set_id, pubkey, sig_payload);
    if (m_signature_cache.Get(entry, !store)) return true;
    if (!TransactionSignatureChecker::VerifyPQSignature(sighash, param_set_id, pubkey, sig_payload)) return false;
    if (store) m_signature_cache.Set(entry);
    return true;
}
