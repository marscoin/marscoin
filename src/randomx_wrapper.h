// Copyright (c) 2026 The Marscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_RANDOMX_WRAPPER_H
#define BITCOIN_RANDOMX_WRAPPER_H

#include "span.h"

#include <array>
#include <string>
#include <utility>
#include <vector>

namespace randomx {

struct CacheHandle;
void ReleaseCache(CacheHandle& cache);

struct CacheHandle {
    std::vector<unsigned char> key;
    void* cache{nullptr};
    void* vm{nullptr};
    bool initialized{false};

    CacheHandle() = default;
    ~CacheHandle() { ReleaseCache(*this); }

    CacheHandle(const CacheHandle&) = delete;
    CacheHandle& operator=(const CacheHandle&) = delete;

    CacheHandle(CacheHandle&& other) noexcept
        : key(std::move(other.key)),
          cache(std::exchange(other.cache, nullptr)),
          vm(std::exchange(other.vm, nullptr)),
          initialized(std::exchange(other.initialized, false))
    {
    }

    CacheHandle& operator=(CacheHandle&& other) noexcept
    {
        if (this != &other) {
            ReleaseCache(*this);
            key = std::move(other.key);
            cache = std::exchange(other.cache, nullptr);
            vm = std::exchange(other.vm, nullptr);
            initialized = std::exchange(other.initialized, false);
        }
        return *this;
    }
};

bool InitCache(CacheHandle& cache, Span<const unsigned char> key, std::string& error);
bool HashOnce(CacheHandle& cache, Span<const unsigned char> input, std::array<unsigned char, 32>& hash_out, std::string& error);

//! Test-only fault injection for exercising fail-closed PoW error paths (WO-020 / MQ-15).
void SetFailureInjectionForTesting(bool fail_init, bool fail_hash);

} // namespace randomx

#endif // BITCOIN_RANDOMX_WRAPPER_H
