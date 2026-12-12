// Copyright (c) 2026 The Marscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "randomx_wrapper.h"

#include "crypto/randomx_vendor/src/randomx.h"

#include <atomic>

namespace randomx {

namespace {

std::atomic<bool> g_fail_init_for_test{false};
std::atomic<bool> g_fail_hash_for_test{false};

randomx_flags BuildFlags(const bool allow_jit)
{
    randomx_flags flags = randomx_get_flags();
    flags = static_cast<randomx_flags>(flags | RANDOMX_FLAG_V2);
    flags = static_cast<randomx_flags>(flags & ~RANDOMX_FLAG_FULL_MEM);
    if (!allow_jit) {
        flags = static_cast<randomx_flags>(flags & ~RANDOMX_FLAG_JIT);
    }
    return flags;
}

} // namespace

bool InitCache(CacheHandle& cache, Span<const unsigned char> key, std::string& error)
{
    if (g_fail_init_for_test.load(std::memory_order_relaxed)) {
        ReleaseCache(cache);
        error = "Injected RandomX InitCache failure";
        return false;
    }
    if (key.empty()) {
        ReleaseCache(cache);
        error = "RandomX cache key cannot be empty";
        return false;
    }

    // Copy key before releasing in case caller aliased cache.key.
    std::vector<unsigned char> key_copy(key.begin(), key.end());
    ReleaseCache(cache);

    randomx_cache* vm_cache = nullptr;
    randomx_vm* vm = nullptr;
    for (const bool allow_jit : {true, false}) {
        const randomx_flags flags = BuildFlags(allow_jit);
        vm_cache = randomx_alloc_cache(flags);
        if (vm_cache == nullptr) {
            continue;
        }
        randomx_init_cache(vm_cache, key_copy.data(), key_copy.size());
        vm = randomx_create_vm(flags, vm_cache, nullptr);
        if (vm != nullptr) {
            break;
        }
        randomx_release_cache(vm_cache);
        vm_cache = nullptr;
    }
    if (vm_cache == nullptr || vm == nullptr) {
        error = "Unable to initialize RandomX cache and VM";
        return false;
    }

    cache.key = std::move(key_copy);
    cache.cache = vm_cache;
    cache.vm = vm;
    cache.initialized = true;
    error.clear();
    return true;
}

bool HashOnce(CacheHandle& cache, Span<const unsigned char> input, std::array<unsigned char, 32>& hash_out, std::string& error)
{
    if (g_fail_hash_for_test.load(std::memory_order_relaxed)) {
        error = "Injected RandomX HashOnce failure";
        return false;
    }
    if (!cache.initialized) {
        error = "RandomX cache is not initialized";
        return false;
    }

    if (input.empty()) {
        error = "RandomX input cannot be empty";
        return false;
    }

    static_assert(RANDOMX_FLAG_V2 == 128, "Unexpected RandomX v2 flag value");
    randomx_vm* vm = reinterpret_cast<randomx_vm*>(cache.vm);
    if (vm == nullptr) {
        error = "RandomX VM handle is missing";
        return false;
    }

    randomx_calculate_hash(vm, input.data(), input.size(), hash_out.data());

    error.clear();
    return true;
}

void ReleaseCache(CacheHandle& cache)
{
    if (cache.vm != nullptr) {
        randomx_destroy_vm(reinterpret_cast<randomx_vm*>(cache.vm));
        cache.vm = nullptr;
    }
    if (cache.cache != nullptr) {
        randomx_release_cache(reinterpret_cast<randomx_cache*>(cache.cache));
        cache.cache = nullptr;
    }
    cache.key.clear();
    cache.initialized = false;
}

void SetFailureInjectionForTesting(bool fail_init, bool fail_hash)
{
    g_fail_init_for_test.store(fail_init, std::memory_order_relaxed);
    g_fail_hash_for_test.store(fail_hash, std::memory_order_relaxed);
}

} // namespace randomx
