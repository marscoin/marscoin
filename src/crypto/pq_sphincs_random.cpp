// Copyright (c) 2026 The Marscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/pq_sphincs.h>

#include <random.h>
#include <support/allocators/secure.h>
#include <support/cleanse.h>

#include <vector>

namespace pq::sphincs {

bool GenerateKeypair(const ParameterSet parameter_set, std::vector<unsigned char>& public_key, std::vector<unsigned char>& private_key, std::string& error)
{
    const ParamSetInfo* info = GetParamSetInfo(parameter_set);
    if (info == nullptr) {
        public_key.clear();
        private_key.clear();
        error = "Unsupported SPHINCS+ parameter set";
        return false;
    }

    // FIPS 205 slh_keygen (Algorithm 21) draws SK.seed, SK.prf and PK.seed in locked memory (L7).
    using SecureBytes = std::vector<unsigned char, secure_allocator<unsigned char>>;
    SecureBytes sk_seed(info->seed_size);
    SecureBytes sk_prf(info->seed_size);
    std::vector<unsigned char> pk_seed(info->seed_size);
    GetStrongRandBytes(Span<unsigned char>{sk_seed.data(), sk_seed.size()});
    GetStrongRandBytes(Span<unsigned char>{sk_prf.data(), sk_prf.size()});
    GetStrongRandBytes(pk_seed);
    return GenerateKeypairFromSeeds(parameter_set,
                                    Span<const unsigned char>{sk_seed.data(), sk_seed.size()},
                                    Span<const unsigned char>{sk_prf.data(), sk_prf.size()},
                                    pk_seed, public_key, private_key, error);
}

bool SignMessage(const ParameterSet parameter_set, const Span<const unsigned char> private_key, const Span<const unsigned char> message, std::vector<unsigned char>& payload_out, std::string& error)
{
    const ParamSetInfo* info = GetParamSetInfo(parameter_set);
    if (info == nullptr) {
        payload_out.clear();
        error = "Unsupported SPHINCS+ parameter set";
        return false;
    }

    // Hedged signing: fresh opt_rand in locked memory protects against fault and
    // side-channel attacks on the deterministic variant (L7).
    std::vector<unsigned char, secure_allocator<unsigned char>> additional_randomness(info->seed_size);
    GetStrongRandBytes(Span<unsigned char>{additional_randomness.data(), additional_randomness.size()});
    return SignMessageWithRandomness(parameter_set, private_key, message,
                                     Span<const unsigned char>{additional_randomness.data(), additional_randomness.size()},
                                     payload_out, error);
}

} // namespace pq::sphincs
