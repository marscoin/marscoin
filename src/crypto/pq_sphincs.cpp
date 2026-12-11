// Copyright (c) 2026 The Marscoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/pq_sphincs.h>

#include <crypto/slhdsa/slh_dsa.h>
#include <support/cleanse.h>

#include <algorithm>
#include <array>

namespace pq::sphincs {

namespace {

const slh_param_t* Params(const ParameterSet parameter_set)
{
    switch (parameter_set) {
    case ParameterSet::SLH_DSA_SHA2_128S:
        return &slh_dsa_sha2_128s;
    }
    return nullptr;
}

const uint8_t* SigningContextData()
{
    return reinterpret_cast<const uint8_t*>(P2WPQH_SIGNING_CONTEXT.data());
}

} // namespace

bool GenerateKeypairFromSeeds(const ParameterSet parameter_set, const Span<const unsigned char> sk_seed, const Span<const unsigned char> sk_prf,
                              const Span<const unsigned char> pk_seed, std::vector<unsigned char>& public_key,
                              std::vector<unsigned char>& private_key, std::string& error)
{
    public_key.clear();
    private_key.clear();

    const ParamSetInfo* info = GetParamSetInfo(parameter_set);
    const slh_param_t* params = Params(parameter_set);
    if (info == nullptr || params == nullptr) {
        error = "Unsupported SPHINCS+ parameter set";
        return false;
    }
    if (sk_seed.size() != info->seed_size || sk_prf.size() != info->seed_size ||
        pk_seed.size() != info->seed_size) {
        error = "Invalid SLH-DSA seed length";
        return false;
    }

    public_key.resize(slh_pk_sz(params));
    private_key.resize(slh_sk_sz(params));
    slh_keygen_internal(private_key.data(), public_key.data(), sk_seed.data(), sk_prf.data(), pk_seed.data(), params);

    error.clear();
    return true;
}

bool SignMessageWithRandomness(const ParameterSet parameter_set, const Span<const unsigned char> private_key, const Span<const unsigned char> message,
                               const Span<const unsigned char> additional_randomness, std::vector<unsigned char>& payload_out,
                               std::string& error)
{
    payload_out.clear();

    if (private_key.empty()) {
        error = "Private key payload is empty";
        return false;
    }
    if (message.empty()) {
        error = "Message payload is empty";
        return false;
    }

    const ParamSetInfo* info = GetParamSetInfo(parameter_set);
    const slh_param_t* params = Params(parameter_set);
    if (info == nullptr || params == nullptr) {
        error = "Unsupported SPHINCS+ parameter set";
        return false;
    }
    if (private_key.size() != slh_sk_sz(params)) {
        error = "Invalid SPHINCS+ private key length";
        return false;
    }
    if (!additional_randomness.empty() && additional_randomness.size() != info->seed_size) {
        error = "Invalid SLH-DSA signing randomness length";
        return false;
    }

    std::vector<unsigned char> signature(slh_sig_sz(params));
    const size_t signature_len = slh_sign(signature.data(), message.data(), message.size(),
                                          SigningContextData(), P2WPQH_SIGNING_CONTEXT.size(), private_key.data(),
                                          additional_randomness.empty() ? nullptr : additional_randomness.data(), params);
    if (signature_len != signature.size()) {
        memory_cleanse(signature.data(), signature.size());
        error = "Failed to compute SLH-DSA signature";
        return false;
    }

    // Self-verify before releasing signature (FIPS 205 fault-attack defense-in-depth, L7).
    // A SLH-DSA secret key ends with its public key (PK.seed || PK.root).
    const Span<const unsigned char> pk_in_sk = private_key.last(info->public_key_size);
    if (slh_verify(message.data(), message.size(), signature.data(), signature.size(),
                   SigningContextData(), P2WPQH_SIGNING_CONTEXT.size(), pk_in_sk.data(), params) != 1) {
        memory_cleanse(signature.data(), signature.size());
        error = "SLH-DSA signature self-verification failed";
        return false;
    }

    payload_out.assign(1, static_cast<unsigned char>(parameter_set));
    payload_out.insert(payload_out.end(), signature.begin(), signature.end());
    memory_cleanse(signature.data(), signature.size());

    const std::string format_error = ValidateSignatureEncoding(payload_out);
    if (!format_error.empty()) {
        memory_cleanse(payload_out.data(), payload_out.size());
        payload_out.clear();
        error = format_error;
        return false;
    }

    error.clear();
    return true;
}

bool SelfTest(std::string& error)
{
    // NIST ACVP SLH-DSA-SHA2-128s keyGen tgId 1 tcId 1 (L6 startup self-test).
    // Exercises SHA-256, WOTS+, XMSS, and host endianness (plat_local.h).
    static constexpr std::array<unsigned char, 16> sk_seed{
        0xac, 0x37, 0x9f, 0x04, 0x7f, 0xaa, 0xb2, 0x00, 0x4f, 0x3a, 0xe3, 0x23, 0x50, 0xac, 0x9a, 0x3d};
    static constexpr std::array<unsigned char, 16> sk_prf{
        0x82, 0x9f, 0xff, 0x0a, 0xa5, 0x9e, 0x95, 0x6a, 0x87, 0xf3, 0x97, 0x1c, 0x4d, 0x58, 0xe7, 0x10};
    static constexpr std::array<unsigned char, 16> pk_seed{
        0x05, 0x66, 0xd2, 0x40, 0xcc, 0x51, 0x98, 0x34, 0x32, 0x2e, 0xaf, 0xbc, 0xc7, 0x3c, 0x79, 0xf5};
    static constexpr std::array<unsigned char, 32> expected_pk{
        0x05, 0x66, 0xd2, 0x40, 0xcc, 0x51, 0x98, 0x34, 0x32, 0x2e, 0xaf, 0xbc, 0xc7, 0x3c, 0x79, 0xf5,
        0xa4, 0xb8, 0x4f, 0x02, 0xe8, 0xbf, 0x0c, 0xbd, 0x54, 0x01, 0x7b, 0x2d, 0x3c, 0x49, 0x4b, 0x57};

    std::vector<unsigned char> pk, sk;
    const bool kg_ok = GenerateKeypairFromSeeds(ParameterSet::SLH_DSA_SHA2_128S, sk_seed, sk_prf, pk_seed, pk, sk, error);
    if (!sk.empty()) memory_cleanse(sk.data(), sk.size());
    if (!kg_ok) {
        error = "SLH-DSA self-test keygen failed: " + error;
        return false;
    }
    if (pk.size() != expected_pk.size() || !std::equal(pk.begin(), pk.end(), expected_pk.begin())) {
        error = "SLH-DSA self-test KAT public key mismatch (check endianness/build)";
        return false;
    }

    // Fail-closed verification check on an all-zero signature payload.
    static constexpr std::array<unsigned char, 32> msg{};
    std::vector<unsigned char> bogus_payload(1 + SPHINCS_SIGNATURE_SIZE_SHA2_128S, 0x00);
    bogus_payload[0] = static_cast<unsigned char>(ParameterSet::SLH_DSA_SHA2_128S);
    std::string verify_err;
    if (VerifyMessage(ParameterSet::SLH_DSA_SHA2_128S, pk, msg, bogus_payload, verify_err)) {
        error = "SLH-DSA self-test accepted an invalid all-zero signature";
        return false;
    }

    error.clear();
    return true;
}

bool VerifyMessage(const ParameterSet parameter_set, const Span<const unsigned char> public_key, const Span<const unsigned char> message, const Span<const unsigned char> payload, std::string& error)
{
    if (public_key.empty()) {
        error = "Public key payload is empty";
        return false;
    }
    if (message.empty()) {
        error = "Message payload is empty";
        return false;
    }

    const std::string format_error = ValidateSignatureEncoding(payload);
    if (!format_error.empty()) {
        error = format_error;
        return false;
    }

    if (payload.front() != static_cast<unsigned char>(parameter_set)) {
        error = "Signature parameter set does not match verifier expectation";
        return false;
    }

    const slh_param_t* params = Params(parameter_set);
    if (params == nullptr) {
        error = "Unsupported SPHINCS+ parameter set";
        return false;
    }
    if (public_key.size() != slh_pk_sz(params)) {
        error = "Invalid SPHINCS+ public key length";
        return false;
    }

    const Span<const unsigned char> signature = payload.subspan(1);
    if (slh_verify(message.data(), message.size(), signature.data(), signature.size(),
                   SigningContextData(), P2WPQH_SIGNING_CONTEXT.size(), public_key.data(), params) != 1) {
        error = "SPHINCS+ signature verification failed";
        return false;
    }

    error.clear();
    return true;
}

} // namespace pq::sphincs
