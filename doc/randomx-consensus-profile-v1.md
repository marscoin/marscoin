# RandomX Consensus Profile v1

**Status:** Active on **`marsqnet v2`** (`fPowUseRandomX = true`, `40,900+`
blocks validated across `19+` chain-bound key-rotation epochs). **Inactive on
mainnet in `v29.0` Stage 1** (`fPowUseRandomX = false`; mainnet remains Scrypt
with Litecoin AuxPoW merged mining).

*(This document supersedes the earlier non-activating "RandomX Consensus
Profile v1 (Scaffold)" draft.)*

## Purpose

- Pin an exact upstream RandomX source baseline inside the repository so nodes
  never drift across system library versions.
- Enforce `RANDOMX_FLAG_V2` deterministically across every validating and
  mining code path.
- Fail closed whenever the RandomX backend is absent or reports an allocation,
  initialization, or hashing error.

## Pinned Upstream Baseline

Defined in `src/randomx_profile.h` (`randomx::GetConsensusProfileV1()`) and
vendored under `src/crypto/randomx_vendor/`:

- **Repository:** `tevador/RandomX`
- **Tag:** `v2.0`
- **Commit:** `e0db3c4a8de36d77f50c12f7099bc37401cab88c`
- **Build flag:** `--enable-randomx-vendor` (required to run on `marsqnet`; a
  node compiled without `--enable-randomx-vendor` refuses to start on any chain
  with `fPowUseRandomX = true`).

## Required Consensus Flag Policy

- **`RANDOMX_FLAG_V2` (`128`, checked via `static_assert`) is mandatory** in
  every consensus hash calculation (`ValidateScaffoldFlags` rejects any mask
  missing `FLAG_V2` with `"RandomX v2 flag is required by consensus profile"`).
- **Light-mode verification:** `src/randomx_wrapper.cpp` clears
  `RANDOMX_FLAG_FULL_MEM` so validating nodes use the 256 MiB cache rather than
  the 2 GiB dataset. Full-dataset mode is a miner-side optimization only and
  produces identical hashes.
- **Runtime optimization flags:** `BuildFlags()` starts from
  `randomx_get_flags()` (allowing hardware AES, Argon2 SIMD, and JIT where
  supported) and automatically retries without `RANDOMX_FLAG_JIT` if cache
  allocation fails (for example under W^X restrictions). Optimization flags
  must never alter hash output.

## Wrapper, Cache Isolation & Fail-Closed Contract

- **Thin C++ wrapper (`src/randomx_wrapper.{h,cpp}`):** exposes `InitCache`,
  `HashOnce`, and `ReleaseCache` around `randomx::CacheHandle`.
- **Separated validation and mining caches (`src/pow.{h,cpp}`):**
  `GetRandomXHash(header, key, cache)` selects between
  `PowHashCache::VALIDATION` (`g_randomx_cache`) and `PowHashCache::MINING`
  (`g_randomx_mining_cache`) so local block grinding never contends with or
  evicts the block-validation cache.
- **Fail-closed return type (`std::optional<uint256>`):** `GetRandomXHash`
  returns `std::nullopt` if the vendored backend is disabled, the key or input
  is empty, cache/VM allocation fails, or `HashOnce` returns `false`. Callers
  reject the header/block rather than comparing against `uint256{}`.
- **Fault injection hook (tests only):**
  `randomx::SetFailureInjectionForTesting(bool fail_init, bool fail_hash)`
  exercises both failure paths deterministically in unit tests.

## Chain-Bound Key Schedule (`marsqnet v2`)

From activation height `nRandomXKeyBindingHeight = 1600` on `marsqnet v2`
(full specification in `doc/quantum-randomx-key-binding-v1.md`):

- **Epoch `E = 2048` blocks, lag `L = 64` blocks:**
  - `S(h) = 0` for `h <= E + L` (`h <= 2112`)
  - `S(h) = floor((h - L - 1) / E) * E` for `h > E + L` (first key change at
    height `2113`, rotating every `2048` blocks thereafter)
- **Seed key:** Hash of the ancestor block at height `S(h)` on the chain being
  extended (`RandomXSeedHeight` / `GetRandomXSeedKey` in `src/pow.cpp`).
- **Contextual PoW check:** Performed in `ContextualCheckBlockHeader` (and
  headers presync), where the ancestor chain is known.
- **No AuxPoW on RandomX blocks:** Blocks setting the AuxPoW version bit at or
  above height `1600` are rejected (`auxpow-randomx`). `createauxblock` and
  `submitauxblock` refuse RandomX heights; `getblocktemplate` reports
  `randomxseedhash` and `randomxseedheight`.
- **Exact difficulty:** Legacy 50% early-height difficulty tolerance (`h <= 126000`)
  is dropped at key-binding activation.
- **Test overrides (marsqnet only):** `-randomxkeybindingheight`,
  `-randomxseedepoch` (power of two), and `-randomxseedlag`.

## Verification Coverage

- **Boost unit tests (`src/test/pow_tests.cpp`):**
  - `RandomX_consensus_profile_scaffold` (pinned tag/commit + `FLAG_V2` check)
  - `RandomX_pow_fails_closed`
  - `RandomX_wrapper_deterministic_vectors`
  - `RandomX_injected_failure_fails_closed`
- **CI gate:** `Linux marsqnet RandomX Smoke` in `.github/workflows/ci.yml`
  builds with `--enable-randomx-vendor` and mines/validates `marsqnet` blocks.
- **Live soak:** `marsqnet v2` runs `v29.0` across 3 public nodes (`WO-025`;
  see `doc/marsqnet-soak-checklist.md`).

## Mainnet Roadmap

- **Stage 1 (`v29.0.0`, soft fork):** Mainnet stays **100% Scrypt**
  (`fPowUseRandomX = false`). RandomX is **not** activated on mainnet in Stage 1.
- **Stage 2 (`H_hf`, planned hard fork, `WO-036`):** Introduces **Two-Lane
  75% Scrypt / 25% RandomX** PoW using a clamped geometric-mean difficulty
  design; see `doc/randomx-dual-pow-option-v1.md` and
  `doc/quantum-master-work-orders.md` (`D-13`).

## Related Documents

- Chain-bound key schedule spec: `doc/quantum-randomx-key-binding-v1.md`
- Two-lane Scrypt/RandomX mainnet option: `doc/randomx-dual-pow-option-v1.md`
- Marsqnet onboarding: `doc/marsqnet-onboarding.md`
- Marsqnet `v29.0` soak log: `doc/marsqnet-soak-checklist.md`
