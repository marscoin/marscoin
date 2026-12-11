# Post-Quantum Signatures: FIPS 205 SLH-DSA (v1)

**Status:** Implemented for native `P2WPQH` (witness version 2, `OP_2 <32B>`)
outputs in `v29.0`. Active from height `1` on `testnet`, `signet`, `regtest`,
and `marsqnet`. Inactive on mainnet (`nPQWitnessActivationHeight = 0`) until a
buried activation height is scheduled for the `v29.0.0` release.

*(This document supersedes the earlier non-activating "SPHINCS+ Signature
Scaffold v1" draft.)*

## Design Policy

Marscoin restricts all post-quantum consensus signature parameter sets
exclusively to **hash-based schemes** (no lattice, code, isogeny, or
elliptic-curve assumptions). Every node compiles the verification backend
unconditionally so consensus validity can never vary with local build options.

## Vendored Backend

SLH-DSA is provided by a pinned, vendored subset of `slhdsa-c` compiled into
every build:

- **Upstream repository:** `pq-code-package/slhdsa-c` (the FIPS 205
  implementation also wrapped by `liboqs 0.15.0`, without `liboqs` export
  patches)
- **Upstream commit:** `a0fc1ff253930060d0246aebca06c2538eb92b88`
- **Vendored path:** `src/crypto/slhdsa/` (`14` SHA-2-only files,
  **byte-identical** to upstream; per-file SHA-256 hashes recorded in
  `src/crypto/slhdsa/README.md`)
- **Integrity check:** `contrib/devtools/check-slhdsa-vendor.sh` (runs in CI)
- **Build target:** always built as `crypto/libmarscoin_crypto_slhdsa.la`;
  there is no configure toggle. The legacy `--enable-pq-oqs-vendor` flag is
  obsolete and ignored.
- **License:** `Apache-2.0 OR ISC OR MIT` (used under MIT; see
  `src/crypto/slhdsa/LICENSE`).

## Parameter Set Registry

All supported parameter sets are declared in a single source-of-truth lookup
table (`pq::sphincs::SUPPORTED_PARAM_SETS`, `struct ParamSetInfo`) in
`src/crypto/pq_sphincs.h`. Each parameter-set byte is committed directly inside
the `P2WPQH` witness program: `program = SHA256(param_set_id || pubkey)`
(untagged single SHA-256).

| ID | Scheme | FIPS 205 Interface | Pubkey | Privkey | Raw Sig | Seed `n` | Status |
| :---: | --- | --- | ---: | ---: | ---: | ---: | --- |
| `0x00` | Round-3 `SPHINCS+-SHA2-128s-simple` | — | — | — | — | — | **Retired & rejected** (`static_assert`) |
| `0x01` | `SLH-DSA-SHA2-128s` | Pure (context `"marscoin-p2wpqh-v1"`) | `32 B` | `64 B` | `7,856 B` | `16 B` | **Active** |

All signatures use the pure FIPS 205 interface with the domain-separation
context string:

```text
marscoin-p2wpqh-v1
```

Adding a future hash-based parameter set requires appending a row to
`SUPPORTED_PARAM_SETS`, wiring its backend constants in
`src/crypto/pq_sphincs.cpp`, adding NIST/reference known-answer tests, and
gating consensus acceptance behind a buried activation height. Existing
`mars1z…` addresses and the 32-byte witness-v2 encoding do not change.

## Payload & Witness Format

### Low-level signature payload (`src/crypto/pq_sphincs.h`)

```text
[1-byte param_set_id][raw signature bytes]
```

For `0x01` (`SLH-DSA-SHA2-128s`), the raw signature payload is **`7,857` bytes**
(`1 + 7,856`).

### Consensus witness item (`P2WPQH`, witness v2)

A `P2WPQH` input carries an exact 3-item witness (no Taproot-style annex):

```text
<signature payload> <1-byte param_set_id> <public key>
```

Following BIP-341 sighash encoding, the `<signature payload>` witness element
is either:

- **`7,857` bytes** (`[0x01][7,856-byte sig]`): implies `SIGHASH_DEFAULT` (`0x00`).
- **`7,858` bytes** (`[0x01][7,856-byte sig][hash_type]`): explicit BIP-341 hash
  type (`0x01`, `0x02`, `0x03`, `0x81`, `0x82`, or `0x83`). An explicit trailing
  `0x00` byte is **invalid**.

The signed 32-byte digest is computed with the BIP-340-style tagged hash
`Marscoin/P2WPQH/sighash`. See `doc/quantum-p2wpqh-sighash-v1.md` for the full
sighash serialization and script verification rules.

## Format Validation Semantics

`pq::sphincs::ValidateSignatureEncoding(payload)` checks format only (no
cryptographic verification):

1. Payload is non-empty.
2. Leading `param_set_id` byte is present in `SUPPORTED_PARAM_SETS`.
3. `payload.size() == SignatureSize(param_set_id) + 1`.

Deterministic error strings:

- `Empty SPHINCS+ payload`
- `Unsupported SPHINCS+ parameter set`
- `Invalid SPHINCS+ payload length`

## C++ API Split (`src/crypto/pq_sphincs.h`)

Deterministic consensus functions (`libmarscoin_consensus`, no RNG dependency;
`src/crypto/pq_sphincs.cpp`):

- **`VerifyMessage`**: validates encoding, parameter set, and key length, then
  verifies via FIPS 205 `slh_verify` with context `marscoin-p2wpqh-v1`. Fails
  closed on any mismatch or unsupported ID.
- **`GenerateKeypairFromSeeds`**: FIPS 205 `slh_keygen_internal` (Algorithm 18)
  from caller-supplied `n`-byte `SK.seed`, `SK.prf`, and `PK.seed`. Used by
  hash-only PQ HD key derivation (`src/crypto/pq_hd.{h,cpp}`).
- **`SignMessageWithRandomness`**: FIPS 205 `slh_sign` with explicit `opt_rand`
  (`n` bytes for hedged signing, or empty for deterministic signing), self-verifies
  the produced signature against the public key suffix of `private_key` before
  release (fault-attack defense-in-depth), cleanses temporary signature buffers,
  and returns `[param_set_id][signature]`.
- **`SelfTest`**: fast startup self-test invoked in `AppInitSanityChecks()` that
  verifies NIST ACVP `SLH-DSA-SHA2-128s` `keyGen` KAT `tcId 1` and confirms
  fail-closed rejection of an invalid signature.

Common-library helpers using `GetStrongRandBytes`
(`src/crypto/pq_sphincs_random.cpp`):

- **`GenerateKeypair`**: generates a fresh random SLH-DSA keypair with secret
  seeds (`SK.seed`, `SK.prf`) allocated in locked memory (`secure_allocator`).
- **`SignMessage`**: performs hedged FIPS 205 signing with fresh `n`-byte
  `opt_rand` in locked memory (preferred for wallet signing).

## Known-Answer Tests, Fuzzing & CI Verification

NIST ACVP vectors for `SLH-DSA-SHA2-128s`
(`src/test/data/slh_dsa_sha2_128s_acvp.json`: 10 `keyGen`, 14 `sigVer`,
6 `sigGen`) and P2WPQH integration tests are verified across:

1. **Manifest verification:** `contrib/devtools/check-slhdsa-vendor.sh` checks
   all `14` vendored files against its embedded SHA-256 manifest (matching
   `src/crypto/slhdsa/README.md`) and fails if any unpinned extra file exists
   in `src/crypto/slhdsa/`.
2. **Standalone C KAT:** `contrib/devtools/slh-dsa-kat.sh` compiles only the
   vendored `slhdsa-c` files and checks all ACVP vectors (CI job
   `Linux PQ SLH-DSA KAT`).
3. **Boost unit tests:** `crypto_tests/pq_*` (incl. `pq_slh_dsa_acvp_vectors`,
   `pq_slh_dsa_signing_context`), `pq_sighash_tests`, `pq_hd_tests`,
   `pq_descriptor_tests`, and `script_tests/p2wpqh_spend_verifies` (CI job
   `Linux PQ Unit & Functional Tests`).
4. **Functional tests:** `feature_pq_consensus.py`, `feature_pq_migration.py`,
   `wallet_pq_psbt.py`, `wallet_pq_hd.py`, `wallet_pq_safety.py`, and
   `feature_pq_rescue.py`.
5. **Sanitizer fuzzing:** `FUZZ=pq_witness` and `FUZZ=pq_rescue` built with
   Clang libFuzzer + ASan + UBSan (CI job
   `Linux PQ & Rescue ASan/UBSan Fuzz Smoke`).

## Measured Performance (`SLH-DSA-SHA2-128s`)

Reference measurements from `contrib/devtools/bench-pq-4m-stress.py` on Apple
M4 Pro (arm64, 14 cores; full report in `doc/quantum-benchmarks-2026.md`):

- **Signing (wallet hedged, linear scaling):** `~267 ms / input`
  (`1-in`: `0.267 s`, `8,274 WU`, `7,992 B`; `49-in`: `13.06 s`, `395,154 WU`,
  `388,968 B`). Across 12 parallel wallets: `2,940` signatures in `82.83 s`
  (`35.5 sig/s`).
- **Cold-sigcache verification (`-maxsigcachesize=0`, `490` sigs/block in
  `3,953,288 WU` blocks):** `0.381 ms / sig` (`2,624 verify/s`, `186.8 ms / block`
  at `-par=1`; `97.6 ms / block` at `-par=4`; `80.0 ms / block` at `-par=14`).
- **Disk block reconnect (`reconsiderblock`, 6 full blocks):** `17.8 ms / block`
  at `-par=14` (`6.72x` speedup vs single-threaded `119.6 ms / block`).
- **Block composition:** `~99.46%` witness bytes on pure-`P2WPQH` blocks; a
  4M WU block holds `~490` `P2WPQH` inputs under `MAX_STANDARD_TX_WEIGHT = 400,000 WU`.

## Related Documents

- Sighash & script rules: `doc/quantum-p2wpqh-sighash-v1.md`
- Bech32m address format (`mars1z…`): `doc/quantum-address-format-v1.md`
- Hash-only HD key derivation (`wpq()`): `doc/quantum-pq-key-derivation-v1.md`
- Emergency rescue (`MRC` / `MRR`): `doc/quantum-emergency-rescue-v1.md`
- Stress benchmarks & ABWL sizing: `doc/quantum-benchmarks-2026.md`
- Stage 1 audit & review brief: `doc/quantum-v29-audit-brief.md`
