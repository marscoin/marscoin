# Marscoin `v29.0` Stage 1 Soft-Fork — Spot-Audit & Multi-AI Review Brief (`WO-026`)

> **Target engagement:** Time-boxed **1–2 week independent C++ / Bitcoin Core
> security reviewer spot-audit** plus **multi-model AI adversarial review**
> (`WO-026` / `MQ-29, MQ-33`).
> **Branch under review:** `release/v29.0` (vs `origin/28.x` @ `4da344b0f4`,
> `v28.1.4`).
> **Diff scale:** `origin/28.x..release/v29.0` (~`267+` commits; `~1,600` net
> lines across core consensus/wallet modifications plus new self-contained
> modules, tests, docs, and vendored `slhdsa-c` / `RandomX` sources).
> **Release scope:** Stage 1 **soft fork only** — **no** hard-fork rule changes,
> **no** mainnet RandomX activation (`fPowUseRandomX = false`), **no** mainnet
> ABWL activation above `4M WU`, and **no** supply-cap change.

---

## 1. What Stage 1 (`v29.0.0`) Ships on Mainnet

1. **`P2WPQH` (witness v2, `H_pq`):** Native BIP-350 Bech32m addresses
   (`mars1z…`, `OP_2 <32B>`) backed by unconditionally vendored FIPS 205 pure
   `SLH-DSA-SHA2-128s` (`0x01`, context `"marscoin-p2wpqh-v1"`). Program is
   untagged `SHA256(param_set_id || pubkey)`. P2SH-wrapped witness v2 is
   non-standard and never created by the wallet (BIP-341 style).
2. **Emergency Rescue Engine (`H_r` + armed `H_bg = 0`):** Pre-emptive
   `OP_RETURN` commitment indexing (`"MRC"` v1, `0.01 MARS` burn, `RescueDB`
   LevelDB index with undo/reorg rollback) activates alongside `H_pq`.
   Break-glass reveal spending (`"MRR"` v1) is implemented, tested, and
   **disarmed** (`nBreakGlassHeight = 0` in normal releases).
3. **BIP30 / BIP34 hardening:** `BIP34Height` bound to
   `nPQWitnessActivationHeight` on mainnet (audited across `3,602,190` blocks
   in `doc/bip30-bip34-scan-2026-12.md`).
4. **Pure-integer DGW v2 (`WO-011`):** Replaces `long double` rounding in
   historical DarkGravityWave v2 (`120,000..125,998`) with exact pure-integer
   `Binary53` / `RoundRatioToBinary53` (`arith_uint256`), verified bit-identical
   across all `5,999` mainnet blocks on x86-64 Linux and arm64 macOS
   (`doc/quantum-dgw2-determinism-2026-12.md`).
5. **Wallet, PQ HD, PSBT & Qt5 GUI:** Hash-only PQ HD derivation (`wpq()`,
   SLIP-44 `107'` mainnet / `1'` testnet, zero EC keys), encrypted standalone
   key compatibility (`pqkey` / `cpqkey`), `MARSPQ` PSBT proprietary keys,
   shared migration helper (`getquantummigrationstatus` / `migratetopq`), and
   `marscoin-qt` migration banner/dialog.

**Explicitly OUT of Stage 1 mainnet scope** (deferred to Stage 2 `H_hf` hard
fork / `v30.0`): `>4M WU` ABWL, `P2WPQMS` multisig, ZIP-207 treasury, Two-Lane
Scrypt/RandomX mainnet PoW, legacy output sunset/recycling, and Qt 6 rebase.

---

## 2. Priority Review File Map

Inspect `git diff origin/28.x..release/v29.0 -- <file>` for modified files, or
read new files directly.

### Tier P0 — Consensus Cryptography, Script & Sighash

| File | Role | Size / Delta |
| --- | --- | --- |
| `src/crypto/slhdsa/*` | Vendored `pq-code-package/slhdsa-c` (`a0fc1ff253930060d0246aebca06c2538eb92b88`) | 14 files (byte-identical to upstream) |
| `src/crypto/pq_sphincs.{h,cpp}` | `ParamSetInfo` registry, `ValidateSignatureEncoding`, `VerifyMessage`, deterministic keygen/sign | 366 lines |
| `src/crypto/pq_sphincs_random.cpp` | Hedged `GenerateKeypair` / `SignMessage` (`GetStrongRandBytes`) | 55 lines |
| `src/script/interpreter.cpp` | `SignatureHashPQ`, `CheckPQSignature`, witness v2 dispatch, `SCRIPT_VERIFY_WITNESS_V2` | +169 lines |
| `src/validation.cpp` | `H_pq` / `H_r` / `H_bg` gating, `BIP34Height`, `RescueDB` connect/disconnect/undo, `AssumeUTXO` snapshot `SyncRescueDB` + cleanup | +412 lines |
| `src/kernel/chainparams.cpp` | Per-chain buried heights (`nPQWitnessActivationHeight`, `nRescueHeight`, `nBreakGlassHeight = 0`, `BIP34Height`), Signet genesis, `marsqnet` | +229 lines |

### Tier P1 — Emergency Rescue Engine & Persistence

| File | Role | Size / Delta |
| --- | --- | --- |
| `src/consensus/rescue.{h,cpp}` | `MRC` v1 commitment parser, `MRR` v1 reveal proof validator (`AID`, `SDP`, Merkle proof `<= 4096` leaves, `D=720`, `E=63,000`, `W=10,080`, `L=1,440`, `0.01 MARS` burn) | 1,098 lines |
| `src/node/rescue_db.{h,cpp}` | LevelDB `rescue/` (and `rescue_snapshot/`) persistence, batch apply/revert, tip hash consistency | 212 lines |
| `src/wallet/rpc/rescue.cpp` | `postrescuecommitment`, `buildrescueplan` (no-RBF fee-tier ladder), `broadcastrescuereveal` | 710 lines |

### Tier P2 — Policy, PoW, Address Encoding & Net Processing

| File | Role | Size / Delta |
| --- | --- | --- |
| `src/pow.{h,cpp}` | Pure-integer DGW v2 (`Binary53`), `GetRandomXHash` fail-closed `std::optional<uint256>`, validation/mining cache isolation, `RandomXSeedHeight` | +248 lines |
| `src/randomx_wrapper.{h,cpp}`, `src/randomx_profile.h` | RandomX v2.0 light-mode wrapper, `FLAG_V2` enforcement, test fault injection | 216 lines |
| `src/policy/policy.cpp` | Pre-activation witness v2 non-standard policy, no `P2SH(OP_2 <32B>)`, no-RBF preservation | +20 lines |
| `src/key_io.cpp`, `src/addresstype.h`, `src/outputtype.h`, `src/script/solver.cpp` | `WitnessV2PQ` Bech32m encoding/decoding (`mars1z…`), Taproot `<hrp>1pq…` non-regression | +43 lines |
| `src/net_processing.cpp`, `src/rpc/blockchain.cpp`, `src/rpc/mining.cpp`, `src/rpc/client.cpp` | `getdeploymentinfo`, `getrescuecommitment`, `getblocktemplate` RandomX seed fields, `marscoin-cli` type conversions | +236 lines |

### Tier P3 — Key Derivation, Wallet, Descriptors, PSBT & GUI

| File | Role | Size / Delta |
| --- | --- | --- |
| `src/crypto/pq_hd.{h,cpp}` | Hash-only PQ HD derivation (`HMAC-SHA512` + `SHA-256`, `SLIP-44` `107'` / `1'`, zero EC keys) | 309 lines |
| `src/script/descriptor.cpp`, `src/script/sign.cpp` | Top-level `wpq(mpqprv1…)` / `wpq(mpqid1…)` descriptor parsing and signing | +331 lines |
| `src/wallet/wallet.{h,cpp}`, `src/wallet/walletdb.cpp`, `src/wallet/scriptpubkeyman.cpp`, `src/wallet/spend.cpp` | Encrypted `cpqkey` / `pqkey` storage, in-RAM program cache, PQ change routing, pre-activation send/receive guards | +802 lines |
| `src/wallet/quantum_migration.{h,cpp}`, `src/wallet/rpc/wallet.cpp` | Shared legacy-to-`P2WPQH` sweep planner, `getnewpqaddress`, `getquantummigrationstatus`, `migratetopq` | +728 lines |
| `src/psbt.{h,cpp}` | `MARSPQ` proprietary PSBT fields (`doc/psbt.md`) | +99 lines |
| `src/qt/quantummigrationdialog.{h,cpp}` | Qt5 migration dialog & Overview banner (`src/qt/overviewpage.cpp`) | 512 lines |

---

## 3. Critical Invariants & Adversarial Checklist

Reviewers should specifically try to break the following properties:

1. **Pre-activation safety & pure soft fork:**
   - Before `H_pq`, spending `OP_2 <32B>` must be rejected as **non-standard**
     in mempool — never triggering spurious peer bans via premature `MANDATORY`
     `SCRIPT_VERIFY_WITNESS_V2`.
   - At and after `H_pq`, valid `P2WPQH` spends must remain valid anyone-can-spend
     witness-v2 outputs to unupgraded `v28.x` nodes (true soft fork).
   - Mainnet `nBreakGlassHeight` is strictly `0` (disarmed). Verify no `"MRR"`
     reveal transaction can bypass ECDSA checks while `nBreakGlassHeight == 0`.
2. **Sighash & witness malleability (`doc/quantum-p2wpqh-sighash-v1.md`):**
   - Exact 3-item witness only (no annex, no trailing stack items).
   - Payload length strictly `7,857` (`SIGHASH_DEFAULT`) or `7,858` (explicit
     BIP-341 hash type; explicit trailing `0x00` **must** fail).
   - `param_set_id` inside payload must match witness item `<param_set_id>`;
     retired ID `0x00` and all unknown IDs **must** fail closed.
   - `SIGHASH_SINGLE` out-of-range input index fails cleanly without UB or
     returning the legacy `uint256(1)` bug.
   - Check sigcache key domain separation so `P2WPQH` cache entries cannot
     collide with ECDSA / Schnorr entries or across `param_set_id` / sighash
     types.
3. **Program & address binding (`doc/quantum-address-format-v1.md`):**
   - Untagged `SHA256(param_set_id || pubkey)` matches consistently across
     `interpreter.cpp`, `pq_hd.cpp`, `descriptor.cpp`, `wallet.cpp`, and
     `contrib/devtools/` Python vectors.
   - `P2SH(OP_2 <32B>)` cannot be created by wallet and is rejected as
     non-standard in mempool.
   - Valid Bech32m Taproot `<hrp>1pq…` addresses are accepted; BIP-173 Bech32
     checksums for witness `v >= 1` are rejected.
4. **Emergency Rescue soundness & DoS resistance (`doc/quantum-emergency-rescue-v1.md`):**
   - Deep reorgs and crash/restart recovery keep `RescueDB` (`rescue/`) strictly
     synchronized with the active chainstate (`ConnectBlock` / `DisconnectBlock`
     / `SyncRescueDB`).
   - `AssumeUTXO` snapshot load starts `SyncRescueDB` above `snap_base->nHeight`,
     refuses snapshot activation during active `H_bg`, and deletes
     `rescue_snapshot/` on completion or failure.
   - `"MRC"` commitments enforce burn `>= 0.01 MARS`, deterministic conflict
     tie-breaking `(height, tx_pos, vout_pos)`, maturity `D = 720`, expiry
     `E = 63,000`, and bounded Merkle proof depth (`<= 4096` leaves).
   - `"MRR"` reveals cannot spend post-quantum outputs, cannot replay an
     already-consumed commitment/outpoint, and do not leak PQ HD keys when a
     legacy BIP32 node (type `0x02`) is revealed.
5. **Cryptography & memory safety:**
   - Vendored `slhdsa-c` has zero unverified modifications (`check-slhdsa-vendor.sh`).
   - Hedged signing draws fresh `n`-byte randomness (`GetStrongRandBytes`);
     secret keys and PQ HD master seeds are wiped / encrypted under wallet
     passphrase (`cpqkey`, encrypted `mpqprv1…` — never written plaintext to an
     encrypted wallet DB or debug log).
   - Untrusted witness / `OP_RETURN` / PSBT inputs cannot trigger OOB reads,
     integer overflow, unbounded allocations, or quadratic hashing under
     `MAX_STANDARD_TX_WEIGHT = 400,000 WU` or `4M WU` blocks.
6. **Determinism & fail-closed behavior:**
   - Pure-integer DGW v2 (`src/pow.cpp`) has no overflow, shift-UB, or
     architecture-dependent floating-point ops; reproduces all `5,999` mainnet
     blocks `120,000..125,998`.
   - `GetRandomXHash` returns `std::nullopt` (never `uint256{}`) on any error.
   - **No-RBF permanently preserved** (`feature_rbf.py` asserts refusal).
   - Every `ENABLE_*` / `HAVE_*` reference includes `<config/bitcoin-config.h>`.

---

## 4. Exact Verification & Reproduction Commands

All 8 jobs in `.github/workflows/ci.yml` plus `.github/workflows/secret-scan.yml`
run on every push to `release/v29.0`:

```bash
# 1. Static / provenance checks
python3 test/lint/lint-config-macros.py
bash contrib/devtools/check-slhdsa-vendor.sh
bash contrib/devtools/slh-dsa-kat.sh

# 2. Configure & build (use `make -C src`, not top-level `make src/...`)
./autogen.sh
./configure --without-gui --without-bdb --with-sqlite=yes --disable-bench --enable-randomx-vendor
make -C src -j"$(nproc)" marscoind marscoin-cli marscoin-tx marscoin-util test/test_marscoin

# 3. Boost unit suites (PQ, Rescue, DGW v2 determinism, RandomX fail-closed, validation)
./src/test/test_marscoin --run_test='crypto_tests/pq_*'
./src/test/test_marscoin --run_test=script_tests,pq_sighash_tests,pq_rescue_tests,pq_hd_tests,pq_descriptor_tests,validation_tests,pow_tests,walletload_tests,transaction_tests

# 4. Functional test gate (26 suites — identical to CI)
python3 test/functional/test_runner.py -j"$(nproc)" \
  feature_pq_consensus.py feature_pq_rescue.py feature_pq_migration.py \
  wallet_pq_psbt.py wallet_pq_hd.py wallet_pq_safety.py \
  feature_signet.py tool_signet_miner.py mempool_datacarrier.py \
  feature_rbf.py feature_versionbits_warning.py feature_notifications.py \
  feature_init.py feature_config_args.py feature_addrman.py \
  p2p_dos_header_tree.py feature_assumeutxo.py wallet_assumeutxo.py \
  rpc_validateaddress.py rpc_blockchain.py rpc_psbt.py \
  wallet_create_tx.py wallet_send.py wallet_sendall.py \
  wallet_fundrawtransaction.py wallet_importdescriptors.py

# 5. LibFuzzer + ASan + UBSan (Clang)
./configure CC=clang CXX=clang++ --without-gui --without-bdb --disable-bench \
  --enable-fuzz --with-sanitizers=fuzzer,address,undefined
make -C src -j"$(nproc)" test/fuzz/fuzz
FUZZ=pq_witness ./src/test/fuzz/fuzz -max_total_time=120
FUZZ=pq_rescue  ./src/test/fuzz/fuzz -max_total_time=120

# 6. Full-block 4M PQ & 100k RescueDB stress benchmark (optional)
python3 contrib/devtools/bench-pq-4m-stress.py --pq-blocks 6 --sign-workers 12 --rescue-commitments 100000
```

Independent pure-Python reference vector generators (checked against
`src/test/data/`):

- `contrib/devtools/gen-p2wpqh-sighash-vectors.py` → `p2wpqh_sighash_vectors.json`
- `contrib/devtools/pq-hd-vectors.py` → `pq_hd_vectors.json`
- `contrib/devtools/rescue-vectors.py` → `pq_rescue_vectors.json`
- `contrib/devtools/scan-bip30-bip34.py` (mainnet BIP30/BIP34 chain scanner)

---

## 5. Known Intentional Behaviors & Non-Issues

- **AuxPoW `getheaders` during AssumeUTXO (`src/net_processing.cpp`):**
  Nodes intentionally ignore `getheaders` requests for pre-snapshot heights not
  yet stored on disk because AuxPoW headers include variable-size parent proofs
  read from disk.
- **`MAX_MONEY` unchanged in Stage 1:** Untouched on `release/v29.0` to keep
  the diff a pure soft fork.
- **No BIP9 versionbits:** AuxPoW chain ID occupies upper `nVersion` bits; all
  deployments use buried activation heights exposed via `getdeploymentinfo`.
- **No-RBF permanently:** Replace-By-Fee and TRUC sibling eviction remain
  disabled to preserve merchant 0-conf. `buildrescueplan` compensates with
  pre-signed fee-rate tier ladders.
- **Static secret-scanner false positives on synthetic test fixtures:**
  Automated entropy scanners may flag:
  - `test/functional/feature_pq_migration.py` (`encryptwallet("mig-pass")`)
  - `contrib/devtools/rescue-vectors.py` and `src/test/data/pq_rescue_vectors.json`
    (secp256k1 public generator `G = 0279be66…f81798`, counting seed bytes
    `000102…1f`, and its deterministic BIP32 test child).
  None of these are real credentials; `gitleaks` passes cleanly on CI.
- **Mainnet Stage 1 activation locked at `3,642,000` (~2027-01-11 00:37 UTC):**
  `nPQWitnessActivationHeight = nRescueHeight = BIP34Height = 3,642,000`
  (verified against mainnet tip `3,620,956` in `doc/bip30-bip34-scan-2026-12.md`;
  `nBreakGlassHeight = 0` and `nABWLActivationHeight = 0` remain dormant).

---

## 6. Copy-Paste Prompt for Multi-AI Adversarial Review

```text
You are a senior Bitcoin Core & post-quantum consensus security auditor performing
an adversarial review of Marscoin release/v29.0 (Stage 1 soft fork vs origin/28.x).
Read doc/quantum-v29-audit-brief.md first, then inspect the assigned Tier files.

Assume a well-funded attacker controlling arbitrary peers, transactions, witness
stacks, OP_RETURN payloads, PSBTs, and up to a 100-block reorg. Report ONLY
concrete, reproducible defects classified as Critical / High / Medium / Low with:
1. Exact file, function, and line numbers.
2. Concrete exploit path or consensus-split scenario (including pre- vs post-H_pq,
   v28.x vs v29.0 nodes, reorgs, AssumeUTXO, encrypted wallets, and x86-64 vs arm64).
3. Minimal fix and targeted regression test.

Do not report the documented intentional behaviors in Section 5 of the brief.
```

---

## 7. Companion Specifications

- Master work orders & locked decisions: `doc/quantum-master-work-orders.md`
- SLH-DSA signatures & backend: `doc/quantum-signatures-sphincs-v1.md`
- `P2WPQH` sighash & witness rules: `doc/quantum-p2wpqh-sighash-v1.md`
- `P2WPQH` Bech32m address format: `doc/quantum-address-format-v1.md`
- Hash-only PQ HD derivation: `doc/quantum-pq-key-derivation-v1.md`
- Emergency rescue protocol: `doc/quantum-emergency-rescue-v1.md`
- Break-glass operational runbook: `doc/quantum-break-glass-runbook.md`
- Rescue staging dry-run report: `doc/quantum-rescue-dryrun-2026-12.md`
- BIP30/BIP34 mainnet scan: `doc/bip30-bip34-scan-2026-12.md`
- DGW v2 determinism audit: `doc/quantum-dgw2-determinism-2026-12.md`
- Full-block 4M PQ & `RescueDB` benchmarks: `doc/quantum-benchmarks-2026.md`
- RandomX consensus profile: `doc/randomx-consensus-profile-v1.md`
- Live `marsqnet v2` 7-day soak checklist: `doc/marsqnet-soak-checklist.md`
- `OP_RETURN` magic registry: `doc/op-return-registry.md`
- PSBT `MARSPQ` extension: `doc/psbt.md`
