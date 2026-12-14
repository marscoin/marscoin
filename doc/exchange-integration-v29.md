# Marscoin Core `v29.0` — Exchange & Custody Integration Manual

**Target Audience:** Exchange wallet engineers, custody teams, and node operators upgrading from Marscoin Core `v28.x` to `v29.0`.
**Release Branch:** [`marscoin/marscoin` (`29.x`)](https://github.com/marscoin/marscoin/tree/29.x)
**Current Pre-Release Tag (Staging/QA):** [`v29.0.0-rc1`](https://github.com/marscoin/marscoin/releases/tag/v29.0.0-rc1) *(final `v29.0.0` tagged after the 7-day `marsqnet` soak)*
**Mainnet Activation Height:** Block **`3,642,000`** *(projected **January 11, 2027 ~00:37 UTC** at 123 s target block spacing)*
**Upgrade Type:** Backward-compatible **soft fork** (Stage 1)

---

## 1. Executive Summary for Exchange Operations

Marscoin Core `v29.0` activates native post-quantum addresses (**`mars1z…`**, witness version 2 / `P2WPQH`, verified by **NIST FIPS 205 `SLH-DSA-SHA2-128s`**), Emergency Rescue commitment indexing (`MRC v1`), and `BIP34` coinbase height enforcement at mainnet block **`3,642,000`**.

| Operational Question | Answer |
| --- | --- |
| **Is a trading halt or deposit/withdrawal pause required?** | **No.** `v29.0` is a pure soft fork. Existing `M…`, `3…`, and `mars1q…` flows keep operating without interruption before and after block `3,642,000`. |
| **Must we upgrade `marscoind` before block `3,642,000`?** | **Yes (strongly recommended).** Upgrading ensures full validation of `P2WPQH` spends, avoids accepting invalid unupgraded tips, and builds the `rescue/` index automatically from height `3,642,000`. |
| **Do existing `M…` / `mars1q…` deposit addresses still work?** | **Yes.** There is no sunset, cutoff, or balance freeze in `v29.0`. |
| **Must we support `mars1z…` on day one?** | **No.** You may enable `mars1z…` withdrawals first and `mars1z…` deposits/sweeps later on your own schedule — **never before block `3,642,006`**. |
| **Are ports, RPC auth, PoW, or coin supply changing?** | **No.** Mainnet stays on Scrypt AuxPoW (`0x029c`), P2P `8338`, RPC `8332`, and ~39.57M MARS supply cap. RandomX is inactive on mainnet and not required in your build. |
| **Is RBF (Replace-By-Fee) enabled?** | **No.** Marscoin permanently disables RBF (`bumpfee` / opt-in RBF refused by mempool policy). |

---

## 2. Mainnet Network & Consensus Parameters

| Parameter | Mainnet Value |
| --- | --- |
| **Chain / Ticker** | Marscoin (`MARS`) |
| **P2P Port / RPC Port** | `8338` / `8332` |
| **P2P Magic Bytes** | `0xfb 0xc0 0xb6 0xdb` |
| **Genesis Hash** | `06e005f86644f15d2e4c62b59a038c798a3b0816ba58dcc8c91e02ce5a685299` |
| **Base58 Prefixes** | P2PKH `0x32` (`M…`), P2SH `0x05` (`3…`), WIF `0xb2` |
| **Bech32 / Bech32m HRP** | `mars` |
| **SegWit v0 (`P2WPKH`)** | `mars1q…` (active since block `3,387,000`) |
| **Post-Quantum v2 (`P2WPQH`)** | **`mars1z…`** (activating at block **`3,642,000`**; wallet safety gate **`3,642,006`**) |
| **Rescue Commitment Index (`H_r`)** | Activating at block **`3,642,000`** (`MRC v1`, `OP_RETURN`, `0.01 MARS` min burn) |
| **Break-Glass Reveal (`H_bg`)** | **`0` (disarmed)** in all normal releases |
| **`BIP34Height`** | **`3,642,000`** |
| **Block Target Spacing** | `123` seconds (~2 Mars minutes, ASERT every block) |
| **Max Block Weight** | `4,000,000 WU` (`MAX_BLOCK_WEIGHT`) |
| **Max Standard Tx Weight** | **`400,000 WU`** (`MAX_STANDARD_TX_WEIGHT` = `100,000 vB`) |
| **Default Min Relay Fee** | `1,000 zubrins/kvB` (`0.00001 MARS/kvB`) |
| **Max `OP_RETURN` Relay** | `256` bytes (`MAX_OP_RETURN_RELAY`) |

---

## 3. Building & Upgrading `marscoind` (`v28.x` → `v29.0`)

### 3.1 Build Requirements (Linux Headless Node)

FIPS 205 `SLH-DSA-SHA2-128s` (`src/crypto/slhdsa/`) is vendored in pure C and compiled unconditionally into every binary. **No external post-quantum library (`liboqs`, etc.) is required.** RandomX (`--enable-randomx-vendor`) is only needed for `marsqnet` testing and can be omitted for mainnet exchange nodes.

```bash
# Ubuntu / Debian dependencies
sudo apt-get update
sudo apt-get install -y \
  build-essential libtool autotools-dev automake pkg-config python3 \
  libevent-dev libboost-dev libsqlite3-dev libssl-dev git

# Clone 29.x (or checkout the final v29.0.0 release tag once cut)
git clone --branch 29.x https://github.com/marscoin/marscoin.git
cd marscoin

# Optional: verify vendored SLH-DSA sources match pinned upstream SHA-256 digests
./contrib/devtools/check-slhdsa-vendor.sh

./autogen.sh
./configure --without-gui --without-bdb --with-sqlite=yes --disable-tests --disable-bench
make -j"$(nproc)"
```

> **Legacy BDB Wallets:** If your existing exchange deployment still loads a Berkeley DB (`BDB`) legacy wallet, omit `--without-bdb` and build via `depends/` (`doc/build-unix.md`) to preserve BDB 4.8 compatibility, or migrate to a SQLite descriptor wallet (`migratewallet`). Note that `wpq()` post-quantum HD descriptors require a **SQLite descriptor wallet**.

### 3.2 Rolling Upgrade Procedure

1. **Back up** `wallet.dat` (and `listdescriptors true` if using descriptor wallets) before stopping `v28.x`.
2. **Stop `v28.x` cleanly:**
   ```bash
   marscoin-cli stop
   ```
3. **Replace binaries** (`marscoind`, `marscoin-cli`) with `v29.0`.
4. **Start `v29.0`:** Existing `blocks/`, `chainstate/`, `txindex`, and `marscoin.conf` are **100% compatible** with zero resync or reindex required when upgrading before block `3,642,000`.
   - On startup, `v29.0` creates a small LevelDB directory `<datadir>/rescue/` (schema v2) automatically.
   - **Pruned-node warning:** If you run with `-prune=...`, you **must** upgrade *before* the node prunes past block `3,642,000`. Upgrading a pruned node after it has discarded blocks at or above `3,642,000` requires `-reindex` so `rescue/` can be populated.

### 3.3 Post-Upgrade Verification Checklist

Verify the running binary and locked activation heights immediately after restart:

```bash
# 1. Confirm version >= 290000
marscoin-cli getnetworkinfo | jq '{version, subversion}'

# 2. Confirm Stage 1 buried deployment heights
marscoin-cli getdeploymentinfo | jq '.deployments | {bip34, segwit, pqwitness, rescue, breakglass}'
```

Expected output on mainnet prior to block `3,642,000`:

```json
{
  "bip34": { "type": "buried", "active": false, "height": 3642000 },
  "segwit": { "type": "buried", "active": true, "height": 3387000 },
  "pqwitness": { "type": "buried", "active": false, "height": 3642000 },
  "rescue": { "type": "buried", "active": false, "height": 3642000 },
  "breakglass": null
}
```

Once the chain reaches block `3,642,000`, `pqwitness.active`, `rescue.active`, and `bip34.active` flip to `true`. (`breakglass` remains omitted/`null` in normal releases.)

---

## 4. Integrating `mars1z…` Addresses (Phase 1: Withdrawals)

Supporting withdrawals to user-supplied `mars1z…` addresses is low-risk and requires no changes to your existing hot/cold wallet key management.

### 4.1 Hard Activation Gate (Critical Safety Rule)

- **Do NOT allow withdrawals to `mars1z…` before block `3,642,006`** (`3,642,000` + 6-block reorg margin).
- Before height `3,642,000`, witness version 2 outputs are **anyone-can-spend** under `v28.x` rules.
- Marscoin Core `v29.0` enforces a 6-block mainnet reorg margin inside `CWallet::IsPQActive()` (unlocked at tip height `>= 3,642,006`) and refuses to create, send to, or sign transactions with witness v2 inputs **or** outputs before that height.
- If your exchange builds and signs transactions outside `marscoind` (custom HSM / offline signer), mirror the exact same gate: refuse any `mars1z…` / `OP_2 <32B>` output until `getblockcount >= 3642006`.

### 4.2 Address Format & Validation Rules

| Property | Specification |
| --- | --- |
| **Encoding** | BIP-350 **Bech32m** (checksum constant `0x2bc830a3`); legacy BIP-173 Bech32 checksums are **invalid** for witness `v >= 1` |
| **HRP / Prefix** | Mainnet `mars1z…` (exact length: **62 characters**, lowercase canonical; reject mixed case) |
| **Witness Version** | `2` (`OP_2` = `0x52`) |
| **Witness Program** | Strictly **32 bytes** (`SHA256(param_set_id || pubkey)`) |
| **`scriptPubKey` (hex)** | `5220` + 64 hex chars (`34` bytes total) |
| **P2SH Wrapping** | **Forbidden / non-standard.** Never wrap `OP_2 <32B>` in P2SH. |
| **Taproot Note** | Do not reject `mars1pq…` strings by naive prefix matching; `mars1p…` is Bech32m witness v1. Always decode witness version + program length properly. |

Recommended validation call via `marscoind`:

```bash
marscoin-cli validateaddress "mars1z..."
```

Expected response fields for a valid mainnet `P2WPQH` address:

```json
{
  "isvalid": true,
  "address": "mars1z...",
  "scriptPubKey": "5220...",
  "isscript": false,
  "iswitness": true,
  "witness_version": 2,
  "witness_program": "<64-char hex>"
}
```

### 4.3 Withdrawal Transaction Sizing & Fees (Legacy/SegWit Hot Wallet → `mars1z…`)

Paying **from** a legacy (`M…`) or SegWit v0 (`mars1q…`) hot wallet **to** a `mars1z…` destination adds only a standard **43-byte output** (`8` value bytes + `1` length + `34` scriptPubKey bytes). Fee estimation, batching, and signing latency for withdrawals from legacy hot wallets are unchanged.

> **Change routing note in `marscoind`:** If your Core hot wallet *also* holds active `wpq()` descriptors and sends to a `mars1z…` recipient after activation, `marscoind` routes change to a PQ address (`bech32-pq`) by default. If your hot-wallet sweep pipeline expects legacy/SegWit v0 change until Phase 2, either keep `wpq()` descriptors uninitialized on that hot wallet or pass explicit change via `fundrawtransaction` / `send`.

---

## 5. Integrating `mars1z…` Deposits, Sweeps & Custody (Phase 2)

Enable Phase 2 once your wallet scanner, sweep batcher, and backup procedures have been tested against `v29.0` (after block `3,642,006`).

### 5.1 Generating `mars1z…` Deposit Addresses

Use **`getnewpqaddress`** (do **not** pass `"bech32-pq"` to `getnewaddress`, which returns `RPC_INVALID_PARAMETER` by design):

```bash
marscoin-cli getnewpqaddress "user-deposit-12345"
```

Response:

```json
{
  "address": "mars1z...",
  "pubkey": "<64-char hex, 32 bytes>",
  "parameter_set": "SLH-DSA-SHA2-128s",
  "program": "<64-char hex, 32 bytes>",
  "warning": "...only present on first call if new wpq() descriptors were created..."
}
```

> **CRITICAL BACKUP RULE:** Any pre-`v29.0` descriptor wallet lacks `wpq()` descriptors until the first call to `getnewpqaddress` or `migratetopq` (which requires the wallet to be unlocked). That call draws a fresh random 32-byte PQ master seed and sets `warning` / `backup_warning`. **Immediately back up the wallet file and export `listdescriptors true` (`wpq(mpqprv1…)` descriptors) before crediting or sweeping funds to those addresses.** Earlier backups will NOT recover PQ keys!

### 5.2 Deposit Detection (`getblock` / `decoderawtransaction` / `listtransactions`)

In decoded transaction outputs (`vout[].scriptPubKey`):

- `type`: **`"witness_v2_pq"`**
- `address`: **`"mars1z…"`**
- `hex`: **`"5220<64-hex-program>"`**

Confirmations, reorg handling, and ZMQ (`rawtx` / `rawblock` / `hashblock`) behave identically to `P2WPKH`. Standard recommended deposit confirmations remain unchanged (e.g., 6–12 confirmations; note Marscoin's 123-second target block spacing and permanently disabled RBF).

### 5.3 Critical Engineering Limits When Spending *From* `mars1z…` UTXOs

Unlike withdrawals *to* `mars1z…`, **spending *from* `mars1z…` inputs** (deposit sweeps, hot-to-cold consolidation, or PQ hot-wallet withdrawals) uses **NIST FIPS 205 `SLH-DSA-SHA2-128s`** signatures. Plan your sweep worker around these exact measured numbers (`doc/quantum-benchmarks-2026.md`):

| Metric | `P2WPKH` (`mars1q…`) | **`P2WPQH` (`mars1z…`)** | Operational Impact |
| --- | ---: | ---: | --- |
| **Witness size per input** | ~107 B | **~7,895 B** (`7,857 B` payload + `1 B` ID + `32 B` pk) | ~74× larger witness |
| **Virtual size per input** | ~68 vB | **~2,017 vB** (`~8,068 WU`) | Set fee budgets using `vsize`, not base bytes |
| **1-in / 1-out tx size** | ~110 vB (`191 B` wire) | **2,069 vB** (`7,992 B` wire, `8,274 WU`) | Fits comfortably in 4M WU blocks |
| **Max standard fan-in (`<= 400,000 WU`)** | ~1,400+ inputs | **49 inputs (`395,154 WU`)** | **Hard cap your PQ consolidation batcher at ≤ 45 inputs!** (50 inputs = `403,264 WU`, rejected by mempool as `tx-size`) |
| **Signing latency (reference C, `-O2`)** | <0.1 ms/input | **~267 ms/input** (~3.75 sigs/s per core) | A 45-input sweep takes **~12 s** to sign; set RPC client timeout **`>= 60 s`** |
| **Verification latency** | <0.1 ms/sig | **~0.38 ms/sig** (1 thread) / **~0.16 ms/sig** (multi-thread) | Fast; no node sync bottleneck |
| **Cold `loadwallet` (1,000 PQ keys)** | <20 ms | **33 ms** (keys cached in SQLite) | Fast restarts |

#### Sweep & Consolidation Best Practices

1. **Cap PQ sweep batch size at `<= 45` inputs** (leaving headroom under the `49`-input / `400,000 WU` standard relay ceiling) and never exceed `max_tx_weight = 400000`.
2. **Avoid sweeping dust into `mars1z…` unless value comfortably exceeds ~2,017 vB × your sweep fee rate.** (At `10 sat/vB`, spending one PQ UTXO costs ~`0.00020 MARS`.)
3. **Never reuse `mars1z…` hot/cold addresses unnecessarily** (derive fresh addresses per deposit or sweep batch; `wpq()` keypool tops up automatically in chunks of 100).
4. **Encrypt and back up `wpq()` descriptors immediately** whenever initializing a new wallet or running `encryptwallet` (note: encrypting a previously unencrypted wallet rotates the PQ root so plaintext-era keys are not reused).

### 5.4 Built-In Wallet Migration RPCs (`getquantummigrationstatus` & `migratetopq`)

For migrating an existing Marscoin Core hot/treasury wallet from legacy UTXOs into `mars1z…` after block `3,642,006`:

```bash
# 1. Read-only exposure audit (classifies pq, legacy_exposed, and legacy_hashed UTXOs)
marscoin-cli getquantummigrationstatus

# 2. Dry-run batch plan (default dry_run=true — safe preview, zero broadcasts)
marscoin-cli migratetopq "exposed_first" true

# 3. Execute sweep in <= 400,000 WU batches (wallet must be unlocked)
#    mode: "exposed_first" | "all" | "hashed_only"
marscoin-cli migratetopq "all" false 10 400000
```

Inspect `created_new_pq_root` and `backup_warning` in the JSON response — if `true`, immediately archive a fresh backup of the wallet/descriptors.

### 5.5 Cold Storage & Air-Gapped Signing (PSBT + `wpq()`)

Marscoin Core `v29.0` supports offline PQ signing via standard PSBTs extended with `MARSPQ` proprietary fields (`doc/psbt.md`):

- **Why `wpq()` has no xpub-style public derivation:** Hash-based SLH-DSA public keys cannot be derived from a public parent (`wpq(mpqid1…/107h/0h/0h/*h)` is an opaque identifier shown by `listdescriptors` without private keys, and `importdescriptors` only accepts the private `wpq(mpqprv1…)` form).
- **Watch-only cold-deposit tracking:** Pre-derive a pool of `mars1z…` addresses on your air-gapped signer (using `getnewpqaddress` or `deriveaddresses` on the private `wpq(mpqprv1…/107h/0h/0h/*h)` descriptor) and import them into your online watch-only wallet as standard `addr(mars1z…)` descriptors.
- **Offline signing:** Build the unsigned PSBT on the online node (`walletcreatefundedpsbt`), transfer it to the air-gapped `v29.0` signer (`walletprocesspsbt`, which attaches `MARSPQ` `SLH-DSA` partial signatures), then finalize (`finalizepsbt` — producing the canonical 3-item witness stack `[0x01 || 7856B sig (|| optional sighash), 0x01, 32B pubkey]`) and broadcast (`sendrawtransaction`).

---

## 6. Emergency Rescue (`MRC v1`) — What Exchanges Need to Know

- Starting at block `3,642,000`, `marscoind` automatically indexes `OP_RETURN` Emergency Rescue commitments (`MRC v1`, 103-byte script, minimum `0.01 MARS` burn) inside `<datadir>/rescue/`.
- **Exchanges do not need to create `MRC v1` transactions** — migrating exchange cold/hot balances directly to `mars1z…` after block `3,642,006` provides full quantum protection.
- Break-glass reveal spending (`MRR v1`) is **disarmed** (`nBreakGlassHeight = 0`) in all normal releases and has zero effect on deposit finality or UTXO validity.

---

## 7. Pre-Activation QA Test Script (Run Today on Regtest)

Your engineering team can test the entire `v29.0` deposit, withdrawal, signing, and batch-limit flow locally right now using `regtest` with an immediate activation height:

```bash
# 1. Start an isolated regtest node with P2WPQH active at height 101
TMPDIR=$(mktemp -d)
marscoind -regtest -datadir="$TMPDIR" -daemon \
  -testactivationheight=pqwitness@101 -fallbackfee=0.0001
sleep 2

CLI="marscoin-cli -regtest -datadir=$TMPDIR"

# 2. Create a SQLite descriptor wallet and mine 105 blocks past activation
$CLI createwallet "exchange_qa" false false "" false true
LEGACY_ADDR=$($CLI -rpcwallet=exchange_qa getnewaddress "" "bech32")
$CLI -rpcwallet=exchange_qa generatetoaddress 105 "$LEGACY_ADDR" > /dev/null

# 3. Verify deployment status
$CLI getdeploymentinfo | jq '.deployments.pqwitness'

# 4. Generate and validate a post-quantum deposit address (bcrt1z... on regtest; mars1z... on mainnet)
PQ_INFO=$($CLI -rpcwallet=exchange_qa getnewpqaddress "qa-deposit-1")
PQ_ADDR=$(echo "$PQ_INFO" | jq -r '.address')
echo "Generated PQ address: $PQ_ADDR"
$CLI validateaddress "$PQ_ADDR" | jq '{isvalid, iswitness, witness_version, witness_program}'

# 5. Test legacy -> PQ withdrawal + PQ -> PQ spend
TX1=$($CLI -rpcwallet=exchange_qa sendtoaddress "$PQ_ADDR" 10.0)
$CLI -rpcwallet=exchange_qa generatetoaddress 1 "$LEGACY_ADDR" > /dev/null
$CLI getrawtransaction "$TX1" true | jq '.vout[] | select(.scriptPubKey.type=="witness_v2_pq")'

PQ_ADDR2=$($CLI -rpcwallet=exchange_qa getnewpqaddress "qa-cold-1" | jq -r '.address')
TX2=$($CLI -rpcwallet=exchange_qa sendtoaddress "$PQ_ADDR2" 9.5)
$CLI -rpcwallet=exchange_qa generatetoaddress 1 "$LEGACY_ADDR" > /dev/null
$CLI getrawtransaction "$TX2" true | jq '{txid, size, vsize, weight}'

# 6. Test read-only status & dry-run migration
$CLI -rpcwallet=exchange_qa getquantummigrationstatus | jq '{phase, pq_balance, remaining_legacy_balance}'
$CLI -rpcwallet=exchange_qa migratetopq "all" true | jq '{tx_count, total_inputs, total_fee}'

# 7. Clean up
$CLI stop && rm -rf "$TMPDIR"
```

---

## 8. Reference Documentation & Support

- **Source & Releases:** https://github.com/marscoin/marscoin/tree/29.x
- **Address Format Spec (`P2WPQH`):** [doc/quantum-address-format-v1.md](quantum-address-format-v1.md)
- **SLH-DSA / FIPS 205 Spec:** [doc/quantum-signatures-sphincs-v1.md](quantum-signatures-sphincs-v1.md)
- **P2WPQH Sighash & Witness Spec:** [doc/quantum-p2wpqh-sighash-v1.md](quantum-p2wpqh-sighash-v1.md)
- **PQ HD Derivation (`wpq()`):** [doc/quantum-pq-key-derivation-v1.md](quantum-pq-key-derivation-v1.md)
- **PSBT Proprietary Fields (`MARSPQ`):** [doc/psbt.md](psbt.md)
- **Benchmarks (`49`-input ceiling, signing & verify timings):** [doc/quantum-benchmarks-2026.md](quantum-benchmarks-2026.md)
- **Security Audit & Remediation Log:** [doc/quantum-v29-ai-audit-2026-12.md](quantum-v29-ai-audit-2026-12.md)
- **Public Announcement:** https://www.marscoin.org/news/marscoin-v29-quantum-resistant-upgrade/
- **Block Explorer & Chain Health:** https://explore.marscoin.org/health/
- **Engineering Support:** hello@marscoinfoundation.org | [Marscoin Discord](https://discord.gg/vYg28HyMar)
