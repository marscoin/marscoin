# Marscoin `v29.0` Post-Quantum Performance Benchmarks (Preliminary, 2026-12-06)

- **Work orders:** `WO-019` (`MQ-23` descriptor wallet keypool/load/rescan benchmark) and preliminary baseline for `WO-024` (`MQ-28` full-block 4M PQ stress test)
- **Branch / commit:** `release/v29.0` (`83f4563038`)
- **Parameter set:** `0x01` — FIPS 205 pure `SLH-DSA-SHA2-128s` (`slhdsa-c` reference C, `pk = 32 B`, `sk = 64 B`, `sig = 7,856 B`, `payload = 7,857 B` default / `7,858 B` explicit sighash, context `"marscoin-p2wpqh-v1"`)
- **Host:** Apple Silicon M4 Pro (`arm64`, 14 cores, 48 GB RAM, macOS, `-O2`, single-threaded `slhdsa-c` without SHA2-NI acceleration)

## 1. Descriptor Wallet `wpq()` Keygen, Load & Rescan (`WO-019` / `MQ-23`)

| Operation | Scope | Measured Time | Rate / Notes |
| --- | --- | ---: | --- |
| `createwallet` (SQLite descriptor) | Default `100` external + `100` internal `wpq()` keypool (200 keys) | `6.692 s` | `33.5 ms/key` |
| `importdescriptors` (`wpq()`, `range: [0, 999]`) | 1,000 derived & cached `SLH-DSA-SHA2-128s` keys | `41.728 s` | `41.73 ms/key` (10,000 keys projected `~417 s` single-threaded) |
| `loadwallet` (cold reload after `unloadwallet`) | 1,000 cached `wpq()` keys | **`0.033 s`** | **33 ms** — keys stay cached in SQLite, zero SLH-DSA re-derivation on startup |
| `rescanblockchain 0 200` | 1,000 `wpq()` keys across 200 regtest blocks | `3.538 s` | **`IsMine()` / `HavePQKey()` perform 0 `WalletBatch` reads** (pre-HD `pqkey`/`cpqkey` loaded once into `m_cached_pq_programs`) |

### Engineering Finding & Fix (`523b0f4741`)
Before commit `523b0f4741`, calling `keypoolrefill(N)` bypassed `DEFAULT_PQ_KEYPOOL_SIZE` (`100`) for `wpq()` descriptors. A call like `keypoolrefill(1600)` (e.g. `wallet_sendall.py`) synchronously generated `2 × 1,600 = 3,200` `SLH-DSA-SHA2-128s` keypairs (`~133 s` wallet lock). Capping `TopUpWithDB` at `DEFAULT_PQ_KEYPOOL_SIZE` (`100`) for `IsPQ()` descriptors (while still honoring explicit `importdescriptors` ranges via `m_wallet_descriptor.range_end`) dropped `wallet_sendall.py` from a `>90 s` RPC timeout to **`9 s`**.

## 2. SLH-DSA Signing, Transaction Weight & 4M Block Relay (from `feature_pq_consensus.py`)

| Metric | Measured Result | Notes |
| --- | ---: | --- |
| 50 `P2WPQH` input keygen + signing (`ALL\|ANYONECANPAY`) | `28.01 s` | `~560 ms/input` single-threaded reference C |
| 49-input `P2WPQH` consolidation tx weight | `395,203 WU` (`98,801 vB`) | Accepted by mempool (`<= 400,000 WU` `MAX_STANDARD_TX_WEIGHT`) |
| 50-input `P2WPQH` consolidation tx weight | `403,264 WU` | Rejected by mempool (`tx-size`), **accepted in consensus block** |
| Full `3,944,880 WU` block submit + P2P relay (`n0 → n1`) + disconnect | `~1.28 s` | Contains 50-input `403,264 WU` `P2WPQH` tx + 18 valid `P2WSH` witness-padding txs |

## 3. Standalone ASan + UBSan Fuzz Throughput (`WO-020` / `MQ-25`)

Instrumented `src/consensus/rescue.cpp`, `src/script/interpreter.cpp`, and `src/crypto/pq_sphincs.cpp` compiled with `-std=c++20 -O2 -fsanitize=address,undefined`:

- `pq_rescue`: `100,000` structured + random iterations — **`0` crashes / ASan / UBSan findings**
- `pq_witness`: `100,000` structured + random iterations — **`0` crashes / ASan / UBSan findings**
- Combined runtime: `< 24 s` (`> 8,300` exec/s combined)

## 4. Remaining `WO-024` Full-Cluster Benchmarks (Queued)
- 200+ consecutive full 4M-weight pure-`P2WPQH` blocks (`~500` inputs/block ≈ `100,000` PQ spends) on multi-node staging cluster (`--full-4m-pq` stress mode).
- Single-thread vs parallel `CCheckQueue` verification time, compact-block relay latency, mempool RAM under 10k pending PQ txs, fresh IBD duration, and `RescueDB` connect/disconnect time with `100,000` stored `MRC v1` commitments.
- Final hard ABWL weight ceiling recommendation (`32M` / `64M` / `128M` WU) feeding into `WO-033`.
