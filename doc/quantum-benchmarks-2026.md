# Marscoin `v29.0` Post-Quantum Performance Benchmarks (`WO-019` & `WO-024`, 2026-12-06)

- **Work orders:** `WO-019` (`MQ-23` descriptor wallet keypool/load/rescan benchmark) and `WO-024` (`MQ-28` full-block 4M pure-`P2WPQH` stress test, `RescueDB` 100k-commitment benchmark, and ABWL hard-ceiling recommendation)
- **Branch / commit:** `release/v29.0` (`6c6f84fe03`, `WO-019` baseline at `83f4563038`)
- **Reproducible script:** `contrib/devtools/bench-pq-4m-stress.py`
- **Parameter set:** `0x01` — FIPS 205 pure `SLH-DSA-SHA2-128s` (`slhdsa-c` reference C, `pk = 32 B`, `sk = 64 B`, `sig = 7,856 B`, `payload = 7,857 B` default / `7,858 B` explicit sighash, context `"marscoin-p2wpqh-v1"`)
- **Host:** Apple Silicon M4 Pro (`arm64`, 14 cores, 48 GB RAM, macOS, `-O2`, reference C `slhdsa-c` without SHA2-NI acceleration)

---

## 1. Descriptor Wallet `wpq()` Keygen, Load & Rescan (`WO-019` / `MQ-23`)

| Operation | Scope | Measured Time | Rate / Notes |
| --- | --- | ---: | --- |
| `createwallet` (SQLite descriptor) | Default `100` external + `100` internal `wpq()` keypool (200 keys) | `6.692 s` | `33.5 ms/key` |
| `importdescriptors` (`wpq()`, `range: [0, 999]`) | 1,000 derived & cached `SLH-DSA-SHA2-128s` keys | `41.728 s` | `41.73 ms/key` (10,000 keys projected `~417 s` single-threaded) |
| `loadwallet` (cold reload after `unloadwallet`) | 1,000 cached `wpq()` keys | **`0.033 s`** | **33 ms** — keys stay cached in SQLite, zero SLH-DSA re-derivation on startup |
| `rescanblockchain 0 200` | 1,000 `wpq()` keys across 200 regtest blocks | `3.538 s` | **`IsMine()` / `HavePQKey()` perform 0 `WalletBatch` reads** (pre-HD `pqkey`/`cpqkey` loaded once into `m_cached_pq_programs`) |

### Engineering Finding & Fix (`523b0f4741`)
Before commit `523b0f4741`, calling `keypoolrefill(N)` bypassed `DEFAULT_PQ_KEYPOOL_SIZE` (`100`) for `wpq()` descriptors. A call like `keypoolrefill(1600)` (e.g. `wallet_sendall.py`) synchronously generated `2 × 1,600 = 3,200` `SLH-DSA-SHA2-128s` keypairs (`~133 s` wallet lock). Capping `TopUpWithDB` at `DEFAULT_PQ_KEYPOOL_SIZE` (`100`) for `IsPQ()` descriptors (while still honoring explicit `importdescriptors` ranges via `m_wallet_descriptor.range_end`) dropped `wallet_sendall.py` from a `>90 s` RPC timeout to **`9 s`**.

---

## 2. SLH-DSA Wallet Signing Scaling & Mempool Memory (`WO-024` / `MQ-28`)

Measured via:
```bash
python3 contrib/devtools/bench-pq-4m-stress.py \
  --pq-blocks 6 --sign-workers 12 --rescue-commitments 100000
```

### 2.1 Single-Threaded Signing Scaling (`signrawtransactionwithwallet`, pure `P2WPQH` → `P2WPQH`)

| `P2WPQH` Inputs | Wall Time | Per-Input Time | Serialized Size | Virtual Size | Weight (WU) | Standard Relay (`<= 400k WU`) |
| ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `1` | `0.267 s` | `266.9 ms/in` | `7,992 B` | `2,069 vB` | `8,274 WU` | Yes |
| `10` | `2.673 s` | `267.3 ms/in` | `79,425 B` | `20,204 vB` | `80,814 WU` | Yes |
| `49` | `13.060 s` | `266.5 ms/in` | `388,968 B` | `98,789 vB` | `395,154 WU` | Yes (max standard fan-in) |
| `50` *(from `feature_pq_consensus.py`)* | — | — | — | — | `403,264 WU` | Mempool rejects (`tx-size`), **block accepts** |

*Note: Signing scales strictly linearly at **`266.5–267.3 ms/input`** (~`3.75 sig/s` per core in reference C). Parallel signing across 12 independent descriptor wallets produced **`2,940` real `SLH-DSA-SHA2-128s` signatures (`60 × 49-in` txs) in `82.83 s` wall (`35.5 sig/s` aggregate)**.*

### 2.2 Mempool Admission & RAM Usage (`getmempoolinfo`)

| Metric | Measured (`60 × 49-in` txs, `2,940` PQ inputs) |
| --- | ---: |
| Total `sendrawtransaction` admission time | `5.444 s` (`90.73 ms/tx`) |
| Total mempool virtual bytes (`bytes`) | `5,927,340 vB` |
| Total dynamic RAM usage (`usage`) | **`23.12 MiB`** (`24,245,840 B`) |
| RAM per `49-in` pure-`P2WPQH` tx | `404,097 B` (`~394.6 KiB`, `1.04×` serialized size) |
| RAM per `P2WPQH` input | **`8,246.9 B`** |
| Projected RAM for `10,000` pending `1-in` `P2WPQH` txs | **`~90.1 MiB`** (fits comfortably in default `-maxmempool=300`) |
| Projected RAM for `10,000` pending `49-in` `P2WPQH` txs | `~3.76 GiB` (bounded automatically by `-maxmempool` eviction) |

---

## 3. Full `~4M WU` Pure-`P2WPQH` Block Verification, Reorg & Relay (`WO-024`)

Workload: **6 strictly consecutive `98.83%`-full pure-`P2WPQH` blocks** (`heights 136..141`), each containing coinbase + **`10 × 49-in` standard `P2WPQH` txs = `490` `SLH-DSA-SHA2-128s` signatures** (`2,940` unique signatures total, zero witness padding):

- **Block weight:** `3,953,288 WU` (`98.83%` of `4,000,000 WU`)
- **Wire block size:** `3,890,144 B` (`3.71 MiB`; stripped base size `21,048 B` — **`99.46%` witness data**)
- **Block template mining (`generatetoaddress`):** `6.5–32.9 ms` steady-state (block 6 triggered periodic LevelDB flush at `1,829.1 ms`)

### 3.1 Sigcache-Cold Verification Scaling (`-maxsigcachesize=0`)

| `-par` Threads | Mean `submitblock` / Block | Max Block | Total (6 Blks) | Eff. `ms/sig` | Eff. `verify/s` | Speedup | 6-Blk Reorg Disconnect | 6-Blk Reorg Reconnect |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `1` | **`186.8 ms`** | `192.0 ms` | `1.121 s` | `0.381 ms` | `2,624 /s` | `1.00×` | `1,453.5 ms` | `717.8 ms` (`119.6 ms/blk`) |
| `4` | **`97.6 ms`** | `103.5 ms` | `0.586 s` | `0.199 ms` | `5,021 /s` | `1.91×` | `1,447.8 ms` | `213.0 ms` (`35.5 ms/blk`, `3.37×`) |
| `14` | **`80.0 ms`** | `86.0 ms` | `0.480 s` | `0.163 ms` | `6,129 /s` | `2.34×` | `1,455.9 ms` | **`106.9 ms`** (`17.8 ms/blk`, **`6.72×`**) |

*Key insight:* `submitblock` includes `~60 ms` of single-threaded JSON-RPC hex decoding (`7.78 MB` hex) + `3.89 MB` flat-file disk write/flush. Looking at **6-block `reconsiderblock` reconnect** (blocks already on disk, still `-maxsigcachesize=0`), pure `CCheckQueue` + `ConnectBlock` scales **`6.72×`** from `717.8 ms` (`119.6 ms/blk`, **`0.244 ms/sig`**) at `-par=1` down to **`106.9 ms`** (`17.8 ms/blk`, **`0.036 ms/sig` ≈ `27,500 verify/s`**) at `-par=14`.

### 3.2 P2P Block Relay & Fresh 2-Node IBD (Localhost Loopback)

| Scenario | Measured Latency | Notes |
| --- | ---: | --- |
| Warm-mempool BIP-152 compact block relay (`3.95M WU`) | **`101.2 ms`** | `8/10` txs already in peer mempool before `submitblock` |
| Cold-mempool full block relay (`3.95M WU`, `3.89 MB` wire) | **`143.2 ms`** | Empty peer mempool (`0/10` txs pre-relayed) |
| Fresh 2-node IBD (`141` blocks, `6` full PQ blocks, `2,940` sigs, `-maxsigcachesize=0`) | **`0.434 s`** | `23.3 MB` pure PQ witness verified end-to-end |

---

## 4. `RescueDB` `100,000`-Commitment Stress Benchmark (`WO-024` / `MQ-36`)

Workload: **`51` regtest blocks** carrying **`101,000` distinct consensus-verified `MRC v1` `OP_RETURN` commitments** (`0.01 MARS` burn each, `2,000` commitments/block base + `1,000` incremental block on top of `100,000` stored AIDs).

| Metric | Measured Result | Notes |
| --- | ---: | --- |
| Total `100,000` base commitments ingest (`50` blocks) | **`1.56 s`** | **`64,110 commitments/s`** sustained |
| Mean `ApplyBlock` — first 10 blocks (`0..20k` DB) | `6.71 ms/blk` | `2,000` commitments/block |
| Mean `ApplyBlock` — last 10 blocks (`80k..100k` DB) | `11.80 ms/blk` | `max 19.35 ms/blk` |
| Incremental `+1,000` commitments at `100k` DB size | **`5.19 ms`** | Sub-6 ms even under heavy rescue burst |
| 10-block reorg (`~19,000` commitments) `RevertBlock` | **`65.95 ms`** | Undo path (`invalidateblock`) |
| 10-block reorg reconnect (`reconsiderblock`) | **`78.17 ms`** | Re-applies all `10` blocks |
| `getrescuecommitment` RPC lookup — **Hits (`500` queries)** | `p50 = 0.100 ms` · `p95 = 0.140 ms` · `p99 = 0.186 ms` | Mean `0.108 ms` (persistent HTTP/1.1) |
| `getrescuecommitment` RPC lookup — **Misses (`500` queries)** | `p50 = 0.083 ms` · `p95 = 0.099 ms` · `p99 = 0.120 ms` | Mean `0.086 ms` (LevelDB bloom filter) |
| On-disk `rescue/` LevelDB size (`101,000` AIDs) | **`12.83 MiB`** (`13,450,668 B`) | **`133.2 B / commitment`** (`18.74 MiB` pre-compaction post-replay) |
| Clean restart `SyncRescueDB()` fast path | **`0.234 s`** | Best-block hash matches chainstate tip |
| **Full wipe + `SyncRescueDB()` disk replay (`101k` AIDs)** | **`0.717 s`** | Complete crash/corruption rebuild from disk blocks |

---

## 5. Hard ABWL Weight Ceiling Recommendation for Stage 2 (`WO-033`, `H_hf`)

Projected full pure-`P2WPQH` block verification time (sigcache-cold, scaled from `submitblock` measurements) vs Marscoin's **`123 s` mainnet block spacing**:

| Candidate ABWL Cap | Approx. Wire Size | Max `P2WPQH` Inputs / Blk | Max PQ `inputs/s` | Verify `-par=1` (M4 Pro) | Verify `-par=4` (M4 Pro) | Verify `-par=14` (M4 Pro) | Cold Wire Transfer @ `10 Mbps` | Annual Disk @ 100% Full |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `4M WU` *(Stage 1)* | `~3.9 MB` | `~495` | `4.0 /s` | `0.189 s` (`0.15%`) | `0.099 s` | `0.081 s` | `3.1 s` | `~1.0 TB/yr` |
| `8M WU` | `~7.8 MB` | `~990` | `8.0 /s` | `0.378 s` (`0.31%`) | `0.198 s` | `0.162 s` | `6.2 s` | `~2.0 TB/yr` |
| `16M WU` | `~15.6 MB` | `~1,980` | `16.1 /s` | `0.756 s` (`0.61%`) | `0.395 s` | `0.324 s` | `12.5 s` | `~4.0 TB/yr` |
| **`32M WU` *(Rec.)*** | **`~31.1 MB`** | **`~3,960`** | **`32.2 /s`** | **`1.512 s` (`1.23%`)** | **`0.790 s`** | **`0.647 s`** | **`24.9 s`** | `~8.0 TB/yr` |
| `64M WU` | `~62.2 MB` | `~7,920` | `64.4 /s` | `3.024 s` (`2.46%`) | `1.580 s` | `1.294 s` | `49.8 s` | `~16.0 TB/yr` |
| `128M WU` | `~124.5 MB` | `~15,840` | `128.8 /s` | `6.047 s` (`4.92%`) | `3.160 s` | `2.589 s` | `99.6 s` | `~31.9 TB/yr` |

### Conclusion & Recommendation
1. **CPU verification is NOT the bottleneck.** Even single-threaded (`-par=1`) with `-maxsigcachesize=0` and unaccelerated reference C `slhdsa-c`, `SLH-DSA-SHA2-128s` verifies at `~2,624 sig/s` (`~4,100 sig/s` from disk), keeping even a `32M WU` pure-PQ block under **`1.51 s`** (`1.2%` of the `123 s` target interval; `~6 s` conservative estimate on a low-power ARM SBC like Raspberry Pi 4, `< 5%` of `123 s`).
2. **Bandwidth, reorg propagation, and disk growth dominate.** Because pure-`P2WPQH` blocks are **`99.46%` witness data**, worst-case cold propagation on a `10 Mbps` consumer/habitat uplink reaches `24.9 s` at `32M WU` and `99.6 s` at `128M WU` (unacceptable orphan-rate risk).
3. **Recommended Stage 2 (`H_hf` / `WO-033`) hard ceiling: `32,000,000 WU` (`32M WU`, ~`31.1 MB` wire).** This delivers **`8×` Stage 1 capacity** (`~3,960` PQ spends per block, `~32 tx/s` sustained — comfortably absorbing mass migration bursts during Phase 4 sunset windows) while preserving fast verification and safe propagation. Revisit `64M WU` only after `AssumeUTXO` snapshots and IBD witness-skipping (`WO-049`) are deployed.

*(For overnight staging soak runs targeting `~98,000` consecutive real PQ spends, run `contrib/devtools/bench-pq-4m-stress.py --pq-blocks 200 --sign-workers 14`.)*

---

## 6. ASan + UBSan Fuzz Throughput (`WO-020` / `MQ-25` & CI)

- **Local standalone ASan + UBSan smoke** (`rescue.cpp`, `interpreter.cpp`, `pq_sphincs.cpp`, `-std=c++20 -O2 -fsanitize=address,undefined`): `100,000` `pq_rescue` + `100,000` `pq_witness` iterations in `< 24 s` (`> 8,300` exec/s combined) — **`0` findings**.
- **GitHub Actions `libFuzzer` + ASan + UBSan gate** (`ubuntu-24.04`, `clang`, `120 s` `pq_witness` + `120 s` `pq_rescue`): **PASSED (`23m20s` total job incl. build, `0` crashes/leaks/UB)**.
