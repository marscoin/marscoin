# Quantum Emergency Rescue — Staging Dry-Run Transcript (2026-12-06)

- **Work order:** `WO-015` (`MQ-38`, `D-07`, `D-08`)
- **Branch / commit:** `release/v29.0` (`83f4563038`)
- **Build configuration:** `--with-gui=no --enable-tests --disable-bench --enable-randomx-vendor --without-bdb --with-sqlite=yes`
- **Host architecture:** Apple Silicon `arm64` (macOS, 14 cores, 48 GB RAM)
- **Runbook:** [doc/quantum-break-glass-runbook.md](quantum-break-glass-runbook.md)

## 1. Live `marsqnet` v2 RandomX Break-Glass Activation Drill (`-marsqnetbreakglassheight=3`)

Command launched isolated local node:

```bash
src/marscoind -datadir=<tmp> -marsqnet -marsqnetbreakglassheight=3 \
  -listen=0 -server=1 -fallbackfee=0.0001
```

Observed transcript:

```text
chain: marsqnet
genesis: 61174bcc4b3b9face187ef053b97aad26a07ab227a6647cc6ef38f21d0249a08
deployments@0: {
  "pqwitness":  {"type": "buried", "active": true,  "height": 1},
  "rescue":     {"type": "buried", "active": true,  "height": 1},
  "breakglass": {"type": "buried", "active": false, "height": 3}
}
pq_miner: mqt1znx862z2esmdl3sgkgm2yuyzzn5lrnjyn8ekevhrk4qsqv3k2qpvsy42e2y
legacy:   moVDTv5SSHCRWPiL6Wwf49eyjwhDxsKPbn

pre-H_bg blocks 1 (legacy P2PKH coinbase ok) & 2 (P2WPQH coinbase ok) mined in 6.88s:
  height 1: 5ddfec932966b455...
  height 2: 6610755c8094b727...

breakglass@tip=2 (next=3 == H_bg): {"type": "buried", "active": true, "height": 3}

Rule B2 check — legacy P2PKH coinbase at H_bg=3:
  exit code: 1
  error code: -1
  error message: Break-glass active: coinbase payout script must be P2WPQH (witness v2) or OP_RETURN

post-H_bg block 3 (P2WPQH coinbase ok) mined in 0.70s:
  height 3: 50d3b8adb1fce5f5...

RESULT: MARSQNET_DRYRUN_PASS
```

> **Operational note:** Mining 102 back-to-back blocks on an isolated `marsqnet` node without `-mocktime` triggers ASERT to exponentially raise RandomX difficulty (plus pre-height-1600 per-block RandomX cache re-initialization). For multi-hundred-block `marsqnet` simulations with mature coinbases, run against a live multi-node `marsqnet` chain already past height 100 or space block timestamps by `123 s` (`nPowTargetSpacing`).

## 2. Full Commit–Delay–Reveal End-to-End Verification (`regtest` + Unit Vectors)

Full commit–delay–reveal, mempool cutoff, grace period, expiry, permanent closure, restart/`VerifyDB` persistence, wallet RPCs, and stateless aggregator verification were exercised and passed cleanly:

- **Boost unit test (`src/test/test_marscoin --run_test=pq_rescue_tests`):** `4/4` test cases passed — all `src/test/data/pq_rescue_vectors.json` reference vectors, 800-block reorg (`> D = 720`), rules B1/B2, grace period `W`, 8,192 derivation-step block cap, and aggregator `IsStandardTx` policy.
- **Functional test (`test/functional/feature_pq_rescue.py --descriptors`):** **Passed (17 s)** — exercises `MRC v1` canonical 70-byte commitment burn (`>= 0.01 MARS`), `RescueDB` persistence across `restart_node()` / `CVerifyDB::VerifyDB()`, pre-`H_bg` mempool cutoff `[H_bg - L/10, H_bg)`, stale legacy mempool eviction at `H_bg`, rule B1/B2 enforcement, type `0x01` grace period `W`, type `0x02` hardened node reveal, same-`R` multi-tx spend before expiry, permanent AID closure at `max(c, H_bg) + E`, `buildrescueplan` multi-tier fee variants (plus strict refusal of type `0x03` seed rescue paying a same-seed `wpq()` destination), `postrescuecommitment` minimal largest-first `P2WPQH` coin selection under break-glass, `broadcastrescuereveal` pre-`H_bg` refusal and immature reveal rejection, and `contrib/rescue-aggregator/aggregator.py` deduplicating batch queue.
- **ASan + UBSan fuzz check (`src/test/fuzz/pq_rescue.cpp`):** `100,000` structured + random iterations against ASan/UBSan-instrumented `src/consensus/rescue.cpp` — `0` crashes, `0` ASan/UBSan errors.
- **Confirmed default release invariant:** `nBreakGlassHeight == 0` on `mainnet`, `testnet`, `signet`, `regtest`, and default `marsqnet` (verified by `validation_tests/bip30_bip34_and_signet_params`).
