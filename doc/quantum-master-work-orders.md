# Marscoin Post-Quantum Master Work Order List (Agent-Executable Spec)

> **Version:** `FINAL v1.1 — ALL 16 DECISIONS LOCKED + v30.0 Mars Roadmap (49 work orders, 0 open decisions)`
> **Locked:** 2026-12-05
> **Scope:** Marscoin Core + Marscoin ecosystem **only** (`D-01`, public-repo safe — zero external company references or operator secrets).
> **Baseline Git State (as of 2026-12-05):**
> - `origin/28.x` = `4da344b0f4` (`v28.1.4`, current mainnet production — zero PQ code)
> - `origin/feature/quantum-upgrade` = `a0fad483e7` (Oct 12, PR #108 — 203 commits ahead of `28.x`; **local `feature/quantum-upgrade` `0ad45a0c22` is stale!**)
> - `docs/mq43-dual-pow-option` = `b6ad041b10` (Nov 10 — current checkout in `marscoin`)
> - `docs/work-order-guardians` = `685a37493f` (Nov 30 — contains `MQ-58`)
> - `origin/doc/emergency-rescue` = `a561a6f158` (Oct 11, PR #70 — `doc/quantum-emergency-rescue-v1.md`, unmerged draft)
>
> **Integration baseline (`D-03`):** `release/v29.0` starts from `origin/feature/quantum-upgrade` merged with `origin/28.x` (`v28.1.4`). Any intervening `28.x` maintenance release is merged into `release/v29.0` once finalized on mainnet.

---

## Global Invariants & Rules for AI Dev Agents

Every agent picking up any work order **MUST** obey these invariants:

1. **Hash-only consensus cryptography:** Never introduce lattice-, code-, isogeny-, or elliptic-curve assumptions into Marscoin consensus. P2WPQH uses FIPS 205 pure `SLH-DSA-SHA2-128s` (`0x01`, context `"marscoin-p2wpqh-v1"`) compiled unconditionally via vendored `slhdsa-c` (`src/crypto/slhdsa/`, upstream commit `a0fc1ff2`). Round-3 SPHINCS+ (`0x00`) is retired.
2. **No BIP9 versionbits activation:** AuxPoW chain ID (`0x029c` mainnet, `0x4d51` marsqnet) occupies upper `nVersion` bits and bit 8 is the AuxPoW flag. Every consensus deployment **MUST** use a per-chain **buried activation height** (`0` = inactive until scheduled) and expose status via `getdeploymentinfo` plus a regtest `-testactivationheight=<name>@<h>` flag.
3. **No RBF — permanently (`D-03`):** Marscoin disables Replace-By-Fee and TRUC sibling eviction (`58e16509a2`, PRs #101–#104) to preserve merchant 0-conf. Never re-enable RBF; tests must assert refusal.
4. **Always include `<config/bitcoin-config.h>`:** Any `.cpp`/`.h` referencing an autoconf/configure macro (`ENABLE_*`, `HAVE_*`) must include `<config/bitcoin-config.h>`. Run `test/lint/lint-config-macros.py` before committing.
5. **Public-repo hygiene:** Gitleaks 8.30.1 runs on every push/PR (`.github/workflows/secret-scan.yml`). Never commit hostnames, IP addresses, private keys, pool/exchange contact emails, raw per-address UTXO census JSONs, or third-party organization details.
6. **Chain constants:** Target block spacing = `123 s` (~`702.4` blocks/day, ~`256,566` blocks/year); halving interval = `395,699` blocks (10th halving `3,956,990` ~Apr 2028; 11th `4,352,689` ~Oct 2029; 12th `4,748,388` ~May 2031); current subsidy = `0.09765625 MARS` (~69 MARS/day); fixed supply cap ≈ `39.57M MARS`; mainnet SegWit active at `3,387,000`; mainnet Taproot **inactive** (0 SegWit/Taproot UTXOs); config file = `marscoin.conf`; P2P version = `70060`; mainnet HRP = `mars` (`mars1z…`), marsqnet HRP = `mqt` (`mqt1z…`).
7. **Deterministic independent vectors:** Every new consensus hash, serialization, script rule, or key derivation **MUST** include a pure-Python reference vector generator in `contrib/devtools/` checked into `src/test/data/`.
8. **Fail closed:** Any missing crypto backend, unsupported parameter set, or PoW hashing failure must reject the tx/block (`std::nullopt` / `false`) — never return `uint256{}` or silently succeed.
9. **Testnet resets allowed (`D-03`):** Resetting marsqnet (standing up `marsqnet v3` with its own magic bytes and ports) is explicitly approved whenever consensus tests require a fresh chain.
10. **Git hygiene:** Branch all feature PRs from `release/v29.0` with focused commits and passing tests.

---

## Locked Decision Register (`D-01` .. `D-16` — All Final)

| ID | Topic | Related MQ | Locked Decision |
| --- | --- | --- | --- |
| **D-01** | Master list scope | MQ-41/42 | **Marscoin + ecosystem only** (public-repo safe; zero overlap with external companies/wallets). |
| **D-02** | Release & activation cadence | MQ-32 | **One unified `v29.0` codebase/release** with **staggered buried heights**: **(1)** Soft fork `H_pq` + `H_r` + BIP30/34 pre-Jan 1 (`H_bg = 0` armed); **(2)** Hard fork `H_hf` (`ABWL >4 MB` + `P2WPQMS` 3-of-5 + ZIP-207 10% Treasury + Two-Lane PoW) in Q1 2027 after full audit, 30d marsqnet v3 soak & pool/exchange sign-off; **(3)** Tiered Sunset & Recycling after all 3 wallets ship 1-click sweeps. |
| **D-03** | Branch strategy | MQ-27, MQ-34 | Full merge of `origin/28.x` into `release/v29.0` (from `origin/feature/quantum-upgrade`); pull in any subsequent `28.x` maintenance release once finalized on mainnet before tagging `v29.0.0`. **No-RBF permanently.** Testnet resets allowed. |
| **D-04** | P2WPQH program hash & params | MQ-14, MQ-40 | **Untagged `SHA256(param_set_id \|\| pubkey)`** + **`0x01` (`SLH-DSA-SHA2-128s`, 7,856 B sig, 32 B pk, 64 B sk, 16 B seed) only** at launch, refactored into an extensible `ParamSetInfo` table (future hash-based sets = 1 row + ACVP KATs). |
| **D-05** | P2SH-wrapped v2 & policy | MQ-14 | **BIP341-style:** native `mars1z` only; wallet refuses creating `P2SH(OP_2 <32B>)`; mempool rejects wrapped v2 as non-standard; consensus keeps unknown upgradable witness. Remove duplicate `policy.h:118` and gate ban-worthy `MANDATORY` enforcement of `SCRIPT_VERIFY_WITNESS_V2` to `IsPQWitnessActive`. |
| **D-06** | ABWL, BIP30/34 & Signet | MQ-20, 49, 53 | **ABWL >4 MB** wired into unified release at staggered hard-fork height `H_hf` (hard ceiling validated by `WO-020` benchmarks) + **bundle BIP30/34 scan & re-enablement** at `H_pq` + **fix Signet** with valid Scrypt genesis. |
| **D-07** | Emergency Rescue timing | MQ-36/37/38 | **Activate `H_r` together with `H_pq`** (pre-Jan 1); keep **`H_bg = 0`** armed for emergency; **reuse the exact same commit–delay–reveal engine** for the scheduled sunset reclaim windows. |
| **D-08** | Emergency Rescue constants | PR #70 Q1–Q8 | `D = 720` (~24.6 h), **`E = 63,000` (~89.7 d / ~90 d)**, `W = 10,080` (~14.3 d), `L = 1,440` (~2 d; mempool cutoff `H_bg - 144`), `COMMIT_BURN = 0.01 MARS` (`1,000,000` sats), max `4,096` Merkle leaves (depth 12). Secrets: `0x01` key/script, `0x02` BIP32 hardened ext privkey (≥1 hardened step), `0x03` BIP32 seed (wallet blocks same-seed PQ dest). Free stateless Foundation aggregator = **Yes**. Brain wallets = **No**. P2SH multisig = **`0x01` only**. Uniform B1 (no hash-lock exemption). **No rollback by default.** |
| **D-09** | Legacy sunset & recycling | MQ-39 | **Tiered freeze** (clocks start *only* after Core + Electrum-Mars + MarsWallet ship 1-click sweeps): **9 mo (~192,400 blks)** exposed-key UTXOs (47.37%) / **24 mo (~513,100 blks)** hashed UTXOs (52.63%) → **12 mo (~256,600 blks)** PR #70 curve-safe reclaim window → **recycle unclaimed coins over 6 yrs (~1,539,400 blks)** preserving ~39.57M fixed cap (0 inflation). **No legacy surcharges.** |
| **D-10** | Security audit gates | MQ-33 | **Two-stage external audit:** **(1)** Before `H_pq` + `H_r`: time-boxed **1–2 wk independent C++/Core reviewer spot-audit** of consensus diff + `slhdsa-c` byte-identity + ACVP/differential Python vectors + libFuzzer (ASan/UBSan) + multi-model AI adversarial review; **(2)** Before `H_hf` & recycling: **full formal external security audit** + public bounty. |
| **D-11** | Core wallet scope | MQ-23, MQ-24 | **Descriptor (SQLite) wallets only** for new PQ keys (prompt legacy BDB users to `migratewallet`; cache pre-#82 random `pqkey`s in memory for 0-DB-read `IsMine`) + **include `MARSPQ` PSBT signing** in initial `v29.0` release + **keep `MAX_STANDARD_TX_WEIGHT = 400,000` WU** (~49 single-sig / ~16 3-of-5 PQ inputs) with auto-batched sweeps. |
| **D-12** | Ecosystem wallets & coin types | MQ-35, 42, 50 | Activate `H_pq` **without waiting** on mobile app-store reviews (**sunset timer waits** for all 3 wallets). Keep legacy P2PKH derivation on **`2'`** (fixing address reuse to unused indices); **PQ HD v1 stays on `107'`** (`1'` testnets). Decouple civic wallet change/savings now + migrate civic IDs & voting to SLH-DSA using separate context `"martian-republic-civic-v1"`. |
| **D-13** | Two-Lane PoW rules | MQ-43 | **Two-lane permanent PoW:** **75% Scrypt AuxPoW** (`T = 164 s`, max **24** consecutive) + **25% chain-bound RandomX** (`MQ-16` epoch 2048/lag 64, `T = 492 s`, max **8** consecutive; `1/164 + 1/492 = 1/123 s`). Separate per-lane ASERT on chain `t_parent`; **clamped geometric-mean** fork-choice weight w/ 100-block decay; **`MAX_FUTURE_BLOCK_TIME = 900 s` (15 min)**. Revisit 50/50 once recycling pays miners. Recruit 2nd LTC pool immediately (`WO-030`). |
| **D-14** | Civic Identity Guardians | MQ-58 | **30-sol (21,600-blk)** change delay; **3–5 guardians** (majority default: 2/3, 3/4, 3/5; min `2`); **public IPFS JSON list** in v1; **optional** in v1 (revisit requiring later); **7-sol (5,040-blk)** fallback if `<k` active. |
| **D-15** | Soak bar, targets & comms | MQ-30, 34, 44 | **Tiered soak:** **7-day clean soak** before `H_pq` + `H_r` (pre-Jan 1 target; LSoftware upgrade confirmed); **30-day marsqnet v3 soak** before `H_hf` (Q1 2027; written confirmations from LSoftware + major exchanges). **Fix explorer Marsqnet copy immediately**; **tag & announce `v29.0.0` RC once Stage 1 tests, soak & spot-audit pass.** |
| **D-16** | Treasury funding & custody | MQ-39 | **ZIP-207 coinbase rule at `H_hf`:** `>= floor((base_subsidy + recycled_subsidy + total_block_tx_fees) * 10 / 100)` paid to published **3-of-5 SLH-DSA-SHA2-128s PQ multisig** (`P2WPQMS`, witness v3; 5 independent role-diverse keyholders, max 1 key/org; ZIP-1016 public charter; `OP_RETURN <proposal-id>` per spend). **Auto-sunsets** at 12th halving (`4,748,388`, ~May 2031, ~4 yrs after `H_hf`) unless renewed by Republic vote. |

---

## Stage & Dependency Map

```mermaid
flowchart TD
    P0["Phase 0 · Immediate No-Fork (WO-001..WO-006)"]
    P1A["Phase 1A · Soft-Fork Consensus (WO-007..WO-011)"]
    P1B["Phase 1B · Emergency Rescue Engine (WO-012..WO-015)"]
    P1C["Phase 1C · Core Wallet and PSBT (WO-016..WO-019)"]
    P1D["Phase 1D · Tests, CI, Stress and 7d Soak (WO-020..WO-025)"]
    P1E["Phase 1E · Spot-Audit and v29.0 Release (WO-026..WO-027)"]
    P2["Phase 2 · Ecosystem Wallets and Infra (WO-028..WO-032)"]
    P3["Phase 3 · Staggered Hard Fork H_hf, Q1 2027 (WO-033..WO-038)"]
    P4["Phase 4 · Tiered Sunset and Recycling (WO-039..WO-040)"]
    P5["Phase 5 · Republic Guardians and Research (WO-041..WO-044)"]
    P6["Phase 6 · v30.0 Mars Roadmap (WO-045..WO-049)"]

    P0 --> P1A
    P1A --> P1B
    P1A --> P1C
    P1B --> P1D
    P1C --> P1D
    P1D --> P1E
    P1E --> P2
    P1D --> P3
    P1E --> P3
    P2 --> P4
    P3 --> P4
    P0 --> P5
    P2 --> P5
    P3 --> P6
    P5 --> P6
```

---

## Execution Index (`WO-001` .. `WO-049`)

> **Parallelism hint for orchestrator agents:**
> - `WO-002`, `WO-003`, `WO-004`, `WO-005`, `WO-006`, `WO-031`, `WO-032`, `WO-043`, `WO-044` can start **immediately in parallel**.
> - `WO-001` (local full merge) runs locally right away; once complete, **Phase 1A**, **Phase 1B**, **Phase 1C**, and **Phase 3 code development (`WO-033`–`WO-036`)** can all run in parallel worktrees inside the unified `v29.0` codebase.

| WO | Status | Legacy ID | Title | Phase | Target Repo | Depends On | Release Gate |
| --- | :---: | --- | --- | --- | --- | --- | --- |
| **WO-001** | ✅ | — | Merge `origin/28.x` + `feature/quantum-upgrade` + docs onto `release/v29.0` | 0 · Immediate | `marscoin` | — | Pre-Jan 1 |
| **WO-002** | 🟡 | MQ-50a | **Draft PR open** (`MartianRepublicMobile#12` / `fix/wo-002-address-reuse` `650432c6`, `211/211` Jest tests); pending merge & release | 0 · Immediate | `MarsWallet` | — | Immediate |
| **WO-003** | 🟡 | MQ-50b | **Draft PRs open w/ 1-click sweep UI** (`martianrepublic#28` `e7bd4a8` `215/215` tests; `MartianRepublicMobile#12` `bfda79aa` `47/47` tests); pending merge | 0 · Immediate | `martianrepublic`, `MarsWallet` | — | Immediate |
| **WO-004** | 🟡 | MQ-50c | **Draft PRs open** (`electrum-mars#20` `a43358ce9` `113/113` tests; `marscoin-front#27` `c69dc25`); live donation rotation pending | 0 · Immediate | `electrum-mars`, website | — | Immediate |
| **WO-005** | ✅ | MQ-50d | Dec 2026 exposure census (`3,618,648`: `46.09%` exposed, `25/25` spot checks, balance tiers, off-repo `310`-addr outreach JSON) | 0 · Immediate | `marscoin` | — | Immediate |
| **WO-006** | 🟡 | MQ-44 | **Live explorer & faucet deployed** (`explore.marscoin.org/marsqnet/`); `marscoin-front#28` Draft PR open (`54ace41`) | 0 · Immediate | explorer, website | — | Immediate |
| **WO-007** | ✅ | MQ-32 | Publish locked `v29.0` unbundled roadmap & crypto policy | 1A · Soft Fork | `marscoin` | WO-001 | `H_pq` |
| **WO-008** | ✅ | MQ-14 | Table-driven `ParamSetInfo` (`0x01`), untagged hash & P2SH-v2 | 1A · Soft Fork | `marscoin` | WO-001 | `H_pq` |
| **WO-009** | ✅ | — | Clean up `SCRIPT_VERIFY_WITNESS_V2` policy flags & comments | 1A · Soft Fork | `marscoin` | WO-001 | `H_pq` |
| **WO-010** | ✅ | MQ-53 | Mainnet BIP30/34 scan (`3,602,190` blks) & re-enablement at `H_pq` | 1A · Soft Fork | `marscoin` | WO-001 | `H_pq` |
| **WO-011** | ✅ | MQ-52 | Pure-integer `DarkGravityWave2` (`5,999/5,999` mainnet match) + `std::fabs` | 1A · Soft Fork | `marscoin` | WO-001 | `H_pq` |
| **WO-012** | ✅ | MQ-36/38 | Finalize & merge PR #70 (`doc/quantum-emergency-rescue-v1.md`) | 1B · Rescue | `marscoin` | WO-001 | `H_r` |
| **WO-013** | ✅ | MQ-36 | Implement Rescue commitment index (`H_r`, `E=63,000`) + undo | 1B · Rescue | `marscoin` | WO-012 | `H_r` |
| **WO-014** | ✅ | MQ-36/37/38 | Implement Rescue reveals (`0x01/02/03`) & break-glass (`H_bg=0`) | 1B · Rescue | `marscoin` | WO-013 | `H_r` |
| **WO-015** | ✅ | MQ-38 | Rescue wallet RPCs, runbook, stateless aggregator & staging dry run | 1B · Rescue | `marscoin` | WO-014 | `H_r` |
| **WO-016** | ✅ | MQ-24a | Force P2WPQH change whenever any spent input is PQ | 1C · Wallet | `marscoin` | WO-008 | `H_pq` |
| **WO-017** | ✅ | MQ-24b | Shared migration helper + RPCs (`26s`) + Qt5 banner & dialog (Linux & macOS CI green) | 1C · Wallet | `marscoin` | WO-016 | `H_pq` |
| **WO-018** | ✅ | MQ-11/24 | Add `MARSPQ` PSBT signing (single-sig + 3-of-5 `P2WPQMS` ready) | 1C · Wallet | `marscoin` | WO-008 | `H_pq` |
| **WO-019** | ✅ | MQ-23 | Descriptor-only new PQ keys, RAM cache, keypool cap & benchmark | 1C · Wallet | `marscoin` | WO-008 | `H_pq` |
| **WO-020** | ✅ | MQ-25 | Script/unit tests, RandomX fault-injection test & ASan/UBSan fuzzers | 1D · Verify | `marscoin` | WO-008, WO-009, WO-014 | `H_pq` |
| **WO-021** | ✅ | MQ-26 | Dedicated PQ/Rescue + all 16 tracked inherited tests & `feature_block` green | 1D · Verify | `marscoin` | WO-015, WO-017, WO-018 | `H_pq` |
| **WO-022** | ✅ | MQ-49 | Valid Marscoin Scrypt Signet genesis (`0x1f0fffff`) + Scrypt `grind` | 1D · Verify | `marscoin` | WO-001 | `H_pq` |
| **WO-023** | ✅ | MQ-27 | 8/8 CI jobs + Secret Scan green (`47694776866`: Linux/macOS Qt5, fuzz, KAT, 26 functional tests) | 1D · Verify | `marscoin` | WO-020, WO-021, WO-022 | `H_pq` |
| **WO-024** | ✅ | MQ-28 | Full-block 4M PQ (`2,940` sigs) & `100k` `RescueDB` benchmark; `32M WU` ABWL rec. | 1D · Verify | `marscoin` | WO-023 | `H_pq` |
| **WO-025** | 🟡 | MQ-05–09, 30, 57 | **7-day soak LIVE** (`2026-12-06→13`, `e9d399553f`); **`41,992`**, `41,025` RX epoch & `41,622` `MRC` **`mature: true`** | 1D · Verify | `marscoin` + ops | WO-023 | `H_pq` |
| **WO-026** | 🟡 | MQ-29, MQ-33 | **Docs + 4-tier AI adversarial audit & 32/32 fixes done** (`doc/quantum-v29-ai-audit-2026-12.md`); **1–2 wk external spot-audit** queued | 1E · Mainnet | `marscoin` | WO-023, WO-024 | `H_pq` |
| **WO-027** | ⬜ | MQ-34 | Merge latest `28.x`, set `H_pq = H_r = BIP34Height`, tag `v29.0.0` | 1E · Mainnet | `marscoin` + ops | WO-025, WO-026 | **Pre-Jan 1** |
| **WO-028** | ⬜ | MQ-35a | `electrum-mars`: `slhdsa-c` C wheel + PQ HD `107'` + 1-click sweep | 2 · Ecosystem | `electrum-mars` | WO-008 | Sunset clock |
| **WO-029** | ⬜ | MQ-35b | `MarsWallet`: `slhdsa-c` native/WASM + PQ HD `107'` + 1-click sweep | 2 · Ecosystem | `MarsWallet` | WO-008, WO-002 | Sunset clock |
| **WO-030** | ⬜ | — | Recruit 2nd steady Litecoin merged-mining pool (no fork) | 2 · Ecosystem | ops | — | Ongoing |
| **WO-031** | ⬜ | MQ-35c | Explorer `mars1z` decoding, ElectrumX `0x32` fix, pool/exchange guide | 2 · Ecosystem | `marscoin-electrumx`, explorer | WO-008 | Post-`H_pq` |
| **WO-032** | ⬜ | MQ-41/42 | Transport threat model & Marscoin web/API TLS P-256 remediation | 2 · Ecosystem | `marscoin` + ops | — | **Before Mar 15, 2027** |
| **WO-033** | ⬜ | MQ-20 | ABWL end-to-end capacity >4 MB & ordered `ConnectBlock` state | 3 · Hard Fork | `marscoin` | WO-024 | `H_hf` |
| **WO-034** | ⬜ | D-16 | Implement reusable `P2WPQMS` (`k`-of-`n` SLH-DSA witness v3) | 3 · Hard Fork | `marscoin` | WO-008, WO-018 | `H_hf` |
| **WO-035** | ⬜ | D-16 | Implement ZIP-207 **10% coinbase treasury** w/ 12th-halving sunset | 3 · Hard Fork | `marscoin` | WO-034 | `H_hf` |
| **WO-036** | ⬜ | MQ-43 | Implement **Two-Lane 75/25 Scrypt/RandomX PoW** + clamped geom-mean | 3 · Hard Fork | `marscoin` | WO-001 | `H_hf` |
| **WO-037** | ⬜ | MQ-30/43 | **Marsqnet v3** launch, staged attack suite & **30-day soak** | 3 · Hard Fork | `marscoin` + ops | WO-033, WO-035, WO-036 | `H_hf` |
| **WO-038** | ⬜ | MQ-33/34 | **Full external audit**, pool/exchange sign-off & `H_hf` activation | 3 · Hard Fork | `marscoin` + ops | WO-037 | **Q1 2027** |
| **WO-039** | ⬜ | MQ-39a | Author tiered sunset & recycling spec (`9mo`/`24mo`→`12mo`→`6yr`) | 4 · Sunset | `marscoin` | WO-005, WO-012, WO-035 | Pre-sunset |
| **WO-040** | ⬜ | MQ-39b | Implement tiered freeze, reclaim reuse, recycling + live dashboard | 4 · Sunset | `marscoin`, explorer | WO-027, WO-028, WO-029, WO-038, WO-039 | Post-wallets |
| **WO-041** | ⬜ | MQ-58 | Guardians for civic identity moves (`GD_` / `GX_`, 30-sol delay) | 5 · Republic | `martianrepublic`, `MarsWallet` | Next `28.x` release | Post-`28.x` |
| **WO-042** | ⬜ | MQ-42b | PQ civic identity & voting sigs (`"martian-republic-civic-v1"`) | 5 · Republic | `martianrepublic`, `MarsWallet` | WO-029, WO-041 | Post-PQ |
| **WO-043** | ⬜ | MQ-40 | Research: smaller few-time hash-based sig sets ("SPHINCS-") | 5 · Research | `marscoin` | WO-008 | Advisory |
| **WO-044** | ⬜ | MQ-37b | Research: off-chain hash-based STARK seed-knowledge proof | 5 · Research | `marscoin` | WO-012 | Advisory |
| **WO-045** | ⬜ | — | Optional non-consensus `-civicindex=1` + `getcivicrecords` RPC | 6 · v30 Mars | `marscoin` | WO-027 | Post-`H_pq` |
| **WO-046** | ⬜ | — | Hash-based STARK anonymous secret-ballot voting (replaces CoinShuffle) | 6 · v30 Mars | `martianrepublic`, `MarsWallet` | WO-042 | `v30.0` |
| **WO-047** | ⬜ | — | `P2WPQSH` / `OP_CHECKPQSIG` (witness v4 — keeps IPAS HTLCs post-sunset) | 6 · v30 Mars | `marscoin` | WO-034 | Before Phase 4 |
| **WO-048** | ⬜ | — | `OP_CHECKTEMPLATEVERIFY` (BIP-119) hash-only covenants & clawback vaults | 6 · v30 Mars | `marscoin` | WO-047 | `v30.0` |
| **WO-049** | ⬜ | — | Enable BIP-157/158 filters, refreshed `AssumeUTXO` & IBD witness pruning | 6 · v30 Mars | `marscoin`, The Seed | WO-027 | `v30.0` |

*Legend: `✅` verified complete · `🟡` implemented/partially verified (minor follow-up noted) · `⬜` queued. Last updated: 2026-12-09.*

---

## Detailed Agent-Executable Work Orders

### Phase 0 · Immediate Risk Reduction (No Consensus Fork)

#### WO-001 · Create `release/v29.0` Merging `origin/28.x` + `feature/quantum-upgrade` + Docs
- **Repo:** `marscoin`
- **Status:** Complete on `release/v29.0` (`origin/28.x` `v28.1.4` merged; `docs/mq43-dual-pow-option` and `docs/work-order-guardians` merged).
- **Follow-up:** Before tagging `v29.0.0`, merge any subsequent `28.x` mainnet release cleanly into `release/v29.0`.
- **Acceptance:** `release/v29.0` builds cleanly with all `28.x` fixes + PQ + RandomX + ABWL code; `test/lint/lint-config-macros.py` and gitleaks clean; no-RBF invariants (PRs #101, #104) preserved.

#### WO-002 · Fix Address Reuse in `MarsWallet` (`MQ-50a`)
- **Repo:** `MarsWallet`
- **Context:** 45.12% of MARS (`17.82M MARS`) sits on 4,176 reused P2PKH addresses. Audit found `getChangeAddressAsync` unimplemented, falling back to a stale index or change index `0`. Keep legacy P2PKH on coin type **`2'`** for backward-compatible seed recovery (`D-12`).
- **Steps:**
  1. Locate `getChangeAddressAsync` and every change/receive allocation call site.
  2. Implement deterministic next-unused internal address (`m/44'/2'/0'/1/i`) backed by ElectrumX script-hash history checks + persisted local high-water mark so rapid/concurrent sends never reuse index `0`.
  3. Advance external receive addresses (`m/44'/2'/0'/0/i`) past any address with prior transaction history.
  4. Add a non-intrusive backup warning noting users should **not** reuse a Litecoin BIP39 mnemonic on Marscoin until migrated to PQ (`107'`).
  5. Add unit/integration tests proving consecutive sends always allocate distinct, unused change addresses.
- **Acceptance:** Zero default send/receive paths in `MarsWallet` reuse a spent address; tests pass.

#### WO-003 · Decouple Savings & Change Off Martian Republic Civic Address (`MQ-50b`)
- **Repos:** `martianrepublic`, `MarsWallet`
- **Context:** Citizen identity currently pins to one P2PKH address (`m/44'/2'/0'/0/0`) used for ID, receive, change, and API login — exposing its pubkey on first action.
- **Steps:**
  1. Route change from all civic transactions (`MV_`, endorsements, proposals, ballots) to fresh internal HD addresses (`m/44'/2'/0'/1/i`).
  2. Stop showing the civic identity address as a general receiving address in wallet/web UI; retain only tiny fee dust there.
  3. Add a one-click **"Move balance off exposed civic address"** sweep to a fresh unused legacy P2PKH address (later upgrades to `mars1z` in `WO-029`).
  4. **CRITICAL TRACKER FIX (`scripts/track_blockchain.py:1055-1061`):** Currently `owner_address` is read from the **largest *output*** (assuming change returns to the civic address), NOT from the spent *input* (`vin`). Switch attribution to resolve the spent prevout address from `vin` (via `getrawtransaction` / `prevout` verbosity `2`/`3`), preventing both broken attribution once change moves off the civic address AND output-value spoofing! Also audit missing `elif head == "MG":` dispatch at lines `972–987` (check sibling tracker worktrees first so nothing is duplicated).
- **Acceptance:** Tracker SQLite test harness passes (including test rejecting spoofed largest-output `OP_RETURN` and test attributing via `vin` when change goes to a fresh internal address); savings stop accumulating on exposed identity keys.

#### WO-004 · Eliminate Fixed Donation Addresses & Electrum Imported-Key Reuse (`MQ-50c`)
- **Repos:** `electrum-mars`, `marscoin.org` / docs
- **Steps:**
  1. In `electrum-mars`, review `use_change=False` for imported-key wallets and `get_receiving_address` fallback to already-used addresses. Default `use_change=True` where an HD seed exists, and display a clear warning banner on imported-key wallets urging sweep to an HD wallet.
  2. Replace fixed donation addresses (website, Electrum dev fund, Mars Society) with fresh per-request HD addresses (or automated sweep schedule) and swap live addresses out of documentation examples.
- **Acceptance:** PRs merged; grep confirms zero live donation addresses in doc examples.

#### WO-005 · Re-Run Mainnet Exposure Census & Top-Holder Outreach (`MQ-50d`)
- **Repo:** `marscoin`
- **Files:** `contrib/devtools/utxo-exposure-census.py`, `contrib/devtools/utxo-reuse-exposure.py`
- **Steps:**
  1. Sync mainnet node to current tip and execute:
     ```bash
     marscoin-cli dumptxoutset /tmp/utxo-202612.dat
     contrib/devtools/utxo-exposure-census.py /tmp/utxo-202612.dat --tip-height <H>
     contrib/devtools/utxo-reuse-exposure.py /tmp/utxo-202612.dat --datadir <dir> --tip-height <H> --spot-check 25
     ```
  2. Extend aggregate output with balance-tier buckets (`>=100k`, `10k–100k`, `1k–10k`, `<1k` MARS) crossed with age & exposure class (`exposed_at_rest`, `exposed_by_reuse`, `hashed_unrevealed`).
  3. Commit **aggregate-only** `doc/quantum-exposure-census-2026-12.md` (compare Oct vs Dec 2026). Keep raw per-address JSON strictly **off-repo**; use it privately for outreach to exchanges/pools/major reused-address holders urging immediate sweep to fresh unrevealed P2PKH (and then `mars1z` post-`H_pq`).
- **Acceptance:** Totals match `gettxoutsetinfo` exactly; 25/25 spot checks pass; 0 individual addresses committed to git.

#### WO-006 · Update Explorer Marsqnet Copy & Public Links Now (`MQ-44`, `D-15`)
- **Scope:** `explorer.marscoin.org/marsqnet/`, `marscoin.org` announcements & roadmap (execute **immediately**, update `v29.0` launch notes when RC is tagged.).
- **Steps:**
  1. Add **“FIPS 205 SLH-DSA-SHA2-128s (`P2WPQH`, witness v2, `mqt1z…`) hash-based post-quantum signatures”** prominently to the Marsqnet explorer description; ensure RandomX is described strictly as PoW (not quantum-resistant).
  2. Link directly to a confirmed SLH-DSA spend (`0341fa80…1f3c`, showing ~7.8 KB witness).
  3. Annotate the April 2026 marsqnet v1 announcement: clarify v1 ran round-3 SPHINCS+ with a build-header bug skipping RandomX PoW (`MQ-15`, fixed in PR #56) and was replaced by **marsqnet v2 on 2026-10-10**.
  4. Point GitHub roadmap links to `github.com/marscoin/marscoin/tree/feature/quantum-upgrade` (not default `28.x`), and accurately label ABWL >4 MB as **in development (`MQ-20`)** until `H_hf`.
- **Acceptance:** Every public claim matches live tagged code & explorer state.

---

### Phase 1A · Soft-Fork Consensus Finalization (`v29.0` Stage 1)

#### WO-007 · Publish Locked Roadmap & Hash-Only Crypto Policy (`MQ-32`)
- **Repo:** `marscoin` (branch `release/v29.0`)
- **Depends on:** `WO-001`
- **Steps:** Record all 16 locked decisions in `doc/quantum-work-orders.md` (copy/replace with this finalized plan) and author a concise public `doc/quantum-roadmap.md` detailing the hash-only consensus policy and 3 staggered stages (`H_pq`+`H_r`, `H_hf`, Sunset/Recycling). Update GitHub tracking issues `#32, #34, #36, #37, #43` once publicly pushed.
- **Acceptance:** Docs match `D-01..D-16` with zero contradictions.

#### WO-008 · Parameter-Set Agility Table & P2SH-Wrapped v2 (`MQ-14`, `D-04`, `D-05`)
- **Repo:** `marscoin`
- **Files:**
  - `src/crypto/pq_sphincs.h` (lines 24–72)
  - `src/crypto/pq_sphincs.cpp` (lines 13–53, 70–148)
  - `src/script/interpreter.cpp` (lines 2059–2105 — **replace hardcoded `SPHINCS_PUBLIC_KEY_SIZE_SHA2_128S` at line 2078!**)
  - `src/script/sign.cpp`, `src/wallet/spend.cpp` (lines 88–103)
  - `doc/quantum-p2wpqh-sighash-v1.md`
- **Depends on:** `WO-001`
- **Locked spec (`D-04`, `D-05`):**
  - Keep **untagged** program hash `SHA256(param_set_id || pubkey)`.
  - Enable **only `0x01` (`SLH-DSA-SHA2-128s`)** at launch (`pk=32, sk=64, sig=7856, seed=16`). Reserve all future IDs for **hash-based schemes only**. `0x00` stays retired and rejected.
  - Keep **BIP341-style** handling of `P2SH(OP_2 <32B>)` (`!is_p2sh` stays unchanged in consensus so wrapped v2 falls through to unknown upgradable witness; wallet strictly refuses creating wrapped v2; mempool rejects spending it as non-standard via `SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM`).
- **Steps:**
  1. Define `struct ParamSetInfo { ParameterSet id; std::string_view name; size_t pk_size; size_t sk_size; size_t sig_size; size_t seed_size; const slh_param_t* slh_params; };` and `const ParamSetInfo* GetParamSetInfo(uint8_t id) noexcept;`.
  2. Replace every hardcoded `SPHINCS_*_SHA2_128S` check in `interpreter.cpp:2078`, `pq_sphincs.cpp:41-42,79`, `pq_sphincs.h:46-72`, `wallet/spend.cpp:101-102`, and `wallet/walletdb.cpp` with `GetParamSetInfo(id)`.
  3. Add static assertion documenting hash-only policy and verifying `GetParamSetInfo(0x00) == nullptr` and `GetParamSetInfo(0x01) != nullptr`.
  4. Document `P2SH(OP_2 <32B>)` non-standardness explicitly in `doc/quantum-p2wpqh-sighash-v1.md` and `src/script/interpreter.cpp`.
- **Acceptance:** Adding a future hash-based scheme requires only 1 table row + ACVP KATs; all existing 30 ACVP vectors, 13 sighash vectors, and `pq_hd_vectors.json` still pass unchanged; wrapped-v2 tests pass.

#### WO-009 · Clean Up `SCRIPT_VERIFY_WITNESS_V2` Policy Flags & Stale Comments (`D-05`)
- **Repo:** `marscoin`
- **Files:** `src/policy/policy.h` (lines 89–118), `src/validation.cpp` (lines 2406–2410, `MemPoolAccept`)
- **Depends on:** `WO-001`
- **Steps:**
  1. Delete the duplicate `SCRIPT_VERIFY_WITNESS_V2` at `src/policy/policy.h:118` (already included via `MANDATORY_SCRIPT_VERIFY_FLAGS` at line 96).
  2. Remove unconditional `SCRIPT_VERIFY_WITNESS_V2` from `MANDATORY_SCRIPT_VERIFY_FLAGS` when `!consensusparams.IsPQWitnessActive(active_tip_height + 1)` — gate mandatory (peer-banning) enforcement to `IsPQWitnessActive`, while ensuring pre-activation mempool rejects witness v2 spends strictly as **non-standard** (no spurious peer bans before `H_pq`). Check `GetBlockScriptFlags()` & `MemPoolAccept::PolicyScriptChecks()` / `ConsensusScriptChecks()`.
  3. Bump `MAX_OP_RETURN_RELAY` in `src/policy/policy.h:72` from **`83` → `256` bytes** (mempool policy only, zero fork — unblocks CIDv1 IPFS hashes `bafy…`, land-claim tags `LC_…`, and future `VS_` STARK-vote anchors).
  4. Publish `doc/op-return-registry.md` reserving `"MRC"` and `"MRR"` strictly for consensus Rescue and cataloging all active/planned Martian Republic prefixes (`GP_, CT_, LB_, ED_, PR_, SP_, MG_, MV_, MA_, MX_, GD_, GX_, PRY_, PRN_, PRA_, LC_, LR_, VS_`).
  5. Fix stale comment at `src/validation.cpp:2407` (*"currently the same activation gate as adaptive block weight"* → now gated independently by `nPQWitnessActivationHeight`).
- **Acceptance:** Policy flags reviewed, duplicate removed, `MAX_OP_RETURN_RELAY == 256`, `doc/op-return-registry.md` committed, unit test confirms pre-activation v2 spend is non-standard without banning peer.

#### WO-010 · Mainnet BIP30 / BIP34 Scan & Re-Enablement at `H_pq` (`MQ-53`, `D-06`)
- **Repo:** `marscoin`
- **Files:** `contrib/devtools/scan-bip30-bip34.py` (new), `src/validation.cpp`, `src/kernel/chainparams.cpp`, `test/functional/feature_block.py`
- **Depends on:** `WO-001`
- **Steps:**
  1. Write `contrib/devtools/scan-bip30-bip34.py` scanning raw mainnet blocks `0..tip` (skipping AuxPoW headers like `utxo-reuse-exposure.py`) to record: (a) every duplicate txid, (b) every block above height `1000` missing a valid BIP34 height push in coinbase `scriptSig`.
  2. Commit findings to `doc/bip30-bip34-scan-2026-12.md`.
  3. Re-enable BIP34 coinbase-height enforcement at `consensus.BIP34Height = consensus.nPQWitnessActivationHeight` (placeholder `0` until `WO-027` sets mainnet height; `1` on marsqnet/regtest). Re-enable `fEnforceBIP30` below `BIP34Height` with any discovered historical duplicate-txid exceptions.
  4. Re-enable skipped BIP30 & BIP34 assertions in `test/functional/feature_block.py`.
- **Acceptance:** Full scan verified on mainnet datadir; `feature_block.py` passes with BIP30/BIP34 assertions active.

#### WO-011 · Verify Dark Gravity Wave v2 Float Determinism (`MQ-52`)
- **Repo:** `marscoin`
- **Files:** `src/pow.cpp` (`DarkGravityWave2`, heights `120000–125998`), `src/validation.cpp` (`ContextualCheckBlockHeader`, heights `<= 126000`)
- **Depends on:** `WO-001`
- **Steps:**
  1. Replace ambiguous `abs(n1 - n2)` on floating-point difficulties with `std::fabs`.
  2. Replay mainnet headers `120000–126000` on **arm64 Linux** (128-bit `long double`), **x86-64 Linux** (80-bit), **arm64 macOS** (64-bit), and **Windows x64** (64-bit).
  3. If any platform diverges by even 1 bit from mainnet `nBits`, replace `DarkGravityWave2` with exact integer math matching mainnet's historical `nBits` and pin a unit test covering the range.
- **Acceptance:** Bit-identical `nBits` across all 4 release platforms for heights `120000–126000`.

---

### Phase 1B · Emergency Rescue Engine (`PR #70`, `H_r` Ships With `H_pq`, `H_bg = 0` Armed)

#### WO-012 · Finalize & Merge Emergency Rescue Spec (`MQ-36/38`, `D-07`, `D-08`)
- **Repo:** `marscoin` (source: `origin/doc/emergency-rescue:doc/quantum-emergency-rescue-v1.md`)
- **Depends on:** `WO-001`
- **Steps:**
  1. Bring `doc/quantum-emergency-rescue-v1.md` onto `release/v29.0` and close all 10 open questions in Section 10 using locked `D-07`/`D-08`:
     - `D = 720`, **`E = 63,000` (~90 d)**, `W = 10,080`, `L = 1,440` (mempool cutoff `H_bg - 144`), `COMMIT_BURN = 1,000,000` sats (`0.01 MARS`), max leaves `4,096` (depth 12).
     - Secrets: `0x01` (pubkey/script), `0x02` (BIP32 hardened ext privkey), `0x03` (BIP32 seed) — also document exact Electrum-Mars native seed handling (`HMAC-SHA512("Bitcoin seed", PBKDF2(mnemonic, "electrum"||passphrase))` vs Core legacy `m/0'/0'/i'` vs Core descriptors `m/84h/0h/0h/...` vs MarsWallet/Electrum BIP39 `m/44'/2'/0'/...`).
     - Reuse same reveal rules for scheduled sunset reclaim windows (`D-07`).
     - Aggregator = Yes (free, stateless, open-source). Brain wallets = No. P2SH multisig = `0x01` only. Hash-lock scripts = uniform B1 (no exemption). Rollback = no rollback by default. Taproot = inactive, 0 mainnet UTXOs.
  2. Specify exact canonical byte serialization for `"MRC" || 0x01 || AID(32) || SDP(32)` (68-byte `OP_RETURN` push) and `"MRR" || 0x01 || claims` (chunked `<= 520`-byte pushes).
  3. Add pure-Python independent vector generator `contrib/devtools/rescue-vectors.py` writing `src/test/data/pq_rescue_vectors.json`.
- **Acceptance:** Zero open TBDs in spec; Python vectors cover leaf digest, sorted Merkle root `R`, `AID`, `SDP`, and types `0x01`/`0x02`/`0x03`.

#### WO-013 · Implement Rescue Commitment Index (`H_r`) + Undo Data (`MQ-36`)
- **Repo:** `marscoin`
- **Files:** `src/consensus/params.h`, `src/kernel/chainparams.cpp`, `src/consensus/rescue.{h,cpp}` (new), `src/txdb.{h,cpp}`, `src/validation.cpp`, `src/undo.h`, `src/rpc/blockchain.cpp`
- **Depends on:** `WO-012`
- **Steps:**
  1. Add `Consensus::Params::nRescueHeight` (`0` = inactive on mainnet until `WO-027`; `1` on marsqnet/regtest), helper `IsRescueActive(int height)`, `-testactivationheight=rescue@<h>`, and `getdeploymentinfo` key `"rescue"`.
  2. Add a dedicated LevelDB database or disjoint keyspace (`'R'` prefix) inside `CBlockTreeDB` / new `RescueDB` (do **not** alter `CDiskBlockIndex` format — preserve existing mainnet datadir compatibility!). Record per `AID`: ordered vector of `{height, tx_pos, SDP, consumed, consumed_height, expiry_height}`.
  3. On `ConnectBlock` for `h >= nRescueHeight`, index every `OP_RETURN <68-byte "MRC\x01" + AID + SDP>` output with `nValue >= 1,000,000` (0.01 MARS; burned, never added to UTXO set). Compute `expiry = max(commit_height, active_H_bg_or_sunset) + 63000` (pre-emptive commitments stay alive until `63,000` blocks **after** `H_bg` or relevant freeze!).
  4. Write compact undo records (new key prefix or parallel undo file, backward-compatible with pre-`H_r` blocks) and revert all insertions/consumptions identically in `DisconnectBlock`.
  5. Add read-only RPC `getrescuecommitment <aid_hex>` returning active commitment, maturity height (`commit_height + 720`), expiry height, and consumed status.
  6. Enforce mempool policy accepting valid `"MRC"` commitments with value `>= 0.01 MARS` (bypass standard `OP_RETURN` 0-value warning / ensure standardness!).
- **Acceptance:** Unit + reorg tests (reorgs shallower and deeper than `720` blocks, node restart mid-chain, loading an unmodified `28.x` datadir) all pass with exact state equivalence.

#### WO-014 · Implement Rescue Reveal Validation & Break-Glass Gate (`H_bg = 0`) (`MQ-36/37/38`)
- **Repo:** `marscoin`
- **Files:** `src/consensus/rescue.{h,cpp}`, `src/validation.cpp`, `src/policy/policy.*`, `src/rpc/mining.cpp`, `src/node/miner.cpp`
- **Depends on:** `WO-013`
- **Steps:**
  1. Add `Consensus::Params::nBreakGlassHeight` (**always `0` in normal releases!**), `-testactivationheight=breakglass@<h>`, and `getdeploymentinfo` key `"breakglass"`.
  2. **Pre-activation mempool drain & `"MRR"` relay exemption:** When `nBreakGlassHeight > 0` and `tip_height + 1 >= nBreakGlassHeight - 144` (`L/10`), refuse non-rescue legacy spends in `MemPoolAccept`. **Crucial:** In `IsStandardTx` (`src/policy/policy.cpp`), explicitly exempt valid `"MRR\x01"` rescue reveal `OP_RETURN` outputs from `MAX_OP_RETURN_RELAY` (`256` B), since multi-claim reveals with depth-12 Merkle proofs + BIP32 keys routinely exceed `256` bytes (up to several KB, still chunked in `<= 520`-byte pushes!).
  3. **At `h >= nBreakGlassHeight`** (and reused cleanly by a shared `RequiresRescueSpend(coin, height)` predicate for Phase 4 scheduled sunset freezes!):
     - **B1:** Every legacy input (`P2PK, P2PKH, MULTISIG, P2SH, P2WPKH, P2WSH, P2TR`) must be covered by **exactly one** valid claim in the transaction's single `"MRR\x01"` `OP_RETURN` (value `0`, pushes `<= 520` bytes).
     - **B2:** Every created output (including **coinbase!**) must be `P2WPQH`, `P2WPQMS` (once active), `OP_RETURN`, or valid `"MRC"` commitment. Update `BlockAssembler` / `createauxblock` to check coinbase destination once `h >= H_bg`.
     - Verify commitment exists, is the **earliest non-expired** commitment for `AID`, is **not consumed**, and `commit_height <= h - 720`.
     - Recompute `reveal_digest = TaggedHash("Marscoin/Rescue/leaf", ...)` excluding `scriptSig`, witnesses, and the `"MRR"` output itself; verify sorted Merkle proof (`depth <= 12`, max `4,096` leaves) against `SDP = TaggedHash("Marscoin/Rescue/sdp", type || X || R)`.
     - **`type == 0x01`:** Verify `h >= freeze_height + 10080` (`W`), and `X` hashes to the spent P2PKH/P2WPKH/P2SH/P2WSH program. Per locked spec `doc/quantum-emergency-rescue-v1.md` §3.5 rule 3, normal input script verification **remains active** so break-glass + rescue stays a pure soft fork.
     - **`type == 0x02`:** `X` = 64-byte `(k, c)` BIP32 extended private key. Require **at least one hardened index (`>= 0x80000000`)** along each covered input's path! Derive child pubkey (`secp256k1` scalar mult `k_child * G` — still completely valid forward even if ECDLP is broken!) and assert match against spent output. Enforce bounded path depth (e.g., `<= 8` steps) and per-block HMAC derivation cap against CPU DoS.
     - **`type == 0x03`:** `X` = 16–64-byte seed; derive master via `HMAC-SHA512("Bitcoin seed", X)`, require path depth `<= 8`, match spent output.
     - Permanently mark `AID` consumed upon block connect (tombstone until expiry + reject any later commitment for the same `AID` per spec).
  4. Verify all vectors in `src/test/data/pq_rescue_vectors.json`.
- **Acceptance:** Tests prove: (a) front-runner learning `X` at reveal cannot steal; (b) delayed reveal past `D` cannot be overridden by later commitment; (c) replayed `X` rejected; (d) non-hardened `0x02` rejected; (e) `0x01` rejected before `H_bg + 10,080` and accepted at `H_bg + 10,080`; (f) non-PQ coinbase rejected at `H_bg`; (g) multiple fee-variant reveals in one Merkle root `R` succeed (only 1 confirms — works without RBF!); (h) outputs left *outside* `R` documented & tested.

#### WO-015 · Rescue Wallet RPCs, Break-Glass Runbook, Aggregator & Dry Run (`MQ-38`, `D-08`)
- **Repo:** `marscoin` (+ minimal standalone script/service `contrib/rescue-aggregator/`)
- **Depends on:** `WO-014`
- **Steps:**
  1. Add wallet RPCs:
     - `buildrescueplan <dest_pq_address> [options]`: builds fee-variant reveal tx set (e.g. 1×, 2×, 5× fee rate), prefers `0x02` coin-level hardened node over `0x03` raw seed, computes `R`, `AID`, `SDP`, **and strictly REFUSES `type 0x03` if `dest_pq_address` belongs to a `wpq()` descriptor derived from the same seed!**
     - `postrescuecommitment <aid> <sdp> [burn_amount]`
     - `broadcastrescuereveal <plan_json> <fee_tier>`
  2. Write `doc/quantum-break-glass-runbook.md` (trigger definitions, 2-maintainer sign-off, pool/exchange notification sequence [no emails in git!], release bump script setting `H_bg = tip + 1440`, announcement templates).
  3. Build stateless open-source `contrib/rescue-aggregator/` (accepts `(AID, SDP)` pairs via HTTP, rate-limits / PoW-captcha optional, batches up to N 68-byte `"MRC"` outputs per tx funded from a small `mars1z` hot balance, returns txid).
  4. Execute and archive a full break-glass dry run on a staging marsqnet fork (including switching miner coinbase to `mqt1z…`).
- **Acceptance:** Dry-run transcript committed in `doc/`; all 3 RPCs & aggregator tested end to end on regtest/staging.

---

### Phase 1C · Core Wallet Migration & PSBT (`v29.0` Stage 1)

#### WO-016 · Force P2WPQH Change Whenever Any Input Is PQ (`MQ-24a`)
- **Repo:** `marscoin`
- **Files:** `src/wallet/spend.cpp`, `src/wallet/scriptpubkeyman.cpp`
- **Depends on:** `WO-008`
- **Steps:**
  1. In `CreateTransactionInternal`, detect if **any** selected input has `TxoutType::WITNESS_V2_PQ`.
  2. When `IsPQWitnessActive` is true and any input is PQ (unless caller explicitly passes `change_address` or explicit legacy `change_type`), route change to the wallet's internal `wpq()` descriptor (`change' = 1'`).
  3. Support `-addresstype=pq` and `-changetype=pq` configuration options (gated to PQ-active chains).
- **Acceptance:** Functional test sends from a `mars1z` input to a legacy P2PKH recipient and asserts the change output is `OP_2 <32B>` (`mars1z…`).

#### WO-017 · Real `getquantummigrationstatus`, Batched `migratetopq` RPC & Qt UI (`MQ-24b`, `D-11`)
- **Repo:** `marscoin`
- **Files:** `src/wallet/rpc/wallet.cpp` (lines 151–213), `src/wallet/rpc/spend.cpp`, `src/qt/`
- **Depends on:** `WO-016`
- **Steps:**
  1. Replace hardcoded stub at `src/wallet/rpc/wallet.cpp:151-213` with real UTXO accounting:
     - `migration_enabled`: `chain.IsPQWitnessActive(tip)`
     - `phase`: `"inactive"` | `"active"` | `"migrated"`
     - `pq_balance` / `pq_utxo_count`
     - `legacy_exposed_balance` / `legacy_exposed_utxo_count` (P2PK, bare multisig, P2TR, or P2PKH/P2SH whose address appears in any prior spent input known to the wallet; include boolean field `exposure_is_lower_bound: true`)
     - `legacy_hashed_balance` / `legacy_hashed_utxo_count`
     - `remaining_legacy_balance` = exposed + hashed
  2. Implement `migratetopq` RPC:
     - Args: `mode` (`"exposed_first"` default | `"all"` | `"hashed_only"`), `dry_run` (bool, default `true` or `false` clearly documented), `fee_rate` (optional), `max_tx_weight` (default `<= MAX_STANDARD_TX_WEIGHT = 400,000` WU).
     - Auto-batches inputs under `400,000` WU (legacy→PQ fits hundreds of legacy inputs; PQ→PQ consolidation caps at **~45–49** inputs).
     - Assigns a **fresh** `wpq()` receiving address per batch (zero reuse!).
     - Reports `tx_count`, `total_inputs`, `total_fee`, `estimated_signing_seconds` (`~0.22 s` per PQ input).
     - Refuses when wallet locked (`EnsureWalletIsUnlocked`), when `!IsPQWitnessActive`, or on legacy BDB wallet (prints exact `migratewallet` instruction).
  3. Add Qt GUI notification bar + **"Migrate to Quantum-Safe"** dialog with dry-run preview & live progress indicator for multi-batch signing.
- **Acceptance:** Functional test verifies mixed wallet accounting, `dry_run`, `exposed_first` sweep, `all` sweep, and final `remaining_legacy_balance == 0`.

#### WO-018 · `MARSPQ` PSBT Signing Support (`MQ-11/24`, `D-11`)
- **Repo:** `marscoin`
- **Files:** `src/psbt.{h,cpp}`, `src/rpc/rawtransaction.cpp`, `src/wallet/wallet.cpp`, `src/script/sign.cpp`, `doc/psbt.md`
- **Depends on:** `WO-008`
- **Steps:**
  1. Register `PSBT_IN_PROPRIETARY` fields under identifier `"MARSPQ"`:
     - subtype `0x01`: PQ pubkey (`[param_set_id][pubkey]`) + HD origin `(4B fingerprint, hardened path)`
     - subtype `0x02`: partial SLH-DSA signature (`key = [param_set_id][pubkey]`, `val = [param_set_id][sig][optional sighash_type]`)
     - subtype `0x03`: PQ multisig witness descriptor (`[k][n][id_1][pk_1]...[id_n][pk_n]`) — prepares seamlessly for `WO-034` 3-of-5 treasury multisig!
  2. Enforce `PSBT_IN_WITNESS_UTXO` present for **every** input (required by `SignatureHashPQ`).
  3. Wire `walletcreatefundedpsbt`, `utxoupdatepsbt`, `walletprocesspsbt`, `combinepsbt`, `finalizepsbt`, and `decodepsbt` (verify JSON/RPC body size handles multi-input ~8 KB sigs).
- **Acceptance:** `test/functional/wallet_pq_psbt.py` passes full air-gapped watch-only → offline sign → combine → finalize → broadcast for every BIP341 sighash type (`DEFAULT, ALL, NONE, SINGLE, ANYONECANPAY`).

#### WO-019 · Descriptor-Only New PQ Keys & In-Memory Cache (`MQ-23`, `D-11`)
- **Repo:** `marscoin`
- **Files:** `src/wallet/wallet.cpp` (lines 1633–1646, 2211–2216), `src/wallet/walletdb.{h,cpp}` (lines 317–335)
- **Depends on:** `WO-008`
- **Steps:**
  1. Replace hardcoded `1+32+64` record parser in `walletdb.cpp` with `GetParamSetInfo(id)` lengths.
  2. Refuse generating new PQ keys in legacy BDB wallets with an actionable message pointing to `migratewallet`.
  3. Load any pre-#82 standalone `pqkey`/`cpqkey` records once at wallet open into an in-memory map keyed by 32-byte witness program (`IsMine` performs **zero** `WalletBatch` reads!).
  4. Benchmark wallet load + rescan with 10,000 derived `wpq()` keys.
- **Acceptance:** `IsMine` does 0 DB reads; 10k-key load/rescan benchmark recorded in PR/doc.

---

### Phase 1D · Verification, CI, Stress Testing & 7-Day Soak (`v29.0` Stage 1)

#### WO-020 · Script/Unit Tests, RandomX Failure Test & Fuzz Target (`MQ-25`)
- **Repo:** `marscoin`
- **Depends on:** `WO-008`, `WO-009`, `WO-014`
- **Steps:**
  1. Add exhaustive `VerifyWitnessProgram` v2 unit tests: valid spend, wrong pubkey, retired `0x00`, unknown `0x02`/`0xff`, 0-byte/2-byte param ID, bit-flipped sig, wrong payload len, explicit `0x00` sighash byte, invalid sighash bytes, `SIGHASH_SINGLE` out of range, stack sizes `0/1/2/4`, program lens `31/33`, P2SH-wrapped v2, inactive `SCRIPT_VERIFY_WITNESS_V2`.
  2. Add unit tests for `GetParamSetInfo`, BIP30/34 re-enablement, and all Rescue `AID`/`SDP`/Merkle/`0x01`/`0x02`/`0x03` vectors.
  3. Add injected-failure unit test for RandomX `InitCache`/`HashOnce` verifying fail-closed rejection (closes last open piece of `MQ-15`).
  4. Add libFuzzer target `src/test/fuzz/pq_witness.cpp` + `src/test/fuzz/pq_rescue.cpp`; run under ASan+UBSan for ≥10 min each.
- **Acceptance:** 100% of unit test cases pass; zero sanitizer/fuzzer crashes.

#### WO-021 · Dedicated PQ + Rescue Functional Tests & Inherited Suite (`MQ-26`)
- **Repo:** `marscoin`
- **Depends on:** `WO-015`, `WO-017`, `WO-018`
- **Steps:**
  1. Add `test/functional/feature_pq_consensus.py` (pre-activation boundary `H-1 → H`, reorg across `H`, legacy→PQ, PQ→PQ, PQ→legacy with PQ change, mixed inputs, invalid witness rejected in mempool & blocks, 49-input consolidation ok / >400k WU rejected, full ~500-input 4M block relay & reorg).
  2. Add `test/functional/feature_pq_migration.py` (`getquantummigrationstatus`, `migratetopq`, locked-wallet & BDB errors).
  3. Add `test/functional/feature_pq_rescue.py` (all `WO-014` attack & reorg tests + pre-emptive commitment surviving across `H_bg` for `63,000` blocks).
  4. Resolve remaining inherited functional test failures (`rpc_validateaddress` `mars` vectors, `rpc_blockchain`, `p2p_dos_header_tree`, `feature_assumeutxo`, `feature_init` auxpow index check, `wallet_create_tx`, `wallet_fundrawtransaction`, `wallet_send`, `wallet_sendall`, `wallet_importdescriptors`, `rpc_rawtransaction`, `rpc_psbt`, `feature_versionbits_warning`).
  5. Fix misleading `-mempoolfullrbf` help text.
- **Acceptance:** `test/functional/test_runner.py` 100% green (excluding documented BDB skips when compiled without BDB).

#### WO-022 · Fix Signet With Valid Marscoin Scrypt Genesis (`MQ-49`, `D-06`)
- **Repo:** `marscoin` (`src/kernel/chainparams.cpp`)
- **Depends on:** `WO-001`
- **Steps:** Mine a valid Scrypt signet genesis block (with Marscoin's signet message & timestamp), update `CSigNetParams` genesis + checkpoint, verify `marscoind -signet` starts cleanly.
- **Acceptance:** `feature_signet.py` and `tool_signet_miner.py` pass.

#### WO-023 · Green CI Gates, Reproducible Builds & Tag Policy (`MQ-27`, `MQ-06`)
- **Repo:** `marscoin` (`.github/workflows/`)
- **Depends on:** `WO-020`, `WO-021`, `WO-022`
- **Steps:**
  1. Enforce required CI workflows: full unit suite, functional test suite, `lint-config-macros.py`, `Linux PQ SLH-DSA KAT`, and `secret-scan.yml` (gitleaks).
  2. Verify byte-identity script comparing `src/crypto/slhdsa/` against upstream `a0fc1ff2`.
  3. Verify default `./configure` cross-platform release builds (Linux x86_64/arm64, macOS arm64, Windows x64) all include `slhdsa-c` unconditionally and embed distinct marsqnet user-agent build tags.
- **Acceptance:** All CI workflows green across release targets.

#### WO-024 · Full-Block 4M PQ Stress Test & IBD Benchmarks (`MQ-28`)
- **Depends on:** `WO-023`
- **Steps:**
  1. On a multi-node staging cluster, mine 200+ consecutive full 4M-weight blocks (~500 P2WPQH inputs/block = ~100,000 PQ spends).
  2. Record in `doc/quantum-benchmarks-2026.md`: 1-thread & parallel verify time, compact-block relay latency, mempool RAM under 10k pending PQ txs, fresh IBD duration, wallet signing latency (1/10/49/100 inputs), Rescue index lookup & connect/disconnect time with 100k commitments.
  3. Recommend exact hard ABWL weight ceiling (32M / 64M / 128M) to feed into `WO-033`.
- **Acceptance:** Published benchmark doc + reproducible load-generator script.

#### WO-025 · Testnet Ops Hardening & 7-Day Clean Soak (`MQ-05..09, 30, 57`, `D-15`)
- **Depends on:** `WO-023`
- **Steps:**
  1. Verify marsqnet v2 passed height `1600` (RandomX key binding) and `2113` (first key change); retire marsqnet v1 & kill leftover April shell loop (`MQ-09`).
  2. Deploy uniform tagged `v29.0-rc` binary (incl. PR #97 separate RandomX cache) across ≥3 systemd-managed nodes without `-reindex`.
  3. Add `Environment=HOME=<operator home>` drop-in to watchdog unit (`MQ-07`), route alerts to active channel, verify induced-stall alert arrives within 30 min.
  4. Add tip-age stall banner to dashboard and auto-pause faucet during stalls (`MQ-08`).
  5. Run **≥2 independent competing miners** (`MQ-05`, `MQ-57`) and confirm zero splits >15 min.
  6. Update `doc/marsqnet-soak-checklist.md` (remove stale v1 baseline hash) and pass a **7-day clean soak** exercising `P2WPQH`, `migratetopq`, PSBT, and Rescue `"MRC"` commitments (`D-15`).
- **Acceptance:** Signed-off 7-day soak log with uniform `getpeerinfo` revisions and zero unresolved splits/crashes.

---

### Phase 1E · Spot-Audit & Mainnet `v29.0` Soft-Fork Launch (`H_pq` + `H_r`, Pre-Jan 1 Target)

#### WO-026 · Docs Refresh & 1–2 Week Independent Spot-Audit (`MQ-29, MQ-33`, `D-10`)
- **Repo:** `marscoin`
- **Depends on:** `WO-023`, `WO-024`
- **Steps:**
  1. ✅ *(2026-12-06)* Refresh stale docs (`doc/quantum-signatures-sphincs-v1.md`, `doc/quantum-address-format-v1.md` retiring `1pq` for `mars1z`, `doc/randomx-consensus-profile-v1.md`, `doc/marsqnet-onboarding.md`, `doc/wiki-marsqnet-quickstart.md`) and publish Stage 1 review package (`doc/quantum-v29-audit-brief.md`).
  2. ✅ *(2026-12-09, internal)* Completed 4-tier parallel adversarial AI audit (P0 consensus/crypto, P1 rescue/persistence, P2 PoW/policy, P3 wallet/PSBT/Qt) and remediated all 32 findings (2 Critical, 9 High + 3 wallet/RPC High, 13 Medium, 8 Low) with unit & functional regression tests (`doc/quantum-v29-ai-audit-2026-12.md`). ⬜ External **time-boxed 1–2 week independent C++/Bitcoin Core security reviewer spot-audit** of PR `#109` remaining.
  3. Fix every Critical/High/Medium finding with regression tests; document any explicitly accepted Low/Info findings.
- **Acceptance:** Written spot-audit report archived; all Critical/High issues closed.

#### WO-027 · Activate Mainnet `H_pq` + `H_r` (`MQ-34`, `D-03`, `D-15`)
- **Preconditions:**
  - Latest `28.x` mainnet release merged cleanly into `release/v29.0`.
  - `WO-025` (7d soak) + `WO-026` (spot-audit) complete.
  - **LSoftware DMCC** (98.3% hashrate) notified & confirmed ready to upgrade.
- **Steps:**
  1. Push `release/v29.0` publicly to `origin` (keep `H_hf = 0` or set only if Stage 3 already passed audit — otherwise `H_hf` activates in `WO-038`!).
  2. Set mainnet `nPQWitnessActivationHeight = nRescueHeight = BIP34Height = <chosen height>` (≥48–72 h buffer after release tag, targeting late Dec 2026 / Jan 1, 2027); verify `nBreakGlassHeight = 0`!
  3. Tag `v29.0.0`, publish reproducible binaries + SHA-256 sums + PGP signatures; publish announcement.
  4. Verify >90% hashrate upgraded before activation height; broadcast & confirm first mainnet `mars1z` spend and first pre-emptive `"MRC"` commitment after activation.
- **Acceptance:** Mainnet `H_pq` + `H_r` + BIP34 active with zero chain splits; first `mars1z` spend confirmed.

---

### Phase 2 · Ecosystem Wallets, Pool Resilience & TLS Remediation

#### WO-028 · `electrum-mars` PQ Support & One-Click Migration (`MQ-35a`, `D-12`)
- **Repo:** `electrum-mars`
- **Depends on:** `WO-008`
- **Steps:**
  1. Build Python C-extension wheels (`ctypes`/`cffi` for macOS arm64/x64, Linux, Windows) directly wrapping `marscoin/src/crypto/slhdsa/` (`a0fc1ff2`). Verify all 30 NIST ACVP vectors.
  2. Implement PQ HD v1 (**coin type `107'`** mainnet / `1'` testnets, HMAC root `"Marscoin PQ seed"`); verify byte-exact match against `src/test/data/pq_hd_vectors.json`.
  3. Implement Bech32m witness v2 (`mars1z`/`mqt1z`), `SignatureHashPQ` (verify all 13 vectors), fee/weight estimation (`~8,000 WU/input`), PQ change enforcement, and pre-activation chain guard.
  4. Build one-click **"Migrate to Quantum-Safe"** wizard (exposed reused addresses first, auto-batched under `400,000` WU, fresh `mars1z` per batch, progress bar). Also add optional Rescue commitment helper (`WO-015`).
- **Acceptance:** Same mnemonic generates identical `mars1z` addresses in Core & Electrum-Mars; spends confirm on marsqnet & mainnet.

#### WO-029 · `MarsWallet` PQ Support & One-Click Migration (`MQ-35b`, `D-12`)
- **Repo:** `MarsWallet`
- **Depends on:** `WO-008`, `WO-002`
- **Steps:**
  1. Compile vendored `slhdsa-c` as native iOS/Android library (+ WASM if web-shared); verify all 30 ACVP vectors.
  2. Implement PQ HD v1 (**`107'`** mainnet) matching `pq_hd_vectors.json`, Bech32m `mars1z`, `SignatureHashPQ` (13 vectors), and mandatory PQ change.
  3. Add one-click **"Migrate to Quantum-Safe"** flow with per-input progress UI (~0.22 s/input signing, wake-lock for large sweeps).
  4. Keep legacy discovery on `2'` for seamless sweeping of existing wallets.
- **Acceptance:** Cross-wallet seed recovery matches Core & Electrum-Mars; live `mars1z` sends pass on iOS & Android. **Once `WO-027`, `WO-028`, and `WO-029` are all live, start the `D-09` sunset countdown!**

#### WO-030 · Recruit Second Steady Litecoin Merged-Mining Pool (No Fork, `D-13`)
- **Context:** LSoftware DMCC mines 98.3% of blocks intermittently (488 gaps >30 min in 85.8 days; longest 2h 8m).
- **Steps:** Contact LSoftware DMCC regarding mid-Oct 2026 10× drop & intermittency; onboard ≥1 additional steady Litecoin AuxPoW pool (`chain_id = 0x029c`).
- **Acceptance:** 30-day dominant pool share <80%; >30 min gaps reduced significantly.

#### WO-031 · Explorer, ElectrumX Fix, Pools & Exchanges (`MQ-35c`)
- **Repos:** `marscoin-electrumx`, explorer repo
- **Depends on:** `WO-008`
- **Steps:**
  1. Verify ElectrumX indexes `OP_2 <32B>` (and later `OP_3 <32B>` `P2WPQMS`) script hashes cleanly; fix `P2PKH_VERBYTE = 0x30` → `0x32` mismatch.
  2. Add `mars1z` address decoding, witness-size readout, and PQ tx badge in mainnet explorer.
  3. Publish pool/exchange integration guide (`mars1z` deposits/withdrawals, `~8 KB` fee sizing, coinbase PQ payout templates).
- **Acceptance:** Explorer & ElectrumX fully support `mars1z` on mainnet.

#### WO-032 · Non-Signature Crypto Threat Model & TLS P-256 Remediation (`MQ-41/42`, `D-01`)
- **DEADLINE:** **Before March 15, 2027** (Google P-256 CA key distrust!).
- **Scope:** Marscoin nodes, explorers, `marscoin.org`, Martian Republic web/API/IPFS servers, and Marscoin SSH hosts **only** (`D-01`).
- **Steps:**
  1. Write `doc/quantum-transport-threat-model.md` classifying BIP324 (`src/bip324.cpp`, `secp256k1` ElligatorSwift), Tor v3 (`src/torcontrol.cpp`, Ed25519), and I2P (`src/i2p.cpp`, Ed25519) as **privacy-only, non-consensus** layers.
  2. Scan every public Marscoin TLS endpoint certificate chain (`openssl s_client -showcerts`); replace any `P-256` leaf/CA chain with **`P-384`** (or RSA-3072+).
  3. Upgrade server OS stacks to OpenSSL 3.5+ (e.g., Ubuntu 26.04 LTS / Debian 13) + OpenSSH 10+, enabling hybrid key exchange (`X25519MLKEM768` / `SecP384r1MLKEM1024` on TLS; `mlkem768x25519-sha256` on SSH) and rolling Ed25519/P-256 SSH host/user keys to `ecdsa-sha2-nistp384` or RSA-3072+.
  4. Verify *actual on-wire negotiated groups* (fallback to classical X25519 is silent!). Keep scan logs off-repo.
- **Acceptance:** Zero Marscoin public TLS chains dependent on P-256 CA keys ahead of Mar 15, 2027; threat-model doc committed.

---

### Phase 3 · Staggered Hard Fork (`H_hf`, Q1 2027 Target — Unified Codebase)

#### WO-033 · ABWL End-to-End Capacity >4 MB (`MQ-20`, `D-06`)
- **Repo:** `marscoin`
- **Files:** `src/consensus/consensus.h:13,15`, `src/net.h:63`, `src/policy/policy.h:23`, `src/node/miner.cpp:68-72`, `src/rpc/mining.cpp:965`, `src/validation.cpp:3800-3825,4228`, `src/blockencodings.cpp`
- **Depends on:** `WO-024` (sets hard ceiling)
- **Steps:**
  1. Set hard ABWL weight ceiling from `WO-024` benchmark results (replacing unbenchmarked 128M if needed) **and review SegWit 4× witness-discount fee/spam economics:** unlike Bitcoin Cash's ABLA (`1 byte = 1 byte`), Marscoin gives witness bytes a 4× weight discount (`1 WU/byte` vs `4 WU/byte`), meaning **`128M WU` of pure SLH-DSA witness data = `~128 MB` raw bytes on disk/wire (~89 GB/day if spammed continuously!)**. Size the ABWL ceiling, growth factor, and `minRelayTxFee` against raw-byte bandwidth/storage cost on modest nodes & The Seed.
  2. **Move ABWL state calculation (`epsilon`, `beta`) & dynamic weight enforcement from out-of-order `ReceivedBlockTransactions` into ordered `ConnectBlock` / `DisconnectBlock`** (with key `'W'` persistence). Prevents unset-parent bugs during parallel IBD!
  3. Plumb dynamic block weight limit through `BlockAssembler`, `getblocktemplate`, `MAX_BLOCK_SERIALIZED_SIZE`, compact blocks, and P2P framing (**permit >4 MB strictly for `block`/`cmpctblock` messages when ABWL is active; retain 4 MB cap on all other P2P messages against memory DoS!**).
  4. Write functional test growing blocks past 4M weight under sustained PQ load, relaying across nodes, surviving restarts, handling out-of-order IBD headers/blocks, and rejecting `> ceiling`.
- **Acceptance:** All >4 MB dynamic block creation, relay, persistence, IBD, and ceiling tests pass.

#### WO-034 · Implement Reusable `P2WPQMS` (`k`-of-`n` SLH-DSA Multisig, Witness v3 — `D-16`)
- **Repo:** `marscoin`
- **Files:** `src/script/interpreter.cpp`, `src/script/solver.*`, `src/key_io.cpp`, `src/psbt.*`, `doc/quantum-p2wpqms-v1.md` (new)
- **Depends on:** `WO-008`, `WO-018`
- **Purpose:** Provides **quantum-safe 3-of-5 custody** for the protocol treasury (`D-16`) — and gives exchanges/Foundations/whales native PQ multisig without relying on vulnerable ECDSA P2SH!
- **Spec:**
  - `scriptPubKey`: `OP_3 <32-byte program>`, where `program = SHA256(k(1B) || n(1B) || id_1(1B) || pk_1 || ... || id_n(1B) || pk_n)` (bounds: `1 <= k <= n <= 16`; keys sorted or exact fixed order — commit exact spec in `doc/quantum-p2wpqms-v1.md`).
  - Witness stack: `<sig_1> ... <sig_k> <bitmap_or_index_bytes(k)> <descriptor_blob(k||n||...)>`. Require strictly ascending distinct signer indices (`0 <= idx_0 < idx_1 < ... < idx_{k-1} < n`).
  - Reuse `SignatureHashPQ` with tag `"Marscoin/P2WPQMS/sighash"` (committing to the 32-byte multisig `program` + `signer_index` + `param_set_id` + `pubkey`!) and FIPS 205 context `"marscoin-p2wpqms-v1"`.
  - Independent Python vector generator `contrib/devtools/pq-ms-vectors.py`.
  - Wire into `MARSPQ` PSBT (`WO-018`, subtype `0x03`) so 5 offline keyholders sign independently and combine into a single finalized spend.
  - Gated behind `nPQMultisigActivationHeight` (activates at `H_hf`).
- **Acceptance:** Unit + functional PSBT test validates 3-of-5 SLH-DSA spend, rejects 2-of-5, duplicate signer index, unsorted index, wrong `k`/`n`, or invalid sig.

#### WO-035 · Implement ZIP-207 10% Coinbase Treasury w/ Auto-Sunset (`D-16`)
- **Repo:** `marscoin`
- **Files:** `src/consensus/params.h`, `src/kernel/chainparams.cpp`, `src/validation.cpp` (`ConnectBlock` coinbase check), `src/node/miner.cpp`, `src/rpc/mining.cpp` (`getblocktemplate`, `createauxblock`)
- **Depends on:** `WO-034`
- **Locked Spec (`D-16`):**
  - Active for **`nTreasuryStartHeight <= h < nTreasuryEndHeight`** (`nTreasuryStartHeight = H_hf`; **`nTreasuryEndHeight = 4,748,388`** [12th halving, ~May 2031, ~4 yrs after Q1 2027 — lapses automatically to `0%` unless renewed by a ratified Republic vote!]).
  - Required coinbase output: exact `scriptPubKey = OP_3 <32B 3-of-5 P2WPQMS treasury program>` with `nValue >= floor((base_subsidy + recycled_subsidy + total_block_tx_fees) * 10 / 100)` (integer overflow-safe arithmetic using `__int128` or checked 64-bit math!).
  - One coinbase output cannot satisfy multiple checks; miners keep the remaining 90% (`total_coinbase <= base_subsidy + recycled_subsidy + total_block_tx_fees` — **zero extra inflation**!).
  - Populate the treasury output automatically inside `BlockAssembler::CreateNewBlock`, `getblocktemplate`, and `createauxblock` so merged-mining pools emit valid blocks without custom scripts.
  - **Key Ceremony & Charter (`doc/treasury-charter-v1.md`):** 5 independent SLH-DSA-128s keys generated offline (Foundation [1], lead engineer [1], 2 Republic-elected stewards [2], 1 independent outsider [1]; max 1 key per person/org). Every spend must include `OP_RETURN <proposal-id>` referencing a ratified Republic vote (ZIP-1016-style social charter).
- **Acceptance:** Functional tests verify exact rounding (`floor`), zero-fee blocks, high-fee blocks, recycled-subsidy blocks, rejection of missing/underpaid treasury output (`bad-cb-treasury`), exact boundary `H_hf - 1 → H_hf`, and clean auto-sunset at `nTreasuryEndHeight`.

#### WO-036 · Implement Two-Lane 75/25 Scrypt / RandomX PoW (`MQ-43`, `D-13`)
- **Repo:** `marscoin`
- **Files:** `src/pow.{h,cpp}`, `src/chain.{h,cpp}`, `src/validation.cpp`, `src/node/miner.cpp`, `src/rpc/mining.cpp`, `src/primitives/block.h`, `src/kernel/chainparams.cpp`, `doc/randomx-dual-pow-v1.md`
- **Depends on:** `WO-001`
- **Locked Spec (`D-13`):**
  - Activated at buried height `nDualPoWActivationHeight` (`H_hf`).
  - **Lane marking:** Dedicated non-colliding `nVersion` bit marking `LANE_RANDOMX` vs `LANE_SCRYPT` (preserving Scrypt AuxPoW chain ID `0x029c` & bit 8; rejecting AuxPoW on RandomX-lane blocks per `MQ-16`).
  - **Target spacing (sum = 123 s exact: `1/164 + 1/492 = 1/123`):**
    - `LANE_SCRYPT` (75%): `T = 164 s`, max **`24`** consecutive blocks.
    - `LANE_RANDOMX` (25%): `T = 492 s`, chain-bound key schedule (`MQ-16`, epoch `2048`, lag `64`), max **`8`** consecutive blocks.
  - **Per-lane ASERT:** Separate anchors `(t_anchor, anchor_target)` and block counters `n(lane)` persisted outside `CDiskBlockIndex` (like key `'W'`, preserving backward compatibility). Formula uses **`t_parent` (header time of previous chain block in *either* lane)** — **never** "time since this lane's last block" (blocks Verge 2018 exploit!).
  - **Clamped geometric-mean fork-choice weight:**
    - Base Myriadcoin rule: `sqrt(work(blk) * decay * work(latest_other_lane))` with linear decay over `100` blocks (`arith_uint256` exact integer `sqrt`, zero floating point!).
    - **Clamping rule against cheap single-lane rental (`a = 100×` RandomX vs tiny Scrypt):** Clamp `work(blk)` relative to the lane's rolling median/EMA work (or clamp single-block work ratio jump) so sudden rented-CPU spikes on a low-hashrate RandomX lane cannot artificially outweigh honest Scrypt+RandomX chainwork. Formalize the exact formula & proof in `doc/randomx-dual-pow-v1.md`.
  - **Tightened timestamp rule:** At `h >= H_hf`, drop `MAX_FUTURE_BLOCK_TIME` from **`7,200 s` → `900 s` (15 min)** (prevents 1 forged header halving ASERT difficulty!). Keep MTP strictly monotonic.
  - **Liveness / anti-deadlock check:** Analyze & handle the extreme case where one lane stops entirely while hitting its run cap (verify in `WO-037` that difficulty recovery / pause behavior cannot deadlock mainnet *and* cannot reopen a Verge-style single-lane attack!).
  - **Permanent dual lanes:** No automatic retirement of Scrypt AuxPoW. Support optional future share-step re-anchor table (e.g., 50/50) only via explicit future buried heights.
  - Expose `getblocktemplate` lane selector (`"lane": "scrypt" | "randomx"`), returning `randomxseedheight` + `randomxseedhash` for RandomX blocks.
- **Acceptance:** Pure-integer deterministic weight tests; per-lane ASERT accuracy tests; consecutive-run cap rejection (`bad-pow-run-limit`); `>900s` future header rejection (`time-too-new`); AuxPoW-on-RandomX rejection (`auxpow-randomx`).

#### WO-037 · Marsqnet v3 Launch, Staged Attack Suite & 30-Day Soak (`MQ-30/43`, `D-13`, `D-15`)
- **Depends on:** `WO-033`, `WO-035`, `WO-036`
- **Steps:**
  1. Launch fresh **`marsqnet v3`** (distinct message start & ports; `WO-001` allows resets!) with `H_pq`, `H_r`, `H_hf` (`ABWL >4 MB` + `P2WPQMS` 3-of-5 + 10% treasury + 75/25 Two-Lane PoW) all active.
  2. Run **staged adversarial attack suite** (`test/functional/feature_dualpow_attacks.py` + live staging):
     - **100× RandomX single-lane rental attack** with 0%, 10%, and 30% Scrypt (verify attacker cannot overtake honest chain!).
     - **Verge-style forged timestamp oscillation** (verify capped at 900s & per-lane ASERT resists collapse).
     - **Bursty Scrypt simulation** replaying mainnet's actual intermittent pattern (103-block bursts + 2h pauses).
     - **Withheld private chain & deep reorg** across RandomX key-epoch boundary (`2048`).
     - **Single-lane outage** (halt Scrypt for 4 hours, verify chain behavior & clean recovery).
     - **>4 MB ABWL blocks** containing mixed `P2WPQH` + 3-of-5 `P2WPQMS` treasury spends.
  3. Run **30-day continuous soak** with **≥3 independent node operators** and **≥2 competing miners across *both* lanes**. Document light-client SPV verification strategy (phones verify Scrypt headers directly + rely on max-8 RandomX run cap to bound unverified RandomX headers without a 256 MB RandomX cache!).
- **Acceptance:** Attack simulation report published in `doc/dual-pow-attack-report.md`; 30-day soak log signed off with zero unresolved splits or regressions.

#### WO-038 · Full External Security Audit & `H_hf` Activation (`MQ-33/34`, `D-10`, `D-15`)
- **Depends on:** `WO-037`
- **Steps:**
  1. Commission **full formal external security audit** covering `ABWL >4 MB`, `P2WPQMS` 3-of-5 multisig, ZIP-207 10% treasury math, Two-Lane PoW clamped geometric-mean weight + run caps + timestamp rules, Rescue reveal edge cases, and P2P >4 MB DoS bounds.
  2. Publish public bug bounty during audit window.
  3. Close all Critical/High/Medium findings with regression tests.
  4. Obtain **written public upgrade confirmations** from the dominant merged-mining pool(s), major exchanges, ElectrumX operators, and explorers.
  5. Conduct offline 5-party SLH-DSA key ceremony for the 3-of-5 treasury (`WO-035`), verify descriptor hash publicly, set `H_hf` (with ≥2–4 wk upgrade window), tag release (`v29.1.0` or final `H_hf` build), publish reproducible binaries.
- **Acceptance:** Clean mainnet transition at `H_hf` — first RandomX-lane block, first 10% treasury coinbase output, and ABWL dynamic limit all verified with zero splits.

---

### Phase 4 · Tiered Legacy Sunset & UTXO Recycling (Fixed ~39.57M Cap)

#### WO-039 · Author Tiered Sunset & Recycling Consensus Spec (`MQ-39a`, `D-09`, `D-16`)
- **Repo:** `marscoin` → `doc/quantum-sunset-recycling-v1.md`
- **Depends on:** `WO-005`, `WO-012`, `WO-035`
- **Precondition reminder:** Countdowns begin **only after** `WO-027` (Core), `WO-028` (Electrum-Mars), and `WO-029` (MarsWallet) all ship 1-click migration!
- **Locked Spec (`D-09`):**
  - **Tier 1 — Exposed-key UTXOs** (P2PK + reused P2PKH = 47.37%, deterministic committed snapshot/hash computed at `H_snap_exposed`, verified independently from chain history with zero discretion — plus any P2PKH whose key is revealed between `H_snap` and `H_freeze_exposed`!):
    - Plain ECDSA freeze at **`H_start + 192,400`** (**~9 months**).
    - Curve-safe reclaim via **PR #70 Rescue engine** (`0x02`/`0x03` HD derivation secrets) open for **`256,600` blocks** (**~12 months**).
    - Unclaimed Tier 1 remainder enters **recycling pool** at `H_start + 449,000`, emitted linearly (or smooth decay) over **`1,539,400` blocks** (**~6 years**).
  - **Tier 2 — Unrevealed hashed UTXOs** (52.63%):
    - Plain ECDSA freeze at **`H_start + 513,100`** (**~24 months**).
    - Curve-safe reclaim via **PR #70 Rescue engine** (`0x01` key/script + `0x02`/`0x03` HD secrets) open for **`256,600` blocks** (**~12 months**).
    - Unclaimed Tier 2 remainder enters **recycling pool** at `H_start + 769,700`, emitted over **`1,539,400` blocks** (**~6 years**).
  - **No legacy surcharges** during migration windows (keep sweeps cheap!).
  - **Supply-cap invariant:** Every recycled satoshi is first burned/removed from the UTXO set into `RECYCLE_POOL`, so `sum(UTXOs) + RECYCLE_POOL + unminted_subsidy <= MAX_MONEY` at every single block (**zero inflation**!).
  - **Distribution:** `recycled_subsidy` feeds into the block coinbase formula from `WO-035` → **90% miners (funding both Scrypt & RandomX!) / 10% 3-of-5 PQ treasury** (while treasury stream is active).
  - Include Martian Republic Constitutional ratification procedure & timeline.
- **Acceptance:** Spec complete with deterministic Python reference simulator proving exact cap preservation and rounding dust handling.

#### WO-040 · Implement Tiered Sunset, Recycling & Live Migration Dashboard (`MQ-39b`)
- **Repos:** `marscoin`, explorer / `marscoin.org`
- **Depends on:** `WO-027`, `WO-028`, `WO-029`, `WO-038`, `WO-039`
- **Steps:**
  1. Launch **daily public aggregate migration dashboard** (`% P2WPQH` vs `% Hashed Legacy` vs `% Exposed Legacy`, dormancy breakdown — never exposing individual addresses!).
  2. Implement Tier 1 / Tier 2 freeze enforcement (reusing `WO-014`'s `RequiresRescueSpend`), deterministic recycling pool accounting, coinbase `recycled_subsidy`, and undo data.
  3. Add unit + functional tests spanning full lifecycle (`active → Tier 1 freeze → reclaim → Tier 1 recycle → Tier 2 freeze → reclaim → Tier 2 recycle → reorg across every boundary`) asserting `gettxoutsetinfo` never violates supply cap.
  4. Audit externally (`D-10`) & dry-run on marsqnet v3; ratify activation heights via Martian Republic vote before tagging release.
- **Acceptance:** All lifecycle/supply tests pass; audit report clean; public dashboard live.

---

### Phase 5 · Martian Republic Identity & Long-Term Research

#### WO-041 · Guardians for Civic Identity Moves (`MQ-58`, `D-14`)
- **Repos:** `martianrepublic`, `MarsWallet`
- **Spec source:** `doc/quantum-work-orders.md` (lines 1715–1811)
- **Depends on:** Next `28.x` maintenance release
- **Locked Parameters (`D-14`):** **30-sol (`21,600`-block)** change delay; **3–5 guardians** (majority default: `2/3`, `3/4`, `3/5`; minimum threshold `2`); **public IPFS JSON list** in v1 (`{"v":1,"guardians":[...],"threshold":k,"t":<unix>}`); **optional** in v1; **7-sol (`5,040`-block)** fallback if `<k` guardians remain active.
- **Steps:**
  1. Add `GD_<cid>` (designation; empty list removes guardians) and `GX_<txid>` (guardian veto during 30-sol delay) to `docs/CIVIC_MOVE_SPEC.md`.
  2. Update `scripts/track_blockchain.py` with bounded IPFS fetch/queue, migrations (`civic_guardian_sets`, `civic_guardian_objections`), rival-designation contestation (two concurrent pending designations block each other), user-id tracking (survives guardian identity moves!), and guardian rule + 7-sol fallback in `apply_move_request`.
  3. Update Republic API (guardian list/pending endpoints, top-ranked Home to-do alerts, email alerts where real mailbox exists), `MarsWallet` (citizen guardian picker w/ photo & name, civic ID guardian view, approve/block actions), and website read-only guardian list.
  4. Verify full SQLite harness tests (invalid counts, self, duplicates, non-citizens, retired addresses, 30-sol delay, guardian block, rival designations, objections, fallback, moved guardian, replays) + 1 live E2E test-account run before public announcement.
- **Acceptance:** Tracker, API & app tests 100% green; E2E test-account verified.

#### WO-042 · PQ Civic Identity & Voting Signatures (`MQ-42b`, `D-12`)
- **Repos:** `martianrepublic`, `MarsWallet`
- **Depends on:** `WO-029`, `WO-041`
- **Steps:** Inventory every ECDSA signature in Martian Republic (API login, citizenship applications, endorsements, proposals, ballots, `MV_`/`MA_`/`MX_`/`GD_`/`GX_`). Implement SLH-DSA-SHA2-128s message signing tied to `mars1z` / `wpq()` keys under **dedicated FIPS 205 context `"martian-republic-civic-v1"`** (strictly distinct from `"marscoin-p2wpqh-v1"` and `"marscoin-p2wpqms-v1"`!). Support migrating existing ECDSA civic identities to PQ keys via `MV_`.
- **Acceptance:** Domain-separated SLH-DSA verification passes across API, tracker, and `MarsWallet`; cross-context replay test fails.

#### WO-043 · Research: Smaller Few-Time Hash-Based Signatures (`MQ-40`)
- **Output:** `doc/research-small-hash-sigs.md`
- **Steps:** Evaluate NIST/academic few-time SLH-DSA ("SPHINCS-") parameter sets bounding signatures per UTXO key to 1–4 instead of `2^64` (cutting sigs from `7,856 B` → ~`2–3 KB`), stateless vs stateful reuse risk, standardization timeline, and registration as a future `ParamSetInfo` row under `WO-008`.
- **Acceptance:** Written technical recommendation with sizes, security margins, and wallet-safety analysis.

#### WO-044 · Research: Off-Chain Hash-Based STARK Seed-Knowledge Proof (`MQ-37b`)
- **Output:** `doc/research-stark-seed-rescue.md`
- **Steps:** Prototype/benchmark an off-chain hash-based STARK proving HMAC-SHA512 BIP32 hardened derivation from a hidden seed (rescuing exposed HD outputs *without* revealing sibling keys on chain). Measure proof size, prover latency (mobile vs desktop), verifier time, and verifier code size.
- **Acceptance:** Feasibility study with empirical benchmarks.

---

### Phase 6 · `v30.0` Mars Roadmap (Post-`H_pq`, Off Pre-Jan 1 Critical Path)

#### WO-045 · Optional Non-Consensus `-civicindex=1` Inside `marscoind`
- **Repo:** `marscoin`
- **Depends on:** `WO-027` (post-Jan 1, **zero consensus impact**, off by default for pools/exchanges)
- **Steps:** Implement a `BaseIndex` subclass (`src/index/civicindex.{h,cpp}`, modeled on `txindex` / `blockfilterindex`) indexing all `OP_RETURN` prefixes registered in `doc/op-return-registry.md` alongside resolved `vin` sender address, height, txid, and timestamp, with automatic `DisconnectBlock` reorg rollback. Expose `getcivicrecords <prefix> [start_height] [limit] [sender_address]` RPC so `martianrepublic` drops fragile ad-hoc RPC polling.
- **Acceptance:** Functional test verifies indexing across all registered prefixes, reorg rollback, and restart recovery; disabled by default.

#### WO-046 · Hash-Based STARK Anonymous Secret-Ballot Voting (Replaces CoinShuffle Server)
- **Repos:** `martianrepublic`, `MarsWallet`
- **Depends on:** `WO-042` (**off-chain/indexer-verified** — zero consensus risk, 100% hash-based / PQ, zero trusted setup, works **offline & asynchronously**!)
- **Architecture ("PQ Semaphore" pattern):**
  1. **Identity commitment:** Each verified citizen (`CT_`, Sybil-resistant!) derives a secret voting trapdoor `s` from their PQ HD tree and publishes `VC_<hex(H(s))>` once on-chain.
  2. **Proposal snapshot:** When proposal `P` opens at block `H_snap`, deterministically compute the sorted Merkle root `R_P` of all active citizens' `VC_` commitments at `H_snap`.
  3. **Offline STARK proof:** On a phone/laptop/rover (even completely offline!), the voter generates a pure **hash-based FRI/STARK proof** (e.g., Winterfell / Plonky3 over BLAKE3 or SHA-256 — zero elliptic curves, zero lattices, zero trusted setup) proving: *(a)* `H(s)` is a leaf in `R_P`, *(b)* `nullifier = H(s || P)`, *(c)* `choice ∈ {YES, NO, ABSTAIN}` is bound into the proof transcript (cannot be tampered with!).
  4. **IPFS + `OP_RETURN` anchor + stateless relayer:** Pin the `~40–100 KB` proof JSON/binary to IPFS (`cid`), then submit a tiny `OP_RETURN` **`VS_<proposal_id>_<nullifier_hex>_<Y|N|A>_<cid>`** via **any stateless fee relayer** (public faucet, habitat node, or friend's wallet) so the tx's fee-paying input does **not** link back to the voter's civic identity! Any observer downloads `cid`, verifies the STARK proof against `R_P`, and enforces **1 vote per unique `nullifier`**.
  5. **Interim CoinShuffle note (while live before `WO-046` ships):** In `ballotserver/ballot_shuffle.py`, replace plain RSA onion encryption with **hybrid `ML-KEM-768`** and cap PQ CoinShuffle rounds at **16–32 inputs** (chained across 2 hops if needed) to stay inside `400,000` WU.
- **Acceptance:** End-to-end test proves valid citizen vote verifies deterministically, double-vote (same `nullifier`) rejected, non-citizen rejected, relayer modifying `choice` invalidates proof, offline-generated proof accepted hours later, and mobile prover runs in <5 s.

#### WO-047 · `P2WPQSH` / `OP_CHECKPQSIG` (Witness v4 — Post-Quantum IPAS & Contracts)
- **Repo:** `marscoin`
- **Depends on:** `WO-034` (**MUST activate before Phase 4 legacy ECDSA sunset freezes P2SH/P2WSH!**)
- **Purpose:** Keeps **IPAS (`BTC↔MARS` InterPlanetary Atomic Swaps)**, HTLCs, escrows, timelocked payouts, and L2 channels working after legacy ECDSA scripts sunset under `D-09`.
- **Steps:** Specify & implement witness v4 `P2WPQSH` (`OP_4 <SHA256(witnessScript)>`) replacing ECDSA `OP_CHECKSIG`/`OP_CHECKMULTISIG` with `OP_CHECKPQSIG` (calling `ParamSetInfo` + `slhdsa-c` under dedicated domain-separated tag `"Marscoin/P2WPQSH/sighash"` and FIPS 205 context `"marscoin-p2wpqsh-v1"`). Guard against cheap arbitrary witness-junk stuffing (preserve strict `MAX_SCRIPT_ELEMENT_SIZE` on non-signature pushes!). Update IPAS HTLC tooling & add independent Python test vectors + regtest BTC↔MARS swap test.
- **Acceptance:** Post-quantum SHA-256 HTLC claim & `OP_CLTV` refund paths (both `72h/144h` standard & `504h/672h` pre-conjunction IPAS margins) verified end to end.

#### WO-048 · `OP_CHECKTEMPLATEVERIFY` (BIP-119) Hash-Only Covenants & Clawback Vaults
- **Repo:** `marscoin`
- **Depends on:** `WO-047` (can ride in the same `v30.0` soft fork)
- **Purpose:** Pure SHA-256 covenant (~100 lines of consensus code, zero ECC/lattices) enabling **time-delayed clawback vaults** (e.g., 7-sol hot-to-cold delay so compromised wallets/exchanges/treasury keys can be canceled automatically *without* emergency freeze soft forks!), batched congestion-control payouts, and non-interactive payment pools.
- **Steps:** Implement BIP-119 `OP_CTV` (inside `P2WPQSH` v4 scripts) with BIP-119 test vectors, write reference 7-sol clawback vault tooling for Core & MarsWallet, audit & soak on marsqnet.
- **Acceptance:** Functional test proves unauthorized unvault triggers successful clawback to cold `mars1z` address before delay expires; authorized unvault finalizes after delay.

#### WO-049 · `BIP-157/158` Compact Block Filters, `AssumeUTXO` & Witness Pruning (`The Seed`)
- **Repos:** `marscoin`, The Seed build scripts
- **Depends on:** `WO-027`
- **Steps:**
  1. Enable `-blockfilterindex=1` and `-peerblockfilters=1` on official DNS/seed nodes and inside **The Seed** bootable Mars image so lightweight habitat/mobile wallets sync privately with minimal bandwidth.
  2. Fix & automate periodic **`AssumeUTXO`** snapshot generation (`dumptxoutset` hashes pinned per release in `chainparams.cpp`, already built into Core v28!) and document `-prune` defaults for constrained hardware.
  3. Prototype & benchmark P2P **IBD witness-skipping** below `assumevalid` (skip downloading `7,856 B` SLH-DSA signatures for deeply buried historical blocks while verifying full base txids + UTXO state — slashes sync bandwidth by **~90%** on PQ-heavy chains!). Track **Erlay (`BIP-330`)** for tx-relay bandwidth reduction.
- **Acceptance:** `loadtxoutset` bootstraps a fresh Marscoin node to tip in minutes; seed nodes advertise `NODE_COMPACT_FILTERS`; witness-skip bandwidth benchmark documented.

---

## Completed Baseline Archive (Do Not Re-Implement)

| Legacy ID | Work Item | Merged In | Key Artifact / Notes |
| --- | --- | --- | --- |
| MQ-01 | Guard PQ wallet RPCs/sends to PQ-active chains | PR #55 | `Consensus::Params::IsPQWitnessActive` |
| MQ-02 | Encrypt PQ private keys (`cpqkey`) & enforce lock | PR #55 | `src/wallet/walletdb.cpp` |
| MQ-03 | Fix `mars1pq` Taproot Bech32m decode regression | PR #55 | `src/key_io.cpp` |
| MQ-04 | Restore marsqnet v1 block production (24h check) | Ops (2026-10-09) | Superseded by v2 launch |
| MQ-10 | Switch round-3 SPHINCS+ → FIPS 205 SLH-DSA-128s | PR #61 | `0x01`, `"marscoin-p2wpqh-v1"`, 30 ACVP vectors |
| MQ-11 | Complete BIP341-style P2WPQH sighash (`PSBT` → `WO-018`) | PR #64 | `doc/quantum-p2wpqh-sighash-v1.md`, 13 vectors |
| MQ-12 | Decouple `nPQWitnessActivationHeight` from ABWL | PR #69 | `src/kernel/chainparams.cpp:126` |
| MQ-13 | Replace 153 MB `liboqs` with always-compiled `slhdsa-c` | PR #71 | `src/crypto/slhdsa/` (upstream `a0fc1ff2`) |
| MQ-15 | RandomX fail-closed + missing `bitcoin-config.h` fix | PR #56 | `std::optional<uint256>` in `src/pow.cpp` |
| MQ-16 | RandomX chain-bound key schedule (epoch 2048, lag 64) | PR #99 | `doc/quantum-randomx-key-binding-v1.md`, height 1600 |
| MQ-17 | Marsqnet ASERT difficulty retargeting | PR #63 | `fPowAlwaysAsert`, 2h half-life, 123 s spacing |
| MQ-18 | Dedicated `ChainType::MARSQNET` + v2 magic/ports | PRs #63, #96 | `4d5132fa`, P2P `29348`, RPC `29347` |
| MQ-19 | Move ABWL state out of `CDiskBlockIndex` to key `'W'` | PR #58 | Mainnet datadir backward-compatible |
| MQ-21 | Restore mainnet 4M context-free block bound | PR #57 | `GetContextFreeMaxBlockWeight` |
| MQ-22 | Hash-only PQ HD v1 + `wpq()` descriptors | PRs #80, #82 | `src/crypto/pq_hd.{h,cpp}`, `wallet_pq_hd.py` |
| MQ-31 | Mainnet exposure census (Part 1 & 2, height `3,576,274`) | PR #73 | `doc/quantum-exposure-census-2026-10.md` (47.37% exposed) |
| MQ-45 | Secret scanning in CI (gitleaks 8.30.1) | PRs #54, #86 | `.github/workflows/secret-scan.yml` |
| MQ-46 | Mineable regtest + auxpow chain ID in templates | PR #62 | `powLimit 7fff…`, `test_runner.py` unblocked |
| MQ-47 | Restore `NODE_WITNESS` in `SeedsServiceFlags()` | PRs #67, #68 | Backported to `28.x` |
| MQ-48 | Fix `generatetoaddress` mining empty blocks | PRs #65, #68 | Backported to `28.x` |
| MQ-51 | Fix linear ASERT anchor walk (`GetAncestor`) | PRs #84, #85 | Ships in `v28.1.4` |
| MQ-54/55 | Restore headers presync + fix redownload abort | PRs #91, #92 | Ships in `v28.1.4` |
| MQ-56 | Separate local mining RandomX cache (fix starvation) | PR #97 | Latency 701 ms → 8 ms |

---

## Future Client & Ecosystem Ideas (Post-`v29.0` Backlog Notes)

Non-blocking items captured during `v29.0` planning for Phase 6 (`v30.0+`) evaluation once Stage 1/2 consensus upgrades ship:

- **Qt6 desktop GUI migration:** Current Marscoin Core (`v28`/`v29.0` autotools base) targets Qt 5 only (`build-aux/m4/bitcoin_qt.m4` has no Qt 6 macros). Upgrading to **Qt 6** brings active upstream security support, cleaner macOS Apple Silicon / HiDPI / dark-mode rendering, and avoids Homebrew's deprecated `qt@5` formula (scheduled for disablement **2027-05-19**) — best done as part of an upstream Bitcoin Core CMake + Qt 6 rebase in `v30.0` rather than a risky hand-port ahead of the pre-Jan 1 soft fork.
- **Native atomic swaps in `marscoin-qt` (and later `electrum-mars`):** Built-in UI/RPC flow for non-custodial cross-chain swaps (e.g., `MARS ↔ BTC/LTC` hash-based HTLCs; compatible with pure-hash PQ security once `P2WPQSH` / `WO-047` lands). Keep swap protocol logic cleanly separated from consensus (`marscoind` stays lean; optional wallet tab/plugin in `electrum-mars`).
- **Native civic voting in `marscoin-qt` (and later `electrum-mars`):** Direct desktop wallet integration with `-civicindex=1` (`WO-045`) and asynchronous hash-based STARK anonymous voting (`WO-046`) so Martian Republic citizens can browse active proposals, manage citizenship commitments, and cast offline-capable secret ballots without relying on a centralized web server or interactive CoinShuffle.
