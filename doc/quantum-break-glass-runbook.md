# Marscoin Quantum Break-Glass Emergency Runbook (`WO-015` / `MQ-38`)

Status: **Operational Runbook v1** (aligned with locked spec `doc/quantum-emergency-rescue-v1.md`, decisions `D-07` & `D-08`).

## 1. Purpose

Every normal Marscoin Core release (`v29.0+`) ships with:
- **`nRescueHeight` (`H_r`) active** — nodes index canonical `"MRC\x01"` commit–delay–reveal rescue commitments pre-emptively (minimum burn `0.01 MARS` = `1,000,000` sats).
- **`nBreakGlassHeight` (`H_bg`) = `0`** — break-glass rules **B1** and **B2** are compiled, tested, and **inactive**.

This runbook governs the emergency procedure to activate `H_bg = tip + L` (`L = 1,440` blocks, ~49.2 hours at 123 s/block) if `secp256k1` ECDSA/Schnorr suffers an unexpected classical or quantum break before migration completes.

## 2. Locked Parameters (`D-08`)

| Symbol | Parameter | Mainnet Value | Approx. Wall Time (`123 s/blk`) |
|---|---|---:|---|
| `L` | Break-glass activation lead time (`nRescueBreakGlassLead`) | `1,440` blocks | ~49.2 hours (~2 days) |
| `L / 10` | Pre-activation mempool drain cutoff | `144` blocks | ~4.9 hours before `H_bg` |
| `D` | Reveal maturity delay (`nRescueRevealDelay`) | `720` blocks | ~24.6 hours |
| `W` | Type `0x01` key-secret grace period (`nRescueKeyGracePeriod`) | `10,080` blocks | ~14.3 days |
| `E` | Commitment lifetime after `max(c, H_bg)` (`nRescueCommitLifetime`) | `63,000` blocks | ~89.7 days (~90 days) |
| `COMMIT_BURN` | Minimum burned value per `"MRC\x01"` output | `0.01 MARS` | `1,000,000` sats |

## 3. Activation Triggers (Any One, Confirmed Independently by ≥ 2 Maintainers)

1. A published classical or quantum attack recovering `secp256k1` private keys at practical cost, with reproducible demonstration or verified cryptographic proof.
2. Credible on-chain evidence of key compromise (for example, dormant exposed P2PK or reused P2PKH outputs moving in a sweep pattern inconsistent with owner custody, or a canary key swept).
3. A formal advisory from NIST or an independent cryptographic research body disclosing a practical break of 256-bit elliptic curves.

## 4. Target Response Timeline

| Phase | Target | Actions |
|---|---|---|
| **T+0 h** | Trigger confirmation | ≥ 2 maintainers independently verify trigger evidence and sign a dated GPG statement. Open emergency bridge with merged-mining pool operators and major exchanges (out-of-band verified channels; maintain contact list offline, never in git). |
| **T+6 h** | Height selection | Choose `H_bg = current_mainnet_tip + 1440` (round up to a clean multiple of `100` if desired, never `< tip + 1440`). Verify **no rollback** is included (`D-08`: no rollback by default). |
| **T+12 h** | Public notice | Publish signed advisory on `marscoin.org`, GitHub Security Advisories, explorer banner, and community channels using the templates in Section 7. |
| **T+24 h** | Emergency release | Tag `v29.x.y-breakglass` setting `consensus.nBreakGlassHeight = <H_bg>`. Build reproducible Guix/release binaries, publish SHA-256 sums and ≥ 2 maintainer PGP signatures. Stand up the public stateless Foundation rescue aggregator (`contrib/rescue-aggregator/`). |
| **T+24 h .. `H_bg - 144`** | Pool & exchange cutover | Confirm > 50% (target ≥ 90%) of merged-mining Scrypt AuxPoW hashpower has upgraded AND switched `createauxblock` coinbase payout addresses to native `mars1z...` (`P2WPQH`). Exchanges pause legacy `M...` deposits and withdrawals. |
| **`H_bg - 144`** | Mempool drain | Upgraded nodes automatically reject non-rescue legacy spends (`breakglass-mempool-cutoff`) while continuing to relay `P2WPQH` spends and `"MRC\x01"` commitments. |
| **`H_bg`** | Break-glass active | Rule **B1** restricts legacy spends to valid `"MRR\x01"` reveals; Rule **B2** requires all new outputs (including **coinbase!**) to be `P2WPQH` or `OP_RETURN`. Type `0x02`/`0x03` HD derivation-secret rescue window opens. |
| **`H_bg + 10,080`** | Key-secret window | Type `0x01` key/script-secret rescues open for unrevealed hashed UTXOs (`P2PKH`, `P2WPKH`, `P2SH`, `P2WSH`). |

## 5. Emergency Release Patch Procedure

1. Branch from the latest verified mainnet `v29.x` release tag:
   ```bash
   git checkout -b emergency/breakglass-<H_bg> <latest-v29-tag>
   ```
2. Edit **`src/kernel/chainparams.cpp`** inside `CMainParams`:
   ```cpp
   consensus.nBreakGlassHeight = <H_bg>; // Emergency break-glass activation (see signed advisory)
   ```
   Verify `consensus.nRescueHeight > 0` and `consensus.nRescueHeight < consensus.nBreakGlassHeight`.
3. Bump patch version in `configure.ac` (`CLIENT_VERSION_BUILD`) and note `H_bg` in `doc/release-notes.md`.
4. Verify before tagging:
   ```bash
   python3 test/lint/lint-config-macros.py
   make -C src -j$(nproc) marscoind marscoin-cli test/test_marscoin
   src/test/test_marscoin --run_test=pq_rescue_tests,script_tests,pq_sighash_tests,pq_hd_tests
   python3 test/functional/test_runner.py feature_pq_rescue.py wallet_pq_hd.py wallet_pq_safety.py
   ```
5. Double-check `marscoin-cli getdeploymentinfo` shows `"breakglass": { "type": "buried", "active": false, "height": <H_bg> }`.
6. Create signed git tag (`git tag -s v29.x.y -m "Emergency break-glass H_bg=<H_bg>"`), push, produce reproducible binaries + `SHA256SUMS.asc` signed by ≥ 2 maintainers.

## 6. Pool Operator Cutover Checklist

Merged-mining pools **must** complete both steps before `H_bg`:
1. Upgrade `marscoind` to the emergency release and restart.
2. Generate a fresh descriptor-wallet `P2WPQH` payout address:
   ```bash
   marscoin-cli -rpcwallet=<pool_wallet> getnewpqaddress "pool-payout"
   ```
   Update the AuxPoW template call to pass that `mars1z...` address to `createauxblock <mars1z...>`.
   Starting at `H_bg`, `createauxblock` with a legacy `M...` address returns an explicit error (`Break-glass active: coinbase payout address must be P2WPQH (witness v2)`).

## 7. Holder Rescue Quick Guide (and Announcement Template)

### Public Advisory Template
> **URGENT — Marscoin Break-Glass Activation at Block `<H_bg>`**
>
> Maintainers have confirmed `<brief trigger description and evidence link>`.
> Release `<version>` activates Marscoin's post-quantum break-glass soft fork at block **`<H_bg>`** (estimated `<UTC timestamp>`).
> - **Coins already on `mars1z...` (`P2WPQH`) are unaffected.**
> - **Mining pools:** Upgrade before `<H_bg>` and set coinbase payouts to a `mars1z...` address.
> - **Exchanges:** Pause legacy `M...` deposits immediately; resume on `mars1z...` only.
> - **Holders with legacy `M...` coins:** Do **NOT** broadcast plain legacy spends if elliptic-curve keys are compromised.
>   1. Upgrade to `<version>` and generate a **fresh** `mars1z...` destination in a **separate-seed** descriptor wallet (especially if using a type `0x03` seed secret).
>   2. Run `buildrescueplan <dest_mars1z>` and save the output offline (keep it secret!).
>   3. Submit `(aid, sdp)` via `postrescuecommitment` (or the free stateless Foundation aggregator at `<URL>`).
>   4. Wait **`720` blocks (~24.6 h)** for commitment maturity (and until **`<H_bg + 10080>`** for non-HD type `0x01` key secrets).
>   5. Run `broadcastrescuereveal <plan_json> <fee_tier>`.
>
> SHA-256 checksums and maintainer PGP signatures: `<release URL>`.

## 8. Staging Marsqnet Dry-Run Procedure

Rehearse on an isolated staging marsqnet fork before mainnet `H_pq` activation using the debug-only CLI flag `-marsqnetbreakglassheight=<H_bg>`:
1. Start two staging marsqnet nodes with `-marsqnet -marsqnetbreakglassheight=<tip + 30>`.
2. Confirm `getdeploymentinfo` shows `"rescue"` active (`height: 1`) and `"breakglass"` armed (`height: <tip + 30>`).
3. Fund legacy P2PKH and P2WPQH UTXOs; run `buildrescueplan` and post a batched commitment through `contrib/rescue-aggregator/aggregator.py`.
4. Verify legacy coinbase rejection at `H_bg` and successful mining to `mqt1z...`.
5. Confirm `broadcastrescuereveal` rejects before maturity `D`, succeeds after maturity `D` (for `0x02`), and succeeds after `H_bg + W` (for `0x01`).
6. Archive the anonymized command transcript under `doc/`.
