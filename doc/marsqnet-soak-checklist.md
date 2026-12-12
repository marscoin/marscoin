# Marsqnet 7-Day Soak Checklist (`v29.0` Stage 1 Soft Fork — `WO-025` / `D-15`)

Use this checklist to validate `marsqnet v2` stability running `release/v29.0` (`H_pq` + `H_r` + BIP30/34, `H_bg = 0` armed) before tagging mainnet `v29.0.0`.

## Active Soak Baseline (`2026-12-06` → `2026-12-13`)

- **Network:** `marsqnet` (v2 — magic `4d5132fa`, P2P `29348`, RPC `29347`, HRP `mqt` / `mqt1z…`)
- **Genesis hash (`getblockhash 0`):** `61174bcc4b3b9face187ef053b97aad26a07ab227a6647cc6ef38f21d0249a08`
- **RandomX key-binding milestone:** Crossed height `1,600` (activation) and `2,113` (first epoch change) + 19 epoch transitions prior to upgrade.
- **Deployed revision:** `release/v29.0` @ `e9d399553f` (built with `--without-gui --without-bdb --with-sqlite=yes --disable-tests --disable-bench --disable-fuzz-binary --enable-randomx-vendor`)
- **Uniform user agent (`MQ-06`):** `/Marscoin:28.1.4(marsqnet-v2-v29.0rc1-e9d39955)/`
- **Active nodes:** 3 systemd-managed nodes (observer + public faucet/dashboard, primary RandomX miner, stall-only backup RandomX miner; legacy `marsqnet` v1 units disabled).
- **Rolling cutover height (zero `-reindex`, instant `SyncRescueDB` replay `1..tip`):**
  - Cutover start: `40,679` (`336105ec51ff4ced668d696d0368133bdf125c25f073be4e6084e71f830eb542`) — upgraded node verified 23 live blocks from legacy `28.1.0` miner prior to miner cutover.
  - All 3 nodes uniform on `e9d399553f`: **`40,702`** (`d6ec77a14d6972b3a4add35bfbb701dfe41c273c31270cb2ee9d8c6066cace5a`), `2026-12-06T21:29Z`.
- **Target soak sign-off:** `2026-12-13T21:30Z` (7 full days continuous operation).

## Day-0 Live On-Chain Verification (`2026-12-07T03:33Z`, Block `40,902`)

Confirmed in block **`40,902`** (`f875207f0e1d5348067f8f616242d54296c7ce7cdcde3ef893646042c7a2ec4a`, **200 consecutive `v29.0` blocks** mined post-cutover) across all 3 nodes:

| Feature | Work Order | Verification Result / On-Chain Artifact |
| :--- | :---: | :--- |
| `migratetopq` legacy → `P2WPQH` sweep | `WO-017` | TX `8c3f7c68b52520c54cceb6ac4e3656a8cc67eb66404d4bc46ca6b09c126301a1` (`4.99958120 MARS` → `mqt1zggpvl58hnp6qj4sqh3gpwuxjadk995awvyhu7av2htaq79xcg3fsqspr65`, `800 WU`; wallet phase → `"migrated"`, `0.0` remaining legacy) |
| `MARSPQ` PSBT signing | `WO-018` | `walletcreatefundedpsbt` + `walletprocesspsbt`: `complete: true` (`10,796` B base64 finalized `SLH-DSA-SHA2-128s` witness, zero residual unknown keys) |
| `P2WPQH` → `P2WPQH` `SLH-DSA-SHA2-128s` spend + forced PQ change | `WO-008`, `WO-016` | TX `f0e9f81334eff05489a92a8096768b4037b871d8632784d571ce20175ebd130b` (`0.25 MARS` → `mqt1z7zgx2euml5delkyaru09f08hfgrwldkrnc8g3rwnzdxcv276lc3q5fvsxx`, outputs `['witness_v2_pq', 'witness_v2_pq']`, `8,446 WU`) |
| `MRC v1` Emergency Rescue commitment (`0.01 MARS` burn) | `WO-012`..`015` | TX `29ae16be3fb35a98f1171876fd896106db9692fc13bda5a272a40afadc380437` (synthetic test `AID` `692cbff3c3bb50a4836f1935a03823aa8a566407ef0fbf2e8726c9dc3c360eb6`, `tx_pos=2`, `vout_pos=0`, `maturity_height=41622`; `getrescuecommitment` returns `found: true` identically on all 3 nodes) |
| Ops hardening (`MQ-07` / `MQ-08`) | `WO-025` | Watchdog drop-in `Environment=HOME` verified clean; faucet `/api/status` & dashboard `data.json` emit `tipTime`/`tipAgeSec`/`stalled`; `POST /api/send` auto-pauses with HTTP `503` when `tipAgeSec > 1800`; dashboard `#stallBanner` active and halving display fixed (`395699`). |

## Daily checks (all nodes)

Run at least twice per day on each node during the 7-day window:

```bash
CLI="marscoin-cli -chain=marsqnet -datadir=<datadir>"
$CLI getblockcount
$CLI getbestblockhash
$CLI getconnectioncount
$CLI getpeerinfo | python3 -c 'import json,sys; [print(p["addr"], p["subver"], p["synced_blocks"]) for p in json.load(sys.stdin)]'
$CLI getblockchaininfo | grep -E 'blocks|headers|bestblockhash|time|difficulty|size_on_disk'
$CLI getrescuecommitment 692cbff3c3bb50a4836f1935a03823aa8a566407ef0fbf2e8726c9dc3c360eb6
```

Verify faucet public status endpoint (`/api/status`) reports `ok: true` and `stalled: false`, and all 3 nodes converge on the same `bestblockhash` and identical `subver`.

## Mid-soak event checks

- [x] Verify `MRC v1` commitment reaches maturity (`mature: true`) at height `41,622` (~24.6 h post-Day-0). *(Verified `2026-12-08T17:20Z` at height `41,992`: `active.mature: true`, `consumed: false`, `expired: false`, after crossing RandomX epoch transition `41,025`.)*
- [ ] Restart each node service once cleanly during soak and confirm: active service, wallets reloaded, `SyncRescueDB()` fast-path clean match, same best hash as peers, faucet `/api/status` `ok: true`.
- [ ] Run a brief 2-miner failover drill (`MQ-05` / `MQ-57`): pause primary miner > 10 min, confirm backup miner advances chain without split > 15 min, then resume primary.
- [ ] Confirm induced-stall watchdog notification (`MQ-07`) and faucet `503` pause behavior (`MQ-08`).

## Failure conditions (stop and investigate)

- Any sustained chain split (different `bestblockhash` across nodes for `> 15 min`).
- Any crash loop or `SyncRescueDB` mismatch on restart.
- Any `P2WPQH` or `MRC v1` block accepted by one node and rejected/ignored by peers.
- Node stuck with zero peers or tip stalled `> 30 min` without backup miner advancing.

## Minimum acceptance criteria after 7 days (`2026-12-13`)

- Zero unresolved chain split incidents (`> 15 min`).
- Zero unresolved daemon crashes / restart loops.
- Uniform `getpeerinfo` revisions across all participating nodes.
- Consistent `getbestblockhash` and `getrescuecommitment` across all nodes (incl. RandomX epoch transition if crossed during window: next epoch change at `40,960 + 64 + 1 = 41,025` and `43,073`!).
- Dashboard and faucet telemetry aligned with node RPC values.

## Soak Log

| Date (UTC) | Height | Best Block Hash (prefix) | Nodes Synced | Uniform `subver` | Faucet OK | Notes |
| :--- | ---: | :--- | :---: | :---: | :---: | :--- |
| `2026-12-06 21:29` | `40,702` | `d6ec77a14d69…` | `3 / 3` | Yes (`e9d39955`) | Yes | Rolling in-place upgrade complete; zero `-reindex` |
| `2026-12-07 03:33` | `40,902` | `f875207f0e1d…` | `3 / 3` | Yes (`e9d39955`) | Yes | Day-0 live `migratetopq`, `P2WPQH` spend, `MARSPQ` PSBT & `MRC v1` verified |
| `2026-12-07 20:00` | `41,364` | *(observer check)* | — | — | — | Passed RandomX epoch transition `41,025` (`+662` `v29.0` blocks); `MRC v1` `258` blocks from maturity |
| `2026-12-08 17:20` | `41,992` | *(observer check)* | — | — | — | `+1,290` `v29.0` blocks; `MRC v1` `692cbff3…` confirmed **`mature: true`** (matured at `41,622`) |

## Suggested log commands

```bash
systemctl status marscoin-marsqnet-v2 --no-pager
journalctl -u marscoin-marsqnet-v2 -n 200 --no-pager
journalctl -u marscoin-marsqnet-v2 --since "24 hours ago" --no-pager
```
