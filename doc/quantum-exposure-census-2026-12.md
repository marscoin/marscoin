# Mainnet Public-Key Exposure Census, December 2026 (`WO-005` / `MQ-50d`)

Aggregate refresh of the October 2026 mainnet exposure baseline
(`doc/quantum-exposure-census-2026-10.md`), extended with per-address
**balance-tier buckets** (`>=100k`, `10k–100k`, `1k–10k`, `<1k` MARS) crossed
with age and exposure class.

> **Privacy & hygiene:** This report contains **aggregate counts and totals
> only** — zero individual addresses are included or committed to git. Any
> raw per-address outreach file generated via `--outreach-json` is stored
> strictly off-repo (`0600`).

---

## Method & Integrity Checks

- **Snapshot height:** **`3,618,648`** (`2026-12-08`, `+42,374` blocks / ~60 days after October baseline `3,576,274`)
- **Best block hash:** `1ab9373e313d0dd96f956393d52fb15b4657d4bf8b3ddf602fd50377fb1257fe`
- **`gettxoutsetinfo` `hash_serialized_3`:** `700c6e3eb843d7c8f05eca5294a01bee0668bd71dab458142fac4061d0050ae6`
- **Reconciliation (`gettxoutsetinfo` vs both scripts):**
  - Coins (`txouts`): **`456,670`** (exact match)
  - Total UTXO value: **`39,498,166.22724600 MARS`** (`3,949,816,622,724,600` zubrins — exact match to the last zubrin; `339,035` transactions in set)
- **Raw block scan:** `14` block files, **`3,618,649` blocks** (`0..3,618,648`, incl. **`434,652` merged-mined AuxPoW blocks**), **`3,967,179` transactions**, **`0` unparsed blocks**, **`4,054,260` public keys seen**, **`2,149 / 2,149` reveal blocks verified in main chain**.
- **Spot checks:** **`25 / 25` confirmed** against decoded node blocks (`getblock <hash> 2`).
- **Runtime:** `25 s` total (`1 s` snapshot parse, `23 s` raw block scan).

Reproduce against any synced mainnet node:

```bash
marscoin-cli setnetworkactive false
marscoin-cli gettxoutsetinfo
marscoin-cli dumptxoutset /tmp/utxo-202612.dat
python3 contrib/devtools/utxo-exposure-census.py /tmp/utxo-202612.dat --tip-height <H>
python3 contrib/devtools/utxo-reuse-exposure.py /tmp/utxo-202612.dat --datadir <dir> --tip-height <H> --spot-check 25
```

---

## Comparison: October vs December 2026

| Metric | Oct 2026 (`3,576,274`) | Dec 2026 (`3,618,648`) | Delta |
| --- | ---: | ---: | ---: |
| Total coins (UTXOs) | `467,750` | **`456,670`** | `-11,080` |
| Total supply in UTXO set (MARS) | `39,494,028.14` | **`39,498,166.23`** | `+4,138.09` |
| Exposed at rest (`P2PK`) | `887,459.50` (`2.25%`) | **`887,459.50` (`2.25%`)** | `0.00` (`0.00 pp`) |
| Exposed by reuse (`P2PKH` addrs) | `4,176` | **`4,174`** | `-2` |
| Exposed by reuse (`P2PKH` MARS) | `17,820,215.19` (`45.12%`) | **`17,316,663.70` (`43.84%`)** | **`-503,551.49` (`-1.28 pp`)** |
| Exposed by reuse (`P2SH` MARS) | `0.00` (`0.00%`) | **`0.00` (`0.00%`)** | `0.00` |
| **Total exposed (MARS)** | **`18,707,674.69` (`47.37%`)** | **`18,204,123.21` (`46.09%`)** | **`-503,551.48` (`-1.28 pp`)** |
| Hashed unrevealed (`P2PKH` + `P2SH`) | `20,786,353.45` (`52.63%`) | **`21,251,153.27` (`53.80%`)** | `+464,799.82` (`+1.17 pp`) |
| Native SegWit v0 (`P2WPKH` + `P2WSH`)* | `0.00` (`0.00%`) | **`42,889.75` (`0.11%`)** | **`+42,889.75` (`+0.11 pp`)** |
| **Total hashed / unrevealed incl. SegWit** | **`20,786,353.45` (`52.63%`)** | **`21,294,043.02` (`53.91%`)** | **`+507,689.57` (`+1.28 pp`)** |

*\*First native SegWit v0 outputs on mainnet appeared between Oct and Dec 2026 (`27` `P2WPKH` + `1` `P2WSH`). See Limits below.*

---

## Results by Output Type (`3,618,648`)

| Class | Coins | MARS | Share of Supply | Distinct Addresses / Keys |
| --- | ---: | ---: | ---: | ---: |
| `P2PK` (key at rest) | `22,221` | `887,459.50` | `2.25%` | `16,183` keys |
| `P2PKH` | `434,406` | `38,536,333.88` | `97.56%` | `25,489` addresses |
| `P2SH` | `15` | `31,483.10` | `0.08%` | `13` addresses |
| `P2WPKH` (SegWit v0) | `27` | `42,789.75` | `0.11%` | — |
| `P2WSH` (SegWit v0) | `1` | `100.00` | `0.00%` | — |
| `P2TR`, `P2WPQH` | `0` | `0.00` | `0.00%` | `0` |
| **Total** | **`456,670`** | **`39,498,166.23`** | **`100.00%`** | — |

---

## Exposure Summary by Age

Approximate age from snapshot height using `123 s` target block spacing (`~256,566` blocks/year).

| Class | Age | Coins | MARS | Share of Supply |
| --- | --- | ---: | ---: | ---: |
| Exposed at rest (`P2PK`) | `5–10 years` | `1,360` | `8,500.00` | `0.02%` |
| Exposed at rest (`P2PK`) | `10+ years` | `20,861` | `878,959.50` | `2.23%` |
| Exposed by reveal (`P2PKH`) | `< 1 year` | `8,679` | `450,931.23` | `1.14%` |
| Exposed by reveal (`P2PKH`) | `1–3 years` | `42,908` | `301,024.04` | `0.76%` |
| Exposed by reveal (`P2PKH`) | `3–5 years` | `14,084` | `181,690.26` | `0.46%` |
| Exposed by reveal (`P2PKH`) | `5–10 years` | `70,070` | `3,924,083.75` | `9.93%` |
| Exposed by reveal (`P2PKH`) | `10+ years` | `100,931` | `12,458,934.43` | `31.54%` |

Across the entire hashed supply (`P2PKH` + `P2SH` + SegWit v0, revealed or unrevealed), **`85.73%`** has not moved in `5+` years and **`54.89%`** has not moved in `10+` years.

---

## Balance-Tier × Exposure-Class × Age Breakdown

Each address (or compressed `P2PK` script key) is classified into a tier by its **aggregate unspent balance** across all UTXOs at height `3,618,648`. Every value column is in **MARS**; summing across all three tables plus the `28` native SegWit v0 outputs (`42,889.75 MARS`) equals **`39,498,166.22724600 MARS`** exactly.

### `exposed_at_rest` (`P2PK` — `16,183` keys · `22,221` coins · `887,459.50 MARS` · `2.25%`)

| Tier (MARS) | Keys | Coins | Total MARS | Share | `< 1 yr` | `1–3 yr` | `3–5 yr` | `5–10 yr` | `10+ yr` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `>=100k` | `1` | `2,878` | `143,905.68` | `0.36%` | `0.00` | `0.00` | `0.00` | `0.00` | `143,905.68` |
| `10k-100k` | `0` | `0` | `0.00` | `0.00%` | `0.00` | `0.00` | `0.00` | `0.00` | `0.00` |
| `1k-10k` | `0` | `0` | `0.00` | `0.00%` | `0.00` | `0.00` | `0.00` | `0.00` | `0.00` |
| `<1k` | `16,182` | `19,343` | `743,553.83` | `1.88%` | `0.00` | `0.00` | `0.00` | `8,500.00` | `735,053.83` |

### `exposed_by_reuse` (`P2PKH` — `4,174` addrs · `236,672` coins · `17,316,663.70 MARS` · `43.84%`)

| Tier (MARS) | Addrs | Coins | Total MARS | Share | `< 1 yr` | `1–3 yr` | `3–5 yr` | `5–10 yr` | `10+ yr` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `>=100k` | `38` | `112,412` | `14,116,914.35` | `35.74%` | `321,705.23` | `170,642.80` | `136,778.28` | `3,645,496.51` | `9,842,291.53` |
| `10k-100k` | `82` | `33,641` | `2,455,802.27` | `6.22%` | `98,033.11` | `83,152.69` | `29,502.21` | `169,770.37` | `2,075,343.89` |
| `1k-10k` | `190` | `56,931` | `609,814.41` | `1.54%` | `29,563.08` | `40,025.10` | `13,588.66` | `97,130.40` | `429,507.17` |
| `<1k` | `3,864` | `33,688` | `134,132.68` | `0.34%` | `1,629.81` | `7,203.46` | `1,821.11` | `11,686.47` | `111,791.83` |

### `hashed_unrevealed` (`P2PKH` + `P2SH` — `21,328` addrs · `197,749` coins · `21,251,153.27 MARS` · `53.80%`)

| Tier (MARS) | Addrs | Coins | Total MARS | Share | `< 1 yr` | `1–3 yr` | `3–5 yr` | `5–10 yr` | `10+ yr` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `>=100k` | `36` | `1,904` | `10,598,882.29` | `26.83%` | `465,092.18` | `1,098,898.14` | `3,055.00` | `3,849,672.02` | `5,182,164.95` |
| `10k-100k` | `310` | `44,309` | `7,955,049.89` | `20.14%` | `706,172.52` | `1,174,324.63` | `308,303.85` | `3,002,779.17` | `2,763,469.72` |
| `1k-10k` | `660` | `34,589` | `2,343,261.41` | `5.93%` | `201,041.97` | `247,233.10` | `250,462.98` | `1,006,661.64` | `637,861.72` |
| `<1k` | `20,322` | `116,947` | `353,959.68` | `0.90%` | `24,999.31` | `23,843.39` | `29,806.08` | `123,991.28` | `151,319.62` |

*(Unclassified in the three `P2PK`/`P2PKH`/`P2SH` tables above: `28` native SegWit v0 outputs — `27` `P2WPKH` holding `42,789.75 MARS` + `1` `P2WSH` holding `100.00 MARS`, total `42,889.75 MARS` = `0.11%` of supply.)*

---

## Key Takeaways for Migration & Outreach

1. **Exposure fell `1.28 pp` (`-503,551 MARS`) since October**, from `47.37%` to **`46.09%`** (`18.20M MARS`), while unrevealed hashed supply rose to **`53.91%`** (`21.29M MARS`, incl. SegWit v0).
2. **Extreme whale concentration makes outreach tractable:**
   - **`38`** reused addresses (`>=100k MARS`) hold **`14.12M MARS`** (`35.74%` of total supply — **`81.5%`** of all reused-address exposure).
   - **`120`** reused addresses (`>=10k MARS`) hold **`16.57M MARS`** (`41.96%` of total supply — **`95.7%`** of reused exposure).
   - **`310`** reused addresses (`>=1k MARS`) hold **`17.18M MARS`** (**`99.23%`** of reused exposure). A private off-repo outreach file (`310` rows, `0600`) has been generated for direct notifications urging immediate sweep to fresh unrevealed addresses (and then `mars1z…` post-`H_pq`).
3. **Active `< 1 year` reused coins grew from `187,308 MARS` (`0.47%`) to `450,931 MARS` (`1.14%`):** confirms ongoing live address reuse (exchanges, pools, wallet defaults), underscoring the urgency of Phase 0 wallet hygiene (`WO-002`, `WO-003`, `WO-004`).
4. **Long-dormant share remains large:** `31.54%` of total supply (`12.46M MARS`) sits on reused `P2PKH` UTXOs untouched for `10+` years (`9.84M MARS` in the `>=100k` tier alone), plus `2.23%` (`0.88M MARS`) in `10+` year `P2PK` outputs (`143,905.68 MARS` on a single key).
5. **Zero Taproot exposure (`0` `P2TR` outputs)**; `28` newly active SegWit v0 outputs (`42,889.75 MARS`, `0.11%`) reflect fresh `mars1q…` adoption.

## Limits

- **Lower bound:** Off-chain or cross-chain key disclosures (including Litecoin coin-type `2'` reuse) are not visible on the Marscoin blockchain.
- **Native SegWit v0 reuse:** `utxo-reuse-exposure.py` indexes `P2PKH` and `P2SH` hashes; the `28` native SegWit v0 outputs (`42,889.75 MARS`, `0.11%` upper bound) are reported separately above rather than checked for witness reuse.
- **Approximate ages:** Block intervals varied over Marscoin's early history before stabilizing at `123 s`.
