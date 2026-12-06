# Dark Gravity Wave v2 Cross-Architecture Determinism Audit (`WO-011` / `MQ-52`, 2026-12-06)

- **Scope:** Mainnet blocks `120,000..126,000` (with 150-block lookback `119,850..119,999` covering `PastBlocksMax = 140`).
  - `120,000..125,998` (`5,999` blocks): `DarkGravityWave2()` (`src/pow.cpp`)
  - `125,999`: `GetNextWorkRequired_V1()` (pure integer)
  - `126,000`: `DarkGravityWave3()` (pure integer)
- **Fixture:** `src/test/data/mainnet_dgw2_119850_126000.raw` (`49,216` bytes: `<II` header `(start_height=119850, count=6151)` followed by `6,151` `<II` `(nTime, nBits)` records; SHA-256 `886e3f81feb10eeefeb064c179b8fd6b802f75e70847923b78ca21d27a2be192`).
- **Companion fix:** `65b3704e47` replaced ambiguous `abs(n1 - n2)` with `std::fabs(n1 - n2)` in `ContextualCheckBlockHeader` (`src/validation.cpp:4444`).

## 1. Historical `long double` Precision Audit (Before Pure-Integer Fix)

Legacy `DarkGravityWave2()` used `long double` intermediates combined with binary64 (`double`) literals `0.7` and `0.3` and intermediate truncation to `double`. Replaying all `5,999` real mainnet DGW v2 blocks (`120,000..125,998`) with exact IEEE-754 round-to-nearest ties-to-even across all three hardware `long double` widths:

| Platform Family | `long double` Significand | Exact Mainnet `nBits` Match | Divergent Blocks |
| :--- | ---: | ---: | ---: |
| **x86-64 Linux** (x87 80-bit extended) | `64` bits | `5,999 / 5,999` | `0` |
| **arm64 Linux** (IEEE 754 `binary128` quad) | `113` bits | `5,999 / 5,999` | `0` |
| **arm64 macOS & Windows x64 MSVC** (`binary64`) | `53` bits | **`5,990 / 5,999`** | **`9`** |

### The 9 Mainnet Blocks Where 53-bit `long double` Diverged

| Height | Mainnet `nBits` (64-bit & 113-bit) | Legacy 53-bit `nBits` (arm64 macOS / Win64) |
| ---: | :---: | :---: |
| `120,624` | `0x1d0435ac` | `0x1d043590` |
| `120,966` | `0x1d02e3c6` | `0x1d02e3ba` |
| `121,457` | `0x1d05cffd` | `0x1d05d020` |
| `122,357` | `0x1d04054a` | `0x1d040539` |
| `123,700` | `0x1d0df4b7` | `0x1d0df489` |
| `123,957` | `0x1d0ca13e` | `0x1d0ca106` |
| `124,551` | `0x1d04e5f2` | `0x1d04e5e1` |
| `125,362` | `0x1c5c6ad7` | `0x1c5c691d` |
| `125,377` | `0x1d008bc9` | `0x1d008bc8` |

*(Historically masked during IBD by the 50% tolerance window for `nHeight <= 126000` in `ContextualCheckBlockHeader`, where max `|n1 - n2| / n1` was `0.000101502` ≈ `0.01%`.)*

## 2. Pure-Integer Replacement (`src/pow.cpp`)

`DarkGravityWave2()` now calls `ComputeDGW2ActualTimespan()` backed by `RoundRatioToBinary53()` using **only `int64_t`, `uint64_t`, and `arith_uint256`** — zero `float`, `double`, or `long double` operations, immune to platform `long double` width, x87 spill behavior, FMA contraction, or compiler flags.

- **Exact binary64 literal weights** scaled by `2^54`: `0.7 = 12610078956637388 / 2^54`, `0.3 = 5404319552844595 / 2^54`.
- **Overflow-safe early bounds** (`num_sa <= den_sa` → `min_timespan`, `num_sa >= 370 * den_sa` → `max_timespan`) guarantee all division intermediates stay `<= 128` bits inside `arith_uint256` even under extreme/adversarial timestamps (`INT64_MIN..INT64_MAX`).
- **Result:** **`5,999 / 5,999` exact bit-identical mainnet `nBits`** across **arm64 macOS, Windows x64, x86-64 Linux, and arm64 Linux**, verified in Boost unit test `pow_tests/dgw2_mainnet_determinism` (`src/test/pow_tests.cpp`).
