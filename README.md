# Marscoin Core (`29.x`)

[![Marscoin](https://img.shields.io/badge/Marscoin%20Core-v29.0-c1440e?style=flat-square)](https://github.com/marscoin/marscoin/releases)
[![Post-Quantum](https://img.shields.io/badge/Post--Quantum-FIPS%20205%20SLH--DSA-0e7490?style=flat-square)](doc/quantum-signatures-sphincs-v1.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-475569?style=flat-square)](COPYING)

- **Website:** https://marscoin.org
- **Governance Platform:** https://martianrepublic.org
- **Block Explorer:** https://explore.marscoin.org
- **Source Code:** https://github.com/marscoin/marscoin

Copyright (c) 2009–2024 Bitcoin Core Developers
Copyright (c) 2011–2024 Litecoin Core Developers
Copyright (c) 2013–2026 Marscoin Core Developers

---

## What is Marscoin?

Marscoin (`MARS`) is an independent, open-source proof-of-work blockchain operating continuously since **January 1, 2014**. Built on the Bitcoin Core architecture and developed by the non-profit Marscoin Foundation, it serves both as autonomous monetary infrastructure for future Martian settlements and as the public consensus ledger behind [The Martian Republic](https://martianrepublic.org) civic governance platform.

### Network Parameters (Mainnet)

| Parameter | Value |
| --- | --- |
| **Ticker** | `MARS` |
| **Genesis Block** | January 1, 2014 (`06e005f86644f15d2e4c62b59a038c798a3b0816ba58dcc8c91e02ce5a685299`) |
| **Proof-of-Work** | Scrypt with AuxPoW merged mining (Chain ID `0x029c`, active since block `3,145,555`) |
| **Difficulty Adjustment** | ASERT every block (`123 s` target spacing ≈ 2 Mars minutes, 2-hour half-life, anchor `2,999,999`) |
| **Subsidy Halving** | Every `395,699` blocks (~1 Mars year / 668 sols; ~721 blocks per sol) |
| **Supply Cap** | ~`39,569,900 MARS` (including `1,000,000 MARS` donated to the non-profit Mars Society) |
| **SegWit v0 Activation** | Block `3,387,000` (`mars1q…`) |
| **Stage 1 Post-Quantum Soft Fork (`v29.0`)** | Block **`3,642,000`** (~January 11, 2027 UTC) — `mars1z…` (`P2WPQH`), Rescue `MRC v1` indexing, `BIP34` |
| **Default Ports (Mainnet)** | P2P `8338` / RPC `8332` |
| **Default Ports (`marsqnet`)** | P2P `29348` / RPC `29347` |
| **Address Formats** | Legacy Base58 (`M…`), Native SegWit v0 (`mars1q…`), Post-Quantum Witness v2 (`mars1z…`) |

---

## What's New in Marscoin Core `v29.0` (Stage 1 Post-Quantum Soft Fork)

Marscoin Core `29.x` delivers **Stage 1** of Marscoin's post-quantum resistance upgrade as a **100% backward-compatible soft fork** activating on mainnet at buried block height **`3,642,000`** (~January 11, 2027 UTC):

- **Native Post-Quantum Outputs (`P2WPQH`, `mars1z…`):** Adds BIP-350 Bech32m witness version 2 outputs (`OP_2 <32-byte SHA256(param_set_id || pubkey)>`) verified by **NIST FIPS 205 `SLH-DSA-SHA2-128s`** (parameter set `0x01`, pure interface, context `"marscoin-p2wpqh-v1"`). Security rests solely on SHA-256 — zero elliptic-curve or lattice assumptions and zero stateful key-reuse risk.
- **Unconditionally Vendored SLH-DSA Backend:** Bundles a pinned, byte-identical subset of `pq-code-package/slhdsa-c` (`src/crypto/slhdsa/`) compiled into every node with no external cryptographic library dependencies and no build-time consensus toggles.
- **Hash-Only PQ HD Wallets & Migration Tooling:** Introduces pure-hash hierarchical deterministic derivation (`wpq()`, SLIP-44 coin type `107'` on mainnet / `1'` on test networks), encrypted key storage (`cpqkey`), `MARSPQ` PSBT fields, RPC migration helpers (`getnewpqaddress`, `getquantummigrationstatus`, `migratetopq`), and a guided Qt5 migration dialog. Pre-activation safety guards refuse creating or signing `mars1z…` outputs before height `3,642,000`.
- **Emergency Rescue Engine (`MRC v1` Indexing):** Pre-emptive on-chain rescue commitments (`"MRC"` v1, `0.01 MARS` burn, reorg-safe LevelDB `rescue/` index) activate at height `3,642,000` (`H_r`), giving holders an optional quantum-emergency lifeboat. Break-glass reveal spending (`"MRR"` v1) remains **disarmed** (`nBreakGlassHeight = 0`) in all normal releases.
- **Consensus & Determinism Hardening:** Binds `BIP34Height` to `3,642,000` (audited across the full chain in [doc/bip30-bip34-scan-2026-12.md](doc/bip30-bip34-scan-2026-12.md)), replaces floating-point historical DarkGravityWave v2 (`120,000..125,998`) with exact pure-integer `Binary53` arithmetic verified bit-identical on x86-64 and ARM64, and permanently preserves Marscoin's no-RBF mempool policy.
- **Unchanged on Mainnet in `v29.0`:** Legacy `M…` and `mars1q…` addresses remain fully valid with no forced cutoff, the fixed coin supply is unchanged, and merged-mined Scrypt (AuxPoW) remains the active mainnet proof-of-work. RandomX v2 and Adaptive Block Weight Limits (ABWL) are compiled for the **`marsqnet`** test network and remain inactive on mainnet (`v29.0` is strictly a soft fork).

### Operator Upgrade Notes (`v28.x` → `v29.0`)

- **Miners & Pools:** Upgrade to `v29.0` before block **`3,642,000`** so coinbase transactions satisfy `BIP34` height encoding and mined blocks validate `P2WPQH` spends. Existing Scrypt AuxPoW calls (`createauxblock`, `submitauxblock`, `getauxblock`, chain ID `0x029c`) are unchanged.
- **Exchanges & Full Nodes:** Upgrade before block **`3,642,000`** to enforce witness v2 consensus rules and build the `rescue/` index automatically as blocks arrive. Existing deposit/withdrawal flows continue uninterrupted; `mars1z…` support can be enabled at your own pace after activation.
- **Holders:** Do not send coins to `mars1z…` addresses prior to block `3,642,000` (updated wallets prevent this automatically). After activation, upgrade to `v29.0` (or updated Electrum-Mars / MarsWallet) and migrate funds from legacy addresses on your own schedule.

---

## Building Marscoin Core

SLH-DSA post-quantum verification is built into every node unconditionally. RandomX support (`--enable-randomx-vendor`) is optional for mainnet nodes and **required** to join `marsqnet`.

### Ubuntu / Debian (System Dependencies)

```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential libtool autotools-dev automake pkg-config python3 \
  libevent-dev libboost-dev libsqlite3-dev libssl-dev git cmake

git clone --branch 29.x https://github.com/marscoin/marscoin.git
cd marscoin
./autogen.sh
./configure --without-bdb --with-sqlite=yes
make -j"$(nproc)"
```

Add `--without-gui` for headless server/pool builds, or `--enable-randomx-vendor` if you also plan to run `marsqnet`.

### Cross-Platform `depends` Build (Recommended for Releases)

```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential automake autotools-dev cmake pkg-config python3 bison git make libtool

git clone --branch 29.x https://github.com/marscoin/marscoin.git
cd marscoin/depends
make HOST=x86_64-pc-linux-gnu -j"$(nproc)"
cd ..
./autogen.sh
CONFIG_SITE="$PWD/depends/x86_64-pc-linux-gnu/share/config.site" ./configure
make -j"$(nproc)"
```

Platform-specific instructions:
- Linux / Unix: [doc/build-unix.md](doc/build-unix.md)
- macOS (Apple Silicon & Intel): [doc/build-osx.md](doc/build-osx.md)
- Windows: [doc/build-windows.md](doc/build-windows.md)
- Dependencies overview: [doc/dependencies.md](doc/dependencies.md)

### Joining `marsqnet` (Post-Quantum Test Network)

`marsqnet` exercises `P2WPQH` (`mqt1z…`), Emergency Rescue, RandomX v2 PoW, and Adaptive Block Weight Limits from height `1`. See [doc/marsqnet-onboarding.md](doc/marsqnet-onboarding.md) and [doc/wiki-marsqnet-quickstart.md](doc/wiki-marsqnet-quickstart.md) for node setup and seed configuration.

---

## Testing & Verification

```bash
# C++ unit test suite (including SLH-DSA KAT, P2WPQH, PQ HD, Rescue, and DGW v2 tests)
./src/test/test_marscoin

# Functional test suite
python3 test/functional/test_runner.py

# Verify vendored SLH-DSA sources match pinned upstream hashes byte-for-byte
./contrib/devtools/check-slhdsa-vendor.sh
```

---

## Technical Specifications & Documentation

| Document | Topic |
| --- | --- |
| [doc/exchange-integration-v29.md](doc/exchange-integration-v29.md) | **Exchange & Custody Integration Manual (`v29.0` upgrade, `mars1z…`, sweep limits & QA script)** |
| [doc/quantum-address-format-v1.md](doc/quantum-address-format-v1.md) | `P2WPQH` witness v2 (`mars1z…`) address encoding and policy |
| [doc/quantum-signatures-sphincs-v1.md](doc/quantum-signatures-sphincs-v1.md) | NIST FIPS 205 `SLH-DSA-SHA2-128s` vendored backend and parameter registry |
| [doc/quantum-p2wpqh-sighash-v1.md](doc/quantum-p2wpqh-sighash-v1.md) | `SignatureHashPQ` digest rules and witness stack validation |
| [doc/quantum-pq-key-derivation-v1.md](doc/quantum-pq-key-derivation-v1.md) | Hash-only PQ HD derivation (`wpq()`, SLIP-44 `107'`) |
| [doc/quantum-emergency-rescue-v1.md](doc/quantum-emergency-rescue-v1.md) | Emergency Rescue commit-reveal protocol (`MRC v1` / `MRR v1`) |
| [doc/quantum-migration-wallet-tooling-v1.md](doc/quantum-migration-wallet-tooling-v1.md) | Wallet migration RPCs (`getquantummigrationstatus`, `migratetopq`) and Qt UI |
| [doc/quantum-exposure-census-2026-12.md](doc/quantum-exposure-census-2026-12.md) | December 2026 mainnet public-key exposure census |
| [doc/bip30-bip34-scan-2026-12.md](doc/bip30-bip34-scan-2026-12.md) | Full-chain BIP30/BIP34 historical audit |
| [doc/quantum-dgw2-determinism-2026-12.md](doc/quantum-dgw2-determinism-2026-12.md) | Pure-integer DarkGravityWave v2 cross-architecture verification |
| [doc/quantum-v29-ai-audit-2026-12.md](doc/quantum-v29-ai-audit-2026-12.md) | `v29.0` Stage 1 security audit and remediation log |
| [doc/marsqnet-onboarding.md](doc/marsqnet-onboarding.md) | Operator guide for the `marsqnet` post-quantum testnet |
| [doc/psbt.md](doc/psbt.md) | `MARSPQ` proprietary PSBT fields |

---

## Ecosystem Repositories

- **Desktop SPV Wallet:** [marscoin/electrum-mars](https://github.com/marscoin/electrum-mars)
- **Electrum Server:** [marscoin/electrumx](https://github.com/marscoin/electrumx)
- **Mobile Wallet & Civic App:** [marscoin/MartianRepublicMobile](https://github.com/marscoin/MartianRepublicMobile)
- **Governance Web Platform:** [marscoin/martianrepublic](https://github.com/marscoin/martianrepublic)

## License

Marscoin Core is released under the terms of the MIT license. See [COPYING](COPYING) for details.
