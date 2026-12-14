Marscoin Core (`29.x`) Documentation
====================================

Setup
---------------------
Marscoin Core is the reference full-node client for the Marscoin network. By default it downloads and validates the complete history of Marscoin blocks and transactions from the January 1, 2014 genesis block (a few gigabytes of disk space; initial sync normally finishes in under an hour on modern hardware).

Download release binaries from [GitHub Releases](https://github.com/marscoin/marscoin/releases) or visit [marscoin.org](https://marscoin.org/wallets).

Running
---------------------
The following are quick notes on running Marscoin Core on each platform.

### Unix / Linux

Unpack the release archive into a directory and run:

- `bin/marscoin-qt` (desktop GUI) or
- `bin/marscoind` (headless daemon, controlled with `bin/marscoin-cli`)

### Windows

Unpack the release archive into a directory and run `marscoin-qt.exe` (or `marscoind.exe` for headless nodes).

### macOS

Drag `Marscoin-Qt` into your Applications folder and open it, or run `marscoind` from the terminal.

### Need Help?

- Website and guides: [marscoin.org](https://marscoin.org)
- Deep-dive articles: [Martian Republic Academy](https://martianrepublic.org/academy)
- Block explorer & chain health: [explore.marscoin.org](https://explore.marscoin.org)
- Community Discord: [discord.gg/vYg28HyMar](https://discord.gg/vYg28HyMar)
- Issues and bug reports: [github.com/marscoin/marscoin/issues](https://github.com/marscoin/marscoin/issues)

Post-Quantum Upgrade (`v29.0`) Specifications & Audits
---------------------
Stage 1 activates on mainnet at block **`3,642,000`** (~January 11, 2027 UTC) as a backward-compatible soft fork.

- **[Exchange & Custody Integration Manual (`v29.0`)](exchange-integration-v29.md)**
- [Post-Quantum Address Format v1 (`P2WPQH`, `mars1z…`)](quantum-address-format-v1.md)
- [NIST FIPS 205 Signatures (`SLH-DSA-SHA2-128s`)](quantum-signatures-sphincs-v1.md)
- [P2WPQH Sighash & Witness Validation v1](quantum-p2wpqh-sighash-v1.md)
- [Hash-Only PQ HD Key Derivation (`wpq()`, SLIP-44 `107'`)](quantum-pq-key-derivation-v1.md)
- [Emergency Rescue Protocol (`MRC v1` / `MRR v1`)](quantum-emergency-rescue-v1.md)
- [Emergency Rescue Break-Glass Runbook](quantum-break-glass-runbook.md)
- [Wallet Migration Tooling (`getquantummigrationstatus`, `migratetopq`)](quantum-migration-wallet-tooling-v1.md)
- [December 2026 Mainnet Public-Key Exposure Census](quantum-exposure-census-2026-12.md)
- [Full-Chain BIP30 / BIP34 Historical Audit](bip30-bip34-scan-2026-12.md)
- [Pure-Integer DarkGravityWave v2 Determinism Verification](quantum-dgw2-determinism-2026-12.md)
- [`v29.0` Stage 1 Security Audit & Remediation Log](quantum-v29-ai-audit-2026-12.md)
- [`v29.0` Benchmarks](quantum-benchmarks-2026.md)
- [`OP_RETURN` Registry](op-return-registry.md)

### `marsqnet` Post-Quantum Test Network & Stage 2 Research
- [`marsqnet` Operator Onboarding](marsqnet-onboarding.md)
- [`marsqnet` Quickstart](wiki-marsqnet-quickstart.md)
- [`marsqnet` Soak Checklist](marsqnet-soak-checklist.md)
- [RandomX Consensus Profile v1 (`marsqnet`)](randomx-consensus-profile-v1.md)
- [RandomX Key Binding](quantum-randomx-key-binding-v1.md)
- [Dual-PoW Research Option (Stage 2)](randomx-dual-pow-option-v1.md)

Building
---------------------
Developer build notes by platform (see the [root README](/README.md) for quick-start Linux and `depends` build commands):

- [Dependencies](dependencies.md)
- [Unix / Linux Build Notes](build-unix.md)
- [macOS Build Notes](build-osx.md)
- [Windows Build Notes](build-windows.md)
- [FreeBSD Build Notes](build-freebsd.md)
- [OpenBSD Build Notes](build-openbsd.md)
- [NetBSD Build Notes](build-netbsd.md)

Development & Operations
---------------------
The repository [root README](/README.md) covers mainnet parameters, `v29.0` highlights, and running the test suites.

- [Developer Notes](developer-notes.md)
- [JSON-RPC Interface](JSON-RPC-interface.md)
- [Unauthenticated REST Interface](REST-interface.md)
- [Output Descriptors (`wpq()`, etc.)](descriptors.md)
- [PSBT Support (`MARSPQ` Fields)](psbt.md)
- [Managing Wallets](managing-wallets.md)
- [Multisig Tutorial](multisig-tutorial.md)
- [Offline Signing Tutorial](offline-signing-tutorial.md)
- [Configuration File (`marscoin.conf`)](bitcoin-conf.md)
- [Data Directory Files](files.md)
- [Init Scripts (systemd / upstart / openrc)](init.md)
- [Release Process](release-process.md)
- [Fuzz Testing](fuzzing.md)
- [Benchmarking](benchmarking.md)
- [Transaction Relay Policy](policy/README.md)
- [Tor Support](tor.md)
- [I2P Support](i2p.md)
- [CJDNS Support](cjdns.md)
- [Reduce Memory](reduce-memory.md)
- [Reduce Traffic](reduce-traffic.md)
- [ZMQ Notifications](zmq.md)
- [DNS Seed Policy](dnsseed-policy.md)
- [Assets Attribution](assets-attribution.md)
- [Internal Design Docs](design/)

License
---------------------
Distributed under the [MIT software license](/COPYING).
