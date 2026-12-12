# Post-Quantum Address Format v1 (`P2WPQH`, Witness v2)

**Status:** Implemented in `v29.0` (`src/key_io.cpp`, `src/addresstype.h`,
`src/outputtype.h`, `src/script/solver.cpp`, `src/script/interpreter.cpp`).
Active on `testnet`, `signet`, `regtest`, and `marsqnet` from height `1`.
Scheduled on mainnet at buried height **`3,642,000`** (~2027-01-11 00:37 UTC, `v29.0.0`).

> **Retired Draft Prefix (`<hrp>1pq…`):** An early non-consensus scaffold
> reserved `<bech32_hrp>1pq…` and rejected matching strings in
> `DecodeDestination()`. That prefix is **permanently retired and removed**.
> In BIP-350 Bech32m, witness version `1` encodes as `'p'`, so valid Taproot
> addresses whose first 5-bit program word is `0` (`'q'`) legitimately begin
> with `<hrp>1pq…` (e.g. `mars1pqjfhpf…`). Regression tests
> `key_io_tests/key_io_taproot_hrp1pq_roundtrip` and
> `wallet_pq_safety.py::test_taproot_hrp1pq` assert that valid `<hrp>1pq…`
> Taproot addresses round-trip normally.

## Specification

Marscoin post-quantum receiving addresses (**Pay-to-Witness-Post-Quantum-Hash**,
`P2WPQH`) are standard **BIP-350 Bech32m** native SegWit **witness version 2**
addresses with a **32-byte witness program**.

- **Checksum:** Bech32m (`BECH32M` constant `0x2bc830a3`, per BIP-350). Legacy
  BIP-173 Bech32 checksums are rejected for all witness versions `>= 1`.
- **Witness version:** `2` (Bech32 character **`z`** immediately after the
  separator `1`, producing `<hrp>1z…`).
- **Case rules:** All-lowercase canonical output; mixed case is rejected on
  decode per BIP-173/BIP-350.
- **`scriptPubKey`:** `OP_2 <32-byte program>` (`0x52 0x20 <32 bytes>`).
- **Program derivation:**

  ```text
  program = SHA256(param_set_id || public_key)
  ```

  Single, **untagged** SHA-256 over the 1-byte parameter-set ID concatenated
  with the raw public key bytes (`1 + 32 = 33` bytes for `0x01`,
  `SLH-DSA-SHA2-128s`). No address format change is required when future
  hash-based parameter sets are added to `pq::sphincs::SUPPORTED_PARAM_SETS`.
- **Internal types:**
  - Destination struct: `WitnessV2PQ` (`WITNESS_V2_PQ_PROGRAM_SIZE = 32`)
  - Script classification: `TxoutType::WITNESS_V2_PQ` (`"witness_v2_pq"`)
  - Wallet output type: `OutputType::BECH32_PQ` (`"bech32-pq"`)

## Network Prefixes (`src/kernel/chainparams.cpp`)

| Network | `bech32_hrp` | `P2WPQH` Prefix | `nPQWitnessActivationHeight` |
| --- | :---: | :---: | --- |
| Mainnet (`main`) | `mars` | `mars1z…` | `3,642,000` *(~2027-01-11 UTC, Stage 1 soft fork)* |
| Testnet (`test`) | `tmars` | `tmars1z…` | `1` |
| Testnet4 (`testnet4`) | `tb` | `tb1z…` | `0` *(default)* |
| Signet (`signet`) | `tb` | `tb1z…` | `1` |
| Regtest (`regtest`) | `bcrt` | `bcrt1z…` | `1` *(overridable via `-testactivationheight=pqwitness@<h>`)* |
| Marsqnet (`marsqnet` / `qdevnet`) | `mqt` | `mqt1z…` | `1` |

## Native-Only & Non-32-Byte Witness v2 Policy

Following BIP-341 (Taproot):

- **No `P2SH`-wrapped witness v2:** `P2SH(OP_2 <32B>)` is **not** a `P2WPQH`
  output. Marscoin Core wallets refuse to create it, mempool policy rejects
  spends as non-standard (`SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM`),
  and consensus keeps it as an unknown upgradable witness program.
- **Other witness v2 program lengths:** Any valid Bech32m witness-v2 address
  whose program length is in `[2, 40]` bytes and `!= 32` decodes as
  `WitnessUnknown` (valid BIP-350 syntax, non-standard to spend, not
  `WitnessV2PQ`).
- **Pre-activation safety:** Before `IsPQWitnessActive(height)` is true on a
  chain, mempool policy rejects witness-v2 spends strictly as **non-standard**
  (ban-worthy `MANDATORY` enforcement of `SCRIPT_VERIFY_WITNESS_V2` is gated on
  `IsPQWitnessActive`). Wallets also refuse to generate new `P2WPQH` addresses
  or send to them on inactive chains, preventing accidental anyone-can-spend
  outputs before activation.

## Wallet, Descriptor & RPC Usage

- **Generating addresses:** Call `getnewpqaddress` (passing `"bech32-pq"` to
  `getnewaddress` returns an error directing callers to `getnewpqaddress`).
- **Change routing:** When `IsPQWitnessActive` is true and a transaction spends
  at least one `P2WPQH` input, wallet change defaults to a fresh internal
  `P2WPQH` address unless the caller explicitly specifies `change_address` or
  `change_type`.
- **Sweep tooling:** `getquantummigrationstatus` and `migratetopq` (plus the
  migration banner/dialog in `marscoin-qt`) sweep spendable legacy UTXOs into
  fresh `P2WPQH` addresses while respecting `MAX_STANDARD_TX_WEIGHT = 400,000 WU`.
- **HD descriptors (`doc/quantum-pq-key-derivation-v1.md`):** Top-level `wpq()`
  descriptors derive SLH-DSA keys without elliptic curves along
  `m / coin_type' / account' / change' / index'` (`coin_type = 107'` on
  mainnet, `1'` on all test networks):
  - Receiving (private export): `wpq(mpqprv1…/107h/0h/0h/*h)`
  - Change (private export): `wpq(mpqprv1…/107h/0h/1h/*h)`
  - Stored / public identifier form: `wpq(mpqid1…/107h/0h/0h/*h)`
- **PSBT:** Supports `P2WPQH` via `MARSPQ` proprietary keys (`doc/psbt.md`).

## Verified Round-Trip Test Vectors

### Valid `P2WPQH` (`WitnessV2PQ`, witness v2, 32-byte program, Bech32m)

| Network | Address | `scriptPubKey` (hex) | Source |
| --- | --- | --- | --- |
| Mainnet | `mars1zdu4vwpa02v7ca86ksqwq3tdhedjvlex77ldcwfawttuqjprn4kcs7jgkrp` | `52206f2ac707af533d8e9f56801c08adb7cb64cfe4def7db8727ae5af8090473adb1` | `test/functional/rpc_validateaddress.py` |
| Marsqnet v2 | `mqt1zggpvl58hnp6qj4sqh3gpwuxjadk995awvyhu7av2htaq79xcg3fsqspr65` | `52204202cfd0f79874095600bc501770d2eb6c52d3ae612fcf758abafa0f14d84453` | Live `migratetopq` TX `8c3f7c68…1a1` |
| Marsqnet v2 | `mqt1z7zgx2euml5delkyaru09f08hfgrwldkrnc8g3rwnzdxcv276lc3q5fvsxx` | `5220f09065679bfd1b9fd89d1f1e54bcf74a06efb6c39e0e888dd3134d862bdafe22` | Live SLH-DSA spend TX `f0e9f813…30b` |

### Valid non-`P2WPQH` boundary vectors

- **Taproot (`<hrp>1pq…`, witness v1, must decode validly):**
  - Mainnet: `mars1pqjfhpf947s6p9639752w3mx66pfxvy27fflvkyu8yvvq3795t93shlng6n`
  - Regtest: `bcrt1pqjfhpf947s6p9639752w3mx66pfxvy27fflvkyu8yvvq3795t93sr98x0j`
- **Witness v2 with 16-byte program (`WitnessUnknown`, not `WitnessV2PQ`):**
  - Mainnet: `mars1zw508d6qejxtdg4y5r3zarvaryv8mzluh` →
    `5210751e76e8199196d454941c45d1b3a323`

### Invalid vectors

- **Wrong checksum (BIP-173 Bech32 instead of BIP-350 Bech32m):**
  - `mars1zdu4vwpa02v7ca86ksqwq3tdhedjvlex77ldcwfawttuqjprn4kcstwc6xr` →
    `Version 1+ witness address must use Bech32m checksum`

## Related Documents

- SLH-DSA backend & parameter sets: `doc/quantum-signatures-sphincs-v1.md`
- Sighash & witness verification: `doc/quantum-p2wpqh-sighash-v1.md`
- Hash-only PQ HD derivation: `doc/quantum-pq-key-derivation-v1.md`
- Wallet migration tooling: `doc/quantum-migration-wallet-tooling-v1.md`
- PSBT `MARSPQ` extension: `doc/psbt.md`
