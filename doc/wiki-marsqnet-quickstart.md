# Marsqnet Quickstart (Wiki Draft)

Marsqnet is the public Marscoin post-quantum test network (`v29.0` Stage 1 soak,
`WO-025`): RandomX v2 proof of work, native `P2WPQH` (`SLH-DSA-SHA2-128s`,
FIPS 205, `mqt1z…`) outputs, Emergency Rescue (`MRC` / `MRR`) commitment
indexing, `MARSPQ` PSBTs, and the adaptive block weight limit.

## Current Network (`marsqnet v2`)

- **Genesis date:** 2026-10-09 (incompatible with the retired `marsqnet v1`
  network; do not mix data directories or peers).
- **Genesis hash:** `61174bcc4b3b9face187ef053b97aad26a07ab227a6647cc6ef38f21d0249a08`
- **Message start (magic):** `4d5132fa`
- **Default ports:** P2P `29348`, RPC `29347`
- **Address prefix (HRP):** `mqt` (`mqt1z…` for `P2WPQH` witness v2)
- **Data subdirectory:** `marsqnet`
- **Active consensus heights:** `P2WPQH = 1`, `Rescue (H_r) = 1`, `BIP34 = 1`,
  `Break-Glass (H_bg) = 0` (armed, inactive), RandomX key binding `= 1600`
  (`epoch = 2048`, `lag = 64`).

## Build (Ubuntu / Debian)

RandomX is required on `marsqnet` (`--enable-randomx-vendor`). SLH-DSA is built
into every node unconditionally with no configure flag. Use `make -C src`
(rather than top-level `make src/...`) to avoid parallel autotools `.Tpo` races.

```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential automake libtool autotools-dev pkg-config python3 \
  libevent-dev libboost-dev libsqlite3-dev libssl-dev \
  libminiupnpc-dev libnatpmp-dev git cmake

git clone --branch release/v29.0 https://github.com/marscoin/marscoin.git
cd marscoin
./autogen.sh
./configure --without-gui --without-bdb --with-sqlite=yes --disable-tests --disable-bench --enable-randomx-vendor
make -C src -j"$(nproc)" marscoind marscoin-cli
```

## Minimal Config (`marsqnet.conf`)

```ini
server=1
listen=1
daemon=0
txindex=1
dnsseed=0
fixedseeds=0
discover=0
fallbackfee=0.0002

addnode=161.35.136.251:29348
addnode=137.184.66.189:29348
addnode=159.203.79.101:29348
```

## Run and Verify Sync

```bash
./src/marscoind -chain=marsqnet -conf=/path/to/marsqnet.conf -datadir=/path/to/marsqnet-data

CLI="./src/marscoin-cli -chain=marsqnet -datadir=/path/to/marsqnet-data"
$CLI getblockcount
$CLI getbestblockhash
$CLI getconnectioncount
$CLI getdeploymentinfo
```

## Try Post-Quantum & Rescue RPCs

```bash
# Create a SQLite descriptor wallet and derive a P2WPQH (mqt1z...) address
$CLI createwallet pqdev
$CLI -rpcwallet=pqdev getnewpqaddress

# Check migration phase and dry-run a sweep of legacy UTXOs to P2WPQH
$CLI -rpcwallet=pqdev getquantummigrationstatus
$CLI -rpcwallet=pqdev migratetopq "all" true

# Execute the sweep (requires funded legacy UTXOs and an unlocked wallet)
$CLI -rpcwallet=pqdev migratetopq "all" false

# Look up an indexed Emergency Rescue MRC v1 commitment (live soak example)
$CLI getrescuecommitment 692cbff3c3bb50a4836f1935a03823aa8a566407ef0fbf2e8726c9dc3c360eb6
```

## Notes

- Test coins have no value; `marsqnet` may be reset for future consensus trials
  (e.g., `marsqnet v3` for Stage 2 hard-fork testing).
- `qdevnet` remains accepted as a legacy CLI alias, but new deployments should
  use `-chain=marsqnet`.
- The public `marsqnet` faucet automatically pauses (`HTTP 503`) if the chain
  tip age exceeds 30 minutes.

## Related Docs

- Operator onboarding: `doc/marsqnet-onboarding.md`
- Active `v29.0` 7-day soak checklist (`2026-12-06` → `2026-12-13`):
  `doc/marsqnet-soak-checklist.md`
- `P2WPQH` address format: `doc/quantum-address-format-v1.md`
- Emergency rescue spec: `doc/quantum-emergency-rescue-v1.md`
