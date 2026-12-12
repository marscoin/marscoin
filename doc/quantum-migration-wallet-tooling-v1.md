# Quantum Migration Wallet Tooling v1

**Status:** Implemented (`WO-017` / `MQ-24b`) across Core wallet RPCs (`getquantummigrationstatus`, `migratetopq`) and Qt5 GUI (`QuantumMigrationDialog`).

*(Supersedes the earlier read-only scaffold draft.)*

## Scope

- Real-time read-only UTXO exposure classification (`getquantummigrationstatus`) distinguishing post-quantum (`P2WPQH`), legacy exposed (P2PK, bare multisig, Taproot, or reused hashed scripts), and legacy hashed UTXOs, plus `has_pq_descriptors` readiness reporting.
- Auto-batched legacy-to-`P2WPQH` sweep execution (`migratetopq`) defaulting to `dry_run=true`, strictly gated on `IsPQActive()`, descriptor wallet support, and wallet unlock.
- Fresh `wpq()` destination per batch (zero address reuse), `max_tx_weight` enforcement (`4,000..400,000` WU), dust filtering, and `-maxtxfee` pre-checks.
- Explicit backup warnings (`created_new_pq_root`, `backup_warning`) and mandatory Qt5 confirmation dialog whenever migrating a pre-PQ descriptor wallet that does not yet have `wpq()` descriptors (since generating a fresh random PQ root requires a new wallet backup).

## RPC: `getquantummigrationstatus`

Read-only accounting snapshot returning:

- `migration_enabled`: whether P2WPQH (witness v2) consensus is active (with 6-block mainnet reorg margin)
- `is_descriptor_wallet` / `has_pq_descriptors`: descriptor and `wpq()` readiness flags
- `phase`: `"inactive"`, `"active"`, or `"migrated"`
- `pq_balance` / `pq_utxo_count`, `legacy_exposed_balance` / `legacy_exposed_utxo_count`, `legacy_hashed_balance` / `legacy_hashed_utxo_count`, `exposure_is_lower_bound` (`true`), `remaining_legacy_balance`, and `recommended_next_action`

## RPC: `migratetopq`

```text
migratetopq [mode="exposed_first"] [dry_run=true] [fee_rate] [max_tx_weight=400000]
```

- `mode`: `"exposed_first"` (default), `"all"`, or `"hashed_only"`.
- `dry_run`: defaults to `true` (safe preview without deriving addresses, mutating descriptors, signing, or broadcasting).
- When `dry_run=false` on a descriptor wallet created prior to PQ activation (`has_pq_descriptors == false`), `SetupMissingPQDescriptors()` generates active external and internal `wpq()` descriptors and sets `created_new_pq_root: true` plus `backup_warning` instructing the operator to back up the wallet immediately.
- Legacy (BDB) wallets are refused cleanly and directed to run `migratewallet` first.

## Qt5 GUI (`QuantumMigrationDialog`)

- Accessible from the wallet toolbar/menu; displays live exposure breakdown and dry-run batch table.
- Prompts an explicit **New Post-Quantum Seed Backup Required** warning before creating new `wpq()` descriptors on first migration, performs a post-unlock dry-run TOCTOU re-check before irreversible (no-RBF) broadcast, and displays a post-broadcast backup reminder when `created_new_pq_root` is true.
