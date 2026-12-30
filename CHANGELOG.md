# Changelog

## 0.1.3 - 2026-12-29

### Added

- `verify` checks each Bitcoin anchor against the block header from an Esplora-style API (default `https://mempool.space/api`). `--bitcoin-api` sets another API. Headers are cached in `btc_headers.json`. `--no-bitcoin` skips that network check and does not report those anchors as verified.
- A state file (default `.auditor_state.json`, or `--state PATH`) records the latest snapshot seq and ledger hash. A later run fails if the chain is shorter, or if that snapshot's ledger hash changed.
- `--max-age-hours N` fails if `manifest.json` `generated_at` is older than N hours. Off by default. The summary prints `generated_at` and the newest Bitcoin-confirmed block time. It does not assume a snapshot schedule.

## 0.1.2

### Fixed

- `fetch --max-seq N` rewrites local `manifest.json` tip fields so a truncated tree still verifies.

## 0.1.1

### Added

- `audifact-auditor fetch <dir>` — download `public_ledger/` (snapshots, anchors, OTS) from `https://audifact.io/public_ledger/`.
- README: install pin `@v0.1.1`, fetch + verify quickstart.

## 0.1.0

### Added

- Standalone public-ledger verifier (no Audifact server monorepo required).
- CLI: `audifact-auditor verify` and `audifact-auditor verify-snapshot`.
- Online signing-key fetch via `GET {base}/ledger/signing-keys`.
- Offline keys via `signing_keys.json`.
- Snapshot Ed25519 signature checks, chain continuity, manifest, OTS digest, optional Bitcoin height checks.
