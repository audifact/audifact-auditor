# Changelog

## 0.1.3 - 2026-12-29

### Added

- `verify` checks each Bitcoin anchor against the block header from an Esplora-style API. `--bitcoin-api` can be repeated. The default is `https://mempool.space/api` and `https://blockstream.info/api`, and the block hashes must agree. One API, such as your own node, is used alone and removes explorer trust. Headers are cached in `btc_headers.json`, which records the APIs that agreed. `--no-bitcoin` skips that network check and does not report those anchors as verified.
- A fetched or cached header must hash to the block hash for that height, that hash must meet the header's proof-of-work target, and the claimed difficulty must be at least 1/4 of the checkpoint difficulty for that height. Below height 600,000 the floor is 1e12. Refresh the table each release with `python tools/refresh_difficulty_checkpoints.py`.
- `fetch` downloads sealed `archives/000000000001-000000000100.tar.gz` blocks when `archives/index.json` is signed and present. The sha256 and size are checked before extract. Files already present are skipped, and an archive with the right sha256 is reused. Connection errors, timeouts, 429, and 5xx retry up to 5 times. An older server with no index is fetched one file at a time. Archives are transport only.
- The state file defaults to `~/.audifact-auditor/state-<id>.json`, where `<id>` is the first 16 hex characters of snapshot 1's ledger hash. `--state PATH` overrides it. The summary prints the path. A later full run fails if the chain is shorter, or if that snapshot's ledger hash changed. A fresh copy of the same ledger uses the same file.
- A `--max-seq` fetch is a partial copy. Verify prints `partial copy: checked N of M snapshots`. It reads the saved state and does not write it. A saved seq above this copy is not compared. A saved seq this copy still has must match. Fetch drops `truncated_fetch` from a downloaded manifest and only sets it for `--max-seq`.
- `--max-age-hours N` fails if `manifest.json` `generated_at` is older than N hours. Off by default. The summary prints `generated_at` and the newest Bitcoin-confirmed block time. It does not assume a snapshot schedule.
- `verify-event` checks one event. The SDK is an optional extra: `pip install "audifact-auditor[event]"` (audifact-sdk v0.5.3).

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
