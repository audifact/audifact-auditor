# Changelog

## 0.1.4 - 2026-12-30

### Fixed

- `verify` no longer skips a missing anchor export. A gap is allowed only as one contiguous run of the newest snapshots, and only when each of those snapshots has a `created_at` within `--max-pending-anchor-hours` (default 6). A missing or unparseable `created_at` is not pending. Any other gap fails with `anchor export missing for snapshot_seq=N`, and adds `(older than Nh)` when age is the only problem. The summary prints `anchor_exports_pending` on the line after `anchor_exports_checked`. `verify-snapshot` prints `anchor_export=pending` for one recent snapshot with no export, and fails with the same message otherwise. `fetch` still treats a missing export as optional.

## 0.1.3 - 2026-12-29

### Added

- `verify` checks Bitcoin anchors against the block header from an Esplora-style API. The full hash chain, every signature, and every OTS file are always checked. Header downloads default to a sample: the first snapshot, the last snapshot of each block of 100, the newest snapshot, the newest snapshot with a confirmed Bitcoin anchor, and every snapshot newer than the saved state. `latest_btc_confirmed_seq` is that newest confirmed snapshot, including when the ledger tip is not confirmed yet. `--all-anchors` checks every anchor. The summary prints `bitcoin_header_mode` (`sampled` or `all anchors`) and `btc_anchors_verified_against_bitcoin`. `--header-workers` sets parallel downloads per explorer (default 4), with one connection pool per explorer. `--bitcoin-api` can be repeated. The default is `https://mempool.space/api` and `https://blockstream.info/api`. If both answer, the block hashes must agree. If one still fails after retries and another passes, verify continues and prints `checked by 1 of 2 explorers` for that height, naming the one that failed. The note is per height, and a height where every explorer answered prints no note. `--require-all-explorers` makes that failure fatal. One API, such as your own node, is used alone and removes explorer trust. Headers are cached in `btc_headers.json`, which records the explorers that confirmed each header. A cache entry that does not cover the explorers configured now, including an older entry with no explorer list, is fetched again. `--no-bitcoin` skips that network check and does not report those anchors as verified.
- A fetched or cached header must hash to the block hash for that height, that hash must meet the header's proof-of-work target, and the claimed difficulty must be at least 1/4 of the checkpoint difficulty for that height. Below height 600,000 the floor is 1e12. Refresh the table each release with `python tools/refresh_difficulty_checkpoints.py`.
- `fetch` downloads sealed `archives/000000000001-000000000100.tar.gz` blocks when `archives/index.json` is signed and present. The sha256 and size are checked before extract. An archive member path that appears twice is rejected and nothing from that archive is written. A new per-file download is one GET, checked against that response's Content-Length. A file already on disk is skipped when HEAD says the size matches. An archive with the right sha256 is reused. Connection errors, timeouts, 429, and 5xx retry up to 5 times. An older server with no index is fetched one file at a time. Archives are transport only.
- The state file defaults to `~/.audifact-auditor/state-<id>.json`, where `<id>` is the first 16 hex characters of snapshot 1's ledger hash. `--state PATH` overrides it. The summary prints the path. A later full run fails if the chain is shorter, or if that snapshot's ledger hash changed. A fresh copy of the same ledger uses the same file.
- A `--max-seq` fetch is a partial copy. Verify prints `partial copy: checked N of M snapshots`. It reads the saved state and does not write it. A saved seq above this copy is not compared. A saved seq this copy still has must match. Fetch drops `truncated_fetch` from a downloaded manifest and only sets it for `--max-seq`.
- `--max-age-hours N` fails if `manifest.json` `generated_at` is older than N hours. Off by default. The summary prints `generated_at` and the newest Bitcoin-confirmed block time. It does not assume a snapshot schedule.
- `verify-event` checks one event. The SDK is an optional extra: `pip install "audifact-auditor[event]"` (audifact-sdk v0.6.0).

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
