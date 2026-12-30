# audifact-auditor

Independent verification of [Audifact](https://audifact.io) **public ledger** artifacts:

- Signed snapshot chain (`public_ledger/00000000000N.json`)
- Snapshot Ed25519 signatures
- Anchor export signatures + OpenTimestamps (OTS) digests
- `manifest.json` tip consistency

This package does **not** depend on the private Audifact server codebase.  
It is the verify-side counterpart to [audifact-sdk](https://github.com/audifact/audifact-sdk) (which **writes** events).

**Public repo:** https://github.com/audifact/audifact-auditor  
**Site docs:** [Verify OTS anchors](https://audifact.io/docs/verify-ots) (includes auditor CLI) · [FAQ](https://audifact.io/faq)

## Requirements

- Python 3.10+
- Network access to `https://audifact.io` (or a local `public_ledger/` copy)

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install "git+https://github.com/audifact/audifact-auditor.git@v0.1.4"
```

`verify-event` needs the Audifact SDK. That install is optional:

```bash
pip install "audifact-auditor[event]"
```

The `event` extra installs `audifact-sdk` v0.6.0.

From a checkout:

```bash
pip install -e .
pip install -e ".[event]"
```

## Quick start

```bash
# 1) Download the published public ledger (snapshots + anchors + OTS proofs).
#    When the server publishes archives/index.json, each sealed block of
#    100 snapshots is one tar.gz. The index signature is checked, then
#    each archive's sha256 and size, before extract. Snapshots after the
#    last archive are still fetched one file at a time. An older server
#    with no index is fetched one file at a time.
#    A file already on disk is skipped when its size is complete. An
#    archive already downloaded with the right sha256 is reused.
#    Connection errors, timeouts, 429, and 5xx retry up to 5 times
#    (waits of 1, 2, 4, and 8 seconds; the wait doubles and stops at 16).
audifact-auditor fetch ./public_ledger

# Smoke-test with a short chain (optional). This is a partial copy:
# verify prints "partial copy: checked N of M snapshots".
# It reads the saved state and does not write it.
# audifact-auditor fetch ./public_ledger --max-seq 5

# 2) Verify the full tree (keys fetched from the site).
#    Bitcoin anchors are checked against block headers.
audifact-auditor verify ./public_ledger --base-url https://audifact.io

# Offline keys (also included in the fetch)
audifact-auditor verify ./public_ledger --keys ./public_ledger/signing_keys.json

# Skip the Bitcoin header fetch. Those anchors are not reported as verified.
# audifact-auditor verify ./public_ledger --keys ./public_ledger/signing_keys.json --no-bitcoin

# Your own node. One API is used alone, which removes explorer trust.
# Repeat --bitcoin-api to ask more than one. Default is mempool.space
# and blockstream.info, and those block hashes must agree.
# audifact-auditor verify ./public_ledger --keys ./public_ledger/signing_keys.json \
#   --bitcoin-api http://127.0.0.1:3000 \
#   --state /tmp/auditor-state.json \
#   --max-age-hours 48

# A missing anchor export is pending only as one contiguous run of the
# newest snapshots, and only when each created_at is within
# --max-pending-anchor-hours (default 6). The summary prints
# anchor_exports_pending on the line after anchor_exports_checked.
# audifact-auditor verify ./public_ledger --keys ./public_ledger/signing_keys.json \
#   --max-pending-anchor-hours 6

# Header checks are sampled unless --all-anchors is set.
# --header-workers is the parallel downloads per explorer (default 4).
# --require-all-explorers fails if any explorer does not answer.
# audifact-auditor verify ./public_ledger --keys ./public_ledger/signing_keys.json \
#   --all-anchors --header-workers 4 --require-all-explorers

# Single snapshot. If its anchor export is not published yet and created_at
# is within --max-pending-anchor-hours (default 6), this prints
# anchor_export=pending. An older gap fails.
audifact-auditor verify-snapshot ./public_ledger/000000000002.json \
  --base-url https://audifact.io

# One event. Hash v2 also checks the signed body.
audifact-auditor verify-event EVENT_HASH \
  --base-url https://api.audifact.io \
  --api-key "$AUDIFACT_API_KEY"
```

Published files are also browsable at https://audifact.io/public_ledger/ (e.g. `manifest.json`, `000000000649.json`).

Exit code `0` = verified. Non-zero = failure (message on stderr/stdout). A partial copy still exits `0` when every check that ran passed.

## What is checked

1. Snapshot files present, sequential `snapshot_seq`, filename `NNNNNNNNNNNN.json`
2. `prev_snapshot_hash` chain and `ledger_hash` present
3. Ed25519 signature over `ledger_hash` with published signing key
4. Anchor export `anchors/NNNNNNNNNNNN.json`: export signature, then each OTS file digest matches `sha256(ledger_hash_bytes)`. A missing export is allowed only as one contiguous run of the newest snapshots. Each of those snapshots needs a `created_at` within `--max-pending-anchor-hours` of the check (default 6). A missing or unparseable `created_at` is not pending. Any other gap fails with `anchor export missing for snapshot_seq=N`. When age is the only problem, the message adds `(older than Nh)`. The summary always prints `anchor_exports_checked` and, on the next line, `anchor_exports_pending`.
5. Bitcoin anchors (if present): the height in the export matches the OTS proof. Every OTS file is checked. Header downloads are sampled, as described under Bitcoin header checks. For each sampled anchor, the proof result must match that block's merkle root. The block hash for that height is read from each configured explorer. The default is `https://mempool.space/api` and `https://blockstream.info/api`. If both answer and those hashes disagree, verify fails. The header bytes come from the first explorer that answered. The header hash must equal that block hash, the hash must meet the header's proof-of-work target, and the claimed difficulty must be at least 1/4 of the difficulty of the highest checkpoint at or below the header height. Below height 600,000 the floor is 1e12. A failure names the height, the claimed difficulty, and the required difficulty. The checkpoint table is in `audifact_auditor/bitcoin.py`. Refresh it each release with `python tools/refresh_difficulty_checkpoints.py`. Repeat `--bitcoin-api` for more than one API. One API, such as your own node, is used alone. That removes explorer trust. A cached header is checked the same way, and the cache records which explorers confirmed it. Headers are cached in `<ledger>/btc_headers.json`. `--no-bitcoin` skips the network check and reports those anchors as not checked against Bitcoin.
6. `manifest.json` tip matches the latest snapshot. The summary prints `generated_at` and the newest Bitcoin-confirmed snapshot seq, block height, and block time (UTC). That seq is the highest snapshot with a confirmed Bitcoin anchor, including when the ledger tip is not confirmed yet. It does not assume a snapshot schedule. `--max-age-hours N` fails if `generated_at` is older than N hours. Off by default. A fetch stopped with `--max-seq` sets `truncated_fetch`. Verify then prints `partial copy: checked N of M snapshots` (M is `source_latest_snapshot_seq`) instead of `public ledger chain verified`. It reads the saved state and does not write it. A saved seq above this copy is not compared. A saved seq this copy still has must match. Fetch drops `truncated_fetch` from a downloaded manifest and only sets it for `--max-seq`. Archives are transport only. Verify still checks every snapshot file.
7. A state file records the latest snapshot seq and ledger hash. The default path is `~/.audifact-auditor/state-<id>.json`, where `<id>` is the first 16 hex characters of snapshot 1's ledger hash. That names the ledger, not the folder, so a fresh copy is compared with the earlier check. `--state PATH` overrides it. The summary prints the path. The first full run records the tip. A later full run fails if the chain is shorter than the saved seq, or if that snapshot's ledger hash changed. A longer valid chain passes and updates the state. A partial copy never updates this file.

## Bitcoin header checks

Each snapshot stores the previous snapshot's hash, so a confirmed anchor covers the snapshots before it. The full hash chain, every signature, and every OTS file are still checked on every run.

By default, Bitcoin headers are fetched for:

- the first snapshot
- the last snapshot of each block of 100
- the newest snapshot
- the newest snapshot with a confirmed Bitcoin anchor
- every snapshot newer than the saved state

The summary prints `bitcoin_header_mode=sampled` and `btc_anchors_verified_against_bitcoin` for how many anchors were checked against Bitcoin. `--all-anchors` checks every Bitcoin anchor and prints `bitcoin_header_mode=all anchors`.

Those headers are downloaded in parallel. `--header-workers N` is the number of downloads in flight for each explorer. The default is 4. Each explorer uses one open connection pool.

If one explorer still fails after the retries and another returns a header that passes, verify continues. The summary prints `checked by 1 of 2 explorers` for that height and names the explorer that failed. The note is per height: a failure at one height does not change the count for another, and a height where every configured explorer answered prints no note. With more than two explorers the counts are how many answered for that height. If every explorer that answered agrees, their block hashes must agree. `--require-all-explorers` makes any explorer failure at a height fatal. When only one API is configured, a failure of that API is fatal either way.

The cache records which explorers confirmed each header. A later run fetches that height again when the saved list does not cover the explorers configured now. An older cache file with no explorer list is fetched again.

A new file in a per-file fetch is one GET. The body length is checked against that response's Content-Length. A file already on disk is skipped when HEAD says its size matches.

## One event

`verify-event` fetches `GET /verify/event/{event_hash}` with the API key and recomputes the event hash from the canonical proof data. Hash v2 also fetches `GET /events/{event_hash}/signed-body` and checks the signature, the body hash, and the signature hash. A v1 event has no stored body. The command checks that event's hash only. It does not recompute the whole agent chain.

Install the SDK extra first: `pip install "audifact-auditor[event]"`.

## Not in scope (v0.1)

- Recomputing a whole agent chain from the private DB
- Ingest (use **audifact-sdk** for writes)

## Examples

- [`examples/code-execution/`](examples/code-execution/) - attested Cloudflare
  `code_execution` script (`cloudflare_live.py`) with `raw_response_sha256`
  binding + `verify.py` digest check (see
  [docs](https://audifact.io/docs/code-execution)).

## License

MIT
