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
pip install "git+https://github.com/audifact/audifact-auditor.git@v0.1.3"
```

From a checkout:

```bash
pip install -e .
```

## Quick start

```bash
# 1) Download the published public ledger (snapshots + anchors + OTS proofs)
audifact-auditor fetch ./public_ledger

# Smoke-test with a short chain (optional):
# audifact-auditor fetch ./public_ledger --max-seq 5

# 2) Verify the full tree (keys fetched from the site).
#    Bitcoin anchors are checked against block headers.
audifact-auditor verify ./public_ledger --base-url https://audifact.io

# Offline keys (also included in the fetch)
audifact-auditor verify ./public_ledger --keys ./public_ledger/signing_keys.json

# Skip the Bitcoin header fetch. Those anchors are not reported as verified.
# audifact-auditor verify ./public_ledger --keys ./public_ledger/signing_keys.json --no-bitcoin

# Another Esplora-style API, a chosen state file, and a maximum manifest age.
# audifact-auditor verify ./public_ledger --keys ./public_ledger/signing_keys.json \
#   --bitcoin-api https://blockstream.info/api \
#   --state /tmp/auditor-state.json \
#   --max-age-hours 48

# Single snapshot
audifact-auditor verify-snapshot ./public_ledger/000000000002.json \
  --base-url https://audifact.io
```

Published files are also browsable at https://audifact.io/public_ledger/ (e.g. `manifest.json`, `000000000649.json`).

Exit code `0` = verified. Non-zero = failure (message on stderr/stdout).

## What is checked

1. Snapshot files present, sequential `snapshot_seq`, filename `NNNNNNNNNNNN.json`
2. `prev_snapshot_hash` chain and `ledger_hash` present
3. Ed25519 signature over `ledger_hash` with published signing key
4. If `anchors/NNNNNNNNNNNN.json` exists: export signature + OTS file digests match `sha256(ledger_hash_bytes)`
5. Bitcoin anchors (if present): the height in the export matches the OTS proof, then the proof result matches that block's merkle root. The header is fetched by height from `https://mempool.space/api` (or `--bitcoin-api`, any Esplora-style API). Headers are cached in `<ledger>/btc_headers.json`, one fetch per height. `--no-bitcoin` skips the network check and reports those anchors as not checked against Bitcoin.
6. `manifest.json` tip matches the latest snapshot. The summary prints `generated_at` and the newest Bitcoin-confirmed snapshot seq, block height, and block time (UTC). It does not assume a snapshot schedule. `--max-age-hours N` fails if `generated_at` is older than N hours. Off by default.
7. A state file (`<ledger>/.auditor_state.json`, or `--state PATH`) records the latest snapshot seq and ledger hash. The first run records it. A later run fails if the chain is shorter than the saved seq, or if that snapshot's ledger hash changed. A longer valid chain passes and updates the state.

## Not in scope (v0.1)

- Recomputing per-event hash chains from the private DB
- Ingest / API keys (use **audifact-sdk** for writes)

## Examples

- [`examples/code-execution/`](examples/code-execution/) — attested Cloudflare
  `code_execution` script (`cloudflare_live.py`) with `raw_response_sha256`
  binding + `verify.py` digest check (see
  [docs](https://audifact.io/docs/code-execution)).

## License

MIT

