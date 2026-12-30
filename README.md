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

`verify-event` needs the Audifact SDK. That install is optional:

```bash
pip install "audifact-auditor[event]"
```

The `event` extra installs `audifact-sdk` v0.5.3.

From a checkout:

```bash
pip install -e .
pip install -e ".[event]"
```

## Quick start

```bash
# 1) Download the published public ledger (snapshots + anchors + OTS proofs)
audifact-auditor fetch ./public_ledger

# Smoke-test with a short chain (optional). This is a partial copy:
# verify prints "partial copy: checked N of M snapshots" and does not
# read or write the state file.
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
4. If `anchors/NNNNNNNNNNNN.json` exists: export signature + OTS file digests match `sha256(ledger_hash_bytes)`
5. Bitcoin anchors (if present): the height in the export matches the OTS proof, then the proof result matches that block's merkle root. The header is fetched by height from `https://mempool.space/api` (or `--bitcoin-api`, any Esplora-style API). The header's own hash must equal the block hash returned for that height, and that hash must meet the header's proof-of-work target. A cached header is checked the same way. Headers are cached in `<ledger>/btc_headers.json`, one fetch per height. `--no-bitcoin` skips the network check and reports those anchors as not checked against Bitcoin.
6. `manifest.json` tip matches the latest snapshot. The summary prints `generated_at` and the newest Bitcoin-confirmed snapshot seq, block height, and block time (UTC). It does not assume a snapshot schedule. `--max-age-hours N` fails if `generated_at` is older than N hours. Off by default. A fetch stopped with `--max-seq` sets `truncated_fetch`. Verify then prints `partial copy: checked N of M snapshots` (M is `source_latest_snapshot_seq`) instead of `public ledger chain verified`, and it does not read or write the state file.
7. A state file records the latest snapshot seq and ledger hash. The default path is `~/.audifact-auditor/state-<id>.json`, where `<id>` is the first 16 hex characters of snapshot 1's ledger hash. That names the ledger, not the folder, so a fresh copy is compared with the earlier check. `--state PATH` overrides it. The summary prints the path. The first run records the tip. A later run fails if the chain is shorter than the saved seq, or if that snapshot's ledger hash changed. A longer valid chain passes and updates the state.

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
