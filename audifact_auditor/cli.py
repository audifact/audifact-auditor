"""CLI entrypoint: audifact-auditor"""

from __future__ import annotations

import argparse
import os
import sys

from audifact_auditor import __version__
from audifact_auditor.fetch import fetch_public_ledger
from audifact_auditor.verify_event import failed, verify_event_checks
from audifact_auditor.verify_ledger import verify_public_ledger
from audifact_auditor.verify_snapshot import verify_snapshot_file


def _ok(msg: str) -> None:
    print(f"✅ {msg}")


def _fail(msg: str) -> None:
    print(f"❌ FAIL: {msg}", file=sys.stderr)


def _keys_source(args: argparse.Namespace) -> str:
    if args.keys:
        return args.keys
    if args.base_url:
        return args.base_url.rstrip("/")
    _fail("provide --keys PATH or --base-url URL")
    raise SystemExit(2)


def _shown(value) -> str:
    return "none" if value is None else str(value)


def cmd_verify(args: argparse.Namespace) -> int:
    try:
        summary = verify_public_ledger(
            args.ledger_dir,
            _keys_source(args),
            check_bitcoin=not args.no_bitcoin,
            bitcoin_api=args.bitcoin_api,
            state_path=args.state,
            max_age_hours=args.max_age_hours,
            max_pending_anchor_hours=args.max_pending_anchor_hours,
            all_anchors=args.all_anchors,
            header_workers=args.header_workers,
            require_all_explorers=args.require_all_explorers,
        )
    except Exception as e:
        _fail(str(e))
        return 1

    _ok(f"snapshots_checked={summary['snapshots_checked']}")
    _ok(f"latest_snapshot_seq={summary['latest_snapshot_seq']}")
    _ok(f"latest_ledger_hash={summary['latest_ledger_hash']}")
    _ok(f"anchor_exports_checked={summary['anchor_exports_checked']}")
    _ok(f"anchor_exports_pending={summary['anchor_exports_pending']}")
    _ok(f"anchors_checked={summary['anchors_checked']}")
    _ok(f"anchor_proofs_checked={summary['anchor_proofs_checked']}")
    _ok(f"anchor_digest_verified={summary['anchor_digest_verified']}")
    _ok(f"calendar_anchors={summary['calendar_anchors']}")
    _ok(f"bitcoin_anchors={summary['bitcoin_anchors']}")
    if summary["bitcoin_check"] == "not checked against Bitcoin":
        _ok("bitcoin anchors not checked against Bitcoin")
    else:
        _ok(f"btc_anchors_verified={summary['btc_anchors_verified']}")
        _ok(f"bitcoin_header_mode={summary['bitcoin_header_mode']}")
    _ok(f"btc_headers_checked={summary['btc_headers_checked']}")
    _ok(
        "btc_anchors_verified_against_bitcoin="
        f"{summary['btc_anchors_verified_against_bitcoin']}"
    )
    if summary.get("explorer_note"):
        for line in str(summary["explorer_note"]).splitlines():
            if line:
                _ok(line)
    _ok(f"latest_btc_confirmed_seq={_shown(summary['latest_btc_confirmed_seq'])}")
    _ok(
        "latest_btc_confirmed_block_height="
        f"{_shown(summary['latest_btc_confirmed_block_height'])}"
    )
    _ok(
        "latest_btc_confirmed_block_time="
        f"{_shown(summary['latest_btc_confirmed_block_time'])}"
    )
    _ok(f"manifest_generated_at={_shown(summary['manifest_generated_at'])}")
    _ok(f"state={summary['state_result']}")
    _ok(f"state_path={summary['state_path']}")
    _ok("manifest verified")
    if summary.get("truncated_fetch"):
        _ok(
            "partial copy: checked "
            f"{summary['snapshots_checked']} of "
            f"{summary['source_latest_snapshot_seq']} snapshots"
        )
    else:
        _ok("public ledger chain verified")
    return 0


def cmd_verify_snapshot(args: argparse.Namespace) -> int:
    try:
        summary = verify_snapshot_file(
            args.snapshot,
            _keys_source(args),
            max_pending_anchor_hours=args.max_pending_anchor_hours,
        )
    except Exception as e:
        _fail(str(e))
        return 1

    _ok(f"snapshot_seq={summary['snapshot_seq']}")
    _ok(f"ledger_hash={summary['ledger_hash']}")
    _ok(f"signing_key={summary['signing_key']}")
    _ok("snapshot signature verified")
    if summary.get("anchor_export") == "pending":
        _ok("anchor_export=pending")
    return 0


def cmd_verify_event(args: argparse.Namespace) -> int:
    api_key = (args.api_key or os.environ.get("AUDIFACT_API_KEY") or "").strip()
    if not api_key:
        _fail("provide --api-key or AUDIFACT_API_KEY")
        return 2
    try:
        checks = verify_event_checks(
            args.event_hash,
            base_url=args.base_url,
            api_key=api_key,
        )
    except Exception as exc:
        _fail(str(exc))
        return 1
    for item in checks:
        print(item.line())
    return 1 if failed(checks) else 0


def cmd_fetch(args: argparse.Namespace) -> int:
    try:
        summary = fetch_public_ledger(
            args.dest,
            base_url=args.base_url,
            max_seq=args.max_seq,
        )
    except Exception as e:
        _fail(str(e))
        return 1

    _ok(f"dest={summary['dest']}")
    _ok(f"archives_used={summary['archives_used']}")
    _ok(f"snapshots_downloaded={summary['snapshots_downloaded']}")
    _ok(f"snapshots_skipped={summary['snapshots_skipped']}")
    _ok(f"anchors_downloaded={summary['anchors_downloaded']}")
    _ok(f"ots_downloaded={summary['ots_downloaded']}")
    _ok(f"latest_snapshot_seq={summary['latest_snapshot_seq']}")
    if summary.get("latest_ledger_hash"):
        _ok(f"latest_ledger_hash={summary['latest_ledger_hash']}")
    _ok("public ledger fetched")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="audifact-auditor",
        description="Independently verify Audifact public ledger artifacts.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser(
        "verify",
        help="Verify a full public_ledger directory",
    )
    p_verify.add_argument(
        "ledger_dir",
        help="Path to public_ledger (snapshots, anchor exports, and OTS proofs)",
    )
    p_verify.add_argument(
        "--base-url",
        help="Site base URL for GET /ledger/signing-keys (e.g. https://audifact.io)",
    )
    p_verify.add_argument(
        "--keys",
        help="Path to signing_keys.json (offline)",
    )
    p_verify.add_argument(
        "--bitcoin-api",
        action="append",
        default=None,
        help=(
            "Esplora-style API for block headers. Repeat for more than one. "
            "Default: https://mempool.space/api and https://blockstream.info/api. "
            "One API, such as your own node, is used alone."
        ),
    )
    p_verify.add_argument(
        "--no-bitcoin",
        action="store_true",
        help="Skip the Bitcoin header check. Anchors are not reported as verified.",
    )
    p_verify.add_argument(
        "--state",
        default=None,
        help=(
            "Path for the saved tip "
            "(default: ~/.audifact-auditor/state-<id>.json, "
            "id = first 16 hex characters of snapshot 1's ledger hash)"
        ),
    )
    p_verify.add_argument(
        "--max-age-hours",
        type=float,
        default=None,
        help="Fail if manifest generated_at is older than this many hours",
    )
    p_verify.add_argument(
        "--max-pending-anchor-hours",
        type=float,
        default=6,
        help=(
            "Missing anchor exports are allowed only as one contiguous run "
            "of the newest snapshots, and only when each snapshot created_at "
            "is within this many hours (default: 6)."
        ),
    )
    p_verify.add_argument(
        "--all-anchors",
        action="store_true",
        help=(
            "Check every Bitcoin anchor against its block header. "
            "The default checks the first snapshot, the last snapshot of "
            "each block of 100, the newest snapshot, the newest snapshot "
            "with a confirmed Bitcoin anchor, and every snapshot "
            "newer than the saved state."
        ),
    )
    p_verify.add_argument(
        "--header-workers",
        type=int,
        default=4,
        help="Parallel header downloads per explorer (default: 4).",
    )
    p_verify.add_argument(
        "--require-all-explorers",
        action="store_true",
        help=(
            "Fail if any configured explorer does not answer. "
            "The default continues when one explorer fails and another passes."
        ),
    )
    p_verify.set_defaults(func=cmd_verify)

    p_snap = sub.add_parser(
        "verify-snapshot",
        help="Verify a single snapshot JSON file",
    )
    p_snap.add_argument("snapshot", help="Path to 00000000000N.json")
    p_snap.add_argument("--base-url", help="Site base URL for signing keys")
    p_snap.add_argument("--keys", help="Path to signing_keys.json")
    p_snap.add_argument(
        "--max-pending-anchor-hours",
        type=float,
        default=6,
        help=(
            "A missing anchor export is pending when the snapshot created_at "
            "is within this many hours (default: 6). Otherwise verify fails."
        ),
    )
    p_snap.set_defaults(func=cmd_verify_snapshot)

    p_event = sub.add_parser(
        "verify-event",
        help="Check one event hash, and the signed body for hash v2",
    )
    p_event.add_argument("event_hash", help="64-character hex event hash")
    p_event.add_argument(
        "--base-url",
        default="https://api.audifact.io",
        help="API base URL (default: https://api.audifact.io)",
    )
    p_event.add_argument(
        "--api-key",
        help="API key for the owning organization. Defaults to AUDIFACT_API_KEY.",
    )
    p_event.set_defaults(func=cmd_verify_event)

    p_fetch = sub.add_parser(
        "fetch",
        help=(
            "Download public_ledger/ from a hosted Audifact site. "
            "Uses sealed archives when the server publishes them."
        ),
    )
    p_fetch.add_argument(
        "dest",
        help="Directory to write (created if missing)",
    )
    p_fetch.add_argument(
        "--base-url",
        default="https://audifact.io",
        help="Site base URL (default: https://audifact.io)",
    )
    p_fetch.add_argument(
        "--max-seq",
        type=int,
        default=None,
        help="Stop after this snapshot_seq (for smoke tests)",
    )
    p_fetch.set_defaults(func=cmd_fetch)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
