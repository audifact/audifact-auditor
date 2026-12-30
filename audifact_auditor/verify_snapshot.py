"""Verify a single public snapshot file."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from audifact_auditor.keys import load_keys
from audifact_auditor.signatures import verify_snapshot_signature
from audifact_auditor.verify_ledger import (
    _pending_anchor_limit,
    missing_anchor_verdict,
)


def load_json(path: str | Path) -> dict:
    try:
        return json.loads(Path(path).read_text())
    except Exception as e:
        raise Exception(f"could not read {path}: {e}") from e


def verify_snapshot_file(
    snapshot_path: str | Path,
    keys_source: str,
    *,
    max_pending_anchor_hours: float = 6,
    now: datetime | None = None,
) -> dict:
    """
    Verify one snapshot JSON against keys (URL base or keys file path).

    Returns summary dict on success; raises Exception on failure.
    A missing anchor export is pending when created_at is inside the window.
    An export that is present is not re-checked here.
    """
    snapshot = load_json(snapshot_path)
    keys = load_keys(keys_source)
    key_id = verify_snapshot_signature(snapshot, keys)
    summary = {
        "snapshot_seq": snapshot.get("snapshot_seq"),
        "ledger_hash": snapshot.get("ledger_hash"),
        "signing_key": key_id,
        "status": "ok",
    }
    seq = snapshot.get("snapshot_seq")
    if not isinstance(seq, int) or isinstance(seq, bool):
        return summary
    anchor = Path(snapshot_path).parent / "anchors" / f"{seq:012d}.json"
    if anchor.exists():
        return summary
    limit = _pending_anchor_limit(max_pending_anchor_hours)
    clock = now or datetime.now(timezone.utc)
    verdict = missing_anchor_verdict(
        seq,
        snapshot.get("created_at"),
        clock,
        limit,
    )
    if verdict:
        raise Exception(verdict)
    summary["anchor_export"] = "pending"
    return summary
