"""Remember the last verified tip and fail if a later copy is shorter or rewritten."""

from __future__ import annotations

import json
from pathlib import Path


def resolve_state_path(ledger_dir: Path, state_path: str | Path | None) -> Path:
    if state_path is None:
        return ledger_dir / ".auditor_state.json"
    return Path(state_path)


def read_state(path: Path) -> dict | None:
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text())
    except Exception as exc:
        raise Exception(f"could not read auditor state {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise Exception(f"auditor state {path} is not an object")
    seq = data.get("latest_snapshot_seq")
    ledger_hash = data.get("latest_ledger_hash")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        raise Exception(f"auditor state {path} is missing latest_snapshot_seq")
    if not isinstance(ledger_hash, str) or not ledger_hash:
        raise Exception(f"auditor state {path} is missing latest_ledger_hash")
    return {"latest_snapshot_seq": seq, "latest_ledger_hash": ledger_hash}


def write_state(path: Path, seq: int, ledger_hash: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(
        {"latest_snapshot_seq": seq, "latest_ledger_hash": ledger_hash},
        indent=2,
    ) + "\n"
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(payload)
    tmp.replace(path)


def check_and_record(
    path: Path,
    hashes_by_seq: dict[int, str],
    latest_seq: int,
    latest_hash: str,
) -> str:
    """Return 'recorded' on the first run, 'matched' when the saved tip still holds.

    A shorter chain, or a different ledger_hash at the saved seq, fails.
    A longer chain whose saved seq is unchanged is recorded at the new tip.
    """
    saved = read_state(path)
    if saved is None:
        write_state(path, latest_seq, latest_hash)
        return "recorded"
    saved_seq = saved["latest_snapshot_seq"]
    if latest_seq < saved_seq:
        raise Exception(
            f"ledger is shorter than the saved snapshot seq {saved_seq}: found {latest_seq}"
        )
    current = hashes_by_seq.get(saved_seq)
    if current != saved["latest_ledger_hash"]:
        raise Exception(
            f"snapshot {saved_seq} ledger_hash changed: "
            f"saved={saved['latest_ledger_hash']} found={current}"
        )
    write_state(path, latest_seq, latest_hash)
    return "matched"
