"""Verify a full public_ledger directory (chain + anchors + manifest)."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from audifact_auditor.bitcoin import (
    HeaderCache,
    bitcoin_apis,
    bitcoin_commitments,
    block_time_for_commitment,
    default_fetch_header,
)
from audifact_auditor.keys import load_keys
from audifact_auditor.ots import load_ots_digest
from audifact_auditor.signatures import (
    verify_anchor_export_signature,
    verify_snapshot_signature,
)
from audifact_auditor.state import (
    check_and_record,
    check_partial_copy,
    read_state,
    resolve_state_path,
)


def load_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except Exception as e:
        raise Exception(f"could not read {path}: {e}") from e


def resolve_public_proof_file(ledger_dir: Path, proof_path: str) -> Path:
    if not proof_path:
        raise Exception("anchor missing proof_path")
    proof_name = Path(proof_path).name
    proof_file = ledger_dir / "ots" / proof_name
    if not proof_file.exists():
        raise Exception(f"missing proof file {proof_file}")
    return proof_file


def _format_block_time(n_time: int) -> str:
    return datetime.fromtimestamp(n_time, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_timestamp(value: str) -> datetime:
    """Parse a snapshot or manifest time the same way as generated_at."""
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _parse_generated_at(value: str) -> datetime:
    try:
        return _parse_timestamp(value)
    except (TypeError, ValueError) as exc:
        raise Exception(f"manifest generated_at is not a time: {value}") from exc


def _pending_anchor_limit(hours: float) -> float:
    if isinstance(hours, bool) or not isinstance(hours, (int, float)):
        raise Exception("max-pending-anchor-hours must be a number >= 0")
    value = float(hours)
    if value < 0 or value != value:
        raise Exception("max-pending-anchor-hours must be a number >= 0")
    return value


def _hours_label(hours: float) -> str:
    if float(hours).is_integer():
        return str(int(hours))
    return format(float(hours), "g")


def _snapshot_created_at(value) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return _parse_timestamp(value)
    except (TypeError, ValueError):
        return None


def missing_anchor_verdict(
    seq: int,
    created_at,
    now: datetime,
    max_hours: float,
) -> str | None:
    """None when this one snapshot may still be waiting for its export.

    A missing or unparseable created_at is not pending. Age is reported
    only when the time parsed and is older than the window.
    """
    parsed = _snapshot_created_at(created_at)
    if parsed is None:
        return f"anchor export missing for snapshot_seq={seq}"
    if (now - parsed).total_seconds() > float(max_hours) * 3600:
        return (
            f"anchor export missing for snapshot_seq={seq} "
            f"(older than {_hours_label(max_hours)}h)"
        )
    return None


def _pending_anchor_count(
    missing: list[tuple[int, object]],
    latest_seq: int,
    now: datetime,
    max_hours: float,
) -> int:
    """Allow missing exports only as one contiguous run at the newest end."""
    if not missing:
        return 0
    missing_at = {seq: created for seq, created in missing}
    suffix: set[int] = set()
    seq = latest_seq
    while seq >= 1 and seq in missing_at:
        suffix.add(seq)
        seq -= 1
    for seq, _created in missing:
        if seq not in suffix:
            raise Exception(f"anchor export missing for snapshot_seq={seq}")
    for seq in sorted(suffix):
        verdict = missing_anchor_verdict(seq, missing_at[seq], now, max_hours)
        if verdict:
            raise Exception(verdict)
    return len(suffix)


def _check_max_age(generated_at, max_age_hours: float | None, now: datetime) -> None:
    if max_age_hours is None:
        return
    if not generated_at:
        raise Exception("manifest generated_at is missing")
    age = now - _parse_generated_at(str(generated_at))
    limit_seconds = float(max_age_hours) * 3600
    if age.total_seconds() > limit_seconds:
        raise Exception(
            f"manifest generated_at {generated_at} is older than {max_age_hours} hours"
        )


def bitcoin_anchor_sample(
    latest_seq: int,
    saved_seq: int | None,
    all_anchors: bool,
    newest_confirmed_seq: int | None = None,
) -> set[int] | None:
    """Seqs whose Bitcoin anchors are checked against a block header.

    None means every anchor. Otherwise: the first snapshot, the last snapshot
    of each block of 100, the newest snapshot, the newest snapshot with a
    confirmed Bitcoin anchor, and every snapshot newer than the saved state.
    """
    if all_anchors:
        return None
    if latest_seq < 1:
        return set()
    chosen = {1, latest_seq}
    block_end = 100
    while block_end <= latest_seq:
        chosen.add(block_end)
        block_end += 100
    if saved_seq is not None and saved_seq < latest_seq:
        chosen.update(range(saved_seq + 1, latest_seq + 1))
    if (
        isinstance(newest_confirmed_seq, int)
        and not isinstance(newest_confirmed_seq, bool)
        and 1 <= newest_confirmed_seq <= latest_seq
    ):
        chosen.add(newest_confirmed_seq)
    return {seq for seq in chosen if 1 <= seq <= latest_seq}


def verify_public_ledger(
    ledger_dir: str | Path,
    keys_source: str,
    *,
    check_bitcoin: bool = True,
    bitcoin_api: str | list[str] | None = None,
    header_fetcher=None,
    state_path: str | Path | None = None,
    max_age_hours: float | None = None,
    max_pending_anchor_hours: float = 6,
    now: datetime | None = None,
    all_anchors: bool = False,
    header_workers: int = 4,
    require_all_explorers: bool = False,
) -> dict:
    """
    Verify public_ledger artifacts.

    keys_source: http(s) base URL or path to signing_keys.json
    Returns a summary dict. Raises Exception on first failure.
    """
    if header_fetcher is None:
        header_fetcher = default_fetch_header
    max_pending_anchor_hours = _pending_anchor_limit(max_pending_anchor_hours)
    ledger_dir = Path(ledger_dir)
    keys = load_keys(keys_source)
    clock = now or datetime.now(timezone.utc)

    manifest_path = ledger_dir / "manifest.json"
    if not manifest_path.exists():
        raise Exception("manifest.json missing")
    manifest = load_json(manifest_path)

    anchor_dir = ledger_dir / "anchors"
    files = sorted(p for p in ledger_dir.glob("*.json") if p.stem.isdigit())
    if not files:
        raise Exception(f"no snapshot files found in {ledger_dir}")

    prev_ledger_hash = None
    expected_seq = 1
    checked = 0
    latest_snapshot_file = None

    anchor_files_checked = 0
    missing_anchors: list[tuple[int, object]] = []
    anchors_checked = 0
    anchor_proofs_checked = 0
    anchor_digest_verified = 0
    calendar_anchors_found = 0
    bitcoin_anchors_found = 0
    btc_anchors_verified = 0
    btc_anchors_verified_against_bitcoin = 0
    confirmed: list[tuple[int, int, int]] = []
    bitcoin_jobs: list[tuple[int, int, bytes, object]] = []
    hashes_by_seq: dict[int, str] = {}
    header_cache = None
    if check_bitcoin:
        header_cache = HeaderCache(
            ledger_dir / "btc_headers.json",
            bitcoin_apis(bitcoin_api),
            header_fetcher,
            workers=header_workers,
            require_all_explorers=require_all_explorers,
        )

    for path in files:
        snap = load_json(path)
        seq = snap.get("snapshot_seq")

        if seq != expected_seq:
            raise Exception(
                f"snapshot sequence mismatch in {path.name}: "
                f"expected={expected_seq} found={seq}"
            )

        expected_filename = f"{seq:012d}.json"
        if path.name != expected_filename:
            raise Exception(
                f"snapshot filename mismatch: "
                f"expected={expected_filename} found={path.name}"
            )

        if snap.get("prev_snapshot_hash") != prev_ledger_hash:
            raise Exception(f"prev_snapshot_hash mismatch at snapshot_seq={seq}")

        ledger_hash = snap.get("ledger_hash")
        if not ledger_hash:
            raise Exception(f"missing ledger_hash at snapshot_seq={seq}")

        verify_snapshot_signature(snap, keys)

        anchor_file = anchor_dir / f"{seq:012d}.json"
        if anchor_file.exists():
            anchor_doc = load_json(anchor_file)
            verify_anchor_export_signature(anchor_doc, keys)

            if anchor_doc.get("snapshot_seq") != seq:
                raise Exception(f"anchor snapshot_seq mismatch for snapshot {seq}")

            anchors = anchor_doc.get("anchors", [])
            if not isinstance(anchors, list):
                raise Exception(f"anchors must be a list for snapshot {seq}")

            for anchor in anchors:
                anchor_type = anchor.get("anchor_type")
                proof_path = anchor.get("proof_path")
                proof_file = resolve_public_proof_file(ledger_dir, proof_path)
                anchor_proofs_checked += 1

                actual_digest = load_ots_digest(proof_file)
                expected_digest = hashlib.sha256(
                    bytes.fromhex(ledger_hash)
                ).hexdigest()

                if actual_digest != expected_digest:
                    raise Exception(
                        f"OTS digest mismatch snapshot_seq={seq} "
                        f"expected={expected_digest} actual={actual_digest}"
                    )
                anchor_digest_verified += 1

                if anchor_type == "calendar":
                    calendar_anchors_found += 1
                elif anchor_type == "bitcoin":
                    bitcoin_anchors_found += 1
                    btc_height = anchor.get("btc_block_height")
                    if not isinstance(btc_height, int) or btc_height <= 0:
                        raise Exception(
                            f"invalid bitcoin block height for snapshot {seq}"
                        )
                    commitments = bitcoin_commitments(proof_file)
                    proof_height = commitments[0][1].height if commitments else None
                    if proof_height != btc_height:
                        raise Exception(
                            f"bitcoin anchor proof mismatch snapshot_seq={seq} "
                            f"export_height={btc_height} proof_height={proof_height}"
                        )
                    btc_anchors_verified += 1
                    if check_bitcoin:
                        digest, attestation = commitments[0]
                        bitcoin_jobs.append((seq, btc_height, digest, attestation))
                else:
                    raise Exception(
                        f"unknown anchor_type {anchor_type} for snapshot {seq}"
                    )
                anchors_checked += 1
            anchor_files_checked += 1
        else:
            missing_anchors.append((seq, snap.get("created_at")))

        prev_ledger_hash = ledger_hash
        hashes_by_seq[seq] = ledger_hash
        latest_snapshot_file = expected_filename
        expected_seq += 1
        checked += 1

    latest_snapshot_seq = expected_seq - 1
    latest_ledger_hash = prev_ledger_hash
    anchor_exports_pending = _pending_anchor_count(
        missing_anchors,
        latest_snapshot_seq,
        clock,
        max_pending_anchor_hours,
    )

    if manifest.get("latest_snapshot_seq") != latest_snapshot_seq:
        raise Exception(
            "manifest latest_snapshot_seq mismatch "
            f"(manifest={manifest.get('latest_snapshot_seq')} "
            f"actual={latest_snapshot_seq})"
        )
    if manifest.get("latest_snapshot_file") != latest_snapshot_file:
        raise Exception(
            "manifest latest_snapshot_file mismatch "
            f"(manifest={manifest.get('latest_snapshot_file')} "
            f"actual={latest_snapshot_file})"
        )
    if manifest.get("latest_ledger_hash") != latest_ledger_hash:
        raise Exception("manifest latest_ledger_hash mismatch")

    generated_at = manifest.get("generated_at")
    _check_max_age(generated_at, max_age_hours, clock)

    snapshot1_hash = hashes_by_seq.get(1)
    if not isinstance(snapshot1_hash, str):
        raise Exception("snapshot 1 ledger_hash is missing")
    resolved_state = resolve_state_path(snapshot1_hash, state_path)
    if check_bitcoin:
        saved = read_state(resolved_state)
        saved_seq = None if saved is None else saved["latest_snapshot_seq"]
        newest_confirmed = max((job[0] for job in bitcoin_jobs), default=None)
        sample = bitcoin_anchor_sample(
            latest_snapshot_seq,
            saved_seq,
            all_anchors,
            newest_confirmed,
        )
        chosen = [
            job for job in bitcoin_jobs
            if sample is None or job[0] in sample
        ]
        header_cache.prefetch(job[1] for job in chosen)
        for seq, btc_height, digest, attestation in chosen:
            header = header_cache.header_for(btc_height)
            try:
                block_time = block_time_for_commitment(digest, attestation, header)
            except Exception as exc:
                raise Exception(f"snapshot_seq={seq} {exc}") from exc
            btc_anchors_verified_against_bitcoin += 1
            confirmed.append((seq, btc_height, block_time))
    truncated = manifest.get("truncated_fetch") is True
    source_latest = manifest.get("source_latest_snapshot_seq")
    if truncated:
        if isinstance(source_latest, bool) or not isinstance(source_latest, int) or source_latest < 1:
            raise Exception(
                "manifest truncated_fetch is missing source_latest_snapshot_seq"
            )
        # Read the saved tip. Do not record this short copy as the ledger.
        state_result = check_partial_copy(
            resolved_state,
            hashes_by_seq,
            latest_snapshot_seq,
        )
    else:
        state_result = check_and_record(
            resolved_state,
            hashes_by_seq,
            latest_snapshot_seq,
            latest_ledger_hash,
        )

    latest_confirmed_seq = None
    latest_confirmed_height = None
    latest_confirmed_time = None
    # The seq is the highest locally verified Bitcoin anchor, not only the
    # anchors whose headers were sampled. That seq is in the sample, so its
    # height and block time come from the header check.
    if check_bitcoin and bitcoin_jobs:
        newest_seq = max(job[0] for job in bitcoin_jobs)
        on_newest = [item for item in confirmed if item[0] == newest_seq]
        if not on_newest:
            raise Exception(
                f"newest confirmed bitcoin anchor snapshot_seq={newest_seq} "
                "was not checked against a block header"
            )
        _, latest_confirmed_height, raw_time = max(
            on_newest, key=lambda item: item[2]
        )
        latest_confirmed_seq = newest_seq
        latest_confirmed_time = _format_block_time(raw_time)

    return {
        "status": "ok",
        "snapshots_checked": checked,
        "latest_snapshot_seq": latest_snapshot_seq,
        "latest_ledger_hash": latest_ledger_hash,
        "anchor_exports_checked": anchor_files_checked,
        "anchor_exports_pending": anchor_exports_pending,
        "anchors_checked": anchors_checked,
        "anchor_proofs_checked": anchor_proofs_checked,
        "anchor_digest_verified": anchor_digest_verified,
        "calendar_anchors": calendar_anchors_found,
        "bitcoin_anchors": bitcoin_anchors_found,
        "btc_anchors_verified": btc_anchors_verified,
        "bitcoin_check": (
            "checked" if check_bitcoin else "not checked against Bitcoin"
        ),
        "bitcoin_header_mode": (
            "not checked" if not check_bitcoin
            else "all anchors" if all_anchors
            else "sampled"
        ),
        "explorer_note": header_cache.explorer_note() if header_cache else None,
        "btc_headers_checked": len(header_cache.checked) if header_cache else 0,
        "btc_anchors_verified_against_bitcoin": btc_anchors_verified_against_bitcoin,
        "latest_btc_confirmed_seq": latest_confirmed_seq,
        "latest_btc_confirmed_block_height": latest_confirmed_height,
        "latest_btc_confirmed_block_time": latest_confirmed_time,
        "manifest_generated_at": generated_at,
        "state_result": state_result,
        "state_path": str(resolved_state),
        "truncated_fetch": truncated,
        "source_latest_snapshot_seq": source_latest if truncated else None,
    }
