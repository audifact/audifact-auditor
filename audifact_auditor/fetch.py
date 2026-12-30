"""Download a public_ledger tree from a hosted Audifact site."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
import time
from pathlib import Path
from urllib.error import HTTPError

from audifact_auditor.http_retry import read_bytes, read_response
from audifact_auditor.keys import load_signing_keys_file
from audifact_auditor.signatures import verify_archive_index_signature


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    tmp.replace(path)


def _length_header(headers) -> int | None:
    raw = headers.get("Content-Length") if headers is not None else None
    if raw is None:
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def _content_length(url: str, *, opener, sleep) -> int | None:
    try:
        _body, headers = read_response(
            url,
            method="HEAD",
            opener=opener,
            sleep=sleep,
        )
    except HTTPError as exc:
        if exc.code in (405, 501):
            return None
        raise
    return _length_header(headers)


def _download_file(
    url: str,
    path: Path,
    *,
    opener,
    sleep,
    optional: bool = False,
) -> str:
    """Return downloaded, skipped, or missing.

    HEAD is sent only when a non-empty file is already on disk. A new file
    is one GET, and its body length is checked against that response.
    """
    known = None
    if path.is_file() and path.stat().st_size > 0:
        try:
            known = _content_length(url, opener=opener, sleep=sleep)
        except HTTPError as exc:
            if optional and exc.code == 404:
                return "missing"
            raise
        if known is not None and known > 0 and path.stat().st_size == known:
            return "skipped"
    try:
        data, headers = read_response(url, opener=opener, sleep=sleep)
    except HTTPError as exc:
        if optional and exc.code == 404:
            return "missing"
        raise
    length = known if known is not None else _length_header(headers)
    if length is not None and len(data) != length:
        raise Exception(
            f"incomplete download url={url}: got {len(data)} of {length}"
        )
    _write(path, data)
    return "downloaded"


def _expected_members(first_seq: int, last_seq: int) -> set[str]:
    names = set()
    for seq in range(first_seq, last_seq + 1):
        snap = f"{seq:012d}.json"
        names.add(snap)
        names.add(f"anchors/{snap}")
        names.add(f"ots/{seq:012d}.ots")
    return names


def _reject_member(name: str, member, expected: set[str]) -> None:
    if member.issym() or member.islnk() or member.isdev():
        raise Exception(f"archive member is a link: {name}")
    if not member.isfile():
        raise Exception(f"archive member is not a file: {name}")
    if name.startswith("/") or name.startswith("\\"):
        raise Exception(f"archive member path rejected: {name}")
    parts = Path(name).parts
    if ".." in parts or name in ("", ".", ".."):
        raise Exception(f"archive member path rejected: {name}")
    if name not in expected:
        raise Exception(f"archive member outside the block: {name}")


def safe_extract(archive_bytes: bytes, dest: Path, first_seq: int, last_seq: int) -> None:
    """Write only the snapshot, anchor, and ots names for this block.

    Absolute paths, '..', links, and any other member are rejected before
    a file is written.
    """
    expected = _expected_members(first_seq, last_seq)
    dest_root = dest.resolve()
    try:
        archive = tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz")
    except Exception as exc:
        raise Exception(f"could not open ledger archive: {exc}") from exc
    with archive:
        members = archive.getmembers()
        seen: set[str] = set()
        for member in members:
            if member.name in seen:
                raise Exception(f"archive member duplicated: {member.name}")
            seen.add(member.name)
        for member in members:
            _reject_member(member.name, member, expected)
        found = seen
        missing = sorted(expected - found)
        if missing:
            raise Exception(
                "ledger archive is missing "
                + ", ".join(missing[:3])
            )
        for member in members:
            target = (dest / member.name).resolve()
            if target != dest_root and dest_root not in target.parents:
                raise Exception(f"archive member path rejected: {member.name}")
            if target.is_file() and target.stat().st_size == member.size:
                continue
            source = archive.extractfile(member)
            if source is None:
                raise Exception(f"archive member is not a file: {member.name}")
            _write(target, source.read())


def _load_index(root: str, keys: list | None, *, opener, sleep):
    url = f"{root}/archives/index.json"
    try:
        raw = read_bytes(url, opener=opener, sleep=sleep)
    except HTTPError as exc:
        if exc.code == 404:
            return None
        raise
    try:
        document = json.loads(raw.decode())
    except Exception as exc:
        raise Exception(f"could not read archives/index.json: {exc}") from exc
    if not keys:
        raise Exception("archives/index.json requires signing_keys.json")
    verify_archive_index_signature(document, keys)
    archives = document.get("archives")
    if not isinstance(archives, list):
        raise Exception("archives/index.json is missing archives")
    return document


def _use_archive(root: str, dest: Path, entry: dict, *, opener, sleep) -> str:
    name = str(entry.get("file") or "")
    first_seq = entry.get("first_seq")
    last_seq = entry.get("last_seq")
    expected_sha = str(entry.get("sha256") or "").lower()
    expected_len = entry.get("bytes")
    if (
        not name
        or "/" in name
        or ".." in name
        or not isinstance(first_seq, int)
        or not isinstance(last_seq, int)
        or not isinstance(expected_len, int)
        or len(expected_sha) != 64
    ):
        raise Exception(f"archive index entry is not usable: {name or entry}")
    url = f"{root}/archives/{name}"
    cache_path = dest / "archives" / name
    reused = False
    data = None
    if cache_path.is_file():
        existing = cache_path.read_bytes()
        if (
            len(existing) == expected_len
            and hashlib.sha256(existing).hexdigest() == expected_sha
        ):
            data = existing
            reused = True
    if data is None:
        downloaded = read_bytes(url, opener=opener, sleep=sleep)
        if len(downloaded) != expected_len:
            raise Exception(
                f"archive size mismatch url={url}: "
                f"got {len(downloaded)} expected {expected_len}"
            )
        digest = hashlib.sha256(downloaded).hexdigest()
        if digest != expected_sha:
            raise Exception(
                f"archive sha256 mismatch url={url}: "
                f"got {digest} expected {expected_sha}"
            )
        data = downloaded
    safe_extract(data, dest, first_seq, last_seq)
    if not reused:
        _write(cache_path, data)
    return "reused" if reused else "downloaded"


def fetch_public_ledger(
    dest: str | Path,
    *,
    base_url: str = "https://audifact.io",
    max_seq: int | None = None,
    opener=None,
    sleep=time.sleep,
) -> dict:
    """
    Fetch snapshots (+ anchors/ots when present) into dest.

    When archives/index.json is published, sealed blocks are downloaded as
    tar.gz files and checked before extract. Snapshots after the last archive
    are still fetched one file at a time. An older server with no index uses
    per-file fetch for the whole chain.

    Expects the site to serve files under ``{base_url}/public_ledger/``.
    """
    from urllib.request import urlopen

    if opener is None:
        opener = urlopen
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    root = base_url.rstrip("/") + "/public_ledger"

    manifest_bytes = read_bytes(f"{root}/manifest.json", opener=opener, sleep=sleep)
    try:
        manifest = json.loads(manifest_bytes.decode())
    except Exception as exc:
        raise Exception(f"could not read manifest.json: {exc}") from exc
    if not isinstance(manifest, dict):
        raise Exception("manifest.json is not an object")
    # A downloaded manifest must not decide that this copy is partial.
    # Only --max-seq, below, sets those fields.
    manifest.pop("truncated_fetch", None)
    manifest.pop("source_latest_snapshot_seq", None)

    keys = None
    try:
        keys_bytes = read_bytes(
            f"{root}/signing_keys.json",
            opener=opener,
            sleep=sleep,
        )
    except HTTPError as exc:
        if exc.code != 404:
            raise
    else:
        _write(dest / "signing_keys.json", keys_bytes)
        keys = load_signing_keys_file(dest / "signing_keys.json")

    tip = manifest.get("latest_snapshot_seq")
    if isinstance(tip, bool) or not isinstance(tip, int) or tip < 1:
        raise Exception("manifest.json missing latest_snapshot_seq")
    latest = tip
    if max_seq is not None:
        latest = min(tip, int(max_seq))

    index = _load_index(root, keys, opener=opener, sleep=sleep)
    covered = 0
    archives_used = 0
    if index is not None:
        entries = sorted(
            index["archives"],
            key=lambda item: item.get("first_seq") if isinstance(item, dict) else 0,
        )
        for entry in entries:
            if not isinstance(entry, dict):
                raise Exception("archive index entry is not an object")
            last_seq = entry.get("last_seq")
            first_seq = entry.get("first_seq")
            if not isinstance(last_seq, int) or not isinstance(first_seq, int):
                raise Exception("archive index entry is missing a snapshot range")
            if last_seq > latest:
                break
            if first_seq != covered + 1:
                break
            _use_archive(root, dest, entry, opener=opener, sleep=sleep)
            covered = last_seq
            archives_used += 1

    downloaded = 0
    skipped = 0
    anchors = 0
    ots = 0
    last_ledger_hash = None
    for seq in range(1, covered + 1):
        snap_path = dest / f"{seq:012d}.json"
        if snap_path.is_file():
            try:
                snap = json.loads(snap_path.read_text())
                last_ledger_hash = snap.get("ledger_hash") or last_ledger_hash
            except json.JSONDecodeError:
                pass
    for seq in range(covered + 1, latest + 1):
        name = f"{seq:012d}.json"
        status = _download_file(
            f"{root}/{name}",
            dest / name,
            opener=opener,
            sleep=sleep,
        )
        if status == "skipped":
            skipped += 1
        else:
            downloaded += 1
        try:
            snap = json.loads((dest / name).read_text())
            last_ledger_hash = snap.get("ledger_hash") or last_ledger_hash
        except json.JSONDecodeError:
            pass

        anchor_status = _download_file(
            f"{root}/anchors/{name}",
            dest / "anchors" / name,
            opener=opener,
            sleep=sleep,
            optional=True,
        )
        if anchor_status != "missing":
            anchors += 1
        ots_status = _download_file(
            f"{root}/ots/{seq:012d}.ots",
            dest / "ots" / f"{seq:012d}.ots",
            opener=opener,
            sleep=sleep,
            optional=True,
        )
        if ots_status != "missing":
            ots += 1

    if latest < tip:
        manifest["latest_snapshot_seq"] = latest
        manifest["latest_snapshot_file"] = f"{latest:012d}.json"
        if last_ledger_hash:
            manifest["latest_ledger_hash"] = last_ledger_hash
        manifest["truncated_fetch"] = True
        manifest["source_latest_snapshot_seq"] = tip

    _write(dest / "manifest.json", json.dumps(manifest, indent=2).encode() + b"\n")

    return {
        "dest": str(dest),
        "latest_snapshot_seq": latest,
        "snapshots_downloaded": downloaded,
        "snapshots_skipped": skipped,
        "archives_used": archives_used,
        "anchors_downloaded": anchors,
        "ots_downloaded": ots,
        "latest_ledger_hash": manifest.get("latest_ledger_hash"),
    }
