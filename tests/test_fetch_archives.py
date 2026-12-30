"""Archive fetch, resume, and stripped partial flags. No live network."""

import gzip
import hashlib
import io
import json
import tarfile
from email.message import Message
from urllib.error import HTTPError

import pytest
from nacl.signing import SigningKey

from audifact_auditor.fetch import fetch_public_ledger, safe_extract


class _Resp:
    def __init__(self, body, headers):
        self._body = body
        self.headers = headers

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _Site:
    def __init__(self, files):
        self.files = files
        self.calls = []

    def opener(self, req, timeout=None):
        del timeout
        method = req.get_method()
        url = req.full_url
        self.calls.append((method, url))
        path = url.split("/public_ledger/", 1)[1]
        if path not in self.files:
            raise HTTPError(url, 404, "missing", Message(), None)
        body = self.files[path]
        headers = {"Content-Length": str(len(body))}
        if method == "HEAD":
            return _Resp(b"", headers)
        return _Resp(body, headers)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _tar(members: dict[str, bytes]) -> bytes:
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for name in sorted(members):
            data = members[name]
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mode = 0o644
            info.type = tarfile.REGTYPE
            tar.addfile(info, io.BytesIO(data))
    gz_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=gz_buf, mode="wb", mtime=0, compresslevel=9) as gz:
        gz.write(tar_buf.getvalue())
    return gz_buf.getvalue()


def _evil_tar() -> bytes:
    payload = b"pwned"
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.GNU_FORMAT) as tar:
        info = tarfile.TarInfo("../pwned")
        info.size = len(payload)
        info.mtime = 0
        info.uid = 0
        info.gid = 0
        info.uname = ""
        info.gname = ""
        info.mode = 0o644
        info.type = tarfile.REGTYPE
        tar.addfile(info, io.BytesIO(payload))
    gz_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=gz_buf, mode="wb", mtime=0, compresslevel=9) as gz:
        gz.write(tar_buf.getvalue())
    return gz_buf.getvalue()


def _keys_bytes(signing: SigningKey) -> bytes:
    return json.dumps({
        "keys": [{
            "key_id": "k1",
            "algorithm": "ed25519",
            "public_key": signing.verify_key.encode().hex(),
            "status": "active",
        }]
    }).encode()


def _index(signing: SigningKey, entries: list[dict]) -> bytes:
    payload = {"version": 1, "archives": entries}
    digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    document = {
        "version": 1,
        "archives": entries,
        "archive_index_hash": digest,
        "signature": signing.sign(digest.encode()).signature.hex(),
        "signing_key_id": "k1",
    }
    return json.dumps(document).encode()


def _manifest(seq: int, ledger_hash: str, **extra) -> bytes:
    document = {
        "version": 1,
        "latest_snapshot_seq": seq,
        "latest_snapshot_file": f"{seq:012d}.json",
        "latest_ledger_hash": ledger_hash,
        "generated_at": "2026-12-30T00:00:00+00:00",
    }
    document.update(extra)
    return json.dumps(document).encode()


def _snap(seq: int) -> bytes:
    return json.dumps({
        "snapshot_seq": seq,
        "ledger_hash": hashlib.sha256(f"snap-{seq}".encode()).hexdigest(),
    }).encode()


def _entry(name: str, data: bytes, first_seq: int, last_seq: int) -> dict:
    return {
        "file": name,
        "first_seq": first_seq,
        "last_seq": last_seq,
        "sha256": _sha(data),
        "bytes": len(data),
    }


def _gets(site: _Site, suffix: str) -> list[str]:
    return [url for method, url in site.calls if method == "GET" and url.endswith(suffix)]


def _methods(site: _Site, path: str) -> list[str]:
    needle = "/public_ledger/" + path
    return [method for method, url in site.calls if url.endswith(needle)]


def test_archive_sha_mismatch_fails_before_extract(tmp_path, monkeypatch):
    def exploded(*args, **kwargs):
        del args, kwargs
        raise AssertionError("extracted")

    monkeypatch.setattr("audifact_auditor.fetch.safe_extract", exploded)
    signing = SigningKey.generate()
    blob = b"this is not the archive the index describes"
    name = "000000000001-000000000002.tar.gz"
    entry = _entry(name, blob, 1, 2)
    entry["sha256"] = "ab" * 32
    files = {
        "manifest.json": _manifest(2, "cd" * 32),
        "signing_keys.json": _keys_bytes(signing),
        "archives/index.json": _index(signing, [entry]),
        f"archives/{name}": blob,
    }
    site = _Site(files)
    with pytest.raises(Exception, match="sha256 mismatch") as exc:
        fetch_public_ledger(
            tmp_path / "dest",
            base_url="http://ledger.test",
            opener=site.opener,
            sleep=lambda delay: None,
        )
    assert "extracted" not in str(exc.value)
    assert not (tmp_path / "dest" / "archives" / name).exists()
    assert not (tmp_path / "dest" / "000000000001.json").exists()


def test_path_traversal_member_is_rejected(tmp_path):
    signing = SigningKey.generate()
    blob = _evil_tar()
    name = "000000000001-000000000001.tar.gz"
    files = {
        "manifest.json": _manifest(1, "cd" * 32),
        "signing_keys.json": _keys_bytes(signing),
        "archives/index.json": _index(signing, [_entry(name, blob, 1, 1)]),
        f"archives/{name}": blob,
    }
    canary = tmp_path / "pwned"
    canary.write_text("safe")
    site = _Site(files)
    with pytest.raises(Exception, match="archive member path rejected"):
        fetch_public_ledger(
            tmp_path / "dest",
            base_url="http://ledger.test",
            opener=site.opener,
            sleep=lambda delay: None,
        )
    assert canary.read_text() == "safe"
    assert not (tmp_path / "dest" / "pwned").exists()


def test_resume_skips_complete_files_and_refetches_a_truncated_one(tmp_path):
    signing = SigningKey.generate()
    first = _snap(1)
    second = _snap(2)
    files = {
        "manifest.json": _manifest(2, "cd" * 32),
        "signing_keys.json": _keys_bytes(signing),
        "000000000001.json": first,
        "000000000002.json": second,
    }
    site = _Site(files)
    dest = tmp_path / "dest"
    fetch_public_ledger(
        dest,
        base_url="http://ledger.test",
        opener=site.opener,
        sleep=lambda delay: None,
    )
    assert _methods(site, "000000000001.json") == ["GET"]
    assert (dest / "000000000001.json").read_bytes() == first

    site.calls.clear()
    summary = fetch_public_ledger(
        dest,
        base_url="http://ledger.test",
        opener=site.opener,
        sleep=lambda delay: None,
    )
    assert _methods(site, "000000000001.json") == ["HEAD"]
    assert _methods(site, "000000000002.json") == ["HEAD"]
    assert summary["snapshots_skipped"] == 2

    (dest / "000000000002.json").write_bytes(b"cut")
    site.calls.clear()
    summary = fetch_public_ledger(
        dest,
        base_url="http://ledger.test",
        opener=site.opener,
        sleep=lambda delay: None,
    )
    assert _methods(site, "000000000002.json") == ["HEAD", "GET"]
    assert _methods(site, "000000000001.json") == ["HEAD"]
    assert (dest / "000000000002.json").read_bytes() == second
    assert summary["snapshots_downloaded"] == 1
    assert summary["snapshots_skipped"] == 1


def test_archive_with_the_right_sha256_is_reused(tmp_path):
    signing = SigningKey.generate()
    members = {
        "000000000001.json": _snap(1),
        "anchors/000000000001.json": b'{"anchors":[]}',
        "ots/000000000001.ots": b"proof-1",
        "000000000002.json": _snap(2),
        "anchors/000000000002.json": b'{"anchors":[]}',
        "ots/000000000002.ots": b"proof-2",
    }
    blob = _tar(members)
    name = "000000000001-000000000002.tar.gz"
    files = {
        "manifest.json": _manifest(2, "cd" * 32),
        "signing_keys.json": _keys_bytes(signing),
        "archives/index.json": _index(signing, [_entry(name, blob, 1, 2)]),
        f"archives/{name}": blob,
    }
    site = _Site(files)
    dest = tmp_path / "dest"
    summary = fetch_public_ledger(
        dest,
        base_url="http://ledger.test",
        opener=site.opener,
        sleep=lambda delay: None,
    )
    assert summary["archives_used"] == 1
    assert summary["snapshots_downloaded"] == 0
    assert (dest / "000000000002.json").read_bytes() == members["000000000002.json"]
    (dest / "000000000002.json").unlink()
    site.calls.clear()
    fetch_public_ledger(
        dest,
        base_url="http://ledger.test",
        opener=site.opener,
        sleep=lambda delay: None,
    )
    assert _gets(site, f"/archives/{name}") == []
    assert (dest / "000000000002.json").read_bytes() == members["000000000002.json"]


def test_max_seq_uses_archives_up_to_the_cap_then_loose_files(tmp_path):
    signing = SigningKey.generate()
    early_members = {
        "000000000001.json": _snap(1),
        "anchors/000000000001.json": b"a1",
        "ots/000000000001.ots": b"o1",
        "000000000002.json": _snap(2),
        "anchors/000000000002.json": b"a2",
        "ots/000000000002.ots": b"o2",
    }
    late_members = {
        "000000000003.json": _snap(3),
        "anchors/000000000003.json": b"a3",
        "ots/000000000003.ots": b"o3",
        "000000000004.json": _snap(4),
        "anchors/000000000004.json": b"a4",
        "ots/000000000004.ots": b"o4",
    }
    early = _tar(early_members)
    late = _tar(late_members)
    early_name = "000000000001-000000000002.tar.gz"
    late_name = "000000000003-000000000004.tar.gz"
    files = {
        "manifest.json": _manifest(4, "cd" * 32),
        "signing_keys.json": _keys_bytes(signing),
        "archives/index.json": _index(signing, [
            _entry(early_name, early, 1, 2),
            _entry(late_name, late, 3, 4),
        ]),
        f"archives/{early_name}": early,
        f"archives/{late_name}": late,
        "000000000003.json": late_members["000000000003.json"],
        "000000000004.json": late_members["000000000004.json"],
    }
    site = _Site(files)
    dest = tmp_path / "dest"
    summary = fetch_public_ledger(
        dest,
        base_url="http://ledger.test",
        max_seq=3,
        opener=site.opener,
        sleep=lambda delay: None,
    )
    assert summary["archives_used"] == 1
    assert summary["latest_snapshot_seq"] == 3
    assert (dest / "000000000001.json").is_file()
    assert (dest / "000000000003.json").is_file()
    assert not (dest / "000000000004.json").exists()
    assert _gets(site, f"/archives/{late_name}") == []
    saved = json.loads((dest / "manifest.json").read_text())
    assert saved["truncated_fetch"] is True
    assert saved["source_latest_snapshot_seq"] == 4
    assert saved["latest_snapshot_seq"] == 3


def test_fetch_strips_truncated_fetch_from_a_served_manifest(tmp_path):
    signing = SigningKey.generate()
    body = _snap(1)
    files = {
        "manifest.json": _manifest(
            1,
            "cd" * 32,
            truncated_fetch=True,
            source_latest_snapshot_seq=99,
        ),
        "signing_keys.json": _keys_bytes(signing),
        "000000000001.json": body,
    }
    site = _Site(files)
    dest = tmp_path / "dest"
    fetch_public_ledger(
        dest,
        base_url="http://ledger.test",
        opener=site.opener,
        sleep=lambda delay: None,
    )
    saved = json.loads((dest / "manifest.json").read_text())
    assert "truncated_fetch" not in saved
    assert "source_latest_snapshot_seq" not in saved
    assert saved["latest_snapshot_seq"] == 1
    assert (dest / "000000000001.json").read_bytes() == body


def _tar_members(members: list[tuple[str, bytes]]) -> bytes:
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mode = 0o644
            info.type = tarfile.REGTYPE
            tar.addfile(info, io.BytesIO(data))
    gz_buf = io.BytesIO()
    with gzip.GzipFile(fileobj=gz_buf, mode="wb", mtime=0, compresslevel=9) as gz:
        gz.write(tar_buf.getvalue())
    return gz_buf.getvalue()


def test_duplicate_archive_member_writes_nothing(tmp_path):
    blob = _tar_members([
        ("000000000001.json", b"snap"),
        ("anchors/000000000001.json", b"anchor"),
        ("ots/000000000001.ots", b"ots"),
        ("000000000001.json", b"snap-again"),
    ])
    extracted = tmp_path / "extract"
    extracted.mkdir()
    with pytest.raises(Exception, match="archive member duplicated: 000000000001.json"):
        safe_extract(blob, extracted, 1, 1)
    assert list(extracted.iterdir()) == []

    signing = SigningKey.generate()
    name = "000000000001-000000000001.tar.gz"
    files = {
        "manifest.json": _manifest(1, "cd" * 32),
        "signing_keys.json": _keys_bytes(signing),
        "archives/index.json": _index(signing, [_entry(name, blob, 1, 1)]),
        f"archives/{name}": blob,
    }
    site = _Site(files)
    dest = tmp_path / "dest"
    with pytest.raises(Exception, match="archive member duplicated: 000000000001.json"):
        fetch_public_ledger(
            dest,
            base_url="http://ledger.test",
            opener=site.opener,
            sleep=lambda delay: None,
        )
    assert not (dest / "000000000001.json").exists()
    assert not (dest / "anchors").exists()
    assert not (dest / "ots").exists()
    assert not (dest / "archives" / name).exists()


def test_new_file_is_one_get_and_an_existing_file_is_a_head(tmp_path):
    signing = SigningKey.generate()
    body = _snap(1)
    files = {
        "manifest.json": _manifest(1, "cd" * 32),
        "signing_keys.json": _keys_bytes(signing),
        "000000000001.json": body,
    }
    site = _Site(files)
    dest = tmp_path / "dest"
    fetch_public_ledger(
        dest,
        base_url="http://ledger.test",
        opener=site.opener,
        sleep=lambda delay: None,
    )
    assert _methods(site, "000000000001.json") == ["GET"]
    assert (dest / "000000000001.json").read_bytes() == body
    assert "HEAD" not in [method for method, _url in site.calls]

    site.calls.clear()
    summary = fetch_public_ledger(
        dest,
        base_url="http://ledger.test",
        opener=site.opener,
        sleep=lambda delay: None,
    )
    assert _methods(site, "000000000001.json") == ["HEAD"]
    assert summary["snapshots_skipped"] == 1
