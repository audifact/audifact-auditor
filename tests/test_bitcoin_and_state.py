"""Bitcoin header checks and saved-tip checks. No live network."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from urllib.error import URLError

import pytest
from bitcoin.core import CBlockHeader
from nacl.signing import SigningKey
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation
from opentimestamps.core.op import OpSHA256
from opentimestamps.core.serialize import BytesSerializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp

from audifact_auditor.bitcoin import default_fetch_header
from audifact_auditor.cli import main
from audifact_auditor.signatures import compute_anchor_export_hash
from audifact_auditor.verify_ledger import verify_public_ledger


HEIGHT = 800000
BLOCK_TIME = 1_700_000_000
NOW = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)


def _signer(tmp_path):
    signing = SigningKey.generate()
    public = signing.verify_key.encode().hex()
    path = tmp_path / "keys.json"
    path.write_text(json.dumps({
        "keys": [{
            "key_id": "k1",
            "algorithm": "ed25519",
            "public_key": public,
            "status": "active",
        }]
    }))
    return signing, path


def _sig(signing: SigningKey, text: str) -> str:
    return signing.sign(text.encode()).signature.hex()


def _ledger_hash(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def _file_digest(ledger_hash: str) -> bytes:
    return hashlib.sha256(bytes.fromhex(ledger_hash)).digest()


def _ots(file_digest: bytes, *, direct: bool) -> bytes:
    stamp = Timestamp(file_digest)
    target = stamp if direct else stamp.ops.add(OpSHA256())
    target.attestations.add(BitcoinBlockHeaderAttestation(HEIGHT))
    detached = DetachedTimestampFile(OpSHA256(), stamp)
    ctx = BytesSerializationContext()
    detached.serialize(ctx)
    return ctx.getbytes()


def _header_hex(merkle: bytes, n_time: int = BLOCK_TIME) -> str:
    header = CBlockHeader(
        nVersion=1,
        hashPrevBlock=b"\x11" * 32,
        hashMerkleRoot=merkle,
        nTime=n_time,
        nBits=0x1D00FFFF,
        nNonce=1,
    )
    return header.serialize().hex()


def _good_merkle(file_digest: bytes) -> bytes:
    return hashlib.sha256(file_digest).digest()


def _anchor(signing: SigningKey, seq: int, *, count: int = 1) -> dict:
    name = f"{seq:012d}.ots"
    anchors = []
    for _ in range(count):
        anchors.append({
            "anchor_type": "bitcoin",
            "anchor_status": "anchored",
            "proof_path": f"ots/{name}",
            "btc_block_height": HEIGHT,
            "btc_block_hash": None,
            "created_at": "2026-01-01T00:00:00+00:00",
        })
    doc = {
        "version": 1,
        "snapshot_seq": seq,
        "anchors": anchors,
        "signing_key_id": "k1",
    }
    doc["anchor_export_hash"] = compute_anchor_export_hash(doc)
    doc["signature"] = _sig(signing, doc["anchor_export_hash"])
    return doc


def _write_ledger(root, signing, rows, generated_at, *, anchor_counts=None):
    """rows: list of (seq, ledger_hash, prev, direct_proof)."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "ots").mkdir(exist_ok=True)
    (root / "anchors").mkdir(exist_ok=True)
    anchor_counts = anchor_counts or {}
    for seq, ledger_hash, prev, direct in rows:
        snap = {
            "snapshot_seq": seq,
            "prev_snapshot_hash": prev,
            "ledger_hash": ledger_hash,
            "snapshot_signature": _sig(signing, ledger_hash),
            "snapshot_signing_key_id": "k1",
        }
        (root / f"{seq:012d}.json").write_text(json.dumps(snap))
        if seq in anchor_counts:
            digest = _file_digest(ledger_hash)
            (root / "ots" / f"{seq:012d}.ots").write_bytes(_ots(digest, direct=direct))
            (root / "anchors" / f"{seq:012d}.json").write_text(
                json.dumps(_anchor(signing, seq, count=anchor_counts[seq]))
            )
    latest_seq, latest_hash, _, _ = rows[-1]
    manifest = {
        "version": 1,
        "latest_snapshot_seq": latest_seq,
        "latest_snapshot_file": f"{latest_seq:012d}.json",
        "latest_ledger_hash": latest_hash,
        "generated_at": generated_at,
    }
    (root / "manifest.json").write_text(json.dumps(manifest))


def _generated_at(when: datetime | None = None) -> str:
    return (when or NOW).isoformat()


def _fetcher(header_hex: str, calls: list):
    def fetch(api, height):
        calls.append((api, height))
        return {"block_hash": "ab" * 32, "header_hex": header_hex}
    return fetch


def _one(tmp_path, *, direct=False, generated_at=None, anchor_count=1):
    signing, keys = _signer(tmp_path)
    ledger_hash = _ledger_hash("one")
    root = tmp_path / "ledger"
    _write_ledger(
        root,
        signing,
        [(1, ledger_hash, None, direct)],
        generated_at or _generated_at(),
        anchor_counts={1: anchor_count},
    )
    merkle = _file_digest(ledger_hash) if direct else _good_merkle(_file_digest(ledger_hash))
    return root, keys, _header_hex(merkle)


def test_good_proof_and_matching_header_passes(tmp_path):
    root, keys, header_hex = _one(tmp_path)
    calls = []
    summary = verify_public_ledger(
        root,
        str(keys),
        header_fetcher=_fetcher(header_hex, calls),
        now=NOW,
    )
    assert summary["btc_headers_checked"] == 1
    assert summary["btc_anchors_verified_against_bitcoin"] == 1
    assert summary["latest_btc_confirmed_seq"] == 1
    assert summary["latest_btc_confirmed_block_height"] == HEIGHT
    assert summary["latest_btc_confirmed_block_time"] == (
        datetime.fromtimestamp(BLOCK_TIME, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    assert summary["manifest_generated_at"] == _generated_at()
    assert summary["state_result"] == "recorded"
    assert summary["bitcoin_check"] == "checked"
    assert calls == [("https://mempool.space/api", HEIGHT)]


def test_tampered_proof_fails(tmp_path):
    root, keys, _direct_header = _one(tmp_path, direct=True)
    # The header commits to the sha256 of the file digest. The proof attests
    # the file digest itself, so the result does not match the merkle root.
    good_header = _header_hex(_good_merkle(_file_digest(_ledger_hash("one"))))
    with pytest.raises(Exception, match="does not match block header"):
        verify_public_ledger(
            root,
            str(keys),
            header_fetcher=_fetcher(good_header, []),
            now=NOW,
        )


def test_wrong_header_fails(tmp_path):
    root, keys, _header = _one(tmp_path)
    bad = _header_hex(b"\x22" * 32)
    with pytest.raises(Exception, match="merkleroot"):
        verify_public_ledger(
            root,
            str(keys),
            header_fetcher=_fetcher(bad, []),
            now=NOW,
        )


def test_header_cache_reused_on_second_run(tmp_path):
    root, keys, header_hex = _one(tmp_path, anchor_count=2)
    calls = []
    first = verify_public_ledger(
        root,
        str(keys),
        header_fetcher=_fetcher(header_hex, calls),
        now=NOW,
    )
    assert first["btc_headers_checked"] == 1
    assert first["btc_anchors_verified_against_bitcoin"] == 2
    assert len(calls) == 1
    cached = json.loads((root / "btc_headers.json").read_text())
    assert str(HEIGHT) in cached

    def boom(api, height):
        raise AssertionError(f"fetched {height}")

    second = verify_public_ledger(
        root,
        str(keys),
        header_fetcher=boom,
        now=NOW,
    )
    assert second["btc_headers_checked"] == 1
    assert second["btc_anchors_verified_against_bitcoin"] == 2
    assert second["state_result"] == "matched"


def test_no_bitcoin_reports_not_checked(tmp_path, capsys):
    root, keys, _header = _one(tmp_path)

    def boom(api, height):
        raise AssertionError("network")

    summary = verify_public_ledger(
        root,
        str(keys),
        check_bitcoin=False,
        header_fetcher=boom,
        now=NOW,
    )
    assert summary["bitcoin_check"] == "not checked against Bitcoin"
    assert summary["btc_headers_checked"] == 0
    assert summary["btc_anchors_verified_against_bitcoin"] == 0
    assert summary["latest_btc_confirmed_seq"] is None
    assert summary["btc_anchors_verified"] == 1

    code = main([
        "verify",
        str(root),
        "--keys",
        str(keys),
        "--state",
        str(tmp_path / "other-state.json"),
        "--no-bitcoin",
    ])
    captured = capsys.readouterr()
    assert code == 0
    assert "bitcoin anchors not checked against Bitcoin" in captured.out
    assert "btc_anchors_verified_against_bitcoin=0" in captured.out
    assert "btc_anchors_verified=" not in captured.out


def test_state_records_then_rejects_truncation_and_rewrite_and_accepts_growth(tmp_path):
    signing, keys = _signer(tmp_path)
    root = tmp_path / "ledger"
    first_hash = _ledger_hash("a")
    second_hash = _ledger_hash("b")
    _write_ledger(root, signing, [(1, first_hash, None, False)], _generated_at())
    state = tmp_path / "state.json"
    recorded = verify_public_ledger(
        root, str(keys), state_path=state, check_bitcoin=True, now=NOW,
    )
    assert recorded["state_result"] == "recorded"
    assert json.loads(state.read_text())["latest_snapshot_seq"] == 1

    short = tmp_path / "short"
    _write_ledger(short, signing, [(1, first_hash, None, False)], _generated_at())
    # Pretend a later run had already seen seq 2.
    state.write_text(json.dumps({
        "latest_snapshot_seq": 2,
        "latest_ledger_hash": second_hash,
    }))
    with pytest.raises(Exception, match="shorter than the saved snapshot seq 2"):
        verify_public_ledger(short, str(keys), state_path=state, now=NOW)

    rewritten = tmp_path / "rewritten"
    changed = _ledger_hash("changed")
    _write_ledger(rewritten, signing, [(1, changed, None, False)], _generated_at())
    state.write_text(json.dumps({
        "latest_snapshot_seq": 1,
        "latest_ledger_hash": first_hash,
    }))
    with pytest.raises(Exception, match="snapshot 1 ledger_hash changed"):
        verify_public_ledger(rewritten, str(keys), state_path=state, now=NOW)

    grown = tmp_path / "grown"
    _write_ledger(
        grown,
        signing,
        [
            (1, first_hash, None, False),
            (2, second_hash, first_hash, False),
        ],
        _generated_at(),
    )
    state.write_text(json.dumps({
        "latest_snapshot_seq": 1,
        "latest_ledger_hash": first_hash,
    }))
    matched = verify_public_ledger(grown, str(keys), state_path=state, now=NOW)
    assert matched["state_result"] == "matched"
    saved = json.loads(state.read_text())
    assert saved["latest_snapshot_seq"] == 2
    assert saved["latest_ledger_hash"] == second_hash


def test_max_age_hours_pass_and_fail(tmp_path):
    signing, keys = _signer(tmp_path)
    root = tmp_path / "ledger"
    fresh = NOW - timedelta(hours=1)
    _write_ledger(
        root,
        signing,
        [(1, _ledger_hash("age"), None, False)],
        fresh.isoformat(),
    )
    summary = verify_public_ledger(
        root,
        str(keys),
        state_path=tmp_path / "age-state.json",
        max_age_hours=24,
        now=NOW,
    )
    assert summary["state_result"] == "recorded"
    assert summary["manifest_generated_at"] == fresh.isoformat()

    stale = tmp_path / "stale"
    old = NOW - timedelta(hours=48)
    _write_ledger(
        stale,
        signing,
        [(1, _ledger_hash("old"), None, False)],
        old.isoformat(),
    )
    with pytest.raises(Exception, match="older than 24"):
        verify_public_ledger(
            stale,
            str(keys),
            state_path=tmp_path / "stale-state.json",
            max_age_hours=24,
            now=NOW,
        )


def test_fetch_error_names_height_and_url(monkeypatch):
    def boom(*args, **kwargs):
        raise URLError("timed out")

    monkeypatch.setattr("audifact_auditor.bitcoin.urlopen", boom)
    with pytest.raises(Exception, match="height=800000") as exc:
        default_fetch_header("https://mempool.space/api", HEIGHT)
    assert "url=https://mempool.space/api/block-height/800000" in str(exc.value)
