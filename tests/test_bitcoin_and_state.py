"""Bitcoin header checks and saved-tip checks. No live network."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from urllib.error import URLError

import pytest
from bitcoin.core import CheckProofOfWork, CheckProofOfWorkError, b2lx
from nacl.signing import SigningKey
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation
from opentimestamps.core.op import OpSHA256
from opentimestamps.core.serialize import BytesSerializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp

from audifact_auditor.bitcoin import (
    DEFAULT_BITCOIN_APIS,
    HeaderCache,
    default_fetch_header,
    parse_block_header,
)
from audifact_auditor.cli import main
from audifact_auditor.signatures import compute_anchor_export_hash
from audifact_auditor.state import read_state, write_state
from audifact_auditor.verify_ledger import bitcoin_anchor_sample, verify_public_ledger
from audifact_auditor.verify_snapshot import verify_snapshot_file


HEIGHT = 800000
BLOCK_TIME = 1_700_000_000
NOW = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)

# Mainnet-easiest headers (nBits 0x1d00ffff) whose hash meets CheckProofOfWork.
# Keyed by hashMerkleRoot. Mined once; the nonce search is not part of the test.
_MINED = {
    bytes.fromhex("5c24b9834d8865fd44e21efb841fcd6735efd673c2fffa209a30e696beacb397"):
        "0100000011111111111111111111111111111111111111111111111111111111111111115c24b9834d8865fd44e21efb841fcd6735efd673c2fffa209a30e696beacb39700f15365ffff001d644d1a1b",
    bytes.fromhex("2222222222222222222222222222222222222222222222222222222222222222"):
        "010000001111111111111111111111111111111111111111111111111111111111111111222222222222222222222222222222222222222222222222222222222222222200f15365ffff001dc171982b",
}


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    return home


@pytest.fixture(autouse=True)
def _easy_difficulty_floor(monkeypatch):
    """These headers are mined at difficulty 1. The real floor is tested apart."""
    monkeypatch.setattr(
        "audifact_auditor.bitcoin.required_difficulty",
        lambda height: 1.0,
    )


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
    del n_time
    try:
        header_hex = _MINED[merkle]
    except KeyError as exc:
        raise AssertionError(f"no mined header for {merkle.hex()}") from exc
    if not header_hex:
        raise AssertionError(f"mined header for {merkle.hex()} is empty")
    return header_hex


def _display_hash(header_hex: str) -> str:
    return b2lx(parse_block_header(header_hex).GetHash())


def _block_time(header_hex: str) -> str:
    n_time = parse_block_header(header_hex).nTime
    return datetime.fromtimestamp(n_time, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _good_merkle(file_digest: bytes) -> bytes:
    return hashlib.sha256(file_digest).digest()


def _calendar_ots(file_digest: bytes) -> bytes:
    # The export says calendar. The proof only has to parse and match the digest.
    return _ots(file_digest, direct=False)


def _calendar_anchor(signing: SigningKey, seq: int) -> dict:
    doc = {
        "version": 1,
        "snapshot_seq": seq,
        "anchors": [{
            "anchor_type": "calendar",
            "anchor_status": "anchored",
            "proof_path": f"ots/{seq:012d}.ots",
            "created_at": "2026-01-01T00:00:00+00:00",
        }],
        "signing_key_id": "k1",
    }
    doc["anchor_export_hash"] = compute_anchor_export_hash(doc)
    doc["signature"] = _sig(signing, doc["anchor_export_hash"])
    return doc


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


def _write_ledger(
    root, signing, rows, generated_at, *, anchor_counts=None, calendar_seqs=None,
    created_ats=None,
):
    """rows: list of (seq, ledger_hash, prev, direct_proof)."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "ots").mkdir(exist_ok=True)
    (root / "anchors").mkdir(exist_ok=True)
    anchor_counts = anchor_counts or {}
    calendar_seqs = set(calendar_seqs or [])
    created_ats = created_ats or {}
    for seq, ledger_hash, prev, direct in rows:
        snap = {
            "snapshot_seq": seq,
            "prev_snapshot_hash": prev,
            "ledger_hash": ledger_hash,
            "snapshot_signature": _sig(signing, ledger_hash),
            "snapshot_signing_key_id": "k1",
            "created_at": created_ats.get(seq, generated_at),
        }
        (root / f"{seq:012d}.json").write_text(json.dumps(snap))
        digest = _file_digest(ledger_hash)
        if seq in calendar_seqs:
            (root / "ots" / f"{seq:012d}.ots").write_bytes(_calendar_ots(digest))
            (root / "anchors" / f"{seq:012d}.json").write_text(
                json.dumps(_calendar_anchor(signing, seq))
            )
        elif seq in anchor_counts:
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


def _fetcher(header_hex: str, calls: list, block_hash: str | None = None):
    shown = _display_hash(header_hex) if block_hash is None else block_hash

    def fetch(api, height):
        calls.append((api, height))
        return {"block_hash": shown, "header_hex": header_hex}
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
    if direct:
        return root, keys, ""
    merkle = _good_merkle(_file_digest(ledger_hash))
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
    assert summary["latest_btc_confirmed_block_time"] == _block_time(header_hex)
    assert summary["manifest_generated_at"] == _generated_at()
    assert summary["state_result"] == "recorded"
    assert summary["bitcoin_check"] == "checked"
    assert summary["bitcoin_header_mode"] == "sampled"
    assert summary["explorer_note"] is None
    assert sorted(calls) == [
        ("https://blockstream.info/api", HEIGHT),
        ("https://mempool.space/api", HEIGHT),
    ]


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
    assert len(calls) == 2
    cached = json.loads((root / "btc_headers.json").read_text())
    assert str(HEIGHT) in cached
    assert cached[str(HEIGHT)]["apis"] == [
        "https://mempool.space/api",
        "https://blockstream.info/api",
    ]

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
    assert f"state_path={tmp_path / 'other-state.json'}" in captured.out
    assert "public ledger chain verified" in captured.out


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
        calendar_seqs={1},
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

    monkeypatch.setattr("audifact_auditor.http_retry.urlopen", boom)
    monkeypatch.setattr("audifact_auditor.http_retry.time.sleep", lambda _delay: None)
    with pytest.raises(Exception, match="height=800000") as exc:
        default_fetch_header("https://mempool.space/api", HEIGHT)
    assert "url=https://mempool.space/api/block-height/800000" in str(exc.value)


def _harder_than_hash(header_hex: str) -> tuple[str, str]:
    """Same header with a harder nBits. The new hash is what the API would return."""
    raw = bytearray(bytes.fromhex(header_hex))
    raw[72:76] = (0x1C00FFFF).to_bytes(4, "little")
    harder = bytes(raw).hex()
    header = parse_block_header(harder)
    with pytest.raises(CheckProofOfWorkError):
        CheckProofOfWork(header.GetHash(), header.nBits)
    return harder, b2lx(header.GetHash())


def test_header_hash_mismatch_fails(tmp_path):
    root, keys, header_hex = _one(tmp_path)
    with pytest.raises(Exception, match="header hash") as exc:
        verify_public_ledger(
            root,
            str(keys),
            header_fetcher=_fetcher(header_hex, [], block_hash="ab" * 32),
            now=NOW,
        )
    text = str(exc.value)
    assert f"height={HEIGHT}" in text
    assert f"url=https://mempool.space/api/block-height/{HEIGHT}" in text
    assert "proof of work" not in text
    assert not (root / "btc_headers.json").exists()


def test_header_that_fails_proof_of_work_fails(tmp_path):
    root, keys, header_hex = _one(tmp_path)
    harder, block_hash = _harder_than_hash(header_hex)
    with pytest.raises(Exception, match="proof of work") as exc:
        verify_public_ledger(
            root,
            str(keys),
            header_fetcher=_fetcher(harder, [], block_hash=block_hash),
            now=NOW,
        )
    text = str(exc.value)
    assert f"height={HEIGHT}" in text
    assert f"url=https://mempool.space/api/block-height/{HEIGHT}" in text
    assert not (root / "btc_headers.json").exists()


def test_cached_header_with_a_bad_hash_fails(tmp_path):
    root, keys, header_hex = _one(tmp_path)
    (root / "btc_headers.json").write_text(json.dumps({
        str(HEIGHT): {
            "block_hash": "00" * 32,
            "header_hex": header_hex,
            "apis": list(DEFAULT_BITCOIN_APIS),
        },
    }))

    def boom(api, height):
        raise AssertionError(f"fetched {height}")

    with pytest.raises(Exception, match="header hash") as exc:
        verify_public_ledger(
            root,
            str(keys),
            header_fetcher=boom,
            now=NOW,
        )
    text = str(exc.value)
    assert f"height={HEIGHT}" in text
    assert f"url=https://mempool.space/api/block-height/{HEIGHT}" in text
    saved = json.loads((root / "btc_headers.json").read_text())
    assert saved[str(HEIGHT)]["block_hash"] == "00" * 32


def test_default_state_path_names_snapshot_1_and_a_fresh_folder_still_fails(tmp_path, _home):
    signing, keys = _signer(tmp_path)
    first = _ledger_hash("chain")
    second = _ledger_hash("chain-2")
    full = tmp_path / "full"
    _write_ledger(
        full,
        signing,
        [
            (1, first, None, False),
            (2, second, first, False),
        ],
        _generated_at(),
    )
    summary = verify_public_ledger(full, str(keys), check_bitcoin=False, now=NOW)
    state = _home / ".audifact-auditor" / f"state-{first[:16]}.json"
    assert summary["state_result"] == "recorded"
    assert summary["state_path"] == str(state)
    assert state.is_file()
    assert not (full / ".auditor_state.json").exists()
    assert json.loads(state.read_text())["latest_snapshot_seq"] == 2

    fresh = tmp_path / "fresh"
    _write_ledger(fresh, signing, [(1, first, None, False)], _generated_at())
    with pytest.raises(Exception, match="shorter than the saved snapshot seq 2"):
        verify_public_ledger(fresh, str(keys), check_bitcoin=False, now=NOW)
    assert json.loads(state.read_text())["latest_snapshot_seq"] == 2
    assert not (fresh / ".auditor_state.json").exists()


def test_truncated_fetch_prints_partial_and_does_not_write_state(tmp_path, _home, capsys):
    signing, keys = _signer(tmp_path)
    root = tmp_path / "partial"
    ledger_hash = _ledger_hash("partial")
    _write_ledger(
        root,
        signing,
        [(1, ledger_hash, None, False)],
        _generated_at(),
        calendar_seqs={1},
    )
    manifest = json.loads((root / "manifest.json").read_text())
    manifest["truncated_fetch"] = True
    manifest["source_latest_snapshot_seq"] = 60
    (root / "manifest.json").write_text(json.dumps(manifest))

    state = _home / ".audifact-auditor" / f"state-{ledger_hash[:16]}.json"
    summary = verify_public_ledger(root, str(keys), check_bitcoin=False, now=NOW)
    assert summary["state_result"] == "skipped (partial copy)"
    assert not state.exists()

    # A saved seq above this copy is not compared, and the file is not rewritten.
    state.parent.mkdir(parents=True)
    state.write_text(json.dumps({
        "latest_snapshot_seq": 80,
        "latest_ledger_hash": "ab" * 32,
    }))
    before = state.read_text()

    summary = verify_public_ledger(root, str(keys), check_bitcoin=False, now=NOW)
    assert summary["state_result"] == "skipped (partial copy)"
    assert summary["snapshots_checked"] == 1
    assert summary["truncated_fetch"] is True
    assert summary["source_latest_snapshot_seq"] == 60
    assert state.read_text() == before

    code = main(["verify", str(root), "--keys", str(keys), "--no-bitcoin"])
    out = capsys.readouterr().out
    assert code == 0
    assert "partial copy: checked 1 of 60 snapshots" in out
    assert "public ledger chain verified" not in out
    assert "state=skipped (partial copy)" in out
    assert f"state_path={state}" in out
    assert state.read_text() == before


def test_partial_copy_fails_when_saved_hash_at_or_below_tip_changed(tmp_path, _home):
    signing, keys = _signer(tmp_path)
    root = tmp_path / "partial"
    ledger_hash = _ledger_hash("partial-changed")
    _write_ledger(root, signing, [(1, ledger_hash, None, False)], _generated_at())
    manifest = json.loads((root / "manifest.json").read_text())
    manifest["truncated_fetch"] = True
    manifest["source_latest_snapshot_seq"] = 60
    (root / "manifest.json").write_text(json.dumps(manifest))

    state = _home / ".audifact-auditor" / f"state-{ledger_hash[:16]}.json"
    state.parent.mkdir(parents=True)
    state.write_text(json.dumps({
        "latest_snapshot_seq": 1,
        "latest_ledger_hash": _ledger_hash("saved-other"),
    }) + "\n")
    before = state.read_bytes()
    with pytest.raises(Exception, match="snapshot 1 ledger_hash changed"):
        verify_public_ledger(root, str(keys), check_bitcoin=False, now=NOW)
    assert state.read_bytes() == before


def test_truncated_fetch_without_source_seq_fails(tmp_path, _home):
    signing, keys = _signer(tmp_path)
    root = tmp_path / "partial"
    ledger_hash = _ledger_hash("partial-missing")
    _write_ledger(root, signing, [(1, ledger_hash, None, False)], _generated_at())
    manifest = json.loads((root / "manifest.json").read_text())
    manifest["truncated_fetch"] = True
    (root / "manifest.json").write_text(json.dumps(manifest))
    state = _home / ".audifact-auditor" / f"state-{ledger_hash[:16]}.json"
    with pytest.raises(Exception, match="source_latest_snapshot_seq"):
        verify_public_ledger(root, str(keys), check_bitcoin=False, now=NOW)
    assert not state.exists()


def _three(tmp_path):
    signing, keys = _signer(tmp_path)
    first = _ledger_hash("one")
    second = _ledger_hash("two")
    # Seq 3 reuses the seq 1 ledger hash so the one mined header covers it.
    # The direct proof that fails a header check stays on seq 2, which is
    # not the newest confirmed Bitcoin anchor.
    third = first
    root = tmp_path / "ledger"
    _write_ledger(
        root,
        signing,
        [
            (1, first, None, False),
            (2, second, first, True),
            (3, third, second, False),
        ],
        _generated_at(),
        anchor_counts={1: 1, 2: 1, 3: 1},
    )
    header = _header_hex(_good_merkle(_file_digest(first)))
    return root, keys, header, first, second, third


def test_bitcoin_anchor_sample_picks_block_ends_and_new_snapshots():
    assert bitcoin_anchor_sample(1, None, False) == {1}
    assert bitcoin_anchor_sample(100, None, False) == {1, 100}
    assert bitcoin_anchor_sample(250, None, False) == {1, 100, 200, 250}
    grown = bitcoin_anchor_sample(250, 240, False)
    assert grown == {1, 100, 200, 250} | set(range(241, 251))
    assert bitcoin_anchor_sample(250, 250, False) == {1, 100, 200, 250}
    assert bitcoin_anchor_sample(250, 300, False) == {1, 100, 200, 250}
    assert bitcoin_anchor_sample(250, None, True) is None
    # The tip itself is the newest confirmed anchor: the sample does not grow.
    assert bitcoin_anchor_sample(250, None, False, 250) == {1, 100, 200, 250}
    # Several snapshots after the newest confirmed anchor are still included
    # only as the tip. The confirmed seq is added beside them.
    assert bitcoin_anchor_sample(250, None, False, 247) == {1, 100, 200, 247, 250}
    assert bitcoin_anchor_sample(250, None, False, 240) == {1, 100, 200, 240, 250}


def test_sampled_headers_skip_a_middle_anchor_and_a_tampered_snapshot_still_fails(tmp_path):
    root, keys, header, first, _second, third = _three(tmp_path)
    calls = []
    summary = verify_public_ledger(
        root,
        str(keys),
        header_fetcher=_fetcher(header, calls),
        state_path=tmp_path / "fresh.json",
        now=NOW,
    )
    assert summary["bitcoin_header_mode"] == "sampled"
    assert summary["bitcoin_anchors"] == 3
    assert summary["btc_anchors_verified"] == 3
    assert summary["btc_anchors_verified_against_bitcoin"] == 2
    assert summary["btc_headers_checked"] == 1
    assert summary["latest_btc_confirmed_seq"] == 3
    assert summary["state_result"] == "recorded"
    assert sorted(calls) == [
        ("https://blockstream.info/api", HEIGHT),
        ("https://mempool.space/api", HEIGHT),
    ]

    with pytest.raises(Exception, match="does not match block header"):
        verify_public_ledger(
            root,
            str(keys),
            header_fetcher=_fetcher(header, []),
            state_path=tmp_path / "all.json",
            all_anchors=True,
            now=NOW,
        )

    saved = tmp_path / "saved-1.json"
    write_state(saved, 1, first)
    with pytest.raises(Exception, match="does not match block header"):
        verify_public_ledger(
            root,
            str(keys),
            header_fetcher=_fetcher(header, []),
            state_path=saved,
            now=NOW,
        )
    assert read_state(saved)["latest_snapshot_seq"] == 1

    tip = tmp_path / "saved-tip.json"
    write_state(tip, 3, third)
    skipped = verify_public_ledger(
        root,
        str(keys),
        header_fetcher=_fetcher(header, []),
        state_path=tip,
        now=NOW,
    )
    assert skipped["bitcoin_header_mode"] == "sampled"
    assert skipped["btc_anchors_verified_against_bitcoin"] == 2
    assert skipped["latest_btc_confirmed_seq"] == 3
    assert skipped["state_result"] == "matched"

    snap_path = root / "000000000002.json"
    snap = json.loads(snap_path.read_text())
    snap["ledger_hash"] = "ab" * 32
    snap_path.write_text(json.dumps(snap))
    with pytest.raises(Exception, match="snapshot signature invalid"):
        verify_public_ledger(
            root,
            str(keys),
            header_fetcher=_fetcher(header, []),
            state_path=tmp_path / "tamper.json",
            now=NOW,
        )


def test_unconfirmed_tip_checks_and_reports_the_newest_bitcoin_anchor(tmp_path):
    signing, keys = _signer(tmp_path)
    calendar_one = _ledger_hash("cal-1")
    bitcoin_hash = _ledger_hash("one")
    calendar_three = _ledger_hash("cal-3")
    calendar_four = _ledger_hash("cal-4")
    root = tmp_path / "ledger"
    _write_ledger(
        root,
        signing,
        [
            (1, calendar_one, None, False),
            (2, bitcoin_hash, calendar_one, False),
            (3, calendar_three, bitcoin_hash, False),
            (4, calendar_four, calendar_three, False),
        ],
        _generated_at(),
        anchor_counts={2: 1},
        calendar_seqs={1, 3, 4},
    )
    header = _header_hex(_good_merkle(_file_digest(bitcoin_hash)))
    calls = []
    summary = verify_public_ledger(
        root,
        str(keys),
        header_fetcher=_fetcher(header, calls),
        state_path=tmp_path / "state.json",
        now=NOW,
    )
    assert summary["latest_snapshot_seq"] == 4
    assert summary["calendar_anchors"] == 3
    assert summary["bitcoin_anchors"] == 1
    assert summary["btc_anchors_verified"] == 1
    assert summary["btc_anchors_verified_against_bitcoin"] == 1
    assert summary["btc_headers_checked"] == 1
    assert summary["latest_btc_confirmed_seq"] == 2
    assert summary["latest_btc_confirmed_block_height"] == HEIGHT
    assert summary["bitcoin_header_mode"] == "sampled"
    assert sorted(calls) == [
        ("https://blockstream.info/api", HEIGHT),
        ("https://mempool.space/api", HEIGHT),
    ]


def test_all_anchors_checks_every_anchor_on_a_short_chain(tmp_path):
    root, keys, header_hex = _one(tmp_path)
    summary = verify_public_ledger(
        root,
        str(keys),
        header_fetcher=_fetcher(header_hex, []),
        all_anchors=True,
        state_path=tmp_path / "all-state.json",
        now=NOW,
    )
    assert summary["bitcoin_header_mode"] == "all anchors"
    assert summary["btc_anchors_verified_against_bitcoin"] == 1


def test_cli_prints_sampled_mode_and_one_explorer_note(tmp_path, capsys, monkeypatch):
    root, keys, header_hex = _one(tmp_path)
    shown = _display_hash(header_hex)

    def fetch(api, height):
        del height
        if "blockstream" in api:
            raise Exception("down")
        return {"block_hash": shown, "header_hex": header_hex}

    monkeypatch.setattr("audifact_auditor.verify_ledger.default_fetch_header", fetch)
    code = main([
        "verify",
        str(root),
        "--keys",
        str(keys),
        "--state",
        str(tmp_path / "cli-state.json"),
        "--header-workers",
        "2",
    ])
    captured = capsys.readouterr()
    assert code == 0
    assert "bitcoin_header_mode=sampled" in captured.out
    assert "checked by 1 of 2 explorers" in captured.out
    assert "blockstream.info" in captured.out
    assert "btc_anchors_verified_against_bitcoin=1" in captured.out


def test_cli_require_all_explorers_fails_when_one_is_down(tmp_path, capsys, monkeypatch):
    root, keys, header_hex = _one(tmp_path)
    shown = _display_hash(header_hex)

    def fetch(api, height):
        del height
        if "blockstream" in api:
            raise Exception("down")
        return {"block_hash": shown, "header_hex": header_hex}

    monkeypatch.setattr("audifact_auditor.verify_ledger.default_fetch_header", fetch)
    code = main([
        "verify",
        str(root),
        "--keys",
        str(keys),
        "--state",
        str(tmp_path / "cli-state.json"),
        "--require-all-explorers",
    ])
    captured = capsys.readouterr()
    assert code == 1
    assert "blockstream.info" in captured.err


def test_old_cache_without_an_explorer_list_is_fetched_again(tmp_path):
    root, keys, header_hex = _one(tmp_path)
    (root / "btc_headers.json").write_text(json.dumps({
        str(HEIGHT): {
            "block_hash": _display_hash(header_hex),
            "header_hex": header_hex,
        },
    }))
    calls = []
    summary = verify_public_ledger(
        root,
        str(keys),
        header_fetcher=_fetcher(header_hex, calls),
        state_path=tmp_path / "old-cache.json",
        now=NOW,
    )
    assert summary["btc_anchors_verified_against_bitcoin"] == 1
    assert len(calls) == 2
    saved = json.loads((root / "btc_headers.json").read_text())
    assert saved[str(HEIGHT)]["apis"] == list(DEFAULT_BITCOIN_APIS)


def test_one_session_per_explorer(tmp_path, monkeypatch):
    header_hex = _header_hex(bytes.fromhex(
        "5c24b9834d8865fd44e21efb841fcd6735efd673c2fffa209a30e696beacb397"
    ))
    block_hash = _display_hash(header_hex)
    seen = []

    def fake_read(url, **kwargs):
        session = kwargs.get("session")
        assert session is not None
        assert session.headers["User-Agent"] == "audifact-auditor"
        seen.append(session)
        if url.endswith("/header"):
            return header_hex.encode()
        return block_hash.encode()

    monkeypatch.setattr("audifact_auditor.bitcoin.read_bytes", fake_read)
    cache = HeaderCache(tmp_path / "btc_headers.json", None, workers=4)
    cache.prefetch([HEIGHT])
    assert len(cache._sessions) == 2
    sessions = list(cache._sessions.values())
    assert sessions[0] is not sessions[1]
    assert {id(item) for item in seen} == {id(item) for item in sessions}
    for session in sessions:
        adapter = session.get_adapter("https://mempool.space/api")
        assert adapter._pool_maxsize == 4


def _drop_anchor(root, seq: int) -> None:
    (root / "anchors" / f"{seq:012d}.json").unlink()


def _anchored_chain(tmp_path, hours_ago, *, name="gap", when=None):
    """Calendar-anchored snapshots. hours_ago is the age of each created_at."""
    when = when or NOW
    signing, keys = _signer(tmp_path)
    rows = []
    prev = None
    created = {}
    for index, age in enumerate(hours_ago, start=1):
        ledger_hash = _ledger_hash(f"{name}-{index}")
        rows.append((index, ledger_hash, prev, False))
        prev = ledger_hash
        created[index] = (when - timedelta(hours=age)).isoformat()
    root = tmp_path / name
    _write_ledger(
        root,
        signing,
        rows,
        _generated_at(when),
        calendar_seqs=set(range(1, len(hours_ago) + 1)),
        created_ats=created,
    )
    return root, keys


def _verify_gap(root, keys, **extra):
    return verify_public_ledger(
        root,
        str(keys),
        check_bitcoin=False,
        state_path=root.parent / f"{root.name}-state.json",
        now=extra.pop("now", NOW),
        **extra,
    )


def test_newest_missing_export_is_pending_when_recent(tmp_path):
    root, keys = _anchored_chain(tmp_path, [1, 1, 1])
    _drop_anchor(root, 3)
    summary = _verify_gap(root, keys)
    assert summary["status"] == "ok"
    assert summary["snapshots_checked"] == 3
    assert summary["anchor_exports_pending"] == 1
    assert summary["anchor_exports_checked"] == summary["snapshots_checked"] - 1


def test_missing_export_in_the_middle_names_that_seq(tmp_path):
    root, keys = _anchored_chain(tmp_path, [1, 1, 1, 1])
    _drop_anchor(root, 2)
    with pytest.raises(Exception) as exc:
        _verify_gap(root, keys)
    assert str(exc.value) == "anchor export missing for snapshot_seq=2"


def test_newest_missing_export_older_than_six_hours_fails(tmp_path):
    root, keys = _anchored_chain(tmp_path, [1, 1, 10])
    _drop_anchor(root, 3)
    with pytest.raises(Exception) as exc:
        _verify_gap(root, keys)
    assert str(exc.value) == (
        "anchor export missing for snapshot_seq=3 (older than 6h)"
    )


def test_twelve_hour_window_allows_a_ten_hour_old_tip(tmp_path, capsys):
    when = datetime.now(timezone.utc)
    root, keys = _anchored_chain(tmp_path, [1, 1, 10], when=when)
    _drop_anchor(root, 3)
    summary = _verify_gap(root, keys, max_pending_anchor_hours=12, now=when)
    assert summary["anchor_exports_pending"] == 1
    assert summary["anchor_exports_checked"] == 2
    code = main([
        "verify",
        str(root),
        "--keys",
        str(keys),
        "--no-bitcoin",
        "--state",
        str(tmp_path / "cli-twelve.json"),
        "--max-pending-anchor-hours",
        "12",
    ])
    out = capsys.readouterr().out
    assert code == 0
    assert "anchor_exports_pending=1" in out
    assert "public ledger chain verified" in out


def test_two_newest_missing_exports_are_pending_when_recent(tmp_path):
    root, keys = _anchored_chain(tmp_path, [1, 1, 1])
    _drop_anchor(root, 2)
    _drop_anchor(root, 3)
    summary = _verify_gap(root, keys)
    assert summary["anchor_exports_pending"] == 2
    assert summary["anchor_exports_checked"] == 1
    assert summary["snapshots_checked"] == 3


def test_missing_export_before_a_present_newest_fails(tmp_path):
    root, keys = _anchored_chain(tmp_path, [1, 1])
    _drop_anchor(root, 1)
    with pytest.raises(Exception) as exc:
        _verify_gap(root, keys)
    assert str(exc.value) == "anchor export missing for snapshot_seq=1"


def test_verify_snapshot_pending_when_the_export_is_recent(tmp_path, capsys):
    when = datetime.now(timezone.utc)
    root, keys = _anchored_chain(tmp_path, [1], name="one", when=when)
    path = root / "000000000001.json"
    present = verify_snapshot_file(path, str(keys), now=when)
    assert present["status"] == "ok"
    assert present["snapshot_seq"] == 1
    assert "anchor_export" not in present
    _drop_anchor(root, 1)
    summary = verify_snapshot_file(path, str(keys), now=when)
    assert summary["anchor_export"] == "pending"
    assert summary["status"] == "ok"
    assert summary["signing_key"] == present["signing_key"]
    code = main([
        "verify-snapshot",
        str(path),
        "--keys",
        str(keys),
    ])
    out = capsys.readouterr().out
    assert code == 0
    assert out.index("snapshot signature verified") < out.index("anchor_export=pending")
    assert "snapshot_seq=1" in out


def test_verify_snapshot_stale_missing_export_fails(tmp_path, capsys):
    root, keys = _anchored_chain(tmp_path, [10], name="stale-snap")
    path = root / "000000000001.json"
    _drop_anchor(root, 1)
    with pytest.raises(Exception) as exc:
        verify_snapshot_file(path, str(keys), now=NOW)
    assert str(exc.value) == (
        "anchor export missing for snapshot_seq=1 (older than 6h)"
    )
    code = main(["verify-snapshot", str(path), "--keys", str(keys)])
    err = capsys.readouterr().err
    assert code == 1
    assert "anchor export missing for snapshot_seq=1 (older than 6h)" in err


def test_cli_prints_anchor_exports_pending_on_a_full_ledger(tmp_path, capsys):
    root, keys, _header = _one(tmp_path)
    code = main([
        "verify",
        str(root),
        "--keys",
        str(keys),
        "--state",
        str(tmp_path / "full-state.json"),
        "--no-bitcoin",
    ])
    out = capsys.readouterr().out
    assert code == 0
    checked = out.index("anchor_exports_checked=")
    pending = out.index("anchor_exports_pending=0")
    anchors = out.index("anchors_checked=")
    assert checked < pending < anchors
    assert "public ledger chain verified" in out
