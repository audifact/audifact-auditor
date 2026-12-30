"""verify-event checks one event. No server imports and no live network."""

import base64
import hashlib
import json

from nacl.signing import SigningKey

from audifact.canonical import canonical_json
from audifact.signed_body import body_digest, signature_digest
from audifact_auditor.cli import main
from audifact_auditor.verify_event import verify_event_checks


LABEL = "Approuvé - café"


def _sign(body: bytes):
    signing = SigningKey.generate()
    public = base64.b64encode(signing.verify_key.encode()).decode()
    signature = base64.b64encode(signing.sign(body).signature).decode()
    return public, signature


def _proof(event_hash, version, canonical, body_hash=None, sig_hash=None):
    payload = {
        "event_hash": event_hash,
        "hash_version": version,
        "hash_valid": True,
        "recomputed_event_hash": event_hash,
        "canonical": canonical,
    }
    if version == 2:
        payload["signed_body_hash"] = body_hash
        payload["signature_hash"] = sig_hash
    return payload


def test_auditor_v2_passes_each_check_for_a_non_ascii_body():
    body = canonical_json({"label": LABEL})
    public, signature = _sign(body)
    body_hash = body_digest(body).hex()
    sig_hash = signature_digest(signature).hex()
    canonical = {"hash_version": 2, "label": LABEL, "signed_body_hash": body_hash}
    event_hash = hashlib.sha256(canonical_json(canonical)).hexdigest()
    proof = _proof(event_hash, 2, canonical, body_hash, sig_hash)
    seen = []

    def transport(url, api_key, timeout):
        seen.append(url)
        assert api_key == "af_test"
        if url.endswith("/signed-body"):
            headers = {
                "X-Signature": signature,
                "X-Signed-Body-Hash": body_hash,
                "X-Signature-Hash": sig_hash,
                "X-Agent-Public-Key": public,
            }
            return 200, headers, body
        return 200, {}, json.dumps(proof).encode()

    checks = verify_event_checks(
        event_hash,
        base_url="http://api.test",
        api_key="af_test",
        transport=transport,
    )
    assert [item.line() for item in checks] == [
        "signature: pass",
        "signed body hash: pass",
        "signature hash: pass",
        "event hash: pass",
    ]
    assert any(url.endswith("/signed-body") for url in seen)
    assert hashlib.sha256(body).hexdigest() == body_hash


def test_auditor_v1_says_there_is_no_stored_body_and_checks_the_hash():
    canonical = {"hash_version": 1, "label": "Approve"}
    event_hash = hashlib.sha256(canonical_json(canonical)).hexdigest()
    proof = _proof(event_hash, 1, canonical)
    seen = []

    def transport(url, api_key, timeout):
        seen.append(url)
        return 200, {}, json.dumps(proof).encode()

    checks = verify_event_checks(
        event_hash,
        base_url="http://api.test",
        api_key="af_test",
        transport=transport,
    )
    assert checks[0].line() == "stored body: v1 events have no stored body"
    assert checks[1].line() == "event hash: pass"
    assert not any(url.endswith("/signed-body") for url in seen)


def test_auditor_v2_reports_a_bad_signature_without_raising():
    body = '{"label":"Approuvé - café"}'.encode("utf-8")
    public, signature = _sign(body)
    canonical = {"hash_version": 2, "n": 1}
    event_hash = hashlib.sha256(canonical_json(canonical)).hexdigest()
    proof = _proof(event_hash, 2, canonical, "ab" * 32, "cd" * 32)

    def transport(url, api_key, timeout):
        if url.endswith("/signed-body"):
            headers = {
                "X-Signature": signature,
                "X-Signed-Body-Hash": "ab" * 32,
                "X-Signature-Hash": "cd" * 32,
                "X-Agent-Public-Key": public,
            }
            return 200, headers, body + b" "
        return 200, {}, json.dumps(proof).encode()

    checks = verify_event_checks(
        event_hash,
        base_url="http://api.test",
        api_key="af_test",
        transport=transport,
    )
    by_name = {}
    for item in checks:
        by_name.setdefault(item.name, item)
    assert by_name["signature"].ok is False
    assert by_name["signed body hash"].ok is False
    assert by_name["event hash"].ok is True


def test_verify_event_cli_prints_checks(capsys, monkeypatch):
    canonical = {"hash_version": 1, "label": "Approve"}
    event_hash = hashlib.sha256(canonical_json(canonical)).hexdigest()
    proof = _proof(event_hash, 1, canonical)

    def transport(url, api_key, timeout):
        return 200, {}, json.dumps(proof).encode()

    monkeypatch.setattr(
        "audifact_auditor.cli.verify_event_checks",
        lambda event_hash, **kwargs: verify_event_checks(
            event_hash,
            transport=transport,
            **kwargs,
        ),
    )
    code = main([
        "verify-event",
        event_hash,
        "--api-key",
        "af_test",
        "--base-url",
        "http://api.test",
    ])
    out = capsys.readouterr().out
    assert code == 0
    assert "v1 events have no stored body" in out
    assert "event hash: pass" in out


def test_verify_event_cli_requires_an_api_key(capsys, monkeypatch):
    monkeypatch.delenv("AUDIFACT_API_KEY", raising=False)
    code = main(["verify-event", "ab" * 32])
    assert code == 2
    assert "api-key" in capsys.readouterr().err
