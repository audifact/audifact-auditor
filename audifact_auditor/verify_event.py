"""Check one event: the signed body for hash v2, and the event hash."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


@dataclass(frozen=True)
class EventCheck:
    """One printed line. ok None is a note, not a pass or a fail."""

    name: str
    ok: bool | None
    detail: str = ""

    def line(self) -> str:
        if self.ok is None:
            return f"{self.name}: {self.detail}"
        if self.ok:
            return f"{self.name}: pass"
        if self.detail:
            return f"{self.name}: fail: {self.detail}"
        return f"{self.name}: fail"


def _load_sdk():
    try:
        from audifact.canonical import canonical_json
        from audifact.signed_body import verify_signed_body
    except ImportError as exc:
        raise RuntimeError(
            "verify-event needs the Audifact SDK. "
            'Install it with: pip install "audifact-auditor[event]"'
        ) from exc
    return canonical_json, verify_signed_body


def _header(headers, name: str) -> str:
    if not headers:
        return ""
    getter = getattr(headers, "get", None)
    if getter is None:
        return ""
    value = getter(name)
    if not value:
        value = getter(name.lower())
    return str(value).strip() if value else ""


def _default_transport(url: str, api_key: str, timeout: float):
    req = Request(
        url,
        headers={
            "User-Agent": "audifact-auditor",
            "X-API-Key": api_key,
            "Accept": "application/json",
        },
    )
    try:
        with urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.headers, resp.read()
    except HTTPError as exc:
        return exc.code, exc.headers, exc.read()
    except URLError as exc:
        raise RuntimeError(f"could not reach {url}: {exc.reason}") from None


def _json_body(raw: bytes):
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        return None


def _error_text(payload, status: int) -> str:
    if isinstance(payload, dict):
        detail = payload.get("detail")
        if isinstance(detail, dict):
            return str(detail.get("message") or detail.get("code") or detail)
        if isinstance(detail, str) and detail:
            return detail
    return f"HTTP {status}"


def _event_hash_check(canonical_json, proof: dict, event_hash: str) -> EventCheck:
    canonical = proof.get("canonical")
    if not isinstance(canonical, dict):
        return EventCheck(
            "event hash",
            False,
            "proof data did not include the canonical event",
        )
    try:
        digest = hashlib.sha256(canonical_json(canonical)).hexdigest()
    except Exception:
        return EventCheck("event hash", False, "canonical event could not be hashed")
    if digest == event_hash.lower():
        return EventCheck("event hash", True)
    return EventCheck(
        "event hash",
        False,
        f"recomputed {digest} does not match {event_hash}",
    )


def verify_event_checks(
    event_hash: str,
    *,
    base_url: str,
    api_key: str,
    timeout: float = 30.0,
    transport=None,
) -> list[EventCheck]:
    """Fetch the proof and, for hash v2, the signed body. Return one check per line."""
    text = (event_hash or "").strip().lower()
    try:
        raw = bytes.fromhex(text)
    except ValueError:
        raw = b""
    if len(raw) != 32:
        return [EventCheck("event hash", False, "invalid event hash")]

    canonical_json, verify_signed_body = _load_sdk()
    fetch = transport or _default_transport
    root = base_url.rstrip("/")
    try:
        status, _headers, body = fetch(
            f"{root}/verify/event/{text}",
            api_key,
            timeout,
        )
    except Exception as exc:
        return [EventCheck("proof", False, str(exc))]

    proof = _json_body(body)
    if status != 200 or not isinstance(proof, dict):
        return [EventCheck("proof", False, _error_text(proof, status))]

    version = proof.get("hash_version")
    if version == 1:
        return [
            EventCheck("stored body", None, "v1 events have no stored body"),
            _event_hash_check(canonical_json, proof, text),
        ]

    if version != 2:
        return [EventCheck(
            "event hash",
            False,
            "unknown hash version" if version is None else f"unknown hash version: {version}",
        )]

    checks = []
    try:
        body_status, body_headers, raw_body = fetch(
            f"{root}/events/{text}/signed-body",
            api_key,
            timeout,
        )
    except Exception as exc:
        checks.append(EventCheck("signed body", False, str(exc)))
        checks.append(_event_hash_check(canonical_json, proof, text))
        return checks

    if body_status != 200:
        payload = _json_body(raw_body)
        checks.append(EventCheck("signed body", False, _error_text(payload, body_status)))
        checks.append(_event_hash_check(canonical_json, proof, text))
        return checks

    signature = _header(body_headers, "X-Signature")
    public_key = _header(body_headers, "X-Agent-Public-Key")
    body_hash = _header(body_headers, "X-Signed-Body-Hash")
    sig_hash = _header(body_headers, "X-Signature-Hash")
    try:
        result = verify_signed_body(
            raw_body,
            signature,
            public_key,
            signed_body_hash=body_hash or None,
            signature_hash=sig_hash or None,
        )
    except ValueError as exc:
        checks.append(EventCheck("signature", False, str(exc)))
    else:
        labels = {
            "signature": "signature",
            "signed_body_hash": "signed body hash",
            "signature_hash": "signature hash",
        }
        for item in result.checks:
            checks.append(EventCheck(
                labels.get(item.name, item.name),
                item.ok,
                "" if item.ok else item.reason,
            ))
        proof_body = str(proof.get("signed_body_hash") or "").strip().lower()
        proof_sig = str(proof.get("signature_hash") or "").strip().lower()
        if proof_body and body_hash and proof_body != body_hash.lower():
            checks.append(EventCheck(
                "signed body hash",
                False,
                "proof hash does not match the signed-body header",
            ))
        if proof_sig and sig_hash and proof_sig != sig_hash.lower():
            checks.append(EventCheck(
                "signature hash",
                False,
                "proof hash does not match the signed-body header",
            ))

    checks.append(_event_hash_check(canonical_json, proof, text))
    return checks


def failed(checks: list[EventCheck]) -> bool:
    return any(item.ok is False for item in checks)
