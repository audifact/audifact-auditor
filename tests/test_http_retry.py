"""Retry helper. No live network."""

from email.message import Message
from urllib.error import HTTPError, URLError

import pytest

from audifact_auditor.bitcoin import default_fetch_header
from audifact_auditor.http_retry import read_response


REAL_HASH = "00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054"
REAL_HEADER = (
    "00601d3455bb9fbd966b3ea2dc42d0c22722e4c0c1729fad1721010000000000"
    "0000000055087fab0c8f3f89f8bcfd4df26c504d81b0a88e04907161838c0c53"
    "001af09135edbd64943805175e955e06"
)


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


def test_two_failures_then_success():
    calls = {"n": 0}
    sleeps = []

    def opener(req, timeout=None):
        del req, timeout
        calls["n"] += 1
        if calls["n"] <= 2:
            raise URLError("SSL: UNEXPECTED_EOF_WHILE_READING")
        return _Resp(b"ok", {"Content-Length": "2"})

    body, _headers = read_response(
        "http://ledger.test/file",
        opener=opener,
        sleep=lambda delay: sleeps.append(delay),
    )
    assert body == b"ok"
    assert calls["n"] == 3
    assert sleeps == [1, 2]


def test_five_failures_names_the_url():
    calls = {"n": 0}
    sleeps = []

    def opener(req, timeout=None):
        del req, timeout
        calls["n"] += 1
        raise URLError("timed out")

    with pytest.raises(Exception, match="fetch failed url=http://ledger.test/file") as exc:
        read_response(
            "http://ledger.test/file",
            opener=opener,
            sleep=lambda delay: sleeps.append(delay),
        )
    assert calls["n"] == 5
    assert sleeps == [1, 2, 4, 8]
    assert "http://ledger.test/file" in str(exc.value)


def test_404_is_not_retried():
    calls = {"n": 0}
    sleeps = []

    def opener(req, timeout=None):
        del timeout
        calls["n"] += 1
        raise HTTPError(req.full_url, 404, "missing", Message(), None)

    with pytest.raises(HTTPError):
        read_response(
            "http://ledger.test/missing",
            opener=opener,
            sleep=lambda delay: sleeps.append(delay),
        )
    assert calls["n"] == 1
    assert sleeps == []


def test_header_download_retries_then_passes(monkeypatch):
    calls = []
    sleeps = []

    def opener(req, timeout=None):
        del timeout
        calls.append(req.full_url)
        if len(calls) <= 2:
            raise URLError("SSL: UNEXPECTED_EOF_WHILE_READING")
        if req.full_url.endswith("/header"):
            body = REAL_HEADER.encode()
        else:
            body = REAL_HASH.encode()
        return _Resp(body, {"Content-Length": str(len(body))})

    monkeypatch.setattr("audifact_auditor.http_retry.urlopen", opener)
    monkeypatch.setattr(
        "audifact_auditor.http_retry.time.sleep",
        lambda delay: sleeps.append(delay),
    )
    record = default_fetch_header("https://mempool.space/api", 800000)
    assert record["block_hash"] == REAL_HASH
    assert sleeps == [1, 2]
    assert calls[2].endswith("/block-height/800000")
    assert calls[3].endswith("/header")
