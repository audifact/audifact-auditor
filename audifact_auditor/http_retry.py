"""Retry a single HTTP read. Fetch and header downloads both use this."""

from __future__ import annotations

import http.client
import time
from email.message import Message
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import requests

# Five tries. The wait doubles from 1s and never exceeds 16s,
# so the waits between those tries are 1, 2, 4, and 8 seconds.
ATTEMPTS = 5
BACKOFF_CAP_SECONDS = 16
BACKOFF_START_SECONDS = 1


def read_response(
    url: str,
    *,
    method: str = "GET",
    timeout: float = 60.0,
    attempts: int = ATTEMPTS,
    sleep=None,
    opener=None,
    session=None,
):
    """Return (body, headers). Retry connection errors, timeouts, 5xx, and 429.

    404 and any other 4xx are not retried. The caller decides what bad bytes mean.
    sleep and opener are resolved at call time so tests can replace them.
    """
    if sleep is None:
        sleep = time.sleep
    if session is not None:
        return _read_session(
            session, url, method=method, timeout=timeout, attempts=attempts, sleep=sleep,
        )
    if opener is None:
        opener = urlopen
    req = Request(url, method=method, headers={"User-Agent": "audifact-auditor"})
    delay = BACKOFF_START_SECONDS
    last = None
    for attempt in range(attempts):
        try:
            with opener(req, timeout=timeout) as resp:
                return resp.read(), resp.headers
        except HTTPError as exc:
            if exc.code == 429 or exc.code >= 500:
                last = exc
            else:
                raise
        except (URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
            last = exc
        if attempt == attempts - 1:
            break
        sleep(delay)
        delay = min(delay * 2, BACKOFF_CAP_SECONDS)
    raise Exception(f"fetch failed url={url}: {last}")


def _read_session(session, url, *, method, timeout, attempts, sleep):
    """Same retry rules as the urllib path, on one open requests session."""
    delay = BACKOFF_START_SECONDS
    last = None
    for attempt in range(attempts):
        try:
            resp = session.request(method, url, timeout=timeout)
        except (
            requests.ConnectionError,
            requests.Timeout,
            requests.exceptions.ChunkedEncodingError,
        ) as exc:
            last = exc
        else:
            try:
                code = resp.status_code
                if code == 429 or code >= 500:
                    last = Exception(f"HTTP Error {code}: {resp.reason}")
                elif code >= 400:
                    raise HTTPError(url, code, resp.reason or "error", Message(), None)
                else:
                    return resp.content, resp.headers
            finally:
                resp.close()
        if attempt == attempts - 1:
            break
        sleep(delay)
        delay = min(delay * 2, BACKOFF_CAP_SECONDS)
    raise Exception(f"fetch failed url={url}: {last}")


def read_bytes(url: str, **kwargs) -> bytes:
    body, _headers = read_response(url, **kwargs)
    return body
