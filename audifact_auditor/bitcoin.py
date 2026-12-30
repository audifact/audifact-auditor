"""Check Bitcoin anchors against block headers. No hand-rolled merkle math."""

from __future__ import annotations

import io
import json
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from bitcoin.core import CBlockHeader
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, VerificationError
from opentimestamps.core.timestamp import DetachedTimestampFile
import opentimestamps.core.serialize as ots_serialize


DEFAULT_BITCOIN_API = "https://mempool.space/api"


def bitcoin_commitments(proof_path: Path) -> list[tuple[bytes, BitcoinBlockHeaderAttestation]]:
    """Walk the proof from the file digest to each Bitcoin attestation.

    The digest is the message at that attestation, after the proof ops.
    """
    try:
        ctx = ots_serialize.BytesDeserializationContext(proof_path.read_bytes())
        detached = DetachedTimestampFile.deserialize(ctx)
    except Exception as exc:
        raise Exception(f"could not parse OTS proof {proof_path}: {exc}") from exc

    found: list[tuple[bytes, BitcoinBlockHeaderAttestation]] = []
    for msg, attestation in detached.timestamp.all_attestations():
        if isinstance(attestation, BitcoinBlockHeaderAttestation):
            found.append((bytes(msg), attestation))
    return found


def parse_block_header(header_hex: str) -> CBlockHeader:
    try:
        raw = bytes.fromhex(header_hex.strip())
    except ValueError as exc:
        raise Exception(f"block header is not hex: {exc}") from exc
    if len(raw) != 80:
        raise Exception(f"block header must be 80 bytes, got {len(raw)}")
    try:
        return CBlockHeader.stream_deserialize(io.BytesIO(raw))
    except Exception as exc:
        raise Exception(f"could not parse block header: {exc}") from exc


def _read_text(url: str, timeout: float = 30.0) -> str:
    req = Request(url, headers={"User-Agent": "audifact-auditor"})
    with urlopen(req, timeout=timeout) as resp:
        return resp.read().decode()


def default_fetch_header(api: str, height: int) -> dict:
    """GET {api}/block-height/{h}, then {api}/block/{hash}/header."""
    root = api.rstrip("/")
    height_url = f"{root}/block-height/{height}"
    try:
        block_hash = _read_text(height_url).strip()
    except (HTTPError, URLError, TimeoutError, OSError) as exc:
        raise Exception(
            f"bitcoin header fetch failed height={height} url={height_url}: {exc}"
        ) from exc
    if len(block_hash) != 64 or any(c not in "0123456789abcdefABCDEF" for c in block_hash):
        raise Exception(
            f"bitcoin header fetch failed height={height} url={height_url}: "
            "response is not a block hash"
        )
    header_url = f"{root}/block/{block_hash}/header"
    try:
        header_hex = _read_text(header_url).strip()
    except (HTTPError, URLError, TimeoutError, OSError) as exc:
        raise Exception(
            f"bitcoin header fetch failed height={height} url={header_url}: {exc}"
        ) from exc
    parse_block_header(header_hex)
    return {"block_hash": block_hash.lower(), "header_hex": header_hex.lower()}


class HeaderCache:
    """One header per height, stored in btc_headers.json. A hit does not fetch."""

    def __init__(self, path: Path, api: str, fetcher=default_fetch_header):
        self.path = Path(path)
        self.api = api.rstrip("/")
        self.fetcher = fetcher
        self.checked: set[int] = set()
        self._data = self._load()

    def _load(self) -> dict:
        if not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text())
        except Exception as exc:
            raise Exception(f"could not read bitcoin header cache {self.path}: {exc}") from exc
        if not isinstance(data, dict):
            raise Exception(f"bitcoin header cache {self.path} is not an object")
        return data

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self._data, indent=2, sort_keys=True) + "\n"
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(payload)
        tmp.replace(self.path)

    def header_for(self, height: int) -> CBlockHeader:
        key = str(height)
        if key not in self._data:
            try:
                record = self.fetcher(self.api, height)
            except Exception as exc:
                text = str(exc)
                if f"height={height}" in text and "url=" in text:
                    raise
                url = f"{self.api}/block-height/{height}"
                raise Exception(
                    f"bitcoin header fetch failed height={height} url={url}: {exc}"
                ) from exc
            if not isinstance(record, dict) or "header_hex" not in record:
                url = f"{self.api}/block-height/{height}"
                raise Exception(
                    f"bitcoin header fetch failed height={height} url={url}: "
                    "response has no header"
                )
            header = parse_block_header(record["header_hex"])
            self._data[key] = {
                "block_hash": record.get("block_hash"),
                "header_hex": record["header_hex"].strip().lower(),
            }
            self._save()
        else:
            try:
                header = parse_block_header(self._data[key]["header_hex"])
            except Exception as exc:
                raise Exception(
                    f"bitcoin header cache entry for height {height} is not usable: {exc}"
                ) from exc
        self.checked.add(int(height))
        return header


def block_time_for_commitment(digest: bytes, attestation, header) -> int:
    """Return the header time, or raise if the proof digest is not the merkle root."""
    try:
        return int(attestation.verify_against_blockheader(digest, header))
    except VerificationError as exc:
        raise Exception(
            f"bitcoin proof does not match block header height={attestation.height}: {exc}"
        ) from exc
