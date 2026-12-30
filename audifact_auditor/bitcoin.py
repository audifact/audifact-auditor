"""Check Bitcoin anchors against block headers. No hand-rolled merkle math."""

from __future__ import annotations

import io
import json
from pathlib import Path
from urllib.error import HTTPError

from bitcoin.core import (
    CBlockHeader,
    CheckProofOfWork,
    CheckProofOfWorkError,
    b2lx,
)
from bitcoin.core.serialize import uint256_from_compact
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, VerificationError
from opentimestamps.core.timestamp import DetachedTimestampFile
import opentimestamps.core.serialize as ots_serialize

from audifact_auditor.http_retry import read_bytes


DEFAULT_BITCOIN_API = "https://mempool.space/api"
DEFAULT_BITCOIN_APIS = (
    "https://mempool.space/api",
    "https://blockstream.info/api",
)

# Refresh each release: python tools/refresh_difficulty_checkpoints.py
# BEGIN DIFFICULTY CHECKPOINTS
# height, block hash, nBits. Every 50,000 from 600,000 through the latest
# checkpoint at or below the chain tip on 2026-12-30 (tip 982279).
DIFFICULTY_CHECKPOINTS = (
    (600000, "00000000000000000007316856900e76b4f7a9139cfbfba89842c8d196cd5f91", 0x1715A35C),
    (650000, "0000000000000000000060e32d547b6ae2ded52aadbc6310808e4ae42b08cc6a", 0x170E92AA),
    (700000, "0000000000000000000590fc0f3eba193a278534220b2b37e9849e1a770ca959", 0x170F48E4),
    (750000, "0000000000000000000592a974b1b9f087cb77628bb4a097d5c2c11b3476a58e", 0x1709ED88),
    (800000, "00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054", 0x17053894),
    (850000, "00000000000000000002a0b5db2a7f8d9087464c2586b546be7bce8eb53b8187", 0x17035D25),
    (900000, "000000000000000000010538edbfd2d5b809a33dd83f284aeea41c6d0d96968a", 0x17023774),
    (950000, "000000000000000000010b93c9ea1c29fea277383f0f7d1f26de8b5802e885ff", 0x17020F79),
)
# END DIFFICULTY CHECKPOINTS

_GENESIS_NBITS = 0x1D00FFFF
_FLOOR_BEFORE_CHECKPOINTS = 1e12


def bitcoin_apis(bitcoin_api: str | list[str] | None) -> list[str]:
    """None means both default explorers. One string means that API alone."""
    if bitcoin_api is None:
        return [api.rstrip("/") for api in DEFAULT_BITCOIN_APIS]
    if isinstance(bitcoin_api, str):
        return [bitcoin_api.rstrip("/")]
    apis = [str(api).rstrip("/") for api in bitcoin_api if str(api).strip()]
    if not apis:
        return [api.rstrip("/") for api in DEFAULT_BITCOIN_APIS]
    return apis


def difficulty_of_bits(nbits: int) -> float:
    """Bitcoin difficulty: genesis target divided by the compact target."""
    target = uint256_from_compact(int(nbits))
    if target <= 0:
        return float("inf")
    genesis = uint256_from_compact(_GENESIS_NBITS)
    return genesis / target


def required_difficulty(height: int) -> float:
    """At least 1/4 of the highest checkpoint at or below this height.

    Below 600,000 the floor is 1e12.
    """
    if height < 600_000:
        return _FLOOR_BEFORE_CHECKPOINTS
    best_bits = None
    for checkpoint_height, _block_hash, nbits in DIFFICULTY_CHECKPOINTS:
        if checkpoint_height <= height:
            best_bits = nbits
    if best_bits is None:
        return _FLOOR_BEFORE_CHECKPOINTS
    return difficulty_of_bits(best_bits) / 4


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


def height_url(api: str, height: int) -> str:
    return f"{api.rstrip('/')}/block-height/{height}"


def check_block_header(header: CBlockHeader, block_hash: str | None, height: int, url: str) -> None:
    """The header must hash to the API block hash, and that hash must meet nBits.

    python-bitcoinlib does both comparisons. GetHash shown in the usual
    reversed hex is the block hash. CheckProofOfWork applies the nBits target.
    """
    own = b2lx(header.GetHash())
    claimed = "" if block_hash is None else str(block_hash).strip().lower()
    if own != claimed:
        shown = claimed or "missing"
        raise Exception(
            f"bitcoin header check failed height={height} url={url}: "
            f"header hash {own} does not match block hash {shown}"
        )
    try:
        CheckProofOfWork(header.GetHash(), header.nBits)
    except CheckProofOfWorkError as exc:
        raise Exception(
            f"bitcoin header check failed height={height} url={url}: "
            f"proof of work: {exc}"
        ) from exc
    claimed = difficulty_of_bits(header.nBits)
    required = required_difficulty(height)
    if claimed < required:
        raise Exception(
            f"bitcoin header check failed height={height} url={url}: "
            f"claimed difficulty {claimed:.6g} is below required difficulty {required:.6g}"
        )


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


def _fetch_text(url: str, height: int) -> str:
    try:
        return read_bytes(url, timeout=30.0).decode().strip()
    except HTTPError as exc:
        raise Exception(
            f"bitcoin header fetch failed height={height} url={url}: {exc}"
        ) from exc
    except Exception as exc:
        text = str(exc)
        if f"height={height}" in text and "url=" in text:
            raise
        raise Exception(
            f"bitcoin header fetch failed height={height} url={url}: {exc}"
        ) from exc


def fetch_block_hash(api: str, height: int) -> str:
    block_url = height_url(api, height)
    block_hash = _fetch_text(block_url, height)
    if len(block_hash) != 64 or any(c not in "0123456789abcdefABCDEF" for c in block_hash):
        raise Exception(
            f"bitcoin header fetch failed height={height} url={block_url}: "
            "response is not a block hash"
        )
    return block_hash.lower()


def fetch_header_hex(api: str, block_hash: str, height: int) -> str:
    header_at = f"{api.rstrip('/')}/block/{block_hash}/header"
    return _fetch_text(header_at, height)


def default_fetch_header(api: str, height: int) -> dict:
    """GET {api}/block-height/{h}, then {api}/block/{hash}/header."""
    root = api.rstrip("/")
    block_url = height_url(root, height)
    block_hash = fetch_block_hash(root, height)
    header_hex = fetch_header_hex(root, block_hash, height)
    header = parse_block_header(header_hex)
    record = {"block_hash": block_hash, "header_hex": header_hex.lower()}
    check_block_header(header, record["block_hash"], height, block_url)
    return record


class HeaderCache:
    """One header per height, stored in btc_headers.json. A hit does not fetch."""

    def __init__(self, path: Path, api: str | list[str], fetcher=default_fetch_header):
        self.path = Path(path)
        self.apis = bitcoin_apis(api)
        self.api = self.apis[0]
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

    def _fetch_record(self, height: int) -> dict:
        records = []
        for api in self.apis:
            try:
                record = self.fetcher(api, height)
            except Exception as exc:
                text = str(exc)
                if f"height={height}" in text and "url=" in text:
                    raise
                url = height_url(api, height)
                raise Exception(
                    f"bitcoin header fetch failed height={height} url={url}: {exc}"
                ) from exc
            if not isinstance(record, dict) or "header_hex" not in record:
                url = height_url(api, height)
                raise Exception(
                    f"bitcoin header fetch failed height={height} url={url}: "
                    "response has no header"
                )
            records.append((api, record))
        hashes = []
        for api, record in records:
            claimed = str(record.get("block_hash") or "").strip().lower()
            hashes.append((api, claimed))
        agreed = hashes[0][1]
        for api, claimed in hashes[1:]:
            if claimed != agreed:
                detail = " ".join(f"{one}={digest}" for one, digest in hashes)
                raise Exception(
                    f"bitcoin header check failed height={height}: "
                    f"block hash disagree {detail}"
                )
        # The header bytes come from the first API. Every agreed hash must match them.
        first_api, first = records[0]
        return {
            "block_hash": agreed,
            "header_hex": first["header_hex"],
            "apis": [api for api, _record in records],
            "url": height_url(first_api, height),
        }

    def header_for(self, height: int) -> CBlockHeader:
        key = str(height)
        if key not in self._data:
            record = self._fetch_record(height)
            header = parse_block_header(record["header_hex"])
            check_block_header(
                header,
                record.get("block_hash"),
                height,
                record["url"],
            )
            self._data[key] = {
                "block_hash": str(record.get("block_hash") or "").strip().lower(),
                "header_hex": record["header_hex"].strip().lower(),
                "apis": list(record.get("apis") or self.apis),
            }
            self._save()
        else:
            url = height_url(self.api, height)
            try:
                cached = self._data[key]
                header = parse_block_header(cached["header_hex"])
            except Exception as exc:
                raise Exception(
                    f"bitcoin header cache entry for height {height} is not usable: {exc}"
                ) from exc
            block_hash = cached.get("block_hash") if isinstance(cached, dict) else None
            check_block_header(header, block_hash, height, url)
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
