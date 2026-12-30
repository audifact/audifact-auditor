"""Rewrite the difficulty checkpoint table in bitcoin.py from live headers.

Run this from the auditor directory before each release:

    python tools/refresh_difficulty_checkpoints.py

Heights are every 50,000 from 600,000 through the latest checkpoint at or
below the chain tip. The block hash is read from mempool.space and
blockstream.info. The header comes from mempool.space and must hash to that
block. A disagreement stops the script before it writes.
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from bitcoin.core import b2lx  # noqa: E402

from audifact_auditor.bitcoin import parse_block_header  # noqa: E402
from audifact_auditor.http_retry import read_bytes  # noqa: E402


MEMPOOL = "https://mempool.space/api"
BLOCKSTREAM = "https://blockstream.info/api"
BITCOIN_PY = ROOT / "audifact_auditor" / "bitcoin.py"
BEGIN = "# BEGIN DIFFICULTY CHECKPOINTS"
END = "# END DIFFICULTY CHECKPOINTS"


def _text(url: str) -> str:
    return read_bytes(url, timeout=30.0).decode().strip()


def _rows(tip: int) -> list[tuple[int, str, int]]:
    rows = []
    for height in range(600_000, tip + 1, 50_000):
        mempool_hash = _text(f"{MEMPOOL}/block-height/{height}").lower()
        blockstream_hash = _text(f"{BLOCKSTREAM}/block-height/{height}").lower()
        if mempool_hash != blockstream_hash:
            raise SystemExit(
                f"explorers disagree at height {height}: "
                f"{MEMPOOL}={mempool_hash} {BLOCKSTREAM}={blockstream_hash}"
            )
        header_hex = _text(f"{MEMPOOL}/block/{mempool_hash}/header")
        header = parse_block_header(header_hex)
        own = b2lx(header.GetHash())
        if own != mempool_hash:
            raise SystemExit(
                f"header hash mismatch at height {height}: {own} != {mempool_hash}"
            )
        rows.append((height, own, int(header.nBits)))
        print(f"{height} {own} 0x{int(header.nBits):08X}")
    if not rows:
        raise SystemExit(f"no checkpoints at or below tip {tip}")
    return rows


def _block(rows: list[tuple[int, str, int]], tip: int) -> str:
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    lines = [
        BEGIN,
        "# height, block hash, nBits. Every 50,000 from 600,000 through the latest",
        f"# checkpoint at or below the chain tip on {today} (tip {tip}).",
        "DIFFICULTY_CHECKPOINTS = (",
    ]
    for height, block_hash, nbits in rows:
        lines.append(f'    ({height}, "{block_hash}", 0x{nbits:08X}),')
    lines.append(")")
    lines.append(END)
    return "\n".join(lines)


def main() -> int:
    tip = int(_text(f"{MEMPOOL}/blocks/tip/height"))
    print(f"tip {tip}")
    replacement = _block(_rows(tip), tip)
    source = BITCOIN_PY.read_text()
    start = source.find(BEGIN)
    stop = source.find(END)
    if start < 0 or stop < 0 or stop < start:
        raise SystemExit(f"checkpoint markers missing in {BITCOIN_PY}")
    stop = stop + len(END)
    updated = source[:start] + replacement + source[stop:]
    BITCOIN_PY.write_text(updated)
    print(f"wrote {BITCOIN_PY}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
