"""Difficulty floor and two-explorer agreement. No live network."""

import json

import pytest
from bitcoin.core import b2lx

from audifact_auditor.bitcoin import (
    DIFFICULTY_CHECKPOINTS,
    HeaderCache,
    check_block_header,
    difficulty_of_bits,
    parse_block_header,
    required_difficulty,
)


HEIGHT = 800000
REAL_HASH = "00000000000000000002a7c4c1e48d76c5a37902165a270156b7a8d72728a054"
REAL_HEADER = (
    "00601d3455bb9fbd966b3ea2dc42d0c22722e4c0c1729fad1721010000000000"
    "0000000055087fab0c8f3f89f8bcfd4df26c504d81b0a88e04907161838c0c53"
    "001af09135edbd64943805175e955e06"
)
# Mined at nBits 0x1d00ffff. Its hash meets that target and fails the floor.
MIN_HEADER = (
    "010000001111111111111111111111111111111111111111111111111111111111111111"
    "5c24b9834d8865fd44e21efb841fcd6735efd673c2fffa209a30e696beacb397"
    "00f15365ffff001d644d1a1b"
)


def test_checkpoint_floor_uses_the_highest_height_at_or_below():
    assert required_difficulty(0) == 1e12
    assert required_difficulty(599_999) == 1e12
    bits_600 = DIFFICULTY_CHECKPOINTS[0][2]
    bits_650 = DIFFICULTY_CHECKPOINTS[1][2]
    assert required_difficulty(600_000) == difficulty_of_bits(bits_600) / 4
    assert required_difficulty(649_999) == difficulty_of_bits(bits_600) / 4
    assert required_difficulty(650_000) == difficulty_of_bits(bits_650) / 4
    assert required_difficulty(HEIGHT) == difficulty_of_bits(0x17053894) / 4


def test_real_header_above_the_floor_passes():
    header = parse_block_header(REAL_HEADER)
    assert b2lx(header.GetHash()) == REAL_HASH
    assert header.nBits == 0x17053894
    check_block_header(
        header,
        REAL_HASH,
        HEIGHT,
        f"https://mempool.space/api/block-height/{HEIGHT}",
    )


def test_minimum_difficulty_header_fails_the_floor():
    header = parse_block_header(MIN_HEADER)
    claimed = difficulty_of_bits(header.nBits)
    required = required_difficulty(HEIGHT)
    assert claimed < required
    with pytest.raises(Exception, match=f"height={HEIGHT}") as exc:
        check_block_header(header, b2lx(header.GetHash()), HEIGHT, "http://node/header")
    text = str(exc.value)
    assert f"claimed difficulty {claimed:.6g}" in text
    assert f"required difficulty {required:.6g}" in text


def test_two_apis_that_disagree_fail(tmp_path):
    def fetch(api, height):
        del height
        digest = "aa" * 32 if "mempool" in api else "bb" * 32
        return {"block_hash": digest, "header_hex": REAL_HEADER}

    cache = HeaderCache(tmp_path / "btc_headers.json", None, fetch)
    with pytest.raises(Exception, match="block hash disagree") as exc:
        cache.header_for(HEIGHT)
    text = str(exc.value)
    assert f"height={HEIGHT}" in text
    assert "mempool.space" in text
    assert "blockstream.info" in text
    assert not (tmp_path / "btc_headers.json").exists()


def test_one_api_is_used_alone(tmp_path):
    calls = []

    def fetch(api, height):
        del height
        calls.append(api)
        return {"block_hash": REAL_HASH, "header_hex": REAL_HEADER}

    path = tmp_path / "btc_headers.json"
    cache = HeaderCache(path, "http://127.0.0.1:3000", fetch)
    cache.header_for(HEIGHT)
    assert calls == ["http://127.0.0.1:3000"]
    saved = json.loads(path.read_text())
    assert saved[str(HEIGHT)]["apis"] == ["http://127.0.0.1:3000"]
    assert saved[str(HEIGHT)]["block_hash"] == REAL_HASH


def _good_record(api, height):
    del api, height
    return {"block_hash": REAL_HASH, "header_hex": REAL_HEADER}


def test_one_explorer_down_still_passes(tmp_path):
    def fetch(api, height):
        if "blockstream" in api:
            raise Exception("down")
        return _good_record(api, height)

    path = tmp_path / "btc_headers.json"
    cache = HeaderCache(path, None, fetch)
    cache.header_for(HEIGHT)
    note = cache.explorer_note()
    assert note is not None
    assert "checked by 1 of 2 explorers" in note
    assert "https://blockstream.info/api" in note
    saved = json.loads(path.read_text())
    assert saved[str(HEIGHT)]["apis"] == ["https://mempool.space/api"]


def test_require_all_explorers_fails_when_one_is_down(tmp_path):
    def fetch(api, height):
        if "blockstream" in api:
            raise Exception("down")
        return _good_record(api, height)

    path = tmp_path / "btc_headers.json"
    cache = HeaderCache(path, None, fetch, require_all_explorers=True)
    with pytest.raises(Exception, match="blockstream.info") as exc:
        cache.header_for(HEIGHT)
    assert f"height={HEIGHT}" in str(exc.value)
    assert not path.exists()


def test_a_single_configured_explorer_failure_is_fatal(tmp_path):
    def fetch(api, height):
        del api, height
        raise Exception("down")

    path = tmp_path / "btc_headers.json"
    cache = HeaderCache(path, "https://mempool.space/api", fetch)
    with pytest.raises(Exception, match="mempool.space"):
        cache.header_for(HEIGHT)
    assert not path.exists()


def test_header_workers_below_one_is_rejected(tmp_path):
    with pytest.raises(Exception, match="header workers must be at least 1"):
        HeaderCache(tmp_path / "btc_headers.json", None, _good_record, workers=0)


def test_explorers_are_fetched_in_parallel(tmp_path):
    import threading

    barrier = threading.Barrier(2, timeout=5)

    def fetch(api, height):
        del api, height
        barrier.wait()
        return {"block_hash": REAL_HASH, "header_hex": REAL_HEADER}

    cache = HeaderCache(tmp_path / "btc_headers.json", None, fetch, workers=1)
    cache.header_for(HEIGHT)
    assert cache.explorer_note() is None


def test_cache_without_apis_and_a_partial_api_list_are_fetched_again(tmp_path):
    path = tmp_path / "btc_headers.json"
    path.write_text(json.dumps({
        str(HEIGHT): {"block_hash": REAL_HASH, "header_hex": REAL_HEADER},
    }))
    calls = []

    def fetch(api, height):
        del height
        calls.append(api)
        return {"block_hash": REAL_HASH, "header_hex": REAL_HEADER}

    cache = HeaderCache(path, None, fetch)
    cache.header_for(HEIGHT)
    assert sorted(calls) == [
        "https://blockstream.info/api",
        "https://mempool.space/api",
    ]
    saved = json.loads(path.read_text())
    assert saved[str(HEIGHT)]["apis"] == [
        "https://mempool.space/api",
        "https://blockstream.info/api",
    ]

    path.write_text(json.dumps({
        str(HEIGHT): {
            "block_hash": REAL_HASH,
            "header_hex": REAL_HEADER,
            "apis": ["https://mempool.space/api"],
        },
    }))
    calls.clear()
    cache = HeaderCache(path, None, fetch)
    cache.header_for(HEIGHT)
    assert len(calls) == 2
    saved = json.loads(path.read_text())
    assert saved[str(HEIGHT)]["apis"] == [
        "https://mempool.space/api",
        "https://blockstream.info/api",
    ]


def test_explorer_note_is_per_height_and_counts_every_explorer(tmp_path):
    apis = [
        "https://mempool.space/api",
        "https://blockstream.info/api",
        "https://explorer.example/api",
    ]
    down = {
        800000: "https://mempool.space/api",
        800001: "https://blockstream.info/api",
        800002: "https://explorer.example/api",
    }

    def fetch(api, height):
        if down.get(height) == api:
            raise Exception("down")
        return {"block_hash": REAL_HASH, "header_hex": REAL_HEADER}

    path = tmp_path / "btc_headers.json"
    cache = HeaderCache(path, apis, fetch)
    for height in (800000, 800001, 800002, 800003):
        cache.header_for(height)
    note = cache.explorer_note()
    assert note is not None
    assert "checked by 1 of 3" not in note
    assert "checked by 0 of 3" not in note
    lines = note.splitlines()
    assert lines == [
        "checked by 2 of 3 explorers "
        "(https://mempool.space/api failed) height=800000",
        "checked by 2 of 3 explorers "
        "(https://blockstream.info/api failed) height=800001",
        "checked by 2 of 3 explorers "
        "(https://explorer.example/api failed) height=800002",
    ]
    cache.header_for(800000)
    assert cache.explorer_note().count("height=800000") == 1
    saved = json.loads(path.read_text())
    assert "800003" in saved
    assert saved["800003"]["apis"] == apis


def test_a_later_total_failure_discards_an_earlier_partial_note(tmp_path):
    def fetch(api, height):
        if height == 800001 or "blockstream" in api:
            raise Exception("down")
        return _good_record(api, height)

    path = tmp_path / "btc_headers.json"
    cache = HeaderCache(path, None, fetch)
    with pytest.raises(Exception, match="height=800001"):
        cache.prefetch([800000, 800001])
    assert cache.explorer_note() is None
    assert not path.exists()
