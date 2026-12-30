from audifact_auditor.cli import build_parser, main


def test_parser_verify():
    p = build_parser()
    args = p.parse_args(["verify", "./public_ledger", "--base-url", "https://audifact.io"])
    assert args.command == "verify"
    assert args.ledger_dir == "./public_ledger"
    assert args.base_url == "https://audifact.io"
    assert args.bitcoin_api is None
    assert args.max_pending_anchor_hours == 6


def test_parser_bitcoin_api_repeats():
    p = build_parser()
    args = p.parse_args([
        "verify",
        "./public_ledger",
        "--keys",
        "keys.json",
        "--bitcoin-api",
        "http://127.0.0.1:3000",
        "--bitcoin-api",
        "https://mempool.space/api",
    ])
    assert args.bitcoin_api == [
        "http://127.0.0.1:3000",
        "https://mempool.space/api",
    ]


def test_parser_header_flags():
    p = build_parser()
    args = p.parse_args(["verify", "./public_ledger", "--keys", "keys.json"])
    assert args.all_anchors is False
    assert args.header_workers == 4
    assert args.require_all_explorers is False
    args = p.parse_args([
        "verify",
        "./public_ledger",
        "--keys",
        "keys.json",
        "--all-anchors",
        "--header-workers",
        "2",
        "--require-all-explorers",
    ])
    assert args.all_anchors is True
    assert args.header_workers == 2
    assert args.require_all_explorers is True


def test_parser_pending_anchor_hours():
    p = build_parser()
    verify = p.parse_args([
        "verify",
        "./public_ledger",
        "--keys",
        "keys.json",
        "--max-pending-anchor-hours",
        "12",
    ])
    assert verify.max_pending_anchor_hours == 12
    snap = p.parse_args(["verify-snapshot", "000000000001.json", "--keys", "keys.json"])
    assert snap.max_pending_anchor_hours == 6
    snap = p.parse_args([
        "verify-snapshot",
        "000000000001.json",
        "--keys",
        "keys.json",
        "--max-pending-anchor-hours",
        "12",
    ])
    assert snap.max_pending_anchor_hours == 12


def test_parser_fetch():
    p = build_parser()
    args = p.parse_args(["fetch", "./public_ledger", "--max-seq", "5"])
    assert args.command == "fetch"
    assert args.dest == "./public_ledger"
    assert args.base_url == "https://audifact.io"
    assert args.max_seq == 5


def test_cli_missing_keys_exits_2():
    try:
        main(["verify", "/tmp/nope"])
        assert False, "expected SystemExit"
    except SystemExit as e:
        assert e.code == 2
