# SPDX-FileCopyrightText: © 2026 thecoolguy62aws
# SPDX-License-Identifier: AGPL-3.0-or-later

import logging
import shutil
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import main as node
import p2p
from p2p import PeerNetwork
from core import Block, Blockchain, network_id, BECH32_ACTIVATION

DIFF = 1


def build(miner, height, tmpdir, name):
    bc = Blockchain(difficulty=DIFF, miner_address=miner,
                    chain_file=Path(tmpdir) / name)
    for i in range(1, height):
        b = Block(index=i, transactions=[], previous_hash=bc.last_block.hash,
                  miner=miner, difficulty=bc.difficulty_at_next())
        b.mine()
        bc.chain.append(b)
    return bc


def make_peer(bc, legacy=False, tamper=None):
    def on_peer(onion, method, path, body=None, timeout=15):
        parsed = urlparse(path)
        if parsed.path != "/chain":
            return None

        height = len(bc.chain)

        def dump():
            out = []
            for block in bc.chain:
                block_dict = block.to_dict()
                if tamper:
                    tamper(block_dict)
                out.append(block_dict)
            return out

        qs = parse_qs(parsed.query)
        if legacy or "from_index" not in qs:
            return {"success": True, "height": height, "blocks": dump()}
        start = int(qs["from_index"][0])
        limit = int(qs["limit"][0])
        end = min(height, start + limit)
        blocks = dump()[start:end]
        has_more = end < height
        return {"success": True, "height": height, "from_index": start,
                "count": len(blocks), "blocks": blocks,
                "genesis": bc.chain[0].hash, "tip": bc.chain[-1].hash,
                "has_more": has_more, "next_from": end if has_more else None}
    return on_peer


def make_chain_peer(blocks, chain_calls=None, fail_after_pages=None,
                    tamper=None, legacy=False):
    """Fake peer that serves /info, /peers, /txpool and paged /chain."""
    height = len(blocks)
    page_requests = 0

    def dump():
        out = []
        for block in blocks:
            block_dict = block.to_dict()
            if tamper:
                tamper(block_dict)
            out.append(block_dict)
        return out

    def on_peer(onion, method, path, body=None, timeout=15):
        nonlocal page_requests
        parsed = urlparse(path)
        if parsed.path == "/info":
            return {
                "success": True,
                "onion": "",
                "height": height,
                "genesis": blocks[0].hash,
                "tip": blocks[-1].hash,
                "network_id": network_id(),
                "bech32_activation": BECH32_ACTIVATION,
            }
        if parsed.path == "/peers":
            return {"success": True, "peers": []}
        if parsed.path == "/txpool":
            return {"success": True, "transactions": []}
        if parsed.path != "/chain" or method != "GET":
            return None

        if chain_calls is not None:
            chain_calls.append((onion, path))
        if fail_after_pages is not None and page_requests >= fail_after_pages:
            return None
        page_requests += 1

        qs = parse_qs(parsed.query)
        if legacy or "from_index" not in qs:
            return {"success": True, "height": height, "blocks": dump()}
        start = int(qs["from_index"][0])
        limit = int(qs["limit"][0])
        end = min(height, start + limit)
        page_blocks = dump()[start:end]
        has_more = end < height
        return {"success": True, "height": height, "from_index": start,
                "count": len(page_blocks), "blocks": page_blocks,
                "genesis": blocks[0].hash, "tip": blocks[-1].hash,
                "has_more": has_more,
                "next_from": end if has_more else None}
    return on_peer


def test_sync_extend_saves_batches(tmpdir):
    remote = build("minerX", 5, tmpdir, "remote_ext.pkl")
    local = build("minerX", 2, tmpdir, "local_ext.pkl")
    local.chain = list(remote.chain[:2])

    details = [b.to_dict() for b in remote.chain]
    state = local.sync_extend(details[2:4])
    assert state is not None
    assert local.height == 4

    reloaded = Blockchain.load(local.chain_file)
    assert reloaded.height == 4, "each accepted batch must be saved"
    assert reloaded.last_block.hash == remote.chain[3].hash

    state = local.sync_extend(details[4:], state=state)
    assert state is not None
    assert local.height == 5
    assert local.last_block.hash == remote.last_block.hash

    reloaded = Blockchain.load(local.chain_file)
    assert reloaded.height == 5
    assert reloaded.last_block.hash == remote.last_block.hash


def test_sync_selects_one_peer(tmpdir):
    base = build("minerX", 5, tmpdir, "base_select.pkl")
    local = build("minerX", 2, tmpdir, "local_select.pkl")
    local.chain = list(base.chain[:2])
    local.save()

    calls = []
    handlers = {
        "a.onion": make_chain_peer(base.chain[:4], chain_calls=calls),
        "b.onion": make_chain_peer(base.chain[:5], chain_calls=calls),
    }
    pn = PeerNetwork(blockchain=local,
                     peers_file=Path(tmpdir) / "peers_select.txt",
                     my_onion="local.onion")
    pn.peers = set(handlers)
    pn.on_peer = lambda onion, *a, **k: handlers[onion](onion, *a, **k)

    pn.sync_once()

    assert local.height == 5
    chain_onions = [onion for onion, _ in calls]
    assert "b.onion" in chain_onions
    assert "a.onion" not in chain_onions, \
        "only the winning peer should be asked for chain pages"


def test_incremental_sync_keeps_progress(tmpdir):
    base = build("minerX", 6, tmpdir, "base_progress.pkl")
    local = build("minerX", 2, tmpdir, "local_progress.pkl")
    local.chain = list(base.chain[:2])
    local.save()

    pn = PeerNetwork(blockchain=local,
                     peers_file=Path(tmpdir) / "peers_progress.txt",
                     my_onion="local.onion")
    pn.peers = {"peer.onion"}
    pn.on_peer = make_chain_peer(base.chain, fail_after_pages=1)

    old_limit = p2p.CHAIN_PAGE_LIMIT
    p2p.CHAIN_PAGE_LIMIT = 2
    try:
        pn.sync_once()
    finally:
        p2p.CHAIN_PAGE_LIMIT = old_limit

    assert local.height > 2, "the first valid page must be applied"
    assert local.height < 6, "the failing peer must not finish the sync"
    reloaded = Blockchain.load(local.chain_file)
    assert reloaded.height == local.height, \
        "applied pages must already be saved before the sync finishes"


def test_incremental_rejects_bad_batch_but_keeps_prefix(tmpdir):
    base = build("minerX", 6, tmpdir, "base_bad.pkl")
    local = build("minerX", 2, tmpdir, "local_bad.pkl")
    local.chain = list(base.chain[:2])
    local.save()

    def tamper(block_dict):
        if block_dict["index"] == 4:
            block_dict["transactions"] = [
                {"sender": "forged", "receiver": "attacker",
                 "amount": 10 ** 9, "nonce": 0, "signature": "00"}
            ]

    pn = PeerNetwork(blockchain=local,
                     peers_file=Path(tmpdir) / "peers_bad.txt",
                     my_onion="local.onion")
    pn.peers = {"peer.onion"}
    pn.on_peer = make_chain_peer(base.chain, tamper=tamper)

    old_limit = p2p.CHAIN_PAGE_LIMIT
    p2p.CHAIN_PAGE_LIMIT = 2
    try:
        pn.sync_once()
    finally:
        p2p.CHAIN_PAGE_LIMIT = old_limit

    assert local.height == 4, \
        "only the valid page before the forged block may be adopted"
    reloaded = Blockchain.load(local.chain_file)
    assert reloaded.height == 4


class _LogCapture(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records = []

    def emit(self, record):
        self.records.append(record)


def test_sync_logs_progress(tmpdir):
    base = build("minerX", 5, tmpdir, "base_logs.pkl")
    local = build("minerX", 2, tmpdir, "local_logs.pkl")
    local.chain = list(base.chain[:2])
    local.save()

    pn = PeerNetwork(blockchain=local,
                     peers_file=Path(tmpdir) / "peers_logs.txt",
                     my_onion="local.onion")
    pn.peers = {"peer.onion"}
    pn.on_peer = make_chain_peer(base.chain)

    capture = _LogCapture()
    p2p.logger.addHandler(capture)
    old_level = p2p.logger.level
    p2p.logger.setLevel(logging.INFO)
    old_limit = p2p.CHAIN_PAGE_LIMIT
    p2p.CHAIN_PAGE_LIMIT = 2
    try:
        pn.sync_once()
    finally:
        p2p.CHAIN_PAGE_LIMIT = old_limit
        p2p.logger.setLevel(old_level)
        p2p.logger.removeHandler(capture)

    messages = [record.getMessage() for record in capture.records]
    assert any("ahead of local height 2" in m for m in messages), messages
    assert any("trying peer.onion" in m for m in messages), messages
    assert any("streaming 3 block(s)" in m for m in messages), messages
    assert any("saved 2/3 block(s)" in m for m in messages), messages
    assert any("complete via peer.onion" in m and "height 2 -> 5" in m
               for m in messages), messages


def test_chain_page(tmpdir):
    bc = build("minerA", 5, tmpdir, "page.pkl")

    full = bc.chain_page()
    assert full["height"] == 5 and full["from_index"] == 0
    assert full["count"] == 5 and full["has_more"] is False
    assert full["next_from"] is None
    assert full["genesis"] == bc.chain[0].hash
    assert full["tip"] == bc.last_block.hash
    assert full["blocks"] == [b.to_dict() for b in bc.chain]

    page = bc.chain_page(1, 2)
    assert page["from_index"] == 1 and page["count"] == 2
    assert page["has_more"] is True and page["next_from"] == 3
    assert page["blocks"] == [b.to_dict() for b in bc.chain[1:3]]

    end = bc.chain_page(4, 10)
    assert end["count"] == 1 and end["has_more"] is False

    past = bc.chain_page(99, 10)
    assert past["from_index"] == 5 and past["count"] == 0
    assert past["has_more"] is False


def test_http_endpoint(tmpdir):
    bc = build("minerA", 5, tmpdir, "http.pkl")
    node.blockchain = bc
    client = node.app.test_client()

    legacy = client.get("/chain").get_json()
    assert legacy["success"] is True and legacy["height"] == 5
    assert "from_index" not in legacy
    assert [b["hash"] for b in legacy["blocks"]] == [b.hash for b in bc.chain]

    paged = client.get("/chain?from_index=1&limit=2").get_json()
    assert paged["from_index"] == 1 and paged["count"] == 2
    assert paged["has_more"] is True and paged["next_from"] == 3
    assert [b["hash"] for b in paged["blocks"]] == \
        [b.hash for b in bc.chain[1:3]]

    default_limit = client.get("/chain?from_index=0").get_json()
    assert default_limit["count"] == 5
    assert default_limit["has_more"] is False

    assert client.get("/chain?from_index=-1").status_code == 400
    assert client.get("/chain?limit=0").status_code == 400
    assert client.get("/chain?from_index=abc").status_code == 400


def test_p2p_range_sync(tmpdir):
    remote = build("minerX", 5, tmpdir, "remote.pkl")
    local = build("minerX", 2, tmpdir, "local.pkl")

    pn = PeerNetwork(blockchain=local,
                     peers_file=Path(tmpdir) / "peers.txt",
                     my_onion="local.onion")
    pn.on_peer = make_peer(remote)

    old_limit = p2p.CHAIN_PAGE_LIMIT
    p2p.CHAIN_PAGE_LIMIT = 2
    try:
        candidate = pn._fetch_candidate("peer.onion", len(remote.chain),
                                        remote.chain[0].hash)
    finally:
        p2p.CHAIN_PAGE_LIMIT = old_limit

    assert candidate is not None
    assert [b["hash"] for b in candidate] == [b.hash for b in remote.chain]
    assert local.adopt_chain(candidate) is True
    assert local.height == 5
    assert local.last_block.hash == remote.last_block.hash


def test_p2p_rejects_invalid_chunk(tmpdir):
    remote = build("minerX", 5, tmpdir, "remote2.pkl")
    local = build("minerX", 2, tmpdir, "local2.pkl")

    def tamper(block_dict):
        if block_dict["index"] == 3:
            block_dict["transactions"] = [
                {"sender": "forged", "receiver": "attacker",
                 "amount": 10 ** 9, "nonce": 0, "signature": "00"}
            ]

    pn = PeerNetwork(blockchain=local,
                     peers_file=Path(tmpdir) / "peers.txt",
                     my_onion="local.onion")
    pn.on_peer = make_peer(remote, tamper=tamper)

    candidate = pn._fetch_candidate("peer.onion", len(remote.chain),
                                    remote.chain[0].hash)
    assert candidate is not None
    assert local.adopt_chain(candidate) is False, \
        "chunk with forged transactions must not be adopted"
    assert local.height == 2, "local chain must be untouched on rejection"


def test_p2p_legacy_fallback(tmpdir):
    remote = build("minerX", 4, tmpdir, "remote3.pkl")
    local = build("minerX", 2, tmpdir, "local3.pkl")

    pn = PeerNetwork(blockchain=local,
                     peers_file=Path(tmpdir) / "peers.txt",
                     my_onion="local.onion")
    pn.on_peer = make_peer(remote, legacy=True)

    candidate = pn._fetch_candidate("peer.onion", len(remote.chain),
                                    remote.chain[0].hash)
    assert candidate is not None
    assert [b["hash"] for b in candidate] == [b.hash for b in remote.chain]
    assert local.adopt_chain(candidate) is True
    assert local.height == 4


def main():
    tmpdir = tempfile.mkdtemp()
    try:
        test_chain_page(tmpdir)
        test_http_endpoint(tmpdir)
        test_sync_extend_saves_batches(tmpdir)
        test_sync_selects_one_peer(tmpdir)
        test_incremental_sync_keeps_progress(tmpdir)
        test_incremental_rejects_bad_batch_but_keeps_prefix(tmpdir)
        test_sync_logs_progress(tmpdir)
        test_p2p_range_sync(tmpdir)
        test_p2p_rejects_invalid_chunk(tmpdir)
        test_p2p_legacy_fallback(tmpdir)
    finally:
        shutil.rmtree(tmpdir)

    print("CHAIN PAGE TESTS PASSED")


if __name__ == "__main__":
    main()
