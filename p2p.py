# SPDX-FileCopyrightText: © 2026 thecoolguy62aws
# SPDX-License-Identifier: AGPL-3.0-or-later

import importlib.util
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import requests

import config
from core import network_id, BECH32_ACTIVATION

CHAIN_PAGE_LIMIT = getattr(config, "CHAIN_PAGE_LIMIT", 750)
MAX_PARALLEL_PEERS = getattr(config, "MAX_PARALLEL_PEERS", 16)
PEER_TIMEOUT = getattr(config, "PEER_TIMEOUT", 30)
logger = logging.getLogger(__name__)


def socks_available():
    """True when requests can route through a SOCKS proxy (needs PySocks)."""
    return importlib.util.find_spec("socks") is not None


class PeerNetwork:
    def __init__(self, blockchain, peers_file, my_onion=None,
                 socks_port=config.SOCKS_PORT, sync_interval=config.SYNC_INTERVAL):
        self.blockchain = blockchain
        self.peers_file = Path(peers_file)
        self.my_onion = my_onion
        self.socks_port = socks_port
        self.sync_interval = sync_interval
        self.peers = set()
        self.seen_txs = set()
        self._lock = threading.Lock()
        self._sync_lock = threading.Lock()
        self._local = threading.local()
        self.peer_state = {}
        self._request_errors = {}
        self.load_peers()

    def load_peers(self):
        if self.peers_file.exists():
            for line in self.peers_file.read_text().splitlines():
                onion = self._normalize(line)
                if onion:
                    self.peers.add(onion)

    def save_peers(self):
        self.peers_file.write_text("\n".join(sorted(self.peers)) + "\n")

    def _normalize(self, onion):
        onion = str(onion).strip().lower()
        if onion.startswith("http://"):
            onion = onion[len("http://"):]
        if onion.startswith("https://"):
            onion = onion[len("https://"):]
        onion = onion.split("/")[0].split(":")[0]
        return onion

    def add_peer(self, onion):
        onion = self._normalize(onion)
        if onion and onion != self.my_onion and onion.endswith(".onion"):
            with self._lock:
                is_new = onion not in self.peers
                self.peers.add(onion)
            if is_new:
                logger.info("new peer: %s", onion)
        self.save_peers()

    def peer_list(self):
        with self._lock:
            known = set(self.peers)
        if self.my_onion:
            known.add(self.my_onion)
        return sorted(known)

    def _state(self, onion):
        with self._lock:
            if onion not in self.peer_state:
                self.peer_state[onion] = {
                    "last_ok": None, "last_err": None, "reason": None,
                    "last_height": None, "backoff_until": 0.0, "fails": 0,
                }
            return dict(self.peer_state[onion])

    def _note_ok(self, onion, height=None):
        with self._lock:
            state = self.peer_state.setdefault(onion, {})
            state["last_ok"] = time.time()
            state["last_err"] = None
            state["reason"] = None
            state["fails"] = 0
            state["backoff_until"] = 0.0
            if height is not None:
                state["last_height"] = height

    def _note_fail(self, onion, reason, backoff=True):
        with self._lock:
            state = self.peer_state.setdefault(onion, {})
            state["last_err"] = time.time()
            state["reason"] = reason
            state["fails"] += 1
            if backoff:
                backoff_s = min(600, 10 * (2 ** min(state["fails"] - 1, 6)))
            else:
                backoff_s = 0
            state["backoff_until"] = time.time() + backoff_s
            repeat = state.get("_printed_reason") == reason
            if not repeat:
                state["_printed_reason"] = reason
        if repeat:
            return
        if backoff_s:
            logger.warning(
                "sync: peer %s... unreachable (%s); retrying in %ss",
                onion[:12], reason, backoff_s)
        else:
            logger.warning("sync: peer %s... %s", onion[:12], reason)

    def peer_status(self):
        with self._lock:
            return {
                onion: {k: v for k, v in state.items()
                        if k != "_printed_reason"}
                for onion, state in self.peer_state.items()
            }

    def proxies(self):
        proxy = f"socks5h://127.0.0.1:{self.socks_port}"
        return {"http": proxy, "https": proxy}

    def _session(self):
        session = getattr(self._local, "session", None)
        if session is None:
            session = requests.Session()
            self._local.session = session
        return session

    def _note_request_error(self, onion, exc):
        reason = f"{type(exc).__name__}: {exc}"
        if len(reason) > 240:
            reason = reason[:237] + "..."
        with self._lock:
            previous = self._request_errors.get(onion)
            self._request_errors[onion] = reason
        if reason != previous:
            logger.warning("peer %s... request failed: %s", onion[:12], reason)
        return reason

    def _clear_request_error(self, onion):
        with self._lock:
            self._request_errors.pop(onion, None)

    def _last_request_error(self, onion):
        with self._lock:
            return self._request_errors.get(onion)

    def on_peer(self, onion, method, path, body=None, timeout=PEER_TIMEOUT):
        url = f"http://{self._normalize(onion)}{path}"
        try:
            response = self._session().request(
                method, url, json=body,
                proxies=self.proxies(), timeout=timeout,
            )
            response.raise_for_status()
            result = response.json()
            self._clear_request_error(onion)
            return result
        except Exception as exc:
            self._note_request_error(onion, exc)
            return None

    def _map_peers(self, fn):
        peers = list(self.peers)
        if not peers:
            return []
        workers = min(len(peers), MAX_PARALLEL_PEERS)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            return list(pool.map(fn, peers))

    def _chain_page(self, onion, from_index, limit):
        page = self.on_peer(
            onion, "GET", f"/chain?from_index={from_index}&limit={limit}")
        if not page or not isinstance(page.get("blocks"), list):
            return None
        if "from_index" not in page:
            return {"legacy": True, "blocks": page["blocks"]}
        return page

    def _fetch_range(self, onion, start, end, anchor_hash=None):
        if end <= start:
            return []
        blocks = []
        cursor = start
        while cursor < end:
            limit = min(CHAIN_PAGE_LIMIT, end - cursor)
            page = self._chain_page(onion, cursor, limit)
            if page is None or page.get("legacy"):
                return None
            if page.get("from_index") != cursor:
                return None
            page_blocks = page["blocks"]
            if not page_blocks or len(page_blocks) > limit:
                return None
            if not blocks and anchor_hash is not None:
                first = page_blocks[0]
                if first.get("index") != start or \
                        first.get("previous_hash") != anchor_hash:
                    return None
            blocks.extend(page_blocks)
            nxt = page.get("next_from")
            if nxt is None or nxt <= cursor:
                cursor += len(page_blocks)
            else:
                cursor = nxt
        if len(blocks) != end - start:
            return None
        return blocks

    def _fetch_whole(self, onion):
        page = self.on_peer(onion, "GET", "/chain")
        if not page or not isinstance(page.get("blocks"), list):
            return None
        return page["blocks"]

    def _fetch_candidate(self, onion, remote_height, remote_genesis):
        chain = self.blockchain.chain
        local_height = len(chain)
        local_genesis = chain[0].hash
        local_tip = chain[-1].hash
        if remote_genesis == local_genesis and local_height < remote_height:
            suffix = self._fetch_range(onion, local_height, remote_height,
                                       anchor_hash=local_tip)
            if suffix is not None:
                return [block.to_dict() for block in chain] + suffix
        full = self._fetch_range(onion, 0, remote_height)
        if full is not None:
            return full
        return self._fetch_whole(onion)

    def broadcast_tx(self, tx):
        self._map_peers(
            lambda onion: self.on_peer(onion, "POST", "/transaction", body=tx))

    def broadcast_block(self, block_dict):
        self._map_peers(
            lambda onion: self.on_peer(onion, "POST", "/block", body=block_dict))

    def broadcast_chain(self, block_dicts):
        body = {"blocks": block_dicts}
        self._map_peers(
            lambda onion: self.on_peer(onion, "POST", "/chain", body=body))

    def on_local_tx(self, tx):
        self.seen_txs.add(self.blockchain.tx_id(tx))
        self.broadcast_tx(tx)

    def _probe_peer(self, onion):
        """Gather a peer's chain state and exchange peers/transactions."""
        if time.time() < self._state(onion)["backoff_until"]:
            return None
        info = self.on_peer(onion, "GET", "/info")
        if not info:
            reason = self._last_request_error(onion) or "no /info response"
            self._note_fail(onion, reason)
            return None
        self._note_ok(onion, info.get("height"))

        if info.get("onion"):
            self.add_peer(info["onion"])

        remote_id = info.get("network_id")
        if remote_id and remote_id != network_id():
            self._note_fail(onion,
                            "incompatible network config "
                            f"(network_id {remote_id[:12]}... != "
                            f"{network_id()[:12]}...)", backoff=False)
            return None

        remote_activation = info.get("bech32_activation")
        if remote_activation is not None and remote_activation != BECH32_ACTIVATION:
            logger.warning(
                "peer %s uses bech32_activation=%s (local %s); "
                "upgrade configs must agree",
                onion, remote_activation, BECH32_ACTIVATION)

        if self.my_onion:
            self.on_peer(onion, "POST", "/peers", body={"peers": [self.my_onion]})

        remote_peers = self.on_peer(onion, "GET", "/peers")
        if remote_peers:
            for peer in remote_peers.get("peers", []):
                self.add_peer(peer)

        pool = self.on_peer(onion, "GET", "/txpool")
        transactions = []
        if pool and isinstance(pool.get("transactions"), list):
            transactions = pool["transactions"]

        return {
            "onion": onion,
            "height": info.get("height"),
            "tip": info.get("tip"),
            "genesis": info.get("genesis"),
            "transactions": transactions,
        }

    def _safe_probe_peer(self, onion):
        try:
            return self._probe_peer(onion)
        except Exception:
            logger.exception("sync: peer %s... unexpected probe error",
                             onion[:12])
            self._note_fail(onion, "unexpected probe error")
            return None

    def _ingest_txpool(self, transactions):
        for tx in transactions:
            try:
                txid = self.blockchain.tx_id(tx)
            except (KeyError, TypeError, ValueError):
                continue
            if txid in self.seen_txs or self.blockchain.mempool_has(tx):
                continue
            ok = self.blockchain.add_transaction(
                tx.get("sender"),
                tx.get("receiver"),
                tx.get("amount"),
                tx.get("signature"),
                tx.get("nonce", 0),
                tx.get("memo"),
                version=tx.get("version"),
            )
            if ok:
                self.seen_txs.add(txid)
                self.broadcast_tx(tx)

    def _candidate_rank(self, candidate):
        """Lower ranks are better; None means the peer has nothing to adopt."""
        chain = self.blockchain.chain
        if not chain:
            return None
        local_height = len(chain)
        local_tip = chain[-1].hash
        local_genesis = chain[0].hash
        remote_height = candidate.get("height")
        remote_tip = candidate.get("tip")
        remote_genesis = candidate.get("genesis")
        if isinstance(remote_height, bool) or not isinstance(remote_height, int):
            return None
        if remote_tip is not None and not isinstance(remote_tip, str):
            return None
        if remote_genesis and remote_genesis != local_genesis:
            return None
        if remote_height > local_height:
            return (0, -remote_height, remote_tip or "")
        if remote_height == local_height and remote_height > 1 and remote_tip \
                and remote_tip < local_tip:
            return (1, 0, remote_tip)
        return None

    def _sync_suffix(self, onion, start, end, anchor_hash, state=None):
        """Stream blocks [start, end) and append each page to the chain.

        Returns the updated state on success, False when the peer served an
        invalid batch, or None when this peer cannot serve a usable suffix.
        """
        cursor = start
        first_page = True
        while cursor < end:
            limit = min(CHAIN_PAGE_LIMIT, end - cursor)
            page = self._chain_page(onion, cursor, limit)
            if page is None or page.get("legacy"):
                return None
            if page.get("from_index") != cursor:
                return None
            page_blocks = page["blocks"]
            if not page_blocks or len(page_blocks) > limit:
                return None
            if first_page and anchor_hash is not None:
                first = page_blocks[0]
                if first.get("index") != start \
                        or first.get("previous_hash") != anchor_hash:
                    return None
            first_page = False

            state = self.blockchain.sync_extend(page_blocks, state=state)
            if state is None:
                return False

            nxt = page.get("next_from")
            if nxt is None or nxt <= cursor:
                cursor += len(page_blocks)
            else:
                cursor = nxt
        return state

    def _after_adopt(self, onion, previous_height, blocks):
        logger.info("adopted chain from %s: height %d -> %d",
                    onion[:12], previous_height, len(blocks))
        self._note_ok(onion, max(len(blocks), self.blockchain.height))
        try:
            self.broadcast_chain(blocks)
            self.broadcast_block(blocks[-1])
        except Exception:
            logger.exception("sync: failed to broadcast adopted chain")

    def _sync_from_peer(self, candidate):
        onion = candidate["onion"]
        chain = self.blockchain.chain
        if not chain:
            return False
        local_height = len(chain)
        local_genesis = chain[0].hash
        local_tip = chain[-1].hash
        remote_height = candidate.get("height")
        remote_tip = candidate.get("tip")
        remote_genesis = candidate.get("genesis")

        if remote_height is None:
            self._note_fail(onion, "no height in /info", backoff=False)
            return False
        if remote_genesis and remote_genesis != local_genesis:
            self._note_fail(onion, "genesis mismatch", backoff=False)
            return False
        if remote_height < local_height:
            self._note_fail(
                onion,
                f"remote {remote_height} not taller than local {local_height}",
                backoff=False)
            return False

        if remote_height == local_height:
            if not (remote_height > 1 and remote_tip and local_tip
                    and remote_tip < local_tip):
                self._note_fail(onion, "equal height, remote tip not smaller",
                                backoff=False)
                return False
            blocks = self._fetch_range(onion, 0, remote_height)
            if blocks is None:
                self._note_fail(onion, "incomplete chain sync")
                return False
            if not self.blockchain.adopt_chain(blocks):
                self._note_fail(
                    onion,
                    f"chain rejected by adopt_chain "
                    f"(h {len(blocks)} vs {local_height})", backoff=False)
                return False
            self._after_adopt(onion, local_height, blocks)
            return True

        state = None
        if remote_genesis and remote_genesis == local_genesis:
            state = self._sync_suffix(
                onion, local_height, remote_height, local_tip)
        if state is False:
            self._note_fail(onion, "chain rejected during incremental sync",
                            backoff=False)
            return False
        if state is not None:
            blocks = [block.to_dict() for block in self.blockchain.chain]
            self._after_adopt(onion, local_height, blocks)
            return True

        # The peer cannot serve a suffix anchored at our tip (reorg or legacy).
        blocks = self._fetch_range(onion, 0, remote_height)
        if blocks is None:
            blocks = self._fetch_whole(onion)
        if blocks is None:
            self._note_fail(onion, "incomplete chain sync")
            return False
        if not self.blockchain.adopt_chain(blocks):
            self._note_fail(
                onion,
                f"chain rejected by adopt_chain "
                f"(h {len(blocks)} vs {local_height})", backoff=False)
            return False
        self._after_adopt(onion, local_height, blocks)
        return True

    def sync_once(self):
        """Probe all peers, then download a chain from one winner at a time."""
        if not self._sync_lock.acquire(blocking=False):
            logger.debug("sync: previous cycle still running")
            return
        try:
            candidates = [c for c in self._map_peers(self._safe_probe_peer)
                          if c]
            for candidate in candidates:
                self._ingest_txpool(candidate.get("transactions", []))

            adoptable = []
            for candidate in candidates:
                rank = self._candidate_rank(candidate)
                if rank is not None:
                    adoptable.append((rank, candidate))
            adoptable.sort(key=lambda item: item[0])

            for _, candidate in adoptable:
                onion = candidate["onion"]
                if time.time() < self._state(onion)["backoff_until"]:
                    continue
                try:
                    if self._sync_from_peer(candidate):
                        break
                except Exception:
                    logger.exception("sync: peer %s... unexpected error",
                                     onion[:12])
                    self._note_fail(onion, "unexpected sync error")
        finally:
            self._sync_lock.release()

    def sync_peer(self, onion):
        candidate = self._safe_probe_peer(onion)
        if not candidate:
            return False
        self._ingest_txpool(candidate.get("transactions", []))
        try:
            return self._sync_from_peer(candidate)
        except Exception:
            logger.exception("sync: peer %s... unexpected error", onion[:12])
            self._note_fail(onion, "unexpected sync error")
            return False

    def run(self):
        while True:
            try:
                self.sync_once()
            except Exception:
                pass
            time.sleep(self.sync_interval)