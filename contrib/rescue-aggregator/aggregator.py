#!/usr/bin/env python3
# Copyright (c) 2026 The Marscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Stateless HTTP batch aggregator for Marscoin Quantum Emergency Rescue (WO-015 / D-08).

Holders whose entire balance is on frozen legacy UTXOs after H_bg cannot pay the
0.01 MARS commitment burn from a legacy coin. Because MRC v1 commitments
(OP_RETURN <"MRC\\x01" || AID || SDP>) are hiding, this service can batch many
users' commitments into a single P2WPQH-funded transaction without learning any
secret, key, or destination address. It can only delay, never steal.

Endpoints:
  GET  /health          -> {"status": "ok", "pending": N, "batches_sent": M}
  POST /commit          -> body {"aid": "<64-hex>", "sdp": "<64-hex>"}
                           returns {"queued": true, "aid": ..., "sdp": ..., "pending": N}
                           or immediately flushes if pending >= --max-batch
  POST /flush           -> admin/operator localhost trigger to flush queued items

Requirements:
  - Python 3.9+ standard library only (zero third-party dependencies).
  - Connected to a synced marscoind descriptor wallet holding a small P2WPQH balance.
"""
from __future__ import annotations

import argparse
import base64
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import threading
import time
from collections import defaultdict, deque

HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
COMMIT_MAGIC = b"MRC\x01"
COMMIT_BURN_SATS = 1_000_000  # 0.01 MARS
COIN = 100_000_000


def build_mrc_script_hex(aid_hex: str, sdp_hex: str, root_hex: str) -> str:
    payload = COMMIT_MAGIC + bytes.fromhex(aid_hex) + bytes.fromhex(sdp_hex) + bytes.fromhex(root_hex)
    assert len(payload) == 100
    return (b"\x6a\x4c\x64" + payload).hex()


def validate_triple(obj: object) -> tuple[str, str, str]:
    if not isinstance(obj, dict):
        raise ValueError("JSON body must be an object")
    aid = obj.get("aid", "")
    sdp = obj.get("sdp", "")
    root = obj.get("root", "")
    if not isinstance(aid, str) or not HEX64_RE.match(aid):
        raise ValueError("aid must be a 64-character hex string")
    if not isinstance(sdp, str) or not HEX64_RE.match(sdp):
        raise ValueError("sdp must be a 64-character hex string")
    if not isinstance(root, str) or not HEX64_RE.match(root):
        raise ValueError("root must be a 64-character hex string")
    return aid.lower(), sdp.lower(), root.lower()


class RPCClient:
    def __init__(self, host: str, port: int, auth_header: str, wallet: str | None = None):
        self.host = host
        self.port = port
        self.auth_header = auth_header
        self.path = f"/wallet/{wallet}" if wallet else "/"

    def call(self, method: str, *params):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=60)
        body = json.dumps({"jsonrpc": "1.0", "id": 1, "method": method, "params": list(params)})
        conn.request("POST", self.path, body, {
            "Authorization": self.auth_header,
            "Content-Type": "application/json",
        })
        raw = conn.getresponse().read()
        conn.close()
        reply = json.loads(raw)
        if reply.get("error"):
            raise RuntimeError(f"RPC {method} error: {reply['error']}")
        return reply["result"]


class RateLimiter:
    def __init__(self, max_per_minute: int):
        self.max_per_minute = max_per_minute
        self.hits: dict[str, deque[float]] = defaultdict(deque)
        self.lock = threading.Lock()

    def allow(self, client_ip: str) -> bool:
        if self.max_per_minute <= 0:
            return True
        now = time.monotonic()
        with self.lock:
            q = self.hits[client_ip]
            while q and now - q[0] > 60.0:
                q.popleft()
            if len(q) >= self.max_per_minute:
                return False
            q.append(now)
            return True


def build_raw_batch_tx(rpc: RPCClient, triples: list[tuple[str, str, str]], burn_sats: int, fee_sats: int) -> str:
    """Build, sign, and broadcast a single P2WPQH-funded tx carrying N canonical MRC outputs."""
    total_burn = burn_sats * len(triples)
    unspent = rpc.call("listunspent", 1)
    # Only spend native P2WPQH outputs (witness v2) so this works both before and after H_bg.
    pq_utxos = [
        u for u in unspent
        if u.get("spendable") and u.get("scriptPubKey", "").startswith("5220")
    ]
    pq_utxos.sort(key=lambda u: int(round(float(u["amount"]) * COIN)), reverse=True)

    selected = []
    selected_sats = 0
    needed = total_burn + fee_sats
    for u in pq_utxos:
        selected.append({"txid": u["txid"], "vout": u["vout"]})
        selected_sats += int(round(float(u["amount"]) * COIN))
        if selected_sats >= needed:
            break
    if selected_sats < needed:
        raise RuntimeError(f"insufficient P2WPQH hot-wallet balance: have {selected_sats} sats, need {needed} sats")

    change_sats = selected_sats - total_burn - fee_sats
    # Serialize raw v2 transaction directly because createrawtransaction only accepts 1 data output.
    def compact_size(n: int) -> bytes:
        if n < 253:
            return bytes([n])
        if n <= 0xFFFF:
            return b"\xfd" + n.to_bytes(2, "little")
        return b"\xfe" + n.to_bytes(4, "little")

    outputs: list[tuple[int, bytes]] = [
        (burn_sats, bytes.fromhex(build_mrc_script_hex(aid, sdp, root)))
        for aid, sdp, root in triples
    ]
    if change_sats >= 546:
        change_addr = rpc.call("getnewpqaddress", "aggregator-change")["address"]
        change_spk = bytes.fromhex(rpc.call("getaddressinfo", change_addr)["scriptPubKey"])
        outputs.append((change_sats, change_spk))

    buf = bytearray()
    buf += (2).to_bytes(4, "little")
    buf += compact_size(len(selected))
    for inp in selected:
        buf += bytes.fromhex(inp["txid"])[::-1]
        buf += int(inp["vout"]).to_bytes(4, "little")
        buf += b"\x00"  # empty scriptSig
        buf += (0xFFFFFFFE).to_bytes(4, "little")
    buf += compact_size(len(outputs))
    for val, spk in outputs:
        buf += int(val).to_bytes(8, "little")
        buf += compact_size(len(spk)) + spk
    buf += (0).to_bytes(4, "little")  # locktime

    signed = rpc.call("signrawtransactionwithwallet", buf.hex())
    if not signed.get("complete"):
        raise RuntimeError(f"signing batch failed: {signed}")
    # Pass explicit maxburnamount covering the canonical MRC v1 commitment burns.
    return rpc.call("sendrawtransaction", signed["hex"], 0.10, f"{total_burn / COIN:.8f}")


class AggregatorState:
    def __init__(self, rpc: RPCClient | None, max_batch: int, burn_sats: int, fee_sats: int, dry_run: bool):
        self.rpc = rpc
        self.max_batch = max_batch
        self.burn_sats = burn_sats
        self.fee_sats = fee_sats
        self.dry_run = dry_run
        self.lock = threading.Lock()
        self.queue: list[tuple[str, str, str]] = []
        self.seen: set[tuple[str, str, str]] = set()
        self.batches_sent = 0
        self.last_txid: str | None = None

    def enqueue(self, aid: str, sdp: str, root: str) -> dict:
        with self.lock:
            triple = (aid, sdp, root)
            duplicate = triple in self.seen
            if not duplicate:
                self.seen.add(triple)
                self.queue.append(triple)
            should_flush = len(self.queue) >= self.max_batch
            pending = len(self.queue)
        txid = None
        if should_flush:
            flushed = self.flush()
            txid = flushed.get("txid")
            pending = flushed.get("pending", 0)
        return {"queued": not duplicate, "duplicate": duplicate, "aid": aid, "sdp": sdp, "root": root, "pending": pending, "txid": txid}

    def flush(self) -> dict:
        with self.lock:
            if not self.queue:
                return {"flushed": 0, "pending": 0, "txid": None}
            batch = self.queue[:self.max_batch]
            del self.queue[:self.max_batch]
            for p in batch:
                self.seen.discard(p)
        try:
            if self.dry_run or self.rpc is None:
                txid = "dry-run-" + batch[0][0][:16]
            else:
                txid = build_raw_batch_tx(self.rpc, batch, self.burn_sats, self.fee_sats)
        except Exception:
            with self.lock:
                for p in reversed(batch):
                    self.queue.insert(0, p)
                    self.seen.add(p)
            raise
        with self.lock:
            self.batches_sent += 1
            self.last_txid = txid
            return {"flushed": len(batch), "pending": len(self.queue), "txid": txid}


def make_handler(state: AggregatorState, limiter: RateLimiter):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, payload: dict) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/health":
                with state.lock:
                    self._send(200, {
                        "status": "ok",
                        "pending": len(state.queue),
                        "batches_sent": state.batches_sent,
                        "last_txid": state.last_txid,
                    })
                return
            self._send(404, {"error": "not found"})

        def do_POST(self) -> None:
            if self.path == "/flush":
                if self.client_address[0] not in ("127.0.0.1", "::1"):
                    self._send(403, {"error": "flush restricted to localhost"})
                    return
                try:
                    self._send(200, state.flush())
                except Exception as exc:
                    self._send(500, {"error": str(exc)})
                return

            if self.path != "/commit":
                self._send(404, {"error": "not found"})
                return

            if not limiter.allow(self.client_address[0]):
                self._send(429, {"error": "rate limit exceeded"})
                return

            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 4096:
                self._send(400, {"error": "invalid body length"})
                return
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                aid, sdp, root = validate_triple(body)
                result = state.enqueue(aid, sdp, root)
                self._send(200, result)
            except ValueError as exc:
                self._send(400, {"error": str(exc)})
            except Exception as exc:
                self._send(500, {"error": str(exc)})

        def log_message(self, fmt: str, *args) -> None:
            # Avoid logging sensitive request details; keep concise operational stderr output.
            pass

    return Handler


def load_auth(args: argparse.Namespace) -> str:
    if args.rpccookie:
        cookie = open(args.rpccookie, "r", encoding="utf-8").read().strip()
        return "Basic " + base64.b64encode(cookie.encode("utf-8")).decode("ascii")
    user = args.rpcuser or os.environ.get("MARSCOIN_RPC_USER", "")
    pw = args.rpcpassword or os.environ.get("MARSCOIN_RPC_PASSWORD", "")
    return "Basic " + base64.b64encode(f"{user}:{pw}".encode("utf-8")).decode("ascii")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bind", default="127.0.0.1", help="HTTP listen address")
    ap.add_argument("--port", type=int, default=8787, help="HTTP listen port")
    ap.add_argument("--rpchost", default="127.0.0.1")
    ap.add_argument("--rpcport", type=int, default=8332)
    ap.add_argument("--rpccookie", help="Path to marscoind .cookie file")
    ap.add_argument("--rpcuser", default="")
    ap.add_argument("--rpcpassword", default="")
    ap.add_argument("--rpcwallet", default=None)
    ap.add_argument("--max-batch", type=int, default=50, help="Max MRC outputs per batched tx")
    ap.add_argument("--flush-interval", type=int, default=60, help="Seconds between automatic flushes")
    ap.add_argument("--burn-sats", type=int, default=COMMIT_BURN_SATS)
    ap.add_argument("--fee-sats", type=int, default=200_000, help="Flat tx fee in sats per batch tx")
    ap.add_argument("--rate-limit", type=int, default=10, help="Max POST /commit per IP per minute (0=off)")
    ap.add_argument("--dry-run", action="store_true", help="Accept and batch without calling marscoind")
    args = ap.parse_args()

    rpc = None if args.dry_run else RPCClient(args.rpchost, args.rpcport, load_auth(args), args.rpcwallet)
    state = AggregatorState(rpc, args.max_batch, args.burn_sats, args.fee_sats, args.dry_run)
    limiter = RateLimiter(args.rate_limit)

    def periodic_flush() -> None:
        while True:
            time.sleep(args.flush_interval)
            try:
                res = state.flush()
                if res["flushed"]:
                    print(f"flushed {res['flushed']} commitments -> {res['txid']}", flush=True)
            except Exception as exc:
                print(f"flush error: {exc}", flush=True)

    threading.Thread(target=periodic_flush, daemon=True).start()
    server = ThreadingHTTPServer((args.bind, args.port), make_handler(state, limiter))
    print(f"rescue-aggregator listening on {args.bind}:{args.port} (max_batch={args.max_batch}, dry_run={args.dry_run})", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
