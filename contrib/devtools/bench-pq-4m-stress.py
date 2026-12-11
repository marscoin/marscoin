#!/usr/bin/env python3
# Copyright (c) 2026 The Marscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Reproducible WO-024 (MQ-28) full-block 4M PQ & 100k RescueDB stress benchmark.

Measures:
  A. SLH-DSA-SHA2-128s wallet signing scaling (1 / 10 / 49 P2WPQH inputs) and
     mempool serialization / RAM usage for pure-P2WPQH transactions.
  B. Sigcache-cold (-maxsigcachesize=0) verification scaling across -par threads
     for consecutive ~3.95M WU (10 x 49-in = 490 SLH-DSA inputs/block) pure-P2WPQH
     blocks, plus multi-block reorg disconnect/reconnect latency.
  C. P2P block relay latency (warm-mempool BIP-152 compact block vs cold-mempool
     full block) and fresh 2-node IBD duration.
  D. RescueDB LevelDB performance at 100,000+ indexed MRC v1 commitments:
     ingest throughput, incremental ApplyBlock at 100k, 10-block reorg RevertBlock,
     getrescuecommitment hit/miss latency (p50/p95/p99), on-disk size, clean
     restart fast path, and full wipe-and-replay SyncRescueDB recovery.

Usage example:
  python3 contrib/devtools/bench-pq-4m-stress.py --pq-blocks 4 --rescue-commitments 100000
  # Overnight full-cluster scale run (~98,000 real PQ spends):
  python3 contrib/devtools/bench-pq-4m-stress.py --pq-blocks 200 --sign-workers 14
"""
from __future__ import annotations

import argparse
import concurrent.futures
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "test" / "functional"))

from test_framework.authproxy import AuthServiceProxy  # noqa: E402
from test_framework.blocktools import create_block, create_coinbase  # noqa: E402
from test_framework.messages import COIN, CTxOut  # noqa: E402
from test_framework.script import CScript, OP_RETURN  # noqa: E402


MRC_V1_MAGIC = b"MRC\x01"
COMMIT_BURN_SATS = 1_000_000  # 0.01 MARS (D-08)


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def dir_size_bytes(path: Path) -> int:
    total = 0
    if not path.exists():
        return 0
    for root, _dirs, files in os.walk(path):
        for fname in files:
            fpath = Path(root) / fname
            try:
                total += fpath.stat().st_size
            except OSError:
                pass
    return total


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(sorted_vals) - 1)
    return sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f)


class ManagedNode:
    def __init__(self, marscoind: Path, datadir: Path, extra_args: list[str] | None = None) -> None:
        self.marscoind = marscoind
        self.datadir = datadir
        self.extra_args = list(extra_args or [])
        self.rpc_port = find_free_port()
        self.p2p_port = find_free_port()
        self.proc: subprocess.Popen[bytes] | None = None
        self.cookie: str = ""

    def start(self, timeout: float = 120.0) -> float:
        self.datadir.mkdir(parents=True, exist_ok=True)
        cookie_path = self.datadir / "regtest" / ".cookie"
        if cookie_path.exists():
            cookie_path.unlink()
        bind_args = [] if "-listen=0" in self.extra_args else ["-bind=127.0.0.1"]
        cmd = [
            str(self.marscoind),
            "-regtest",
            f"-datadir={self.datadir}",
            f"-rpcport={self.rpc_port}",
            f"-port={self.p2p_port}",
            "-rpcbind=127.0.0.1",
            "-rpcallowip=127.0.0.1",
            *bind_args,
            "-server=1",
            "-discover=0",
            "-dnsseed=0",
            "-fixedseeds=0",
            "-listenonion=0",
            "-rpcthreads=32",
            "-rpcservertimeout=600",
            "-testactivationheight=pqwitness@1",
            "-testactivationheight=rescue@1",
            *self.extra_args,
        ]
        t0 = time.perf_counter()
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        deadline = t0 + timeout
        while time.perf_counter() < deadline:
            if self.proc.poll() is not None:
                stderr = self.proc.stderr.read().decode("utf-8", errors="replace") if self.proc.stderr else ""
                raise RuntimeError(f"marscoind exited early ({self.proc.returncode}): {stderr}")
            if cookie_path.exists():
                try:
                    raw = cookie_path.read_text(encoding="utf-8").strip()
                    if ":" in raw:
                        self.cookie = raw
                        cli = self.rpc(timeout=10)
                        cli.getblockcount()
                        return time.perf_counter() - t0
                except Exception:
                    pass
            time.sleep(0.05)
        raise TimeoutError(f"Timed out waiting for marscoind RPC on port {self.rpc_port}")

    def rpc(self, wallet: str | None = None, timeout: int = 600) -> AuthServiceProxy:
        suffix = f"/wallet/{wallet}" if wallet else ""
        return AuthServiceProxy(f"http://{self.cookie}@127.0.0.1:{self.rpc_port}{suffix}", timeout=timeout)

    def stop(self, timeout: float = 60.0) -> None:
        if self.proc is None:
            return
        try:
            if self.proc.poll() is None and self.cookie:
                self.rpc(timeout=15).stop()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=10)
        finally:
            if self.proc.stderr:
                self.proc.stderr.close()
            self.proc = None


def build_mrc_v1_script(aid: bytes, sdp: bytes, root: bytes | None = None) -> CScript:
    if root is None:
        root = hashlib.sha256(b"wo024-root:" + aid).digest()
    assert len(aid) == 32 and len(sdp) == 32 and len(root) == 32
    payload = MRC_V1_MAGIC + aid + sdp + root
    # Canonical OP_RETURN + OP_PUSHDATA1 + 0x64 + payload (103 bytes total)
    return CScript([OP_RETURN, payload])


def run_rescue_benchmark(
    marscoind: Path,
    workroot: Path,
    total_commitments: int,
    per_block: int,
    lookup_count: int,
) -> dict[str, Any]:
    print(f"\n=== Phase D: RescueDB {total_commitments:,}-commitment benchmark ===", flush=True)
    rdir = workroot / "rescue_node"
    node = ManagedNode(marscoind, rdir, extra_args=["-disablewallet", "-listen=0", "-connect=0"])
    node.start()
    try:
        rpc = node.rpc()
        genesis_hash = rpc.getblockhash(0)
        prev_hash = int(genesis_hash, 16)
        cur_time = int(rpc.getblockheader(genesis_hash)["time"]) + 150

        aids_hex: list[str] = []
        block_hashes: list[str] = []
        block_times_ms: list[float] = []
        remaining = total_commitments
        height = 1
        idx = 0

        t_ingest_start = time.perf_counter()
        while remaining > 0:
            subsidy = (50 * COIN) >> (height // 150)
            max_fit = max(1, (subsidy // COMMIT_BURN_SATS) - 1)
            batch = min(remaining, per_block, max_fit)
            cb = create_coinbase(height)
            cb.vout[0].nValue = subsidy - batch * COMMIT_BURN_SATS
            for _ in range(batch):
                tag = idx.to_bytes(8, "little")
                aid = hashlib.sha256(b"wo024-aid:" + tag).digest()
                sdp = hashlib.sha256(b"wo024-sdp:" + tag).digest()
                cb.vout.append(CTxOut(COMMIT_BURN_SATS, build_mrc_v1_script(aid, sdp)))
                if idx % max(1, total_commitments // 2000) == 0:
                    aids_hex.append(aid.hex())
                idx += 1
            cb.rehash()
            blk = create_block(prev_hash, cb, cur_time)
            blk.solve()
            blk_hex = blk.serialize().hex()

            tb0 = time.perf_counter()
            res = rpc.submitblock(blk_hex)
            tb_ms = (time.perf_counter() - tb0) * 1000.0
            if res is not None:
                raise RuntimeError(f"submitblock failed at height {height}: {res}")
            block_times_ms.append(tb_ms)
            block_hashes.append(blk.hash)
            prev_hash = blk.sha256
            cur_time += 150
            remaining -= batch
            height += 1

        ingest_total_s = time.perf_counter() - t_ingest_start
        assert rpc.getblockcount() == len(block_hashes)

        # Incremental block adding 1,000 new commitments on top of 100k stored AIDs
        inc_batch = min(1000, ((50 * COIN) >> (height // 150)) // COMMIT_BURN_SATS - 1)
        cb_inc = create_coinbase(height)
        cb_inc.vout[0].nValue = ((50 * COIN) >> (height // 150)) - inc_batch * COMMIT_BURN_SATS
        for _ in range(inc_batch):
            tag = idx.to_bytes(8, "little")
            aid = hashlib.sha256(b"wo024-aid:" + tag).digest()
            sdp = hashlib.sha256(b"wo024-sdp:" + tag).digest()
            cb_inc.vout.append(CTxOut(COMMIT_BURN_SATS, build_mrc_v1_script(aid, sdp)))
            idx += 1
        cb_inc.rehash()
        blk_inc = create_block(prev_hash, cb_inc, cur_time)
        blk_inc.solve()
        t_inc = time.perf_counter()
        assert rpc.submitblock(blk_inc.serialize().hex()) is None
        inc_apply_ms = (time.perf_counter() - t_inc) * 1000.0
        block_hashes.append(blk_inc.hash)

        # 10-block reorg (RevertBlock + ApplyBlock reconnect)
        reorg_depth = min(10, len(block_hashes))
        reorg_root = block_hashes[-reorg_depth]
        t_inv = time.perf_counter()
        rpc.invalidateblock(reorg_root)
        reorg_revert_ms = (time.perf_counter() - t_inv) * 1000.0
        t_rec = time.perf_counter()
        rpc.reconsiderblock(reorg_root)
        reorg_reconnect_ms = (time.perf_counter() - t_rec) * 1000.0

        # Lookup latency over persistent HTTP/1.1 connection (half hit, half miss)
        half = lookup_count // 2
        hit_times_ms: list[float] = []
        miss_times_ms: list[float] = []
        for i in range(half):
            h_aid = aids_hex[i % len(aids_hex)]
            tl0 = time.perf_counter()
            out = rpc.getrescuecommitment(h_aid)
            hit_times_ms.append((time.perf_counter() - tl0) * 1000.0)
            assert out["found"] is True, f"expected hit for {h_aid}"
        for i in range(half):
            m_aid = hashlib.sha256(b"wo024-miss:" + i.to_bytes(8, "little")).hexdigest()
            tl0 = time.perf_counter()
            out = rpc.getrescuecommitment(m_aid)
            miss_times_ms.append((time.perf_counter() - tl0) * 1000.0)
            assert out["found"] is False, f"expected miss for {m_aid}"
        hit_times_ms.sort()
        miss_times_ms.sort()

        node.stop()
        rescue_dir = rdir / "regtest" / "rescue"
        disk_bytes = dir_size_bytes(rescue_dir)

        # Clean restart fast path
        fast_restart_s = node.start()
        node.stop()

        # Full wipe-and-replay SyncRescueDB recovery
        shutil.rmtree(rescue_dir)
        replay_restart_s = node.start()
        sample = node.rpc().getrescuecommitment(aids_hex[0])
        assert sample["found"] is True
        assert node.rpc().getrescuecommitment(aids_hex[-1])["found"] is True
        disk_bytes_replayed = dir_size_bytes(rescue_dir)
        node.stop()

        first10 = block_times_ms[: min(10, len(block_times_ms))]
        last10 = block_times_ms[-min(10, len(block_times_ms)) :]
        result = {
            "total_commitments_indexed": idx,
            "base_commitments": total_commitments,
            "blocks_mined": len(block_hashes),
            "commitments_per_block": per_block,
            "ingest_total_s": round(ingest_total_s, 3),
            "ingest_rate_per_s": round(total_commitments / max(ingest_total_s, 1e-6), 1),
            "first_10_blocks_mean_ms": round(statistics.mean(first10), 2),
            "last_10_blocks_mean_ms": round(statistics.mean(last10), 2),
            "max_block_apply_ms": round(max(block_times_ms), 2),
            "incremental_block_commitments": inc_batch,
            "incremental_apply_at_100k_ms": round(inc_apply_ms, 2),
            "reorg_depth_blocks": reorg_depth,
            "reorg_revert_ms": round(reorg_revert_ms, 2),
            "reorg_reconnect_ms": round(reorg_reconnect_ms, 2),
            "lookup_hits": {
                "count": len(hit_times_ms),
                "mean_ms": round(statistics.mean(hit_times_ms), 3),
                "p50_ms": round(percentile(hit_times_ms, 50), 3),
                "p95_ms": round(percentile(hit_times_ms, 95), 3),
                "p99_ms": round(percentile(hit_times_ms, 99), 3),
            },
            "lookup_misses": {
                "count": len(miss_times_ms),
                "mean_ms": round(statistics.mean(miss_times_ms), 3),
                "p50_ms": round(percentile(miss_times_ms, 50), 3),
                "p95_ms": round(percentile(miss_times_ms, 95), 3),
                "p99_ms": round(percentile(miss_times_ms, 99), 3),
            },
            "disk_bytes": disk_bytes,
            "disk_mib": round(disk_bytes / (1024 * 1024), 2),
            "disk_mib_after_replay": round(disk_bytes_replayed / (1024 * 1024), 2),
            "bytes_per_commitment": round(disk_bytes / max(idx, 1), 1),
            "clean_restart_s": round(fast_restart_s, 3),
            "full_wipe_sync_replay_s": round(replay_restart_s, 3),
        }
        print(
            f"  Indexed {idx:,} MRC v1 commitments in {len(block_hashes)} blocks "
            f"({ingest_total_s:.2f}s, {result['ingest_rate_per_s']:,.0f}/s); "
            f"disk={result['disk_mib']:.2f} MiB ({result['bytes_per_commitment']} B/commit); "
            f"inc +{inc_batch}ms={inc_apply_ms:.1f}ms; reorg-{reorg_depth} revert={reorg_revert_ms:.1f}ms; "
            f"hit p50={result['lookup_hits']['p50_ms']:.3f}ms p99={result['lookup_hits']['p99_ms']:.3f}ms; "
            f"wipe+replay={replay_restart_s:.2f}s",
            flush=True,
        )
        return result
    finally:
        node.stop()
        shutil.rmtree(rdir, ignore_errors=True)


def run_pq_block_benchmark(
    marscoind: Path,
    workroot: Path,
    pq_blocks: int,
    txs_per_block: int,
    inputs_per_tx: int,
    sign_workers: int,
    par_list: list[int],
) -> dict[str, Any]:
    total_txs = pq_blocks * txs_per_block
    total_inputs = total_txs * inputs_per_tx
    print(
        f"\n=== Phase A: Generating {pq_blocks} pure-P2WPQH ~3.95M WU blocks "
        f"({total_txs} txs x {inputs_per_tx} inputs = {total_inputs:,} SLH-DSA sigs, "
        f"{sign_workers} parallel signing wallets) ===",
        flush=True,
    )

    common_args = [
        "-keypool=5",
        "-minrelaytxfee=0.00001",
        "-mintxfee=0.00001",
        "-fallbackfee=0.00001",
        "-maxmempool=1024",
    ]
    n0_dir = workroot / "pq_gen"
    base_dir = workroot / "pq_base_snapshot"
    node0 = ManagedNode(marscoind, n0_dir, extra_args=common_args)
    node0.start()

    signing_scaling: list[dict[str, Any]] = []
    mempool_metrics: dict[str, Any] = {}
    block_stats: list[dict[str, Any]] = []
    pq_block_hexes: list[str] = []
    pq_block_hashes: list[str] = []
    pq_block_tx_hexes: list[list[str]] = []
    signed_tx_hexes_by_block: list[list[str]] = [[] for _ in range(pq_blocks)]
    base_height = 0

    try:
        root_rpc = node0.rpc()
        root_rpc.createwallet("miner", False, False, "", False, True, False)
        miner = node0.rpc("miner")
        miner_addr = miner.getnewaddress("coinbase", "bech32")

        # Ensure ample mature subsidy (0.01 MARS per PQ UTXO)
        needed_mars = (total_inputs + 100) * 0.01 + total_txs * 0.01 + 50.0
        mature_blocks = max(25, int(needed_mars / 25.0) + 10)
        init_blocks = 100 + mature_blocks
        root_rpc.generatetoaddress(init_blocks, miner_addr)

        # --- Sub-test A1: Single-threaded SLH-DSA wallet signing scaling (1 / 10 / 49 inputs) ---
        root_rpc.createwallet("scale", False, False, "", False, True, False)
        scale_rpc = node0.rpc("scale")
        scale_addrs = [scale_rpc.getnewpqaddress("s")["address"] for _ in range(inputs_per_tx)]
        scale_dest = scale_rpc.getnewpqaddress("d")["address"]
        utxo_val = Decimal("0.01000000")

        for count in (1, 10, inputs_per_tx):
            # Fund `count` distinct confirmed P2WPQH UTXOs (distinct addresses per tx)
            cur_addrs = scale_addrs[:count]
            cur_addr_set = set(cur_addrs)
            outputs: list[dict[str, Any]] = [{addr: utxo_val} for addr in cur_addrs]
            raw_fund = miner.createrawtransaction([], outputs)
            funded = miner.fundrawtransaction(raw_fund, {"fee_rate": 1, "change_type": "bech32"})
            signed_fund = miner.signrawtransactionwithwallet(funded["hex"])
            assert signed_fund["complete"]
            ftxid = root_rpc.sendrawtransaction(signed_fund["hex"])
            root_rpc.generatetoaddress(1, miner_addr)

            # Build spend of exactly `count` P2WPQH inputs -> 1 P2WPQH output
            ftx = root_rpc.getrawtransaction(ftxid, True, root_rpc.getbestblockhash())
            ins = []
            in_sum = Decimal(0)
            for vout in ftx["vout"]:
                if vout["scriptPubKey"].get("address") in cur_addr_set:
                    ins.append({"txid": ftxid, "vout": vout["n"]})
                    in_sum += Decimal(str(vout["value"]))
            assert len(ins) == count, f"expected {count} UTXOs, got {len(ins)}"
            est_fee = Decimal(str(round(max(0.0001, count * 0.00004), 8)))
            raw_spend = scale_rpc.createrawtransaction(ins, {scale_dest: in_sum - est_fee})
            ts0 = time.perf_counter()
            signed_spend = scale_rpc.signrawtransactionwithwallet(raw_spend)
            ts_s = time.perf_counter() - ts0
            assert signed_spend["complete"]
            decoded = root_rpc.decoderawtransaction(signed_spend["hex"])
            signing_scaling.append({
                "inputs": count,
                "sign_total_s": round(ts_s, 3),
                "ms_per_input": round((ts_s * 1000.0) / count, 1),
                "tx_size_bytes": decoded["size"],
                "tx_vsize": decoded["vsize"],
                "tx_weight_wu": decoded["weight"],
            })
            print(
                f"  Sign scaling {count:2d}-in P2WPQH: {ts_s:.3f}s "
                f"({(ts_s * 1000.0) / count:.1f} ms/in), "
                f"weight={decoded['weight']:,} WU, size={decoded['size']:,} B",
                flush=True,
            )
            # Clear scale UTXOs by broadcasting and mining 1 block
            root_rpc.sendrawtransaction(signed_spend["hex"])
            root_rpc.generatetoaddress(1, miner_addr)
        root_rpc.unloadwallet("scale")

        # --- Sub-test A2: Create worker wallets & fan out all confirmed P2WPQH UTXOs ---
        worker_count = min(sign_workers, total_txs)
        worker_names = [f"w{i}" for i in range(worker_count)]
        worker_addrs: dict[str, list[str]] = {}
        worker_dests: dict[str, str] = {}
        for wname in worker_names:
            root_rpc.createwallet(wname, False, False, "", False, True, False)

        def init_worker_addrs(wname: str) -> tuple[str, list[str], str]:
            wrpc = node0.rpc(wname, timeout=600)
            addrs = [wrpc.getnewpqaddress("in")["address"] for _ in range(inputs_per_tx)]
            dest = wrpc.getnewpqaddress("out")["address"]
            return wname, addrs, dest

        with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as pool:
            for wname, addrs, dest in pool.map(init_worker_addrs, worker_names):
                worker_addrs[wname] = addrs
                worker_dests[wname] = dest

        # Assign each (block_idx, tx_idx) a worker wallet and fund its `inputs_per_tx` UTXOs
        jobs: list[tuple[int, int, str, list[dict[str, Any]], Decimal]] = []
        pending_fanouts: list[tuple[int, int, str, str]] = []
        fee_per_tx = Decimal(str(round(max(0.0005, inputs_per_tx * 0.00004), 8)))

        for b_idx in range(pq_blocks):
            for t_idx in range(txs_per_block):
                seq = b_idx * txs_per_block + t_idx
                wname = worker_names[seq % worker_count]
                addrs = worker_addrs[wname]
                outs = [{addrs[k % len(addrs)]: utxo_val} for k in range(inputs_per_tx)]
                raw_f = miner.createrawtransaction([], outs)
                funded_f = miner.fundrawtransaction(raw_f, {"fee_rate": 1, "change_type": "bech32"})
                signed_f = miner.signrawtransactionwithwallet(funded_f["hex"])
                assert signed_f["complete"]
                ftxid = root_rpc.sendrawtransaction(signed_f["hex"])
                pending_fanouts.append((b_idx, t_idx, wname, ftxid))
                if len(pending_fanouts) % 15 == 0:
                    bhash = root_rpc.generatetoaddress(1, miner_addr)[0]
                    for pb, pt, pw, ptxid in pending_fanouts:
                        addr_set = set(worker_addrs[pw])
                        ftx = root_rpc.getrawtransaction(ptxid, True, bhash)
                        ins = [
                            {"txid": ptxid, "vout": v["n"]}
                            for v in ftx["vout"]
                            if v["scriptPubKey"].get("address") in addr_set
                        ]
                        assert len(ins) == inputs_per_tx
                        jobs.append((pb, pt, pw, ins, utxo_val * inputs_per_tx))
                    pending_fanouts.clear()

        if pending_fanouts:
            bhash = root_rpc.generatetoaddress(1, miner_addr)[0]
            for pb, pt, pw, ptxid in pending_fanouts:
                addr_set = set(worker_addrs[pw])
                ftx = root_rpc.getrawtransaction(ptxid, True, bhash)
                ins = [
                    {"txid": ptxid, "vout": v["n"]}
                    for v in ftx["vout"]
                    if v["scriptPubKey"].get("address") in addr_set
                ]
                assert len(ins) == inputs_per_tx
                jobs.append((pb, pt, pw, ins, utxo_val * inputs_per_tx))
            pending_fanouts.clear()

        base_height = root_rpc.getblockcount()
        assert root_rpc.getmempoolinfo()["size"] == 0

        # Snapshot pristine base chainstate/blocks/rescue (without wallets) for Phase B/C replay
        node0.stop()
        shutil.copytree(
            n0_dir / "regtest",
            base_dir / "regtest",
            ignore=shutil.ignore_patterns("wallets", "debug.log", ".cookie", ".lock", "mempool.dat", "settings.json"),
        )
        node0.start()
        root_rpc = node0.rpc()
        loaded_wallets = set(root_rpc.listwallets())
        for wname in ["miner", *worker_names]:
            if wname not in loaded_wallets:
                root_rpc.loadwallet(wname)

        # --- Sub-test A3: Parallel SLH-DSA signing across worker wallets ---
        def sign_one(job: tuple[int, int, str, list[dict[str, Any]], Decimal]) -> tuple[int, int, str, float]:
            jb, jt, jw, jins, jsum = job
            wrpc = node0.rpc(jw, timeout=600)
            raw = wrpc.createrawtransaction(jins, {worker_dests[jw]: jsum - fee_per_tx})
            t0 = time.perf_counter()
            signed = wrpc.signrawtransactionwithwallet(raw)
            dt = time.perf_counter() - t0
            assert signed["complete"], f"incomplete signing for {jw} ({jb},{jt})"
            return jb, jt, signed["hex"], dt

        # Group jobs per wallet so each thread owns one wallet cleanly (zero cs_wallet contention)
        jobs_by_wallet: dict[str, list[tuple[int, int, str, list[dict[str, Any]], Decimal]]] = {
            w: [] for w in worker_names
        }
        for job in jobs:
            jobs_by_wallet[job[2]].append(job)

        def run_wallet_queue(wjobs: list[tuple[int, int, str, list[dict[str, Any]], Decimal]]) -> list[tuple[int, int, str, float]]:
            return [sign_one(j) for j in wjobs]

        t_sign_wall0 = time.perf_counter()
        per_tx_sign_s: list[float] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as pool:
            futures = [pool.submit(run_wallet_queue, jobs_by_wallet[w]) for w in worker_names if jobs_by_wallet[w]]
            for fut in concurrent.futures.as_completed(futures):
                for jb, jt, tx_hex, dt in fut.result():
                    signed_tx_hexes_by_block[jb].append(tx_hex)
                    per_tx_sign_s.append(dt)
        sign_wall_s = time.perf_counter() - t_sign_wall0
        print(
            f"  Parallel signed {total_txs} txs ({total_inputs:,} SLH-DSA sigs) in {sign_wall_s:.2f}s wall "
            f"({total_inputs / max(sign_wall_s, 1e-6):.1f} sig/s aggregate, "
            f"mean {statistics.mean(per_tx_sign_s):.2f}s/tx)",
            flush=True,
        )

        # --- Sub-test A4: Mempool admission & RAM usage ---
        tx_hex_by_txid: dict[str, str] = {}
        t_mp0 = time.perf_counter()
        for b_idx in range(pq_blocks):
            for tx_hex in signed_tx_hexes_by_block[b_idx]:
                txid = root_rpc.sendrawtransaction(tx_hex)
                tx_hex_by_txid[txid] = tx_hex
        mp_accept_s = time.perf_counter() - t_mp0
        mp_info = root_rpc.getmempoolinfo()
        avg_vbytes = mp_info["bytes"] / max(mp_info["size"], 1)
        avg_ram_bytes = mp_info["usage"] / max(mp_info["size"], 1)
        mempool_metrics = {
            "tx_count": mp_info["size"],
            "total_pq_inputs": total_inputs,
            "accept_total_s": round(mp_accept_s, 3),
            "accept_ms_per_tx": round((mp_accept_s * 1000.0) / max(mp_info["size"], 1), 2),
            "mempool_vbytes": mp_info["bytes"],
            "mempool_usage_bytes": mp_info["usage"],
            "mempool_usage_mib": round(mp_info["usage"] / (1024 * 1024), 2),
            "ram_bytes_per_49in_tx": round(avg_ram_bytes, 1),
            "ram_bytes_per_pq_input": round(mp_info["usage"] / max(total_inputs, 1), 1),
            "projected_10k_1in_pq_txs_mib": round((10_000 * (mp_info["usage"] / max(total_inputs, 1) + 1200)) / (1024 * 1024), 1),
            "projected_10k_49in_pq_txs_gib": round((10_000 * avg_ram_bytes) / (1024 ** 3), 2),
            "parallel_sign_wall_s": round(sign_wall_s, 2),
            "parallel_sign_workers": worker_count,
            "parallel_sign_rate_sig_s": round(total_inputs / max(sign_wall_s, 1e-6), 2),
        }
        print(
            f"  Mempool accepted {mp_info['size']} x {inputs_per_tx}-in txs ({total_inputs:,} PQ inputs) in {mp_accept_s:.2f}s; "
            f"usage={mempool_metrics['mempool_usage_mib']:.2f} MiB "
            f"({mempool_metrics['ram_bytes_per_pq_input']:,.0f} B/input)",
            flush=True,
        )

        # --- Sub-test A5: Mine consecutive full ~3.95M WU pure-P2WPQH blocks ---
        for b_idx in range(pq_blocks):
            tm0 = time.perf_counter()
            bhash = root_rpc.generatetoaddress(1, miner_addr)[0]
            tm_ms = (time.perf_counter() - tm0) * 1000.0
            binfo = root_rpc.getblock(bhash, 1)
            bhex = root_rpc.getblock(bhash, 0)
            pq_block_hashes.append(bhash)
            pq_block_hexes.append(bhex)
            pq_block_tx_hexes.append([tx_hex_by_txid[t] for t in binfo["tx"][1:]])
            n_pq_txs = binfo["nTx"] - 1
            block_stats.append({
                "height": binfo["height"],
                "hash": bhash,
                "nTx": binfo["nTx"],
                "pq_txs": n_pq_txs,
                "pq_inputs": n_pq_txs * inputs_per_tx,
                "size_bytes": binfo["size"],
                "strippedsize_bytes": binfo["strippedsize"],
                "weight_wu": binfo["weight"],
                "fill_pct": round(100.0 * binfo["weight"] / 4_000_000.0, 2),
                "mine_ms": round(tm_ms, 2),
            })
            print(
                f"  Block {b_idx + 1}/{pq_blocks} (h={binfo['height']}): "
                f"weight={binfo['weight']:,} WU ({100.0 * binfo['weight'] / 4_000_000.0:.2f}%), "
                f"size={binfo['size']:,} B, pq_txs={n_pq_txs}, pq_inputs={n_pq_txs * inputs_per_tx}, "
                f"mine={tm_ms:.1f}ms",
                flush=True,
            )
        remaining_mp = root_rpc.getmempoolinfo()["size"]
        if remaining_mp != 0:
            print(f"  WARNING: {remaining_mp} txs left in mempool after {pq_blocks} blocks", flush=True)
    finally:
        node0.stop()
        shutil.rmtree(n0_dir, ignore_errors=True)

    # --- Phase B: Cold-sigcache verification scaling (-par = par_list) ---
    print(f"\n=== Phase B: Sigcache-cold (-maxsigcachesize=0) verification scaling: par={par_list} ===", flush=True)
    verify_scaling: list[dict[str, Any]] = []
    mean_inputs_per_block = statistics.mean(b["pq_inputs"] for b in block_stats)
    mean_weight_per_block = statistics.mean(b["weight_wu"] for b in block_stats)
    par1_mean_ms: float | None = None

    for par in par_list:
        vdir = workroot / f"pq_verify_par{par}"
        shutil.copytree(base_dir / "regtest", vdir / "regtest")
        vnode = ManagedNode(
            marscoind,
            vdir,
            extra_args=[
                "-disablewallet",
                "-listen=0",
                "-connect=0",
                f"-par={par}",
                "-maxsigcachesize=0",
            ],
        )
        vnode.start()
        try:
            vrpc = vnode.rpc()
            assert vrpc.getblockcount() == base_height
            per_blk_ms: list[float] = []
            for bhex in pq_block_hexes:
                tv0 = time.perf_counter()
                res = vrpc.submitblock(bhex)
                per_blk_ms.append((time.perf_counter() - tv0) * 1000.0)
                assert res is None, f"submitblock failed at par={par}: {res}"

            t_disc0 = time.perf_counter()
            vrpc.invalidateblock(pq_block_hashes[0])
            reorg_disc_ms = (time.perf_counter() - t_disc0) * 1000.0

            t_reconn0 = time.perf_counter()
            vrpc.reconsiderblock(pq_block_hashes[0])
            reorg_reconn_ms = (time.perf_counter() - t_reconn0) * 1000.0

            mean_ms = statistics.mean(per_blk_ms)
            if par == 1:
                par1_mean_ms = mean_ms
            speedup = (par1_mean_ms / mean_ms) if par1_mean_ms else 1.0
            ms_per_4m_wu = mean_ms * (4_000_000.0 / max(mean_weight_per_block, 1.0))
            entry = {
                "par": par,
                "blocks": len(per_blk_ms),
                "per_block_ms": [round(x, 2) for x in per_blk_ms],
                "mean_block_ms": round(mean_ms, 2),
                "max_block_ms": round(max(per_blk_ms), 2),
                "total_verify_s": round(sum(per_blk_ms) / 1000.0, 3),
                "effective_ms_per_slhdsa_input": round(mean_ms / max(mean_inputs_per_block, 1.0), 3),
                "effective_slhdsa_verifies_per_s": round((mean_inputs_per_block * 1000.0) / max(mean_ms, 1e-6), 1),
                "speedup_vs_par1": round(speedup, 2),
                "reorg_disconnect_all_ms": round(reorg_disc_ms, 2),
                "reorg_reconnect_all_ms": round(reorg_reconn_ms, 2),
                "projected_block_verify_s": {
                    f"{m}M_WU": round((ms_per_4m_wu * (m / 4.0)) / 1000.0, 3)
                    for m in (4, 8, 16, 32, 64, 128)
                },
            }
            verify_scaling.append(entry)
            print(
                f"  -par={par:2d}: mean={mean_ms:.1f}ms/block "
                f"(max={max(per_blk_ms):.1f}ms, {entry['effective_ms_per_slhdsa_input']:.3f} ms/sig, "
                f"{entry['effective_slhdsa_verifies_per_s']:,.0f} verify/s, speedup={speedup:.2f}x) | "
                f"reorg-{pq_blocks} disc={reorg_disc_ms:.1f}ms reconn={reorg_reconn_ms:.1f}ms",
                flush=True,
            )
        finally:
            vnode.stop()
            shutil.rmtree(vdir, ignore_errors=True)

    # --- Phase C: P2P compact-block relay & fresh 2-node IBD ---
    print("\n=== Phase C: P2P compact-block relay & fresh 2-node IBD ===", flush=True)
    r0_dir = workroot / "pq_relay0"
    r1_dir = workroot / "pq_relay1"
    ibd_dir = workroot / "pq_ibd"
    shutil.copytree(base_dir / "regtest", r0_dir / "regtest")
    shutil.copytree(base_dir / "regtest", r1_dir / "regtest")

    r0 = ManagedNode(marscoind, r0_dir, extra_args=["-disablewallet", "-minrelaytxfee=0.00001", "-maxmempool=1024"])
    r1 = ManagedNode(marscoind, r1_dir, extra_args=["-disablewallet", "-minrelaytxfee=0.00001", "-maxmempool=1024"])
    ibd = ManagedNode(marscoind, ibd_dir, extra_args=["-disablewallet", "-maxsigcachesize=0"])
    relay_metrics: dict[str, Any] = {}
    try:
        r0.start()
        r1.start()
        rpc0, rpc1 = r0.rpc(), r1.rpc()
        rpc0.addnode(f"127.0.0.1:{r1.p2p_port}", "onetry")
        deadline = time.perf_counter() + 15.0
        while time.perf_counter() < deadline:
            if rpc0.getconnectioncount() >= 1 and rpc1.getconnectioncount() >= 1:
                break
            time.sleep(0.05)

        # Warm-mempool BIP-152 compact block relay on block 0
        blk0_info = block_stats[0]
        for tx_hex in pq_block_tx_hexes[0]:
            rpc0.sendrawtransaction(tx_hex)
        # Wait until r1 has all block-0 txs in mempool
        deadline = time.perf_counter() + 60.0
        while time.perf_counter() < deadline:
            if rpc1.getmempoolinfo()["size"] >= blk0_info["pq_txs"]:
                break
            time.sleep(0.02)
        warm_mp_count = rpc1.getmempoolinfo()["size"]
        t_warm0 = time.perf_counter()
        assert rpc0.submitblock(pq_block_hexes[0]) is None
        while rpc1.getbestblockhash() != pq_block_hashes[0]:
            time.sleep(0.005)
        warm_relay_ms = (time.perf_counter() - t_warm0) * 1000.0

        # Cold-mempool full block relay on block 1 (if available)
        cold_relay_ms: float | None = None
        if len(pq_block_hexes) >= 2:
            assert rpc1.getmempoolinfo()["size"] == 0
            t_cold0 = time.perf_counter()
            assert rpc0.submitblock(pq_block_hexes[1]) is None
            while rpc1.getbestblockhash() != pq_block_hashes[1]:
                time.sleep(0.005)
            cold_relay_ms = (time.perf_counter() - t_cold0) * 1000.0

        for bhex in pq_block_hexes[2:]:
            assert rpc0.submitblock(bhex) is None

        # Fresh 2-node IBD (cold sigcache)
        ibd.start()
        rpc_ibd = ibd.rpc()
        t_ibd0 = time.perf_counter()
        rpc_ibd.addnode(f"127.0.0.1:{r0.p2p_port}", "onetry")
        target_hash = pq_block_hashes[-1]
        deadline = time.perf_counter() + 300.0
        while time.perf_counter() < deadline:
            if rpc_ibd.getbestblockhash() == target_hash:
                break
            time.sleep(0.02)
        assert rpc_ibd.getbestblockhash() == target_hash, "IBD sync timed out"
        ibd_total_s = time.perf_counter() - t_ibd0

        relay_metrics = {
            "warm_mempool_txs_on_peer": warm_mp_count,
            "warm_compact_block_relay_ms": round(warm_relay_ms, 2),
            "cold_full_block_relay_ms": round(cold_relay_ms, 2) if cold_relay_ms is not None else None,
            "fresh_ibd_total_blocks": base_height + pq_blocks,
            "fresh_ibd_pq_blocks": pq_blocks,
            "fresh_ibd_pq_inputs": sum(b["pq_inputs"] for b in block_stats),
            "fresh_ibd_total_s": round(ibd_total_s, 3),
        }
        cold_str = f"{cold_relay_ms:.1f}ms" if cold_relay_ms is not None else "n/a"
        print(
            f"  Warm compact-block relay ({warm_mp_count} mempool txs): {warm_relay_ms:.1f}ms | "
            f"Cold full-block relay: {cold_str} | "
            f"Fresh IBD ({base_height + pq_blocks} blocks, {relay_metrics['fresh_ibd_pq_inputs']:,} PQ sigs): {ibd_total_s:.2f}s",
            flush=True,
        )
    finally:
        ibd.stop()
        r1.stop()
        r0.stop()
        shutil.rmtree(r0_dir, ignore_errors=True)
        shutil.rmtree(r1_dir, ignore_errors=True)
        shutil.rmtree(ibd_dir, ignore_errors=True)
        shutil.rmtree(base_dir, ignore_errors=True)

    return {
        "config": {
            "pq_blocks": pq_blocks,
            "txs_per_block": txs_per_block,
            "inputs_per_tx": inputs_per_tx,
            "total_pq_inputs": sum(b["pq_inputs"] for b in block_stats),
        },
        "signing_scaling": signing_scaling,
        "mempool": mempool_metrics,
        "blocks": block_stats,
        "verify_scaling": verify_scaling,
        "relay_and_ibd": relay_metrics,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Marscoin WO-024 4M PQ & 100k RescueDB stress benchmark")
    parser.add_argument("--builddir", type=Path, default=REPO_ROOT, help="Build directory containing src/marscoind")
    parser.add_argument("--pq-blocks", type=int, default=4, help="Consecutive full ~3.95M WU pure-P2WPQH blocks")
    parser.add_argument("--txs-per-block", type=int, default=10, help="Standard P2WPQH txs per block")
    parser.add_argument("--inputs-per-tx", type=int, default=49, help="P2WPQH inputs per standard tx (<=49 for 400k WU)")
    parser.add_argument("--sign-workers", type=int, default=10, help="Parallel signing wallet threads")
    parser.add_argument("--par-list", type=str, default="1,4,14", help="Comma-separated -par values for verification")
    parser.add_argument("--rescue-commitments", type=int, default=100_000, help="Total MRC v1 commitments to index")
    parser.add_argument("--rescue-per-block", type=int, default=2000, help="MRC v1 commitments per block")
    parser.add_argument("--rescue-lookups", type=int, default=1000, help="Total getrescuecommitment RPC queries")
    parser.add_argument("--skip-pq", action="store_true", help="Skip Phases A-C (PQ block stress)")
    parser.add_argument("--skip-rescue", action="store_true", help="Skip Phase D (RescueDB stress)")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional path to write raw JSON results")
    args = parser.parse_args()

    marscoind = args.builddir / "src" / "marscoind"
    if not marscoind.is_file():
        raise FileNotFoundError(f"marscoind not found at {marscoind}")

    ncpu = os.cpu_count() or 4
    par_list = sorted({max(1, min(ncpu, int(x.strip()))) for x in args.par_list.split(",") if x.strip()})
    if 1 not in par_list:
        par_list.insert(0, 1)

    report: dict[str, Any] = {
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpu_count": ncpu,
            "python": platform.python_version(),
        },
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }

    with tempfile.TemporaryDirectory(prefix="marscoin_wo024_") as tmp:
        workroot = Path(tmp)
        if not args.skip_pq:
            report["pq_stress"] = run_pq_block_benchmark(
                marscoind=marscoind,
                workroot=workroot,
                pq_blocks=args.pq_blocks,
                txs_per_block=args.txs_per_block,
                inputs_per_tx=args.inputs_per_tx,
                sign_workers=args.sign_workers,
                par_list=par_list,
            )
        if not args.skip_rescue:
            report["rescue_stress"] = run_rescue_benchmark(
                marscoind=marscoind,
                workroot=workroot,
                total_commitments=args.rescue_commitments,
                per_block=args.rescue_per_block,
                lookup_count=args.rescue_lookups,
            )

    out_text = json.dumps(report, indent=2)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(out_text + "\n", encoding="utf-8")
        print(f"\nWrote JSON results to {args.json_out}", flush=True)
    else:
        print("\n=== JSON REPORT ===")
        print(out_text, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
