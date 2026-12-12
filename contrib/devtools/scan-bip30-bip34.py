#!/usr/bin/env python3
# Copyright (c) 2026 The Marscoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Offline scan of raw Marscoin mainnet blocks for BIP30 and BIP34 compliance (MQ-53 / WO-010).

Reads blocks/blk*.dat (XOR-deobfuscated with blocks/xor.dat, AuxPoW merged-mining
headers skipped), reconstructs the highest-work chain from genesis, and reports:
  1. Every duplicate transaction ID (txid) on the main chain, including whether any
     output of the earlier instance was still unspent when the duplicate appeared
     (exact BIP30 / CVE-2012-1909 violation).
  2. Every main-chain block missing a valid BIP34 coinbase height push
     (`CScript() << nHeight` prefix on coinbase vin[0].scriptSig), broken down by
     height bands and key milestones.
  3. Any historical coinbase whose leading CScriptNum equals a future block height
     above tip (the "BIP34 implies BIP30" hazard).

Only block hashes, heights, txids, and aggregate counts are printed.

Usage:
  scan-bip30-bip34.py --datadir <dir> [--json <out.json>] [--max-examples 20]
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import struct
import sys
import time
from collections import defaultdict

MAINNET_MAGIC = bytes.fromhex("fbc0b6db")
MAINNET_GENESIS_HEX = "06e005f86644f15d2e4c62b59a038c798a3b0816ba58dcc8c91e02ce5a685299"
MAINNET_GENESIS_INTERNAL = bytes.fromhex(MAINNET_GENESIS_HEX)[::-1]
VERSION_AUXPOW = 1 << 8
XOR_CHUNK = 8 << 20  # multiple of 8-byte key


def load_xor_key(blocks_dir: str) -> bytes:
    xor_path = os.path.join(blocks_dir, "xor.dat")
    if not os.path.exists(xor_path):
        return b""
    key = open(xor_path, "rb").read()
    return key if any(key) else b""


def dexor_slice(buf: bytes, file_offset: int, key: bytes) -> bytes:
    if not key:
        return buf
    klen = len(key)
    out = bytearray(buf)
    for i in range(len(out)):
        out[i] ^= key[(file_offset + i) % klen]
    return bytes(out)


def read_block_file(path: str, key: bytes) -> bytearray:
    data = bytearray(open(path, "rb").read())
    if key:
        klen = len(key)
        assert XOR_CHUNK % klen == 0
        for start in range(0, len(data), XOR_CHUNK):
            seg = data[start:start + XOR_CHUNK]
            slen = len(seg)
            pad = (key * (slen // klen + 1))[:slen]
            data[start:start + slen] = (
                int.from_bytes(seg, "little") ^ int.from_bytes(pad, "little")
            ).to_bytes(slen, "little")
    return data


def compact(mv: memoryview, o: int) -> tuple[int, int]:
    n = mv[o]
    if n < 253:
        return n, o + 1
    if n == 253:
        return mv[o + 1] | (mv[o + 2] << 8), o + 3
    if n == 254:
        return int.from_bytes(mv[o + 1:o + 5], "little"), o + 5
    return int.from_bytes(mv[o + 1:o + 9], "little"), o + 9


def skip_tx(mv: memoryview, o: int) -> int:
    o += 4
    segwit = mv[o] == 0 and mv[o + 1] != 0
    if segwit:
        o += 2
    nin, o = compact(mv, o)
    for _ in range(nin):
        o += 36
        size, o = compact(mv, o)
        o += size + 4
    nout, o = compact(mv, o)
    for _ in range(nout):
        o += 8
        size, o = compact(mv, o)
        o += size
    if segwit:
        for _ in range(nin):
            nitems, o = compact(mv, o)
            for _ in range(nitems):
                size, o = compact(mv, o)
                o += size
    return o + 4


def parse_tx_txid(mv: memoryview, o: int, want_cb_sig: bool = False) -> tuple[bytes, int, bytes | None, int]:
    """Return (txid_internal, new_offset, cb_scriptsig_or_None, nout)."""
    tx_start = o
    o += 4
    segwit = mv[o] == 0 and mv[o + 1] != 0
    cb_sig = None
    if segwit:
        o += 2
        body_start = o
        nin, o = compact(mv, o)
        for idx in range(nin):
            o += 36
            size, o = compact(mv, o)
            if want_cb_sig and idx == 0:
                cb_sig = bytes(mv[o:o + size])
            o += size + 4
        nout, o = compact(mv, o)
        for _ in range(nout):
            o += 8
            size, o = compact(mv, o)
            o += size
        body_end = o
        for _ in range(nin):
            nitems, o = compact(mv, o)
            for _ in range(nitems):
                size, o = compact(mv, o)
                o += size
        lock_start = o
        o += 4
        h = hashlib.sha256()
        h.update(mv[tx_start:tx_start + 4])
        h.update(mv[body_start:body_end])
        h.update(mv[lock_start:o])
        txid = hashlib.sha256(h.digest()).digest()
        return txid, o, cb_sig, nout
    else:
        nin, o = compact(mv, o)
        for idx in range(nin):
            o += 36
            size, o = compact(mv, o)
            if want_cb_sig and idx == 0:
                cb_sig = bytes(mv[o:o + size])
            o += size + 4
        nout, o = compact(mv, o)
        for _ in range(nout):
            o += 8
            size, o = compact(mv, o)
            o += size
        o += 4
        txid = hashlib.sha256(hashlib.sha256(mv[tx_start:o]).digest()).digest()
        return txid, o, cb_sig, nout


def skip_auxpow(mv: memoryview, o: int) -> int:
    o = skip_tx(mv, o)       # parent coinbase
    o += 32                  # hashBlock
    n, o = compact(mv, o)
    o += 32 * n + 4          # coinbase merkle branch, nIndex
    n, o = compact(mv, o)
    o += 32 * n + 4          # chain merkle branch, nChainIndex
    return o + 80            # parent block header


def bits_to_work(nbits: int) -> int:
    exp = nbits >> 24
    mant = nbits & 0x007FFFFF
    if mant == 0 or (nbits & 0x00800000):
        return 1
    if exp <= 3:
        target = mant >> (8 * (3 - exp))
    else:
        target = mant << (8 * (exp - 3))
    if target <= 0:
        return 1
    return (1 << 256) // (target + 1)


def cscript_num_bytes(n: int) -> bytes:
    """Exact match to Bitcoin Core CScriptNum::serialize(n) for n >= 0."""
    if n == 0:
        return b""
    out = bytearray()
    v = n
    while v > 0:
        out.append(v & 0xFF)
        v >>= 8
    if out[-1] & 0x80:
        out.append(0x00)
    return bytes(out)


def bip34_expected_prefix(height: int) -> bytes:
    """Exact match to `CScript() << int64_t(height)`."""
    if height == 0:
        return b"\x00"
    if 1 <= height <= 16:
        return bytes([0x50 + height])
    raw = cscript_num_bytes(height)
    assert len(raw) < 0x4C
    return bytes([len(raw)]) + raw


def decode_leading_height(cb_sig: bytes) -> int | None:
    """Decode leading minimal non-negative CScriptNum (<= 4 bytes) from coinbase scriptSig."""
    if not cb_sig:
        return None
    op = cb_sig[0]
    if op == 0:
        return 0
    if 0x51 <= op <= 0x60:
        return op - 0x50
    if 1 <= op <= 4:
        if len(cb_sig) < 1 + op:
            return None
        raw = cb_sig[1:1 + op]
        if raw[-1] & 0x80:
            return None  # negative
        # Must be minimally encoded (matches bip34_expected_prefix)
        val = int.from_bytes(raw, "little")
        if raw[-1] == 0 and (op == 1 or not (raw[-2] & 0x80)):
            return None
        if 0 <= val <= 16:
            return None
        return val
    return None


def pass1_headers(blk_files: list[str], key: bytes) -> tuple[dict[bytes, int], dict[int, bytes], dict[bytes, tuple[int, int, int]], int, int]:
    """Scan 88-byte record prefixes across all blk*.dat files and build highest-work chain."""
    children: dict[bytes, list[tuple[bytes, int]]] = defaultdict(list)
    block_loc: dict[bytes, tuple[int, int, int]] = {}
    total_records = 0

    for fidx, path in enumerate(blk_files):
        fsize = os.path.getsize(path)
        with open(path, "rb") as f:
            o = 0
            while o + 8 <= fsize:
                f.seek(o)
                prefix = dexor_slice(f.read(88), o, key)
                if len(prefix) < 8 or prefix[0:4] != MAINNET_MAGIC:
                    break
                size = int.from_bytes(prefix[4:8], "little")
                start = o + 8
                end = start + size
                if size < 80 or end > fsize or len(prefix) < 88:
                    break
                header = prefix[8:88]
                bhash = hashlib.sha256(hashlib.sha256(header).digest()).digest()
                if bhash not in block_loc:
                    prev = header[4:36]
                    nbits = int.from_bytes(header[72:76], "little")
                    block_loc[bhash] = (fidx, start, size)
                    children[prev].append((bhash, bits_to_work(nbits)))
                total_records += 1
                o = end

    if MAINNET_GENESIS_INTERNAL not in block_loc:
        raise SystemExit(f"Genesis block {MAINNET_GENESIS_HEX} not found in block files")

    # Iterative BFS/stack from genesis to compute height, parent, and cumulative chainwork
    parent: dict[bytes, bytes | None] = {MAINNET_GENESIS_INTERNAL: None}
    best_hash = MAINNET_GENESIS_INTERNAL
    best_work = 0
    best_height = 0
    stack: list[tuple[bytes, int, int]] = [(MAINNET_GENESIS_INTERNAL, 0, 0)]
    while stack:
        cur, h, work = stack.pop()
        if work > best_work or (work == best_work and h > best_height):
            best_work = work
            best_height = h
            best_hash = cur
        for child, cwork in children.get(cur, ()):
            if child not in parent:
                parent[child] = cur
                stack.append((child, h + 1, work + cwork))

    main_height: dict[bytes, int] = {}
    height_to_hash: dict[int, bytes] = {}
    cur: bytes | None = best_hash
    h = best_height
    while cur is not None:
        main_height[cur] = h
        height_to_hash[h] = cur
        cur = parent[cur]
        h -= 1
    assert h == -1

    return main_height, height_to_hash, block_loc, total_records, best_height


def read_single_block_txs(blk_files: list[str], key: bytes, loc: tuple[int, int, int]) -> list[tuple[bytes, int, list[tuple[bytes, int]], list[bool]]]:
    """Return list of (txid_internal, tx_idx, inputs[(prev_txid, vout)], spendable_flags) for one block."""
    fidx, start, size = loc
    with open(blk_files[fidx], "rb") as f:
        f.seek(start)
        raw = dexor_slice(f.read(size), start, key)
    mv = memoryview(raw)
    p = 80
    if int.from_bytes(mv[0:4], "little") & VERSION_AUXPOW:
        p = skip_auxpow(mv, p)
    ntx, p = compact(mv, p)
    out = []
    for tidx in range(ntx):
        tx_start = p
        txid, p_end, _, _ = parse_tx_txid(mv, tx_start, False)
        # Re-walk inputs & outputs to capture prevouts and unspendable (OP_RETURN) flags
        q = tx_start + 4
        if mv[q] == 0 and mv[q + 1] != 0:
            q += 2
        nin, q = compact(mv, q)
        ins = []
        for _ in range(nin):
            prev_txid = bytes(mv[q:q + 32])
            prev_vout = int.from_bytes(mv[q + 32:q + 36], "little")
            ins.append((prev_txid, prev_vout))
            q += 36
            slen, q = compact(mv, q)
            q += slen + 4
        nout, q = compact(mv, q)
        spendable = []
        for _ in range(nout):
            q += 8
            slen, q = compact(mv, q)
            spk = mv[q:q + slen]
            is_unspendable = (slen > 0 and spk[0] == 0x6A) or slen > 10000
            spendable.append(not is_unspendable)
            q += slen
        out.append((txid, tidx, ins, spendable))
        p = p_end
    mv.release()
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--datadir", required=True, help="Path to Marscoin mainnet datadir")
    ap.add_argument("--json", dest="json_out", help="Optional path to write full JSON report")
    ap.add_argument("--max-examples", type=int, default=20, help="Max missing-BIP34 examples to print")
    args = ap.parse_args()

    blocks_dir = os.path.join(args.datadir, "blocks")
    blk_files = sorted(glob.glob(os.path.join(blocks_dir, "blk*.dat")))
    if not blk_files:
        raise SystemExit(f"No blk*.dat files found in {blocks_dir}")
    key = load_xor_key(blocks_dir)

    t0 = time.time()
    print(f"Pass 1: indexing headers across {len(blk_files)} blk*.dat files (xor={'yes' if key else 'no'})...", file=sys.stderr)
    main_height, height_to_hash, block_loc, total_records, tip_height = pass1_headers(blk_files, key)
    t1 = time.time()
    print(
        f"Pass 1 done in {t1 - t0:.1f}s: {total_records} records, "
        f"{len(block_loc)} unique blocks, main chain tip height={tip_height} "
        f"hash={height_to_hash[tip_height][::-1].hex()}",
        file=sys.stderr,
    )

    # Pass 2: scan every main-chain block sequentially per file
    seen_prefix: dict[bytes, int] = {}  # txid[:16] -> height (first encountered during scan)
    dup_candidates: dict[bytes, set[int]] = defaultdict(set)

    missing_bip34_total = 0
    missing_bip34_gt_1000 = 0
    missing_bip34_gt_227931 = 0
    missing_bip34_ge_auxpow = 0   # >= 3,145,555
    missing_bip34_ge_segwit = 0   # >= 3,387,000
    missing_bip34_bands: dict[int, int] = defaultdict(int)
    missing_bip34_first: list[tuple[int, str, str]] = []
    missing_bip34_last: list[tuple[int, str, str]] = []
    last_missing_height = -1

    future_indicated_window = 20_000_000
    future_indicated_count = 0
    future_indicated_min: tuple[int, int, str] | None = None  # (indicated, block_h, block_hash)
    future_indicated_samples: list[dict] = []

    main_blocks_scanned = 0
    total_txs = 0
    auxpow_blocks = 0
    bad_blocks = 0
    visited_main: set[bytes] = set()

    print("Pass 2: scanning main-chain transactions and coinbase BIP34 prefixes...", file=sys.stderr)
    for fidx, path in enumerate(blk_files):
        data = read_block_file(path, key)
        mv = memoryview(data)
        o, n = 0, len(data)
        while o + 8 <= n:
            if mv[o:o + 4] != MAINNET_MAGIC:
                break
            size = int.from_bytes(mv[o + 4:o + 8], "little")
            start = o + 8
            end = start + size
            if size < 80 or end > n:
                break
            bhash = hashlib.sha256(hashlib.sha256(mv[start:start + 80]).digest()).digest()
            h = main_height.get(bhash)
            if h is not None and bhash not in visited_main:
                visited_main.add(bhash)
                try:
                    p = start + 80
                    if int.from_bytes(mv[start:start + 4], "little") & VERSION_AUXPOW:
                        auxpow_blocks += 1
                        p = skip_auxpow(mv, p)
                    ntx, p = compact(mv, p)
                    for tidx in range(ntx):
                        txid, p, cb_sig, _ = parse_tx_txid(mv, p, want_cb_sig=(tidx == 0))
                        pfx = txid[:16]
                        prev_h = seen_prefix.get(pfx)
                        if prev_h is not None:
                            dup_candidates[pfx].add(prev_h)
                            dup_candidates[pfx].add(h)
                        else:
                            seen_prefix[pfx] = h

                        if tidx == 0:
                            assert cb_sig is not None
                            exp = bip34_expected_prefix(h)
                            if len(cb_sig) < len(exp) or cb_sig[:len(exp)] != exp:
                                missing_bip34_total += 1
                                band = (h // 100_000) * 100_000
                                missing_bip34_bands[band] += 1
                                if h > 1000:
                                    missing_bip34_gt_1000 += 1
                                if h > 227_931:
                                    missing_bip34_gt_227931 += 1
                                if h >= 3_145_555:
                                    missing_bip34_ge_auxpow += 1
                                if h >= 3_387_000:
                                    missing_bip34_ge_segwit += 1
                                if h > last_missing_height:
                                    last_missing_height = h
                                entry = (h, bhash[::-1].hex(), cb_sig[:16].hex())
                                if h > 1000:
                                    missing_bip34_first.append(entry)
                                    missing_bip34_first.sort()
                                    if len(missing_bip34_first) > args.max_examples:
                                        missing_bip34_first.pop()
                                    missing_bip34_last.append(entry)
                                    missing_bip34_last.sort()
                                    if len(missing_bip34_last) > args.max_examples:
                                        missing_bip34_last.pop(0)
                            ind = decode_leading_height(cb_sig)
                            if ind is not None and tip_height < ind <= tip_height + future_indicated_window:
                                future_indicated_count += 1
                                if future_indicated_min is None or ind < future_indicated_min[0]:
                                    future_indicated_min = (ind, h, bhash[::-1].hex())
                                if len(future_indicated_samples) < 10:
                                    future_indicated_samples.append({
                                        "indicated_height": ind,
                                        "block_height": h,
                                        "block_hash": bhash[::-1].hex(),
                                        "cb_prefix_hex": cb_sig[:12].hex(),
                                    })
                    total_txs += ntx
                    if p != end:
                        bad_blocks += 1
                except (IndexError, ValueError):
                    bad_blocks += 1
                main_blocks_scanned += 1
            o = end
        mv.release()
        if (fidx + 1) % 5 == 0 or fidx + 1 == len(blk_files):
            print(
                f"  file {fidx + 1}/{len(blk_files)}: scanned {main_blocks_scanned}/{tip_height + 1} main blocks, "
                f"{total_txs} txs, {len(dup_candidates)} dup-prefix candidates, {time.time() - t1:.1f}s",
                file=sys.stderr,
            )

    # Free main seen_prefix table before Pass 3
    seen_prefix.clear()

    # Pass 3: verify full 32-byte txids for any candidate collisions and check BIP30 spend status
    confirmed_dups: dict[bytes, list[tuple[int, str, int, bool, list[bool]]]] = defaultdict(list)
    if dup_candidates:
        cand_heights = sorted({h for hs in dup_candidates.values() for h in hs})
        print(f"Pass 3a: verifying {len(dup_candidates)} candidate txid collisions across {len(cand_heights)} blocks...", file=sys.stderr)
        cand_prefixes = set(dup_candidates.keys())
        for h in cand_heights:
            bhash = height_to_hash[h]
            for txid, tidx, _, spendable in read_single_block_txs(blk_files, key, block_loc[bhash]):
                if txid[:16] in cand_prefixes:
                    confirmed_dups[txid].append((h, bhash[::-1].hex(), tidx, tidx == 0, spendable))
        confirmed_dups = {k: sorted(v) for k, v in confirmed_dups.items() if len(v) > 1}

    dup_reports = []
    if confirmed_dups:
        min_h = min(occ[0][0] for occ in confirmed_dups.values())
        max_h = max(occ[-1][0] for occ in confirmed_dups.values())
        target_txids = set(confirmed_dups.keys())
        # Track unspent outputs per target txid between min_h and max_h
        print(
            f"Pass 3b: checking BIP30 unspent status for {len(confirmed_dups)} confirmed duplicate txids "
            f"across heights {min_h}..{max_h}...",
            file=sys.stderr,
        )
        occ_by_height: dict[int, list[tuple[bytes, int, list[bool]]]] = defaultdict(list)
        for txid, occs in confirmed_dups.items():
            for h, _, tidx, _, spendable in occs:
                occ_by_height[h].append((txid, tidx, spendable))

        # Collect all spends of target_txids on main chain in [min_h, max_h]
        spends_by_txid: dict[bytes, list[tuple[int, int]]] = defaultdict(list)  # txid -> [(spend_h, vout)]
        for fidx, path in enumerate(blk_files):
            data = read_block_file(path, key)
            mv = memoryview(data)
            o, n = 0, len(data)
            while o + 8 <= n:
                if mv[o:o + 4] != MAINNET_MAGIC:
                    break
                size = int.from_bytes(mv[o + 4:o + 8], "little")
                start = o + 8
                end = start + size
                if size < 80 or end > n:
                    break
                bhash = hashlib.sha256(hashlib.sha256(mv[start:start + 80]).digest()).digest()
                h = main_height.get(bhash)
                if h is not None and min_h <= h <= max_h:
                    p = start + 80
                    if int.from_bytes(mv[start:start + 4], "little") & VERSION_AUXPOW:
                        p = skip_auxpow(mv, p)
                    ntx, p = compact(mv, p)
                    for _ in range(ntx):
                        p += 4
                        segwit = mv[p] == 0 and mv[p + 1] != 0
                        if segwit:
                            p += 2
                        nin, p = compact(mv, p)
                        for _ in range(nin):
                            prev = bytes(mv[p:p + 32])
                            if prev in target_txids:
                                pvout = int.from_bytes(mv[p + 32:p + 36], "little")
                                spends_by_txid[prev].append((h, pvout))
                            p += 36
                            slen, p = compact(mv, p)
                            p += slen + 4
                        nout, p = compact(mv, p)
                        for _ in range(nout):
                            p += 8
                            slen, p = compact(mv, p)
                            p += slen
                        if segwit:
                            for _ in range(nin):
                                nitems, p = compact(mv, p)
                                for _ in range(nitems):
                                    slen, p = compact(mv, p)
                                    p += slen
                        p += 4
                o = end
            mv.release()

        for txid, occs in sorted(confirmed_dups.items(), key=lambda kv: kv[1][0][0]):
            spends = sorted(spends_by_txid.get(txid, []))
            live: set[int] = set()
            si = 0
            occ_entries = []
            for h, bh_hex, tidx, is_cb, spendable in occs:
                while si < len(spends) and spends[si][0] < h:
                    live.discard(spends[si][1])
                    si += 1
                overwrote_unspent = sorted(live)
                # Also note if spent in the same block (ConnectBlock checks BIP30 BEFORE processing txs)
                occ_entries.append({
                    "height": h,
                    "block_hash": bh_hex,
                    "tx_index": tidx,
                    "is_coinbase": is_cb,
                    "overwrote_unspent_vouts": overwrote_unspent,
                    "is_bip30_violation": len(overwrote_unspent) > 0,
                })
                for vout_i, sp in enumerate(spendable):
                    if sp:
                        live.add(vout_i)
                while si < len(spends) and spends[si][0] == h:
                    live.discard(spends[si][1])
                    si += 1
            dup_reports.append({
                "txid": txid[::-1].hex(),
                "occurrences": occ_entries,
                "bip30_violation_count": sum(1 for e in occ_entries if e["is_bip30_violation"]),
            })

    report = {
        "tip_height": tip_height,
        "tip_hash": height_to_hash[tip_height][::-1].hex(),
        "blk_file_count": len(blk_files),
        "total_records": total_records,
        "unique_blocks": len(block_loc),
        "main_blocks_scanned": main_blocks_scanned,
        "auxpow_blocks": auxpow_blocks,
        "total_txs": total_txs,
        "bad_blocks": bad_blocks,
        "duplicate_txid_count": len(dup_reports),
        "bip30_violation_txid_count": sum(1 for d in dup_reports if d["bip30_violation_count"] > 0),
        "duplicate_txids": dup_reports,
        "bip34": {
            "missing_total": missing_bip34_total,
            "missing_gt_1000": missing_bip34_gt_1000,
            "missing_gt_227931": missing_bip34_gt_227931,
            "missing_ge_3145555_auxpow": missing_bip34_ge_auxpow,
            "missing_ge_3387000_segwit": missing_bip34_ge_segwit,
            "last_missing_height": last_missing_height,
            "missing_by_100k_band": {f"{k}..{k + 99999}": v for k, v in sorted(missing_bip34_bands.items())},
            "first_examples_gt_1000": [
                {"height": h, "block_hash": bh, "cb_prefix_hex": pfx} for h, bh, pfx in missing_bip34_first
            ],
            "last_examples_gt_1000": [
                {"height": h, "block_hash": bh, "cb_prefix_hex": pfx} for h, bh, pfx in missing_bip34_last
            ],
        },
        "future_indicated_coinbase_heights": {
            "window_above_tip": future_indicated_window,
            "count": future_indicated_count,
            "min": (
                {
                    "indicated_height": future_indicated_min[0],
                    "block_height": future_indicated_min[1],
                    "block_hash": future_indicated_min[2],
                }
                if future_indicated_min
                else None
            ),
            "samples": sorted(future_indicated_samples, key=lambda x: x["indicated_height"]),
        },
        "elapsed_seconds": round(time.time() - t0, 1),
    }

    if args.json_out:
        with open(args.json_out, "w") as f:
            json.dump(report, f, indent=2)
            f.write("\n")

    print(json.dumps(report, indent=2))
    if bad_blocks != 0 or main_blocks_scanned != tip_height + 1:
        sys.exit(2)


if __name__ == "__main__":
    main()
