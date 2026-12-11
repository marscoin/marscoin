#!/usr/bin/env python3
# Copyright (c) 2026 The Marscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Independent reference implementation and test-vector generator for
Marscoin Quantum Emergency Rescue v1 (doc/quantum-emergency-rescue-v1.md,
work orders WO-012..WO-014 / MQ-36..MQ-38).

Generates deterministic vectors for:
  - BIP340-style tagged hashes (leaf, node, aid, sdp)
  - Rescue reveal leaf digest serialization
  - Sorted Merkle reveal-set root R and inclusion proofs (1, 2, 3 leaves)
  - Commitment scriptPubKey: OP_RETURN <"MRC" || 0x01 || AID || SDP> (68-byte push)
  - Canonical "MRR" || 0x01 claim serialization and <=520-byte push chunking
  - BIP32 master/hardened key derivation check (type 0x02 / 0x03)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import struct
import sys
from pathlib import Path

SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
HARDENED_BIT = 0x80000000
MAX_SCRIPT_ELEMENT_SIZE = 520

COMMIT_MAGIC = b"MRC\x01"
REVEAL_MAGIC = b"MRR\x01"

SECRET_KEY = 0x01
SECRET_BIP32_NODE = 0x02
SECRET_BIP32_SEED = 0x03

# Locked mainnet parameters (D-08)
MAINNET_PARAMS = {
    "D_reveal_delay_blocks": 720,
    "E_commitment_lifetime_blocks": 63000,
    "W_key_secret_grace_blocks": 10080,
    "L_break_glass_lead_blocks": 1440,
    "mempool_cutoff_blocks_before_hbg": 144,
    "commit_burn_sats": 1_000_000,  # 0.01 MARS
    "max_reveal_set_leaves": 4096,
    "max_merkle_depth": 12,
    "max_bip32_path_depth": 8,
}


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def tagged_hash(tag: str, msg: bytes) -> bytes:
    t = sha256(tag.encode("ascii"))
    return sha256(t + t + msg)


def compact_size(n: int) -> bytes:
    if n < 0:
        raise ValueError("negative compact size")
    if n < 253:
        return struct.pack("<B", n)
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def script_push(data: bytes) -> bytes:
    n = len(data)
    if n < 0x4C:
        return bytes([n]) + data
    if n <= 0xFF:
        return b"\x4c" + bytes([n]) + data
    if n <= 0xFFFF:
        return b"\x4d" + struct.pack("<H", n) + data
    raise ValueError("push too large")


def reveal_digest(version: int, locktime: int, inputs: list[dict], outputs: list[dict]) -> bytes:
    """Serialize transaction fields committed by Marscoin/Rescue/leaf.

    Excludes scriptSig, witnesses, and the MRR rescue-data OP_RETURN output.
    txid in inputs is standard little-endian internal byte order (hex reversed from display).
    """
    buf = bytearray()
    buf += struct.pack("<iI", version, locktime)
    buf += compact_size(len(inputs))
    for inp in inputs:
        txid_le = bytes.fromhex(inp["txid_display"])[::-1]
        assert len(txid_le) == 32
        buf += txid_le
        buf += struct.pack("<II", inp["vout"], inp["sequence"])
    buf += compact_size(len(outputs))
    for out in outputs:
        spk = bytes.fromhex(out["script_pubkey_hex"])
        buf += struct.pack("<q", out["value_sats"])
        buf += compact_size(len(spk)) + spk
    return tagged_hash("Marscoin/Rescue/leaf", bytes(buf))


def merkle_node(a: bytes, b: bytes) -> bytes:
    lo, hi = (a, b) if a <= b else (b, a)
    return tagged_hash("Marscoin/Rescue/node", lo + hi)


def build_sorted_merkle(leaves: list[bytes]) -> tuple[bytes, dict[bytes, list[bytes]]]:
    """Build sorted binary Merkle tree with odd-leaf promotion; return (root, proofs)."""
    if not leaves:
        raise ValueError("empty reveal set")
    ordered = sorted(leaves)
    if len(ordered) == 1:
        return ordered[0], {ordered[0]: []}

    proofs: dict[int, list[bytes]] = {i: [] for i in range(len(ordered))}
    level: list[tuple[bytes, list[int]]] = [(h, [i]) for i, h in enumerate(ordered)]
    while len(level) > 1:
        nxt: list[tuple[bytes, list[int]]] = []
        for idx in range(0, len(level), 2):
            if idx + 1 < len(level):
                lh, lmembers = level[idx]
                rh, rmembers = level[idx + 1]
                for m in lmembers:
                    proofs[m].append(rh)
                for m in rmembers:
                    proofs[m].append(lh)
                nxt.append((merkle_node(lh, rh), lmembers + rmembers))
            else:
                nxt.append(level[idx])
        level = nxt
    root = level[0][0]
    return root, {ordered[i]: proofs[i] for i in range(len(ordered))}


def verify_merkle_proof(leaf: bytes, proof: list[bytes], expected_root: bytes) -> bool:
    cur = leaf
    for sib in proof:
        cur = merkle_node(cur, sib)
    return cur == expected_root


def compute_aid(secret_type: int, secret: bytes) -> bytes:
    return tagged_hash("Marscoin/Rescue/aid", bytes([secret_type]) + secret)


def compute_sdp(secret_type: int, secret: bytes, root: bytes) -> bytes:
    return tagged_hash("Marscoin/Rescue/sdp", bytes([secret_type]) + secret + root)


def build_commitment_script(aid: bytes, sdp: bytes, root: bytes) -> bytes:
    assert len(aid) == 32 and len(sdp) == 32 and len(root) == 32
    payload = COMMIT_MAGIC + aid + sdp + root
    assert len(payload) == 100
    return b"\x6a" + script_push(payload)


def encode_mrr_payload(claims: list[dict]) -> bytes:
    """Canonical binary encoding for MRR v1 claims."""
    buf = bytearray(REVEAL_MAGIC)
    buf += compact_size(len(claims))
    for c in claims:
        stype = c["type"]
        secret = bytes.fromhex(c["secret_hex"])
        proof = [bytes.fromhex(p) for p in c["merkle_proof_hex"]]
        input_indices = c["input_indices"]
        buf += struct.pack("<B", stype)
        buf += compact_size(len(secret)) + secret
        buf += compact_size(len(proof))
        for sib in proof:
            assert len(sib) == 32
            buf += sib
        buf += compact_size(len(input_indices))
        for idx in input_indices:
            buf += struct.pack("<I", idx)
        if stype in (SECRET_BIP32_NODE, SECRET_BIP32_SEED):
            paths = c["paths"]
            assert len(paths) == len(input_indices)
            for path in paths:
                buf += compact_size(len(path))
                for step in path:
                    buf += struct.pack("<I", step)
    return bytes(buf)


def build_mrr_script(payload: bytes) -> bytes:
    buf = bytearray(b"\x6a")  # OP_RETURN
    for off in range(0, len(payload), MAX_SCRIPT_ELEMENT_SIZE):
        buf += script_push(payload[off:off + MAX_SCRIPT_ELEMENT_SIZE])
    return bytes(buf)


def bip32_master(seed: bytes) -> tuple[bytes, bytes]:
    digest = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    return digest[:32], digest[32:]


def bip32_ckd_hardened(key: bytes, chain_code: bytes, index: int) -> tuple[bytes, bytes]:
    assert index & HARDENED_BIT, "index must be hardened"
    digest = hmac.new(chain_code, b"\x00" + key + struct.pack(">I", index), hashlib.sha512).digest()
    il = int.from_bytes(digest[:32], "big")
    k_par = int.from_bytes(key, "big")
    child_k = (il + k_par) % SECP256K1_N
    assert il < SECP256K1_N and child_k != 0
    return child_k.to_bytes(32, "big"), digest[32:]


def generate_vectors() -> dict:
    p2wpqh_spk = "5220" + ("ab" * 32)
    tx1 = {
        "version": 2,
        "locktime": 0,
        "inputs": [{"txid_display": "11" * 32, "vout": 0, "sequence": 0xFFFFFFFE}],
        "outputs": [{"value_sats": 99_990_000, "script_pubkey_hex": p2wpqh_spk}],
    }
    tx2 = {
        "version": 2,
        "locktime": 0,
        "inputs": [{"txid_display": "11" * 32, "vout": 0, "sequence": 0xFFFFFFFE}],
        "outputs": [{"value_sats": 99_950_000, "script_pubkey_hex": p2wpqh_spk}],
    }
    tx3 = {
        "version": 2,
        "locktime": 3_700_000,
        "inputs": [
            {"txid_display": "22" * 32, "vout": 1, "sequence": 0xFFFFFFFF},
            {"txid_display": "33" * 32, "vout": 0, "sequence": 0xFFFFFFFE},
        ],
        "outputs": [{"value_sats": 250_000_000, "script_pubkey_hex": p2wpqh_spk}],
    }

    d1 = reveal_digest(**tx1)
    d2 = reveal_digest(**tx2)
    d3 = reveal_digest(**tx3)

    # Single-tx reveal set (type 0x01 key secret)
    root_1, proofs_1 = build_sorted_merkle([d1])
    assert root_1 == d1 and proofs_1[d1] == []
    key_secret = bytes.fromhex("02" + "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
    aid_1 = compute_aid(SECRET_KEY, key_secret)
    sdp_1 = compute_sdp(SECRET_KEY, key_secret, root_1)
    mrc_1 = build_commitment_script(aid_1, sdp_1, root_1)
    assert len(mrc_1) == 103  # OP_RETURN (1) + OP_PUSHDATA1 (1) + 0x64 (1) + 100

    claim_1 = {
        "type": SECRET_KEY,
        "secret_hex": key_secret.hex(),
        "merkle_proof_hex": [],
        "input_indices": [0],
    }
    mrr_1_payload = encode_mrr_payload([claim_1])
    mrr_1_script = build_mrr_script(mrr_1_payload)

    # 3-tx reveal set (2 fee variants + 1 batch tx, type 0x02 BIP32 hardened node)
    root_3, proofs_3 = build_sorted_merkle([d1, d2, d3])
    for leaf in (d1, d2, d3):
        assert verify_merkle_proof(leaf, proofs_3[leaf], root_3)

    seed = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    m_k, m_c = bip32_master(seed)
    coin_k, coin_c = bip32_ckd_hardened(*bip32_ckd_hardened(m_k, m_c, 44 | HARDENED_BIT), 2 | HARDENED_BIT)
    node_secret = coin_k + coin_c
    assert len(node_secret) == 64
    aid_2 = compute_aid(SECRET_BIP32_NODE, node_secret)
    sdp_2 = compute_sdp(SECRET_BIP32_NODE, node_secret, root_3)
    mrc_2 = build_commitment_script(aid_2, sdp_2, root_3)

    claim_2 = {
        "type": SECRET_BIP32_NODE,
        "secret_hex": node_secret.hex(),
        "merkle_proof_hex": [h.hex() for h in proofs_3[d3]],
        "input_indices": [0, 1],
        "paths": [
            [0 | HARDENED_BIT, 0, 0],
            [0 | HARDENED_BIT, 1, 5],
        ],
    }
    mrr_2_payload = encode_mrr_payload([claim_2])
    mrr_2_script = build_mrr_script(mrr_2_payload)

    # Type 0x03 BIP32 seed secret over 2-tx fee-variant set
    root_2, proofs_2 = build_sorted_merkle([d1, d2])
    aid_3 = compute_aid(SECRET_BIP32_SEED, seed)
    sdp_3 = compute_sdp(SECRET_BIP32_SEED, seed, root_2)
    mrc_3 = build_commitment_script(aid_3, sdp_3, root_2)

    return {
        "spec": "doc/quantum-emergency-rescue-v1.md",
        "mainnet_params": MAINNET_PARAMS,
        "tagged_hashes": {
            "leaf_empty": tagged_hash("Marscoin/Rescue/leaf", b"").hex(),
            "node_empty": tagged_hash("Marscoin/Rescue/node", b"").hex(),
            "aid_empty": tagged_hash("Marscoin/Rescue/aid", b"").hex(),
            "sdp_empty": tagged_hash("Marscoin/Rescue/sdp", b"").hex(),
        },
        "transactions": [
            {"name": "tx1_fee_low", "tx": tx1, "reveal_digest": d1.hex()},
            {"name": "tx2_fee_high", "tx": tx2, "reveal_digest": d2.hex()},
            {"name": "tx3_two_inputs", "tx": tx3, "reveal_digest": d3.hex()},
        ],
        "cases": [
            {
                "name": "type_0x01_key_secret_single_tx",
                "secret_type": SECRET_KEY,
                "secret_hex": key_secret.hex(),
                "reveal_set_root": root_1.hex(),
                "aid": aid_1.hex(),
                "sdp": sdp_1.hex(),
                "mrc_script_hex": mrc_1.hex(),
                "claim": claim_1,
                "mrr_payload_hex": mrr_1_payload.hex(),
                "mrr_script_hex": mrr_1_script.hex(),
            },
            {
                "name": "type_0x02_bip32_hardened_node_three_tx_set",
                "seed_hex": seed.hex(),
                "node_path": "m/44h/2h",
                "secret_type": SECRET_BIP32_NODE,
                "secret_hex": node_secret.hex(),
                "derived_account_0h_key": bip32_ckd_hardened(coin_k, coin_c, 0 | HARDENED_BIT)[0].hex(),
                "reveal_set_root": root_3.hex(),
                "proofs": {
                    "tx1_fee_low": [h.hex() for h in proofs_3[d1]],
                    "tx2_fee_high": [h.hex() for h in proofs_3[d2]],
                    "tx3_two_inputs": [h.hex() for h in proofs_3[d3]],
                },
                "aid": aid_2.hex(),
                "sdp": sdp_2.hex(),
                "mrc_script_hex": mrc_2.hex(),
                "claim_for_tx3": claim_2,
                "mrr_payload_hex": mrr_2_payload.hex(),
                "mrr_script_hex": mrr_2_script.hex(),
            },
            {
                "name": "type_0x03_bip32_seed_two_tx_fee_variants",
                "secret_type": SECRET_BIP32_SEED,
                "secret_hex": seed.hex(),
                "master_key_hex": m_k.hex(),
                "master_chain_code_hex": m_c.hex(),
                "reveal_set_root": root_2.hex(),
                "proofs": {
                    "tx1_fee_low": [h.hex() for h in proofs_2[d1]],
                    "tx2_fee_high": [h.hex() for h in proofs_2[d2]],
                },
                "aid": aid_3.hex(),
                "sdp": sdp_3.hex(),
                "mrc_script_hex": mrc_3.hex(),
            },
        ],
    }


def main() -> int:
    vectors = generate_vectors()
    rendered = json.dumps(vectors, indent=2) + "\n"
    if len(sys.argv) == 2 and sys.argv[1] == "--write":
        out = Path(__file__).resolve().parents[2] / "src" / "test" / "data" / "pq_rescue_vectors.json"
        out.write_text(rendered, encoding="utf-8")
        print(f"Wrote {out} ({len(rendered)} bytes)")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
