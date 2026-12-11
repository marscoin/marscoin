#!/usr/bin/env python3
# Copyright (c) 2026 The Marscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""End-to-end test of Quantum Emergency Rescue (WO-013 / WO-014, MQ-36..38).

Exercises:
  - getdeploymentinfo keys "rescue" and "breakglass"
  - MRC v1 commitment indexing, under-burn rejection, and batched multi-MRC aggregator tx
  - getrescuecommitment RPC fields (maturity, expiry, active commitment, consumed)
  - Node restart persistence and invalidateblock/reconsiderblock reorg rewind/replay
  - Pre-break-glass mempool cutoff window [H_bg - L/10, H_bg)
  - Rule B2 coinbase restriction at H_bg (reject legacy payout, accept P2WPQH payout)
  - Rule B1 non-rescue legacy spend rejection and pure P2WPQH unaffectedness
  - Type 0x02 hardened BIP32 rescue during grace period [H_bg, H_bg + W), including:
    * immature rejection (before commit_height + D)
    * earliest-commitment-wins against a later front-run commitment
    * second tx in the same sorted Merkle root R still confirming after consumption
    * pure soft-fork normal ECDSA signature intact
  - Type 0x01 key-secret rescue rejected during grace period and accepted at H_bg + W
  - >256-byte chunked MRR v1 OP_RETURN relay exemption from MAX_OP_RETURN_RELAY
"""
from __future__ import annotations

import hashlib
import hmac
import importlib.util
import struct
from pathlib import Path

from test_framework.address import key_to_p2pkh, byte_to_base58
from test_framework.key import ECKey
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
)
from test_framework.script import (
    CScript,
    OP_2,
    OP_RETURN,
)
from test_framework.script_util import key_to_p2pkh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

H_BG = 120
D_DELAY = 6
E_LIFE = 40
W_GRACE = 10
L_LEAD = 20  # mempool cutoff = H_BG - L_LEAD // 10 = 118
COMMIT_BURN = 1_000_000  # 0.01 MARS
HARDENED = 0x80000000


def load_rescue_ref():
    path = Path(__file__).resolve().parents[2] / "contrib" / "devtools" / "rescue-vectors.py"
    spec = importlib.util.spec_from_file_location("rescue_vectors", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def privkey_to_wif(secret32: bytes) -> str:
    # Regtest WIF prefix = 0xef (239) + compressed flag 0x01
    return byte_to_base58(secret32 + b"\x01", 239)


def bip32_ckd_normal(key: bytes, chain_code: bytes, index: int) -> tuple[bytes, bytes]:
    assert (index & HARDENED) == 0, "index must be unhardened"
    ec = ECKey()
    ec.set(key, True)
    pub = ec.get_pubkey().get_bytes()
    digest = hmac.new(chain_code, pub + struct.pack(">I", index), hashlib.sha512).digest()
    secp_n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    il = int.from_bytes(digest[:32], "big")
    child_k = (il + int.from_bytes(key, "big")) % secp_n
    assert il < secp_n and child_k != 0
    return child_k.to_bytes(32, "big"), digest[32:]


def make_p2wpqh_script(fill: int) -> bytes:
    return bytes(CScript([OP_2, bytes([fill]) * 32]))


def tx_dict_for_digest(tx: CTransaction, skip_vout: int = -1) -> dict:
    return {
        "version": tx.version,
        "locktime": tx.nLockTime,
        "inputs": [
            {
                "txid_display": f"{inp.prevout.hash:064x}",
                "vout": inp.prevout.n,
                "sequence": inp.nSequence,
            }
            for inp in tx.vin
        ],
        "outputs": [
            {
                "value_sats": out.nValue,
                "script_pubkey_hex": out.scriptPubKey.hex(),
            }
            for i, out in enumerate(tx.vout)
            if i != skip_vout
        ],
    }


def make_p2pkh_spend(txid_hex: str, vout: int, value_sats: int, dest_spk: bytes) -> CTransaction:
    tx = CTransaction()
    tx.version = 2
    tx.vin = [CTxIn(COutPoint(int(txid_hex, 16), vout), b"", 0xFFFFFFFE)]
    tx.vout = [CTxOut(value_sats, dest_spk)]
    return tx


def sign_with_wif(node, tx: CTransaction, prev_txid: str, prev_vout: int, prev_spk: bytes, prev_val_sats: int, wif: str) -> str:
    signed = node.signrawtransactionwithkey(
        tx.serialize().hex(),
        [wif],
        [{
            "txid": prev_txid,
            "vout": prev_vout,
            "scriptPubKey": prev_spk.hex(),
            "amount": f"{prev_val_sats / COIN:.8f}",
        }],
    )
    assert signed["complete"], f"signing failed: {signed}"
    return signed["hex"]


class FeaturePQRescueTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[
            f"-testactivationheight=rescue@1",
            f"-testactivationheight=breakglass@{H_BG}",
            f"-testrescueparams={D_DELAY}:{E_LIFE}:{W_GRACE}:{L_LEAD}",
            "-acceptnonstdtxn=0",
        ]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        ref = load_rescue_ref()
        node = self.nodes[0]
        node.createwallet(wallet_name="rescue_w", descriptors=True)
        w = node.get_wallet_rpc("rescue_w")
        pq_miner_addr = w.getnewpqaddress()["address"]
        legacy_miner_addr = w.getnewaddress("", "legacy")

        # Mine 105 blocks so coinbases are mature (tip = 105 < H_BG = 120)
        self.generatetoaddress(node, 105, pq_miner_addr)

        # Verify getdeploymentinfo reports rescue active and breakglass armed
        deps = node.getdeploymentinfo()["deployments"]
        assert_equal(deps["rescue"], {"type": "buried", "active": True, "height": 1})
        assert_equal(deps["breakglass"], {"type": "buried", "active": False, "height": H_BG})

        # Prepare deterministic BIP32 HD wallet for type 0x02 rescue:
        # Canonical unique path (H4): m/44h/2h -> {0h/0/0, 0h/0/1} (strictly 1 hardened step at index 0).
        seed = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        mk, mc = ref.bip32_master(seed)
        pk_p, pc_p = ref.bip32_ckd_hardened(mk, mc, 44 | HARDENED)
        node_k, node_c = ref.bip32_ckd_hardened(pk_p, pc_p, 2 | HARDENED)
        node_secret = node_k + node_c
        acct_k, acct_c = ref.bip32_ckd_hardened(node_k, node_c, 0 | HARDENED)
        ext_k, ext_c = bip32_ckd_normal(acct_k, acct_c, 0)
        child0_k, _ = bip32_ckd_normal(ext_k, ext_c, 0)
        child1_k, _ = bip32_ckd_normal(ext_k, ext_c, 1)

        ec0 = ECKey(); ec0.set(child0_k, True)
        ec1 = ECKey(); ec1.set(child1_k, True)
        pub0 = ec0.get_pubkey().get_bytes()
        pub1 = ec1.get_pubkey().get_bytes()
        addr0 = key_to_p2pkh(pub0)
        addr1 = key_to_p2pkh(pub1)
        spk0 = bytes(key_to_p2pkh_script(pub0))
        spk1 = bytes(key_to_p2pkh_script(pub1))

        # Standalone non-HD key for type 0x01 key-secret rescue
        solo_k = bytes.fromhex("42" * 32)
        ec_solo = ECKey(); ec_solo.set(solo_k, True)
        pub_solo = ec_solo.get_pubkey().get_bytes()
        addr_solo = key_to_p2pkh(pub_solo)
        spk_solo = bytes(key_to_p2pkh_script(pub_solo))

        # Extra key for testing mempool cutoff / stale eviction
        cut_k = bytes.fromhex("53" * 32)
        ec_cut = ECKey(); ec_cut.set(cut_k, True)
        pub_cut = ec_cut.get_pubkey().get_bytes()
        addr_cut = key_to_p2pkh(pub_cut)
        spk_cut = bytes(key_to_p2pkh_script(pub_cut))

        # Fund all 4 legacy P2PKH UTXOs before H_BG (confirmed at height 106)
        fund_val = 2 * COIN
        def fund_addr(addr: str) -> tuple[str, int]:
            txid = w.sendtoaddress(addr, 2.0)
            raw = node.getrawtransaction(txid, True)
            for v in raw["vout"]:
                if v["scriptPubKey"].get("address") == addr:
                    return txid, v["n"]
            raise AssertionError("funded output not found")

        txid0, vout0 = fund_addr(addr0)
        txid1, vout1 = fund_addr(addr1)
        txid_s, vout_s = fund_addr(addr_solo)
        txid_c, vout_c = fund_addr(addr_cut)
        # Also fund a wallet-owned P2PKH AND a P2WSH UTXO in a separate holder wallet
        # for WO-015 RPC round-trip (verifies P1-M1 RIPEMD160 witnessScript lookup too).
        node.createwallet(wallet_name="rescue_holder", descriptors=True)
        w_holder = node.get_wallet_rpc("rescue_holder")
        holder_legacy_addr = w_holder.getnewaddress("legacy_coin", "legacy")
        w.sendtoaddress(holder_legacy_addr, 3.0)
        wsh_k = bytes.fromhex("64" * 32)
        wsh_wif = privkey_to_wif(wsh_k)
        wsh_raw = f"wsh(pk({wsh_wif}))"
        wsh_info = node.getdescriptorinfo(wsh_raw)
        wsh_priv_desc = f"{wsh_raw}#{wsh_info['checksum']}"
        imp_wsh = w_holder.importdescriptors([{"desc": wsh_priv_desc, "timestamp": "now"}])
        assert imp_wsh[0]["success"], imp_wsh
        holder_p2wsh_addr = node.deriveaddresses(wsh_info["descriptor"])[0]
        w.sendtoaddress(holder_p2wsh_addr, 1.5)
        # Also fund a pure PQ UTXO for cutoff test
        pq_dest_addr = w.getnewpqaddress()["address"]
        pq_dest_spk = bytes.fromhex(w.getaddressinfo(pq_dest_addr)["scriptPubKey"])
        self.generatetoaddress(node, 1, pq_miner_addr)  # height 106

        # Build multi-tier type 0x01 rescue plan BEFORE H_BG via buildrescueplan RPC
        node.createwallet(wallet_name="rescue_rpc_dest", descriptors=True)
        w_dest = node.get_wallet_rpc("rescue_rpc_dest")
        dest_pq2 = w_dest.getnewpqaddress()["address"]
        holder_plan = w_holder.buildrescueplan(dest_pq2, {"secret_type": "key", "fee_rates": [1, 3, 5]})
        assert_equal(holder_plan["version"], 1)
        assert_equal(holder_plan["locked_inputs"], 2)
        assert_equal(len(w_holder.listlockunspent()), 2)
        assert_equal(len(holder_plan["plans"]), 2)
        for hp_entry in holder_plan["plans"]:
            assert_equal(len(hp_entry["variants"]), 3)
            assert_equal(hp_entry["variants"][1]["complete"], True)
            assert_equal(len(bytes.fromhex(hp_entry["mrc_script_hex"])), 103)
        # H3: Because buildrescueplan persistently locked all plan inputs, postrescuecommitment
        # on w_holder (which has no other unlocked funds) MUST fail instead of destroying the plan!
        hp0 = holder_plan["plans"][0]
        assert_raises_rpc_error(-6, "Insufficient funds", w_holder.postrescuecommitment, hp0["aid"], hp0["sdp"], hp0["reveal_set_root"])
        # L8: Excessive burn_amount safety cap rejected cleanly
        assert_raises_rpc_error(-8, "safety cap", w.postrescuecommitment, hp0["aid"], hp0["sdp"], hp0["reveal_set_root"], 50.0)
        # Must REFUSE broadcastrescuereveal before H_BG (protects secret X from early leak!)
        assert_raises_rpc_error(-4, "before break-glass", w_holder.broadcastrescuereveal, holder_plan, 1)

        # P2-4 / L1: Before H_BG is active, BOTH small and >256B "MRR\x01" OP_RETURNs must be rejected
        # by mempool policy so users cannot accidentally leak rescue secret X early!
        for fake_payload in (b"MRR\x01\x00", b"MRR\x01" + b"\x33" * 300):
            fake_mrr_tx = make_p2pkh_spend(txid_c, vout_c, fund_val - 20_000, pq_dest_spk)
            fake_mrr_tx.vout.append(CTxOut(0, ref.build_mrr_script(fake_payload)))
            fake_mrr_hex = sign_with_wif(node, fake_mrr_tx, txid_c, vout_c, spk_cut, fund_val, privkey_to_wif(cut_k))
            acc_fake_mrr = node.testmempoolaccept([fake_mrr_hex])[0]
            assert_equal(acc_fake_mrr["allowed"], False)
            assert_equal(acc_fake_mrr["reject-reason"], "rescue-reveal-inactive")

        # Build 2-tx batch reveal set for type 0x02 + a 3rd dummy leaf for depth-2 proof
        rev_tx0 = make_p2pkh_spend(txid0, vout0, fund_val - 20_000, pq_dest_spk)
        rev_tx1 = make_p2pkh_spend(txid1, vout1, fund_val - 20_000, pq_dest_spk)
        # Extra dummy leaves (510 + 2 = 512 = 2^9 exact) guarantee deterministic proof depth 9
        # for every leaf regardless of sort order (9*32 = 288B > MAX_OP_RETURN_RELAY=256B!).
        d0 = ref.reveal_digest(**tx_dict_for_digest(rev_tx0))
        d1 = ref.reveal_digest(**tx_dict_for_digest(rev_tx1))
        extra_leaves = [ref.tagged_hash("Marscoin/Rescue/leaf", f"pad-{i}".encode()) for i in range(510)]
        root_02, proofs_02 = ref.build_sorted_merkle([d0, d1] + extra_leaves)
        assert_equal(len(proofs_02[d0]), 9)

        aid_02 = ref.compute_aid(ref.SECRET_BIP32_NODE, node_secret)
        sdp_02 = ref.compute_sdp(ref.SECRET_BIP32_NODE, node_secret, root_02)
        root_attacker = b"\xff" * 32
        sdp_attacker = ref.compute_sdp(ref.SECRET_BIP32_NODE, node_secret, root_attacker)
        # H1: Blind squatter does NOT know node_secret so its SDP is random junk
        squat_sdp_early = bytes.fromhex("12" * 32)
        squat_root_early = bytes.fromhex("34" * 32)
        squat_sdp_sameblk = bytes.fromhex("56" * 32)
        squat_root_sameblk = bytes.fromhex("78" * 32)

        # Single-tx reveal set for type 0x01 solo key
        rev_solo = make_p2pkh_spend(txid_s, vout_s, fund_val - 20_000, pq_dest_spk)
        d_solo = ref.reveal_digest(**tx_dict_for_digest(rev_solo))
        aid_01 = ref.compute_aid(ref.SECRET_KEY, pub_solo)
        sdp_01 = ref.compute_sdp(ref.SECRET_KEY, pub_solo, d_solo)

        # H1: Squatter posts an EARLIER-block junk commitment for aid_02 at height 107!
        w.postrescuecommitment(aid_02.hex(), squat_sdp_early.hex(), squat_root_early.hex())
        self.generatetoaddress(node, 1, pq_miner_addr)  # height 107

        # Post a BATCHED aggregator transaction carrying 4 MRC v1 outputs (must bypass multi-op-return!),
        # with a SAME-BLOCK lower-vout junk squatter for aid_02 BEFORE the owner's authentic commitment!
        dummy_aid = bytes.fromhex("99" * 32)
        dummy_sdp = bytes.fromhex("88" * 32)
        dummy_root = bytes.fromhex("66" * 32)
        utxo = next(u for u in w.listunspent() if u["amount"] >= 5)
        agg = CTransaction()
        agg.version = 2
        agg.vin = [CTxIn(COutPoint(int(utxo["txid"], 16), utxo["vout"]), b"", 0xFFFFFFFE)]
        agg.vout = [
            CTxOut(COMMIT_BURN, ref.build_commitment_script(aid_02, squat_sdp_sameblk, squat_root_sameblk)),
            CTxOut(COMMIT_BURN, ref.build_commitment_script(aid_02, sdp_02, root_02)),
            CTxOut(COMMIT_BURN, ref.build_commitment_script(aid_01, sdp_01, d_solo)),
            CTxOut(COMMIT_BURN, ref.build_commitment_script(dummy_aid, dummy_sdp, dummy_root)),
            CTxOut(int(round(float(utxo["amount"]) * COIN)) - 4 * COMMIT_BURN - 50_000, pq_dest_spk),
        ]
        agg_signed = w.signrawtransactionwithwallet(agg.serialize().hex())
        assert agg_signed["complete"]
        node.sendrawtransaction(agg_signed["hex"], 0.10, 0.06)
        commit_blk = self.generatetoaddress(node, 1, pq_miner_addr)[0]  # height 108
        commit_height = node.getblockcount()
        assert_equal(commit_height, 108)

        # Verify getrescuecommitment RPC stores ALL 3 commitments (early junk + same-block junk + authentic)
        info = node.getrescuecommitment(aid_02.hex())
        assert_equal(info["found"], True)
        assert_equal(info["consumed"], False)
        assert_equal(len(info["commitments"]), 3)
        assert_equal(info["commitments"][2]["height"], commit_height)
        assert_equal(info["commitments"][2]["sdp"], sdp_02.hex())
        assert_equal(info["commitments"][2]["root"], root_02.hex())
        assert_equal(info["active"]["maturity_height"], 107 + D_DELAY)
        assert_equal(info["active"]["expiry_height"], H_BG + E_LIFE)

        # Under-burned MRC output must NOT be indexed
        ub_aid = bytes.fromhex("77" * 32)
        utxo2 = next(u for u in w.listunspent() if u["amount"] >= 5)
        ub_tx = CTransaction()
        ub_tx.version = 2
        ub_tx.vin = [CTxIn(COutPoint(int(utxo2["txid"], 16), utxo2["vout"]), b"", 0xFFFFFFFE)]
        ub_tx.vout = [
            CTxOut(COMMIT_BURN - 1, ref.build_commitment_script(ub_aid, dummy_sdp, dummy_root)),
            CTxOut(int(round(float(utxo2["amount"]) * COIN)) - COMMIT_BURN - 50_000, pq_dest_spk),
        ]
        ub_signed = w.signrawtransactionwithwallet(ub_tx.serialize().hex())
        node.sendrawtransaction(ub_signed["hex"], 0.10, 0.02)
        self.generatetoaddress(node, 1, pq_miner_addr)  # height 109
        assert_equal(node.getrescuecommitment(ub_aid.hex())["found"], False)

        # Test reorg unwind + replay across commit block (108)
        node.invalidateblock(commit_blk)
        assert_equal(len(node.getrescuecommitment(aid_02.hex())["commitments"]), 1)
        node.reconsiderblock(commit_blk)
        assert_equal(len(node.getrescuecommitment(aid_02.hex())["commitments"]), 3)
        assert_equal(node.getrescuecommitment(aid_02.hex())["commitments"][2]["sdp"], sdp_02.hex())

        # Test persistence across graceful restart (flushes CoinsDB + BlockIndexDB at height 109)
        self.restart_node(0, self.extra_args[0])
        assert_equal(node.getblockcount(), 109)
        assert_equal(node.getrescuecommitment(aid_02.hex())["commitments"][2]["sdp"], sdp_02.hex())

        # Test crash recovery (SIGKILL after an unflushed block so RescueDB tip 110 is ahead of
        # on-disk BlockIndexDB/CoinsDB at 109; SyncRescueDB must unwind via prev_block_hash, P0-H2/P1-H1).
        self.generatetoaddress(node, 1, pq_miner_addr)  # height 110 in RAM + RescueDB only
        node.process.kill()
        node.wait_until_stopped(expected_ret_code=-9)
        self.start_node(0, self.extra_args[0])
        assert_equal(node.getblockcount(), 109)
        assert_equal(node.getrescuecommitment(aid_02.hex())["commitments"][2]["sdp"], sdp_02.hex())

        node.loadwallet("rescue_w")
        node.loadwallet("rescue_holder")
        node.loadwallet("rescue_rpc_dest")
        w = node.get_wallet_rpc("rescue_w")
        w_holder = node.get_wallet_rpc("rescue_holder")
        w_dest = node.get_wallet_rpc("rescue_rpc_dest")
        # H3: Persistent coin locks survive crash/restart!
        assert_equal(len(w_holder.listlockunspent()), 2)

        # Attacker with secret posts a LATER commitment for aid_02 at height 110
        utxo3 = next(u for u in w.listunspent() if u["amount"] >= 5)
        fr_tx = CTransaction()
        fr_tx.version = 2
        fr_tx.vin = [CTxIn(COutPoint(int(utxo3["txid"], 16), utxo3["vout"]), b"", 0xFFFFFFFE)]
        fr_tx.vout = [
            CTxOut(COMMIT_BURN, ref.build_commitment_script(aid_02, sdp_attacker, root_attacker)),
            CTxOut(int(round(float(utxo3["amount"]) * COIN)) - COMMIT_BURN - 50_000, pq_dest_spk),
        ]
        node.sendrawtransaction(w.signrawtransactionwithwallet(fr_tx.serialize().hex())["hex"], 0.10, 0.02)
        self.generatetoaddress(node, 1, pq_miner_addr)  # height 110
        info = node.getrescuecommitment(aid_02.hex())
        assert_equal(len(info["commitments"]), 4)

        # R2-1: Single-use (AID, SDP, R) triple enforcement in BOTH postrescuecommitment RPC
        # and mempool policy ("rescue-commitment-duplicate-triple", covering Electrum/raw txs).
        assert_raises_rpc_error(
            -4,
            "single-use",
            w.postrescuecommitment,
            aid_02.hex(),
            sdp_02.hex(),
            root_02.hex(),
        )
        utxo_dup = next(u for u in w.listunspent() if u["amount"] >= 5)
        dup_tx = CTransaction()
        dup_tx.version = 2
        dup_tx.vin = [CTxIn(COutPoint(int(utxo_dup["txid"], 16), utxo_dup["vout"]), b"", 0xFFFFFFFE)]
        dup_tx.vout = [
            CTxOut(COMMIT_BURN, ref.build_commitment_script(aid_02, sdp_02, root_02)),
            CTxOut(int(round(float(utxo_dup["amount"]) * COIN)) - COMMIT_BURN - 50_000, pq_dest_spk),
        ]
        dup_signed = w.signrawtransactionwithwallet(dup_tx.serialize().hex())
        dup_acc = node.testmempoolaccept([dup_signed["hex"]])[0]
        assert_equal(dup_acc["allowed"], False)
        assert_equal(dup_acc["reject-reason"], "rescue-commitment-duplicate-triple")

        # Set up two small helper wallets at height 111..112:
        # 1) w_exp: pre-emptive commitment that will expire unconsumed at H_BG + E_LIFE (R2-1 test)
        # 2) w_combo: combo(wif) wallet to verify cross-script H3/duplicate-AID guard (P2PKH vs P2WPKH)
        node.createwallet(wallet_name="rescue_exp", descriptors=True)
        w_exp = node.get_wallet_rpc("rescue_exp")
        exp_legacy_addr = w_exp.getnewaddress("exp_coin", "legacy")
        w.sendtoaddress(exp_legacy_addr, 1.0)

        node.createwallet(wallet_name="rescue_combo", descriptors=True, blank=True)
        w_combo = node.get_wallet_rpc("rescue_combo")
        combo_k = bytes.fromhex("77" * 32)
        combo_wif = privkey_to_wif(combo_k)
        combo_raw = f"combo({combo_wif})"
        combo_info = node.getdescriptorinfo(combo_raw)
        imp_combo = w_combo.importdescriptors([{"desc": f"{combo_raw}#{combo_info['checksum']}", "timestamp": "now"}])
        assert imp_combo[0]["success"], imp_combo
        combo_pkh_addr = node.deriveaddresses(node.getdescriptorinfo(f"pkh({combo_wif})")["descriptor"])[0]
        combo_wpkh_addr = node.deriveaddresses(node.getdescriptorinfo(f"wpkh({combo_wif})")["descriptor"])[0]
        w.sendtoaddress(combo_pkh_addr, 1.0)

        # F4 (H3 residual) & F5 (duplicate AID guard):
        # Fund a brand-new unlocked coin to holder_legacy_addr AFTER holder_plan locked its original UTXOs.
        w.sendtoaddress(holder_legacy_addr, 2.0)
        self.generatetoaddress(node, 1, pq_miner_addr)  # height 111

        # Build & commit w_exp's pre-emptive plan (unconsumed -> expires at H_BG + E_LIFE = 160),
        # and build w_combo's plan locking combo_pkh_addr BEFORE sending a coin to combo_wpkh_addr!
        exp_plan1 = w_exp.buildrescueplan(dest_pq2, {"secret_type": "key", "fee_rates": [1, 3], "lock_inputs": False})
        assert_equal(len(exp_plan1["plans"]), 1)
        ep1 = exp_plan1["plans"][0]
        w.postrescuecommitment(ep1["aid"], ep1["sdp"], ep1["reveal_set_root"])

        combo_plan = w_combo.buildrescueplan(dest_pq2, {"secret_type": "key", "fee_rates": [1, 3]})
        assert_equal(combo_plan["locked_inputs"], 1)
        cp0 = combo_plan["plans"][0]
        w.sendtoaddress(combo_wpkh_addr, 1.0)
        self.generatetoaddress(node, 1, pq_miner_addr)  # height 112

        # R2-3: Even though combo_wpkh_addr has a DIFFERENT scriptPubKey than locked combo_pkh_addr,
        # they share the same EC pubkey (type 0x01 secret), so BOTH postrescuecommitment and
        # buildrescueplan must refuse!
        assert_raises_rpc_error(
            -6,
            "locked rescue-plan address",
            w_combo.postrescuecommitment,
            cp0["aid"],
            cp0["sdp"],
            cp0["reveal_set_root"],
        )
        assert_raises_rpc_error(
            -4,
            "already has locked coins",
            w_combo.buildrescueplan,
            dest_pq2,
            {"secret_type": "key"},
        )

        # F4: postrescuecommitment MUST still refuse to spend the new unlocked coin at holder_legacy_addr
        # (doing so would publish holder_legacy_addr's pubkey / type 0x01 secret!).
        assert_raises_rpc_error(
            -6,
            "locked rescue-plan address",
            w_holder.postrescuecommitment,
            hp0["aid"],
            hp0["sdp"],
            hp0["reveal_set_root"],
        )
        # F5: buildrescueplan refuses a second plan for holder_legacy_addr (already has locked plan inputs)
        # unless allow_duplicate_aid=True is explicitly provided.
        assert_raises_rpc_error(
            -4,
            "already has locked coins",
            w_holder.buildrescueplan,
            dest_pq2,
            {"secret_type": "key"},
        )
        dup_plan = w_holder.buildrescueplan(
            dest_pq2,
            {"secret_type": "key", "lock_inputs": False, "allow_duplicate_aid": True},
        )
        assert_equal(len(dup_plan["existing_commitment_aids"]), 1)
        assert "existing commitment or locked plan" in dup_plan["warning"]

        # Advance to height 117 (next block = 118 == H_BG - L/10: mempool cutoff!)
        self.generatetoaddress(node, 117 - node.getblockcount(), pq_miner_addr)
        assert_equal(node.getblockcount(), 117)
        cut_tx = make_p2pkh_spend(txid_c, vout_c, fund_val - 20_000, pq_dest_spk)
        cut_hex = sign_with_wif(node, cut_tx, txid_c, vout_c, spk_cut, fund_val, privkey_to_wif(cut_k))
        assert_raises_rpc_error(-26, "breakglass-mempool-cutoff", node.sendrawtransaction, cut_hex)
        # P1-M3 / P2-4 / L1: Adding a stub MRR OP_RETURN during cutoff must NOT bypass cutoff!
        cut_mrr_tx = make_p2pkh_spend(txid_c, vout_c, fund_val - 20_000, pq_dest_spk)
        cut_mrr_tx.vout.append(CTxOut(0, ref.build_mrr_script(b"MRR\x01\x00")))
        cut_mrr_hex = sign_with_wif(node, cut_mrr_tx, txid_c, vout_c, spk_cut, fund_val, privkey_to_wif(cut_k))
        assert_raises_rpc_error(-26, "rescue-reveal-inactive", node.sendrawtransaction, cut_mrr_hex)

        # Pure PQ spends remain unaffected during cutoff
        w.sendtoaddress(pq_dest_addr, 0.5)

        # Advance to height 119 (next block = H_BG = 120)
        self.generatetoaddress(node, 119 - node.getblockcount(), pq_miner_addr)
        assert_equal(node.getblockcount(), 119)
        assert_equal(node.getdeploymentinfo()["deployments"]["breakglass"]["active"], True)
        # P2-7: getrescuecommitment must agree with getdeploymentinfo at H_BG - 1 (next_height == H_BG)
        assert_equal(node.getrescuecommitment(aid_02.hex())["breakglass_active"], True)
        # P2-2: getblocktemplate must succeed at H_BG - 1 and post-H_BG (using valid P2WPQH dummy coinbase)
        gbt_at_hbg = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(gbt_at_hbg["height"], H_BG)

        # Rule B2: mining to a legacy coinbase address at H_BG must fail
        assert_raises_rpc_error(-1, "Break-glass active", self.generatetoaddress, node, 1, legacy_miner_addr)
        # Mining to P2WPQH succeeds!
        self.generatetoaddress(node, 1, pq_miner_addr)  # height 120 (H_BG active)
        gbt_post_hbg = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(gbt_post_hbg["height"], H_BG + 1)

        # Rule B1: non-rescue legacy spend rejected
        assert_raises_rpc_error(-26, "bad-txns-breakglass-rescue-required", node.sendrawtransaction, cut_hex)

        # Type 0x01 rejected during grace period [120, 130)
        cl_solo = {
            "type": ref.SECRET_KEY,
            "secret_hex": pub_solo.hex(),
            "merkle_proof_hex": [],
            "input_indices": [0],
        }
        rev_solo_full = CTransaction(rev_solo)
        rev_solo_full.vout.append(CTxOut(0, ref.build_mrr_script(ref.encode_mrr_payload([cl_solo]))))
        rev_solo_hex = sign_with_wif(node, rev_solo_full, txid_s, vout_s, spk_solo, fund_val, privkey_to_wif(solo_k))
        assert_raises_rpc_error(-26, "bad-txns-rescue-key-grace", node.sendrawtransaction, rev_solo_hex)

        # H4: Type 0x02 with >1 hardened step is rejected BOTH by IsStandardTx (>256B MRR
        # fails DecodeRevealPayload so it gets no datacarrier exemption -> "scriptpubkey")
        # AND by ValidateBreakGlassTx (<=256B MRR -> "bad-txns-rescue-payload-malformed")!
        cl0_bad_h4_large = {
            "type": ref.SECRET_BIP32_NODE,
            "secret_hex": node_secret.hex(),
            "merkle_proof_hex": [h.hex() for h in proofs_02[d0]],
            "input_indices": [0],
            "paths": [[0 | HARDENED, 0 | HARDENED, 0]],
        }
        rev_bad_h4_large = CTransaction(rev_tx0)
        rev_bad_h4_large.vout.append(CTxOut(0, ref.build_mrr_script(ref.encode_mrr_payload([cl0_bad_h4_large]))))
        rev_bad_h4_large_hex = sign_with_wif(node, rev_bad_h4_large, txid0, vout0, spk0, fund_val, privkey_to_wif(child0_k))
        assert_raises_rpc_error(-26, "scriptpubkey", node.sendrawtransaction, rev_bad_h4_large_hex)

        cl0_bad_h4_small = {
            "type": ref.SECRET_BIP32_NODE,
            "secret_hex": node_secret.hex(),
            "merkle_proof_hex": [],
            "input_indices": [0],
            "paths": [[0 | HARDENED, 0 | HARDENED, 0]],
        }
        rev_bad_h4_small = CTransaction(rev_tx0)
        rev_bad_h4_small.vout.append(CTxOut(0, ref.build_mrr_script(ref.encode_mrr_payload([cl0_bad_h4_small]))))
        rev_bad_h4_small_hex = sign_with_wif(node, rev_bad_h4_small, txid0, vout0, spk0, fund_val, privkey_to_wif(child0_k))
        assert_raises_rpc_error(-26, "bad-txns-rescue-mrr-payload", node.sendrawtransaction, rev_bad_h4_small_hex)

        # H1 + H4: Type 0x02 rescue succeeds DURING grace period with >256B MRR OP_RETURN,
        # cleanly skipping BOTH the earlier-block AND same-block lower-vout blind squatter commitments!
        cl0 = {
            "type": ref.SECRET_BIP32_NODE,
            "secret_hex": node_secret.hex(),
            "merkle_proof_hex": [h.hex() for h in proofs_02[d0]],
            "input_indices": [0],
            "paths": [[0 | HARDENED, 0, 0]],
        }
        mrr0_spk = ref.build_mrr_script(ref.encode_mrr_payload([cl0]))
        assert len(mrr0_spk) > 256, f"expected >256B MRR script, got {len(mrr0_spk)}"
        rev_tx0_full = CTransaction(rev_tx0)
        rev_tx0_full.vout.append(CTxOut(0, mrr0_spk))
        rev_tx0_hex = sign_with_wif(node, rev_tx0_full, txid0, vout0, spk0, fund_val, privkey_to_wif(child0_k))
        node.sendrawtransaction(rev_tx0_hex)
        reveal_blk = self.generatetoaddress(node, 1, pq_miner_addr)[0]  # height 121

        info = node.getrescuecommitment(aid_02.hex())
        assert_equal(info["consumed"], True)
        assert_equal(info["consumed_height"], 121)
        assert_equal(info["permanently_closed"], False)

        # Second tx inside the SAME sorted Merkle root R still confirms after consumption!
        cl1 = {
            "type": ref.SECRET_BIP32_NODE,
            "secret_hex": node_secret.hex(),
            "merkle_proof_hex": [h.hex() for h in proofs_02[d1]],
            "input_indices": [0],
            "paths": [[0 | HARDENED, 0, 1]],
        }
        rev_tx1_full = CTransaction(rev_tx1)
        rev_tx1_full.vout.append(CTxOut(0, ref.build_mrr_script(ref.encode_mrr_payload([cl1]))))
        rev_tx1_hex = sign_with_wif(node, rev_tx1_full, txid1, vout1, spk1, fund_val, privkey_to_wif(child1_k))
        node.sendrawtransaction(rev_tx1_hex)
        self.generatetoaddress(node, 1, pq_miner_addr)  # height 122

        # Reorg across reveal block unwinds consumed flag cleanly
        node.invalidateblock(reveal_blk)
        assert_equal(node.getrescuecommitment(aid_02.hex())["consumed"], False)
        node.reconsiderblock(reveal_blk)
        assert_equal(node.getrescuecommitment(aid_02.hex())["consumed"], True)

        # Advance to height 129 (next block = 130 == H_BG + W): type 0x01 now accepted!
        self.generatetoaddress(node, (H_BG + W_GRACE - 1) - node.getblockcount(), pq_miner_addr)
        node.sendrawtransaction(rev_solo_hex)
        self.generatetoaddress(node, 1, pq_miner_addr)  # height 130
        assert_equal(node.getrescuecommitment(aid_01.hex())["consumed"], True)

        # Advance past expiry (H_BG + E_LIFE = 160): consumed aid_02 is permanently closed despite attacker's commit!
        self.generatetoaddress(node, (H_BG + E_LIFE) - node.getblockcount(), pq_miner_addr)
        info_exp = node.getrescuecommitment(aid_02.hex())
        assert_equal(info_exp["consumed"], True)
        assert_equal(info_exp["permanently_closed"], True)
        assert "active" not in info_exp

        # R2-1: Unconsumed pre-emptive commitment ep1 has now expired at height H_BG + E_LIFE.
        # Re-posting the exact expired triple MUST be refused by both postrescuecommitment and
        # mempool policy; rebuilding the plan with identical inputs/destination/fee_rates MUST
        # produce a fresh salted reveal_set_root R that succeeds!
        ep1_status = node.getrescuecommitment(ep1["aid"])
        assert_equal(ep1_status["found"], True)
        assert_equal(ep1_status["consumed"], False)
        assert "active" not in ep1_status
        assert_raises_rpc_error(
            -4,
            "single-use",
            w.postrescuecommitment,
            ep1["aid"],
            ep1["sdp"],
            ep1["reveal_set_root"],
        )
        exp_plan2 = w_exp.buildrescueplan(dest_pq2, {"secret_type": "key", "fee_rates": [1, 3], "lock_inputs": False})
        assert_equal(len(exp_plan2["plans"]), 1)
        assert_equal(len(exp_plan2["salt_hex"]), 64)
        assert "SAVE THIS PLAN JSON" in exp_plan2["warning"]
        ep2 = exp_plan2["plans"][0]
        assert_equal(ep2["aid"], ep1["aid"])
        assert ep2["reveal_set_root"] != ep1["reveal_set_root"], "rebuilt plan must salt R to avoid single-use triple collision"
        assert ep2["sdp"] != ep1["sdp"]
        # Passing the saved salt_hex deterministically reproduces the exact same R and SDP
        # (protects against lost plan JSON without linking separate AIDs on-chain).
        exp_plan2_repro = w_exp.buildrescueplan(
            dest_pq2,
            {"secret_type": "key", "fee_rates": [1, 3], "lock_inputs": False, "salt_hex": exp_plan2["salt_hex"]},
        )
        assert_equal(exp_plan2_repro["salt_hex"], exp_plan2["salt_hex"])
        assert_equal(exp_plan2_repro["plans"][0]["reveal_set_root"], ep2["reveal_set_root"])
        assert_equal(exp_plan2_repro["plans"][0]["sdp"], ep2["sdp"])
        assert_equal(exp_plan2_repro["plans"][0]["mrc_script_hex"], ep2["mrc_script_hex"])
        w.postrescuecommitment(ep2["aid"], ep2["sdp"], ep2["reveal_set_root"])
        self.generatetoaddress(node, 1, pq_miner_addr)
        ep2_status = node.getrescuecommitment(ep2["aid"])
        assert_equal(ep2_status["active"]["root"], ep2["reveal_set_root"])
        assert_equal(ep2_status["active"]["sdp"], ep2["sdp"])

        # --- WO-015 wallet RPCs: postrescuecommitment, broadcastrescuereveal (P2PKH + P2WSH), same-seed 0x03 refusal ---
        for hp in holder_plan["plans"]:
            pc = w.postrescuecommitment(hp["aid"], hp["sdp"], hp["reveal_set_root"])
            assert_equal(pc["aid"], hp["aid"])
            assert_equal(pc["sdp"], hp["sdp"])
            assert_equal(pc["root"], hp["reveal_set_root"])
            assert_equal(len(bytes.fromhex(pc["script_pubkey_hex"])), 103)
        self.generatetoaddress(node, 1, pq_miner_addr)
        for hp in holder_plan["plans"]:
            assert_equal(node.getrescuecommitment(hp["aid"])["found"], True)

        # F5: Now that another wallet (w) has posted an on-chain authentic commitment for
        # holder_legacy_addr's AID, buildrescueplan detects it via RescueDB too!
        assert_raises_rpc_error(
            -4,
            "unexpired authentic commitment on-chain",
            w_holder.buildrescueplan,
            dest_pq2,
            {"secret_type": "key"},
        )

        # Immature reveal rejected by broadcastrescuereveal (via MemPoolAccept)
        assert_raises_rpc_error(-26, "bad-txns-rescue-commitment-immature", w_holder.broadcastrescuereveal, holder_plan, 1)

        # Wait D_DELAY blocks for maturity
        self.generatetoaddress(node, D_DELAY - 1, pq_miner_addr)

        # P1-L1: malformed second plan must abort BEFORE broadcasting the first plan
        bad_multi_plan = {
            "plans": [
                holder_plan["plans"][0],
                {"variants": [{"tier": 1, "hex": "deadbeef"}]},
            ]
        }
        assert_raises_rpc_error(-22, "Failed to decode", w_holder.broadcastrescuereveal, bad_multi_plan, 1)
        assert_equal(len(node.getrawmempool()), 0)

        # Broadcast tier 1 (3 sat/vB) for BOTH P2PKH and P2WSH plans cleanly!
        br = w_holder.broadcastrescuereveal(holder_plan, 1)
        assert_equal(len(br["txids"]), 2)
        self.generatetoaddress(node, 1, pq_miner_addr)
        for hp in holder_plan["plans"]:
            assert_equal(node.getrescuecommitment(hp["aid"])["consumed"], True)
        assert w_dest.getbalance() > 4.49

        # F5: Now that holder_legacy_addr's AID is CONSUMED on-chain, buildrescueplan refuses
        # creating another plan for the remaining unlocked 2.0 MARS coin EVEN with allow_duplicate_aid=True!
        assert_raises_rpc_error(
            -4,
            "already consumed on-chain",
            w_holder.buildrescueplan,
            dest_pq2,
            {"secret_type": "key", "allow_duplicate_aid": True},
        )

        # Verify buildrescueplan strictly refuses type 0x03 paying to an address derived from the SAME seed
        # (even when acknowledge_seed_reveal=True), AND refuses without acknowledge_seed_reveal=True (M1)!
        # Vector from src/test/data/pq_hd_vectors.json: seed 0001..0f -> m/107h/0h/0h/0h program
        from test_framework.segwit_addr import encode_segwit_address
        same_seed = "000102030405060708090a0b0c0d0e0f"
        same_seed_prog = bytes.fromhex("6f2ac707af533d8e9f56801c08adb7cb64cfe4def7db8727ae5af8090473adb1")
        same_seed_addr = encode_segwit_address("bcrt", 2, same_seed_prog)
        assert_raises_rpc_error(
            -4,
            "REFUSED: type 0x03 seed rescue reveals your master seed",
            w.buildrescueplan,
            same_seed_addr,
            {"secret_type": "seed", "secret_hex": same_seed, "input_paths": {}, "acknowledge_seed_reveal": True},
        )
        # M1: Even for an unrelated destination, type 0x03 requires explicit acknowledge_seed_reveal=True
        assert_raises_rpc_error(
            -4,
            "acknowledge_seed_reveal",
            w.buildrescueplan,
            dest_pq2,
            {"secret_type": "seed", "secret_hex": same_seed, "input_paths": {}},
        )

        # Verify stateless aggregator script builder + dry-run batch queue (103-byte MRC v1 with root)
        agg_path = Path(__file__).resolve().parents[2] / "contrib" / "rescue-aggregator" / "aggregator.py"
        agg_spec = importlib.util.spec_from_file_location("rescue_agg", agg_path)
        agg_mod = importlib.util.module_from_spec(agg_spec)
        agg_spec.loader.exec_module(agg_mod)
        agg_state = agg_mod.AggregatorState(rpc=None, max_batch=2, burn_sats=COMMIT_BURN, fee_sats=50_000, dry_run=True)
        r1 = agg_state.enqueue("aa" * 32, "bb" * 32, "11" * 32)
        assert_equal(r1["queued"], True)
        assert_equal(r1["txid"], None)
        r2 = agg_state.enqueue("aa" * 32, "bb" * 32, "11" * 32)
        assert_equal(r2["duplicate"], True)
        r3 = agg_state.enqueue("cc" * 32, "dd" * 32, "22" * 32)
        assert r3["txid"] is not None and r3["txid"].startswith("dry-run-")
        assert_equal(agg_state.batches_sent, 1)

        # Also test buildrescueplan on destination wallet (0 legacy inputs -> clean empty plans)
        empty_plan = w_dest.buildrescueplan(dest_pq2)
        assert_equal(empty_plan["version"], 1)
        assert_equal(empty_plan["plans"], [])
        assert_equal(empty_plan["existing_commitment_aids"], [])

        self.log.info("feature_pq_rescue: ALL CHECKS PASSED")


if __name__ == "__main__":
    FeaturePQRescueTest(__file__).main()
