#!/usr/bin/env python3
# Copyright (c) 2026 The Marscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test MARSPQ PSBT_IN_PROPRIETARY signing, combining, and finalizing (WO-018 / D-11).

Covers:
  - Full air-gapped flow: watch-only wallet -> walletcreatefundedpsbt ->
    offline signer walletprocesspsbt(sign=True, finalize=False) ->
    decodepsbt MARSPQ (4d4152535051) subtypes 0x01 (pubkey) & 0x02 (partial sig) ->
    combinepsbt across two independent PQ signers -> finalizepsbt -> broadcast & mine
  - Every BIP 341 sighash type: DEFAULT, ALL, NONE, SINGLE,
    ALL|ANYONECANPAY, NONE|ANYONECANPAY, SINGLE|ANYONECANPAY
  - Refusal to sign when another input's UTXO is missing (SignatureHashPQ commits to all prevouts)
"""
from __future__ import annotations

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
)

MARSPQ_HEX = b"MARSPQ".hex()
SLH_128S_SIG_LEN = 7856


class WalletPQPSBTTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-testactivationheight=pqwitness@1"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.createwallet("alice", descriptors=True)
        node.createwallet("bob", descriptors=True)
        node.createwallet("watch", disable_private_keys=True, blank=True, descriptors=True)
        wa = node.get_wallet_rpc("alice")
        wb = node.get_wallet_rpc("bob")
        ww = node.get_wallet_rpc("watch")

        alice_miner = wa.getnewpqaddress()["address"]
        alice_watch_addr = wa.getnewpqaddress()["address"]
        # Hash-based wpq() is hardened-only (no public derivation), so watch-only
        # wallets import exported P2WPQH addresses via addr() descriptors.
        desc_info = node.getdescriptorinfo(f"addr({alice_watch_addr})")
        imp = ww.importdescriptors([{"desc": desc_info["descriptor"], "timestamp": 0}])
        assert all(r["success"] for r in imp), imp

        self.generatetoaddress(node, 110, alice_miner)

        # Fund Alice's watched PQ address, Bob's PQ address, and 8 small PQ outputs for Alice
        wa.sendtoaddress(alice_watch_addr, 2.0)
        bob_addr = wb.getnewpqaddress()["address"]
        wa.sendtoaddress(bob_addr, 5.0)
        for _ in range(8):
            a = wa.getnewpqaddress()["address"]
            wa.sendtoaddress(a, 1.0)
        self.generatetoaddress(node, 1, alice_miner)
        ww.rescanblockchain(0)

        # 1. Watch-only creates unsigned PSBT -> Alice updates (sign=False -> MARSPQ 0x01) ->
        #    Alice signs unfinalized (sign=True, finalize=False -> MARSPQ 0x02) -> finalize -> broadcast
        dest = wb.getnewpqaddress()["address"]
        change_pq = wa.getnewpqaddress()["address"]
        funded = ww.walletcreatefundedpsbt(
            [],
            [{dest: Decimal("0.5")}],
            0,
            {"includeWatching": True, "changeAddress": change_pq},
        )
        psbt_unsigned = funded["psbt"]

        # Updater pass (sign=False) attaches MARSPQ subtype 0x01 (pubkey) without signing
        upd_only = wa.walletprocesspsbt(psbt_unsigned, False, "DEFAULT", True, False)
        assert_equal(upd_only["complete"], False)
        dec_u = node.decodepsbt(upd_only["psbt"])
        props_u = dec_u["inputs"][0].get("proprietary", [])
        assert any(p["identifier"] == MARSPQ_HEX and p["subtype"] == 1 for p in props_u), props_u
        assert not any(p["identifier"] == MARSPQ_HEX and p["subtype"] == 2 for p in props_u), props_u

        signed_partial = wa.walletprocesspsbt(psbt_unsigned, True, "DEFAULT", True, False)
        assert_equal(signed_partial["complete"], False)
        dec_p = node.decodepsbt(signed_partial["psbt"])
        props_p = dec_p["inputs"][0].get("proprietary", [])
        sig_props = [p for p in props_p if p["identifier"] == MARSPQ_HEX and p["subtype"] == 2]
        assert_equal(len(sig_props), 1)
        # value = [param_set_id (1B)] + [7856B sig] (no trailing byte for DEFAULT)
        assert_equal(len(bytes.fromhex(sig_props[0]["value"])), 1 + SLH_128S_SIG_LEN)

        # Offline finalizer (stateless RPC, no wallet!)
        fin = node.finalizepsbt(signed_partial["psbt"])
        assert_equal(fin["complete"], True)
        txid = node.sendrawtransaction(fin["hex"])
        blk = self.generatetoaddress(node, 1, alice_miner)[0]
        assert_greater_than(node.getrawtransaction(txid, True, blk)["confirmations"], 0)

        # 2. Multi-party combinepsbt: 1 input from Alice + 1 input from Bob signed separately!
        ua = next(u for u in wa.listunspent() if u["amount"] == Decimal("1.0"))
        ub = next(u for u in wb.listunspent() if u["amount"] == Decimal("5.0"))
        dest_joint = wa.getnewpqaddress()["address"]
        joint_psbt = node.createpsbt(
            [{"txid": ua["txid"], "vout": ua["vout"]}, {"txid": ub["txid"], "vout": ub["vout"]}],
            [{dest_joint: Decimal("5.99")}],
        )
        # Missing UTXO test: when another input's UTXO is genuinely unknown to the signer,
        # SignatureHashPQ requires all spent outputs so Alice MUST refuse to sign!
        # (Note: Alice knows ub["txid"] above because she sent it to Bob, so use an unseen outpoint.)
        missing_psbt = node.createpsbt(
            [{"txid": ua["txid"], "vout": ua["vout"]}, {"txid": "11" * 32, "vout": 0}],
            [{dest_joint: Decimal("0.99")}],
        )
        no_bob = wa.walletprocesspsbt(missing_psbt, True, "DEFAULT", True, False)
        dec_nb = node.decodepsbt(no_bob["psbt"])
        assert "witness_utxo" not in dec_nb["inputs"][1], dec_nb["inputs"][1]
        assert not any(
            p["identifier"] == MARSPQ_HEX and p["subtype"] == 2
            for p in dec_nb["inputs"][0].get("proprietary", [])
        ), "must not sign PQ input when another input's UTXO is absent"

        # Now populate ALL witness_utxos via utxoupdatepsbt
        joint_upd = node.utxoupdatepsbt(joint_psbt)
        part_a = wa.walletprocesspsbt(joint_upd, True, "DEFAULT", True, False)["psbt"]
        part_b = wb.walletprocesspsbt(joint_upd, True, "ALL", True, False)["psbt"]
        combined = node.combinepsbt([part_a, part_b])
        fin_joint = node.finalizepsbt(combined)
        assert_equal(fin_joint["complete"], True)
        j_txid = node.sendrawtransaction(fin_joint["hex"])
        j_blk = self.generatetoaddress(node, 1, alice_miner)[0]
        assert_greater_than(node.getrawtransaction(j_txid, True, j_blk)["confirmations"], 0)

        # 3. Verify EVERY BIP 341 sighash type end-to-end through MARSPQ partial sig -> finalize -> mine
        sighash_modes = [
            ("DEFAULT", 0),
            ("ALL", 1),
            ("NONE", 1),
            ("SINGLE", 1),
            ("ALL|ANYONECANPAY", 1),
            ("NONE|ANYONECANPAY", 1),
            ("SINGLE|ANYONECANPAY", 1),
        ]
        ones = [u for u in wa.listunspent() if u["amount"] == Decimal("1.0")]
        assert len(ones) >= len(sighash_modes)
        for (mode, extra_byte), u in zip(sighash_modes, ones):
            out_addr = wa.getnewpqaddress()["address"]
            raw_psbt = node.createpsbt(
                [{"txid": u["txid"], "vout": u["vout"]}],
                [{out_addr: Decimal("0.99")}],
            )
            upd = node.utxoupdatepsbt(raw_psbt)
            proc = wa.walletprocesspsbt(upd, True, mode, True, False)
            assert_equal(proc["complete"], False)
            dp = node.decodepsbt(proc["psbt"])
            sp = [p for p in dp["inputs"][0]["proprietary"] if p["identifier"] == MARSPQ_HEX and p["subtype"] == 2]
            assert_equal(len(sp), 1)
            assert_equal(len(bytes.fromhex(sp[0]["value"])), 1 + SLH_128S_SIG_LEN + extra_byte)
            f = node.finalizepsbt(proc["psbt"])
            assert_equal(f["complete"], True, f"finalizepsbt failed for sighash={mode}")
            stxid = node.sendrawtransaction(f["hex"])
            self.log.info(f"PSBT sighash {mode}: broadcast {stxid}")
        self.generatetoaddress(node, 1, alice_miner)

        self.log.info("wallet_pq_psbt: ALL CHECKS PASSED")


if __name__ == "__main__":
    WalletPQPSBTTest(__file__).main()
