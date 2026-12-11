#!/usr/bin/env python3
# Copyright (c) 2026 The Marscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test P2WPQH (witness v2) consensus activation, reorg, spend matrix, weight limits, and 4M block relay (WO-021 / MQ-26)."""
from __future__ import annotations

from decimal import Decimal
import hashlib
import time

from test_framework.address import (
    byte_to_base58,
    key_to_p2pkh,
)
from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.key import ECKey
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    tx_from_hex,
)
from test_framework.script import (
    CScript,
    OP_0,
    OP_2,
    OP_2DROP,
    OP_TRUE,
)
from test_framework.script_util import key_to_p2pkh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
)

H_PQ = 120
MAX_STANDARD_TX_WEIGHT = 400_000


def p2wsh_spk(redeem_script: CScript) -> CScript:
    return CScript([OP_0, hashlib.sha256(bytes(redeem_script)).digest()])


def mine_custom_block(node, txs, ntime_offset=1):
    tip_hash = node.getbestblockhash()
    tip_hdr = node.getblockheader(tip_hash)
    height = tip_hdr["height"] + 1
    cb = create_coinbase(height)
    blk = create_block(
        int(tip_hash, 16),
        cb,
        ntime=max(tip_hdr["time"] + ntime_offset, int(time.time())),
        txlist=txs,
    )
    add_witness_commitment(blk)
    blk.solve()
    return blk


class FeaturePQConsensusTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)
        parser.add_argument(
            "--full-4m-pq",
            action="store_true",
            help="Fill the 4M-weight relay block with ~490 pure P2WPQH inputs (slower stress mode).",
        )

    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.rpc_timeout = 300
        args = [f"-testactivationheight=pqwitness@{H_PQ}", "-testactivationheight=abwl@0"]
        self.extra_args = [args, args]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        n0, n1 = self.nodes
        n0.createwallet("main", descriptors=True)
        w = n0.get_wallet_rpc("main")
        legacy_miner = w.getnewaddress("miner", "legacy")

        # --- 1. Pre-activation boundary (height < H_PQ) ---
        # Mine block 1 to an external test key so we can intentionally craft a pre-H_pq
        # OP_2 <32B> output via signrawtransactionwithkey (the wallet itself enforces M2
        # and refuses to sign outputs paying to witness v2 before H_pq activates).
        raw_priv = bytes.fromhex("31" * 32)
        raw_ec = ECKey()
        raw_ec.set(raw_priv, True)
        raw_pub = raw_ec.get_pubkey().get_bytes()
        raw_addr = key_to_p2pkh(raw_pub)
        raw_spk = bytes(key_to_p2pkh_script(raw_pub))
        raw_wif = byte_to_base58(raw_priv + b"\x01", 239)

        self.log.info(f"Mining 110 blocks pre-activation (H_pq={H_PQ})")
        blk1_hash = self.generatetoaddress(n0, 1, raw_addr)[0]
        self.generatetoaddress(n0, 109, legacy_miner)
        self.sync_blocks()

        dep_pre = n0.getdeploymentinfo()["deployments"]["pqwitness"]
        assert_equal(dep_pre["type"], "buried")
        assert_equal(dep_pre["height"], H_PQ)
        assert_equal(dep_pre["active"], False)

        # Create two native witness v2 (OP_2 <32B>) outputs before H_PQ.
        bogus_prog1 = b"\x11" * 32
        bogus_prog2 = b"\x22" * 32
        v2_spk1 = CScript([OP_2, bogus_prog1])
        v2_spk2 = CScript([OP_2, bogus_prog2])
        # Verify wallet signing refuses pre-H_pq witness v2 outputs (M2)
        u_fund = w.listunspent()[0]
        wallet_fund_tx = tx_from_hex(w.createrawtransaction([], [{"data": "00"}]))
        wallet_fund_tx.vin = [CTxIn(COutPoint(int(u_fund["txid"], 16), u_fund["vout"]), b"", 0xFFFFFFFE)]
        wallet_fund_tx.vout = [
            CTxOut(2 * COIN, v2_spk1),
            CTxOut(int((u_fund["amount"] - Decimal("2.01")) * COIN), bytes.fromhex(w.getaddressinfo(legacy_miner)["scriptPubKey"])),
        ]
        refused_fund = w.signrawtransactionwithwallet(wallet_fund_tx.serialize().hex())
        assert_equal(refused_fund["complete"], False)

        # Sign pre-activation consensus test fixture with external key (signrawtransactionwithkey)
        cb1_tx = n0.getblock(blk1_hash, 2)["tx"][0]
        cb1_txid = cb1_tx["txid"]
        cb1_val = Decimal(str(cb1_tx["vout"][0]["value"]))
        fund_tx = tx_from_hex(w.createrawtransaction([], [{"data": "00"}]))
        fund_tx.vin = [CTxIn(COutPoint(int(cb1_txid, 16), 0), b"", 0xFFFFFFFE)]
        fund_tx.vout = [
            CTxOut(2 * COIN, v2_spk1),
            CTxOut(2 * COIN, v2_spk2),
            CTxOut(int((cb1_val - Decimal("4.01")) * COIN), bytes.fromhex(w.getaddressinfo(legacy_miner)["scriptPubKey"])),
        ]
        signed_fund = n0.signrawtransactionwithkey(
            fund_tx.serialize().hex(),
            [raw_wif],
            [{"txid": cb1_txid, "vout": 0, "scriptPubKey": raw_spk.hex(), "amount": cb1_val}],
        )
        assert signed_fund["complete"]
        fund_txid = n0.sendrawtransaction(signed_fund["hex"])
        self.generatetoaddress(n0, 1, legacy_miner)  # height 111
        self.sync_blocks()

        def make_bogus_v2_spend(vout_idx: int) -> CTransaction:
            t = CTransaction()
            t.version = 2
            t.vin = [CTxIn(COutPoint(int(fund_txid, 16), vout_idx), b"", 0xFFFFFFFE)]
            t.vout = [CTxOut(int(Decimal("1.99") * COIN), bytes.fromhex(w.getaddressinfo(legacy_miner)["scriptPubKey"]))]
            wit = CTxInWitness()
            wit.scriptWitness.stack = [b"\xde\xad"]
            t.wit.vtxinwit = [wit]
            t.rehash()
            return t

        # Mempool enforces SCRIPT_VERIFY_WITNESS_V2 via STANDARD_SCRIPT_VERIFY_FLAGS even pre-H_PQ (WO-009).
        bogus_pre = make_bogus_v2_spend(0)
        acc_pre = n0.testmempoolaccept([bogus_pre.serialize().hex()])[0]
        assert_equal(acc_pre["allowed"], False)
        assert "non-mandatory-script-verify-flag" in acc_pre["reject-reason"], acc_pre

        # Consensus accepts bogus witness v2 at height 112 (< H_PQ = 120)!
        blk_pre = mine_custom_block(n0, [bogus_pre])
        assert_equal(n0.submitblock(blk_pre.serialize().hex()), None)
        assert_equal(n0.getblockcount(), 112)
        self.sync_blocks()

        # Advance to H_PQ - 1 (height 119): next block is H_PQ = 120 so pqwitness becomes active!
        self.generatetoaddress(n0, (H_PQ - 1) - n0.getblockcount(), legacy_miner)
        self.sync_blocks()
        assert_equal(n0.getblockcount(), H_PQ - 1)
        assert_equal(n0.getdeploymentinfo()["deployments"]["pqwitness"]["active"], True)

        # At exact activation height H_PQ (120), bogus witness v2 MUST be rejected by consensus!
        bogus_at_h = make_bogus_v2_spend(1)
        blk_bad_h = mine_custom_block(n0, [bogus_at_h])
        bad_res = n0.submitblock(blk_bad_h.serialize().hex())
        assert bad_res is not None, "bogus witness v2 MUST fail at height H_PQ"
        assert_equal(n0.getblockcount(), H_PQ - 1)

        # Activate H_PQ (height 120) with a valid block, then test reorg back across H_PQ!
        h_blk = self.generatetoaddress(n0, 1, legacy_miner)[0]  # height 120
        assert_equal(n0.getblockcount(), H_PQ)

        pq_addr1 = w.getnewpqaddress()["address"]
        pq_addr2 = w.getnewpqaddress()["address"]
        # Legacy -> PQ
        tx_l2p = w.sendtoaddress(pq_addr1, Decimal("10.0"))
        self.generatetoaddress(n0, 1, legacy_miner)  # height 121

        # PQ -> PQ (spend only pq_addr1)
        u_pq1 = next(u for u in w.listunspent() if u["txid"] == tx_l2p and u["address"] == pq_addr1)
        raw_p2p = w.createrawtransaction(
            [{"txid": u_pq1["txid"], "vout": u_pq1["vout"]}],
            {pq_addr2: Decimal("9.99")},
        )
        sig_p2p = w.signrawtransactionwithwallet(raw_p2p)
        assert sig_p2p["complete"]

        # Flip 1 bit in signed P2WPQH witness -> rejected by BOTH mempool (as mandatory script
        # failure post-H_PQ, closing P0-M2 policy-only DoS) and consensus block!
        bad_pq_tx = tx_from_hex(sig_p2p["hex"])
        corrupted = bytearray(bad_pq_tx.wit.vtxinwit[0].scriptWitness.stack[0])
        corrupted[len(corrupted) // 2] ^= 0x01
        bad_pq_tx.wit.vtxinwit[0].scriptWitness.stack[0] = bytes(corrupted)
        bad_pq_tx.rehash()
        acc_bad_pq = n0.testmempoolaccept([bad_pq_tx.serialize().hex()])[0]
        assert_equal(acc_bad_pq["allowed"], False)
        assert "mandatory-script-verify-flag-failed" in acc_bad_pq["reject-reason"], acc_bad_pq
        assert_raises_rpc_error(-26, "mandatory-script-verify-flag-failed", n0.sendrawtransaction, bad_pq_tx.serialize().hex())
        bad_pq_blk = mine_custom_block(n0, [bad_pq_tx])
        assert n0.submitblock(bad_pq_blk.serialize().hex()) is not None

        tx_p2p = n0.sendrawtransaction(sig_p2p["hex"])
        b122 = self.generatetoaddress(n0, 1, legacy_miner)[0]  # height 122
        self.sync_blocks()
        assert_equal(n1.getblockcount(), 122)
        assert_greater_than(n0.getrawtransaction(tx_p2p, True, b122)["confirmations"], 0)

        # Reorg across H_PQ (122 -> 118 -> 122)
        self.log.info("Testing reorg across H_PQ boundary")
        b119 = n0.getblockhash(H_PQ - 1)
        n0.invalidateblock(b119)
        assert_equal(n0.getblockcount(), H_PQ - 2)
        assert_equal(n0.getdeploymentinfo()["deployments"]["pqwitness"]["active"], False)
        n0.reconsiderblock(b119)
        assert_equal(n0.getblockcount(), 122)
        assert_equal(n0.getbestblockhash(), b122)
        assert_equal(n0.getdeploymentinfo()["deployments"]["pqwitness"]["active"], True)

        # --- 2. PQ -> legacy (verify automatic PQ change routing, WO-016) & mixed inputs ---
        self.log.info("Testing PQ->legacy (with PQ change) and mixed legacy+PQ transaction")
        leg_dest = w.getnewaddress("leg_dest", "legacy")
        u_pq2 = next(u for u in w.listunspent() if u["txid"] == tx_p2p and u["address"] == pq_addr2)
        funded_p2l = w.fundrawtransaction(
            w.createrawtransaction(
                [{"txid": u_pq2["txid"], "vout": u_pq2["vout"]}],
                {leg_dest: Decimal("1.0")},
            ),
            {"add_inputs": False},
        )
        dec_p2l = n0.decoderawtransaction(funded_p2l["hex"])
        change_outs = [o for o in dec_p2l["vout"] if o["scriptPubKey"].get("address") != leg_dest]
        assert_equal(len(change_outs), 1)
        assert_equal(change_outs[0]["scriptPubKey"]["type"], "witness_v2_pq")
        sig_p2l = w.signrawtransactionwithwallet(funded_p2l["hex"])
        assert sig_p2l["complete"]
        tx_p2l = n0.sendrawtransaction(sig_p2l["hex"])
        self.generatetoaddress(n0, 1, legacy_miner)

        # Mixed inputs: 1 legacy P2PKH + 1 native P2WPQH
        u_pq_chg = next(u for u in w.listunspent() if u["txid"] == tx_p2l and u["address"].startswith("bcrt1z"))
        u_leg = next(u for u in w.listunspent() if u["address"] == leg_dest)
        pq_mixed_dest = w.getnewpqaddress()["address"]
        raw_mix = w.createrawtransaction(
            [
                {"txid": u_leg["txid"], "vout": u_leg["vout"]},
                {"txid": u_pq_chg["txid"], "vout": u_pq_chg["vout"]},
            ],
            {pq_mixed_dest: u_leg["amount"] + u_pq_chg["amount"] - Decimal("0.01")},
        )
        sig_mix = w.signrawtransactionwithwallet(raw_mix)
        assert sig_mix["complete"]
        n0.sendrawtransaction(sig_mix["hex"])
        self.generatetoaddress(n0, 1, legacy_miner)
        self.sync_blocks()

        # --- 3. Standardness boundary: 49-input PQ tx (<= 400k WU) vs 50-input PQ tx (> 400k WU) ---
        self.log.info("Testing 49-input PQ consolidation (<=400k WU) vs 50-input (>400k WU)")
        t_sign_start = time.monotonic()
        fan_outputs = []
        fan_addrs = []
        for _ in range(50):
            a = w.getnewpqaddress()["address"]
            fan_addrs.append(a)
            fan_outputs.append({a: Decimal("0.1")})
        fan_raw = w.createrawtransaction([], fan_outputs)
        fan_funded = w.fundrawtransaction(fan_raw)
        fan_signed = w.signrawtransactionwithwallet(fan_funded["hex"])
        assert fan_signed["complete"]
        fan_txid = n0.sendrawtransaction(fan_signed["hex"])
        self.generatetoaddress(n0, 1, legacy_miner)
        self.sync_blocks()

        fan_addr_set = set(fan_addrs)
        fan_utxos = sorted(
            [u for u in w.listunspent() if u["txid"] == fan_txid and u["address"] in fan_addr_set],
            key=lambda u: u["vout"],
        )
        assert_equal(len(fan_utxos), 50)
        consol_dest = w.getnewpqaddress()["address"]
        # Use ALL|ANYONECANPAY on all 49 inputs so appending input #50 keeps the first 49 signatures valid!
        in49 = [{"txid": u["txid"], "vout": u["vout"]} for u in fan_utxos[:49]]
        out_val = Decimal("4.85")
        raw49 = w.createrawtransaction(in49, {consol_dest: out_val})
        sig49 = w.signrawtransactionwithwallet(raw49, [], "ALL|ANYONECANPAY")
        assert sig49["complete"]
        tx49 = tx_from_hex(sig49["hex"])
        w49 = tx49.get_weight()
        assert w49 <= MAX_STANDARD_TX_WEIGHT, f"expected 49-input PQ weight <= 400k, got {w49}"

        # Build 50-input tx sharing the 49 signed inputs + signing ONLY input #50 (1 extra SLH-DSA sig!)
        u50 = fan_utxos[49]
        raw50_single = w.createrawtransaction(
            [{"txid": u50["txid"], "vout": u50["vout"]}],
            {consol_dest: out_val},
        )
        # Note: ANYONECANPAY commits to tx outputs + own input only (output amount 4.85 matches tx49).
        sig50_single = w.signrawtransactionwithwallet(raw50_single, [], "ALL|ANYONECANPAY")
        assert sig50_single["complete"]
        tx50_part = tx_from_hex(sig50_single["hex"])

        tx50 = tx_from_hex(sig49["hex"])
        tx50.vin.append(tx50_part.vin[0])
        tx50.wit.vtxinwit.append(tx50_part.wit.vtxinwit[0])
        tx50.rehash()
        w50 = tx50.get_weight()
        assert w50 > MAX_STANDARD_TX_WEIGHT, f"expected 50-input PQ weight > 400k, got {w50}"
        self.log.info(
            f"Signed 50 SLH-DSA inputs in {time.monotonic() - t_sign_start:.2f}s "
            f"(49-in weight={w49} WU, 50-in weight={w50} WU)"
        )

        # 50-input tx MUST be rejected by mempool standardness (tx-size)
        acc50 = n0.testmempoolaccept([tx50.serialize().hex()])[0]
        assert_equal(acc50["allowed"], False)
        assert_equal(acc50["reject-reason"], "tx-size")

        # 49-input tx MUST be accepted by mempool standardness!
        acc49 = n0.testmempoolaccept([tx49.serialize().hex()])[0]
        assert acc49["allowed"] is True, acc49

        # Verify 49-input tx relays via mempool & mines on node0 -> node1
        tx49_id = n0.sendrawtransaction(tx49.serialize().hex())
        self.sync_mempools()
        assert tx49_id in n1.getrawmempool()
        b49_hash = self.generatetoaddress(n0, 1, legacy_miner)[0]
        self.sync_blocks()

        # Rewind b49 and confirm the >400k WU 50-input PQ tx IS valid inside a consensus block
        # (AND combine into a full ~3.95M-weight block relay & reorg test!).
        self.log.info("Testing full ~4M-weight block (containing 50-in PQ tx) relay and reorg")
        self.disconnect_nodes(0, 1)
        n0.invalidateblock(b49_hash)
        n1.invalidateblock(b49_hash)
        self.connect_nodes(0, 1)

        pad_txs = []
        if self.options.full_4m_pq:
            # Optional full stress mode: 9 additional 49-input pure P2WPQH txs (~491 PQ inputs total)
            for batch in range(9):
                bo = [{w.getnewpqaddress()["address"]: Decimal("0.05")} for _ in range(49)]
                bf = w.signrawtransactionwithwallet(w.fundrawtransaction(w.createrawtransaction([], bo))["hex"])
                btid = n0.sendrawtransaction(bf["hex"])
                self.generatetoaddress(n0, 1, legacy_miner)
                bus = [u for u in w.listunspent() if u["txid"] == btid and u["amount"] == Decimal("0.05")]
                bs = w.signrawtransactionwithwallet(
                    w.createrawtransaction([{"txid": u["txid"], "vout": u["vout"]} for u in bus], {consol_dest: Decimal("2.4")})
                )
                assert bs["complete"]
                pad_txs.append(tx_from_hex(bs["hex"]))
            self.sync_blocks()
        else:
            # Fast CI mode: pad with valid P2WSH (OP_2DROP * 195 + OP_TRUE) witness payloads.
            # 195 OP_2DROP opcodes <= MAX_OPS_PER_SCRIPT (201), 390 items <= MAX_STACK_SIZE (1000),
            # each item 500B <= MAX_SCRIPT_ELEMENT_SIZE (520) -> ~196,000 WU/tx x 18 = ~3.53M WU.
            n_pairs = 195
            n_items = n_pairs * 2
            redeem_multi = CScript([OP_2DROP] * n_pairs + [OP_TRUE])
            spk_multi = p2wsh_spk(redeem_multi)
            pad_fund_tx = CTransaction()
            pad_fund_tx.version = 2
            u_pf = next(u for u in w.listunspent() if u["address"] == legacy_miner and u["amount"] >= Decimal("15.0"))
            pad_fund_tx.vin = [CTxIn(COutPoint(int(u_pf["txid"], 16), u_pf["vout"]), b"", 0xFFFFFFFE)]
            n_pad_txs = 18
            for _ in range(n_pad_txs):
                pad_fund_tx.vout.append(CTxOut(int(Decimal("0.5") * COIN), spk_multi))
            pad_fund_tx.vout.append(
                CTxOut(
                    int((u_pf["amount"] - Decimal("0.5") * n_pad_txs - Decimal("0.01")) * COIN),
                    bytes.fromhex(w.getaddressinfo(legacy_miner)["scriptPubKey"]),
                )
            )
            pf_sig = w.signrawtransactionwithwallet(pad_fund_tx.serialize().hex())
            assert pf_sig["complete"]
            pf_tx = tx_from_hex(pf_sig["hex"])
            pf_tx.rehash()
            blk_pf = mine_custom_block(n0, [pf_tx])
            assert_equal(n0.submitblock(blk_pf.serialize().hex()), None)
            self.sync_blocks()
            dest_spk = bytes.fromhex(w.getaddressinfo(legacy_miner)["scriptPubKey"])
            chunk = b"\x55" * 500
            for idx in range(n_pad_txs):
                pt = CTransaction()
                pt.version = 2
                pt.vin = [CTxIn(COutPoint(pf_tx.sha256, idx), b"", 0xFFFFFFFE)]
                pt.vout = [CTxOut(int(Decimal("0.49") * COIN), dest_spk)]
                wit = CTxInWitness()
                wit.scriptWitness.stack = [chunk] * n_items + [bytes(redeem_multi)]
                pt.wit.vtxinwit = [wit]
                pt.rehash()
                pad_txs.append(pt)

        big_block = mine_custom_block(n0, [tx50] + pad_txs)
        big_weight = big_block.get_weight()
        assert big_weight > 3_800_000 and big_weight <= 4_000_000, f"unexpected big block weight {big_weight}"
        self.log.info(f"Submitting {big_weight:,} WU block containing 50-input PQ consolidation tx")
        assert_equal(n0.submitblock(big_block.serialize().hex()), None)
        self.sync_blocks(timeout=120)
        assert_equal(n1.getbestblockhash(), big_block.hash)

        # Reorg past the 4M-weight PQ block and verify clean disconnect + tip switch
        self.disconnect_nodes(0, 1)
        prev_tip = n1.getblockheader(big_block.hash)["previousblockhash"]
        n1.invalidateblock(big_block.hash)
        assert_equal(n1.getbestblockhash(), prev_tip)
        self.generatetoaddress(n1, 2, legacy_miner, sync_fun=self.no_op)
        self.connect_nodes(0, 1)
        self.sync_blocks(timeout=120)
        assert_equal(n0.getbestblockhash(), n1.getbestblockhash())

        self.log.info("feature_pq_consensus: ALL CHECKS PASSED")


if __name__ == "__main__":
    FeaturePQConsensusTest(__file__).main()
