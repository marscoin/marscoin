#!/usr/bin/env python3
# Copyright (c) 2026 The Marscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test getquantummigrationstatus and batched migratetopq RPCs (WO-017 / MQ-24b)."""
from __future__ import annotations

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
)


class FeaturePQMigrationTest(BitcoinTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, legacy=False)

    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            ["-testactivationheight=pqwitness@1"],
            ["-testactivationheight=pqwitness@0"],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node, node_inactive = self.nodes

        # Inactive chain check
        node_inactive.createwallet("inact", descriptors=True)
        wi = node_inactive.get_wallet_rpc("inact")
        st_i = wi.getquantummigrationstatus()
        assert_equal(st_i["migration_enabled"], False)
        assert_equal(st_i["phase"], "inactive")
        assert_raises_rpc_error(-4, "not active", wi.migratetopq)

        # Active chain with mixed exposed (reused P2PKH), hashed (fresh P2PKH), and PQ UTXOs
        node.createwallet("funder", descriptors=True)
        node.createwallet("mig", descriptors=True)
        wf = node.get_wallet_rpc("funder")
        wm = node.get_wallet_rpc("mig")
        miner_pq = wf.getnewpqaddress()["address"]
        self.generatetoaddress(node, 110, miner_pq)

        # Create a reused P2PKH address: fund twice, spend once so remaining UTXO is exposed!
        reused_addr = wm.getnewaddress("reused", "legacy")
        tx1 = wf.sendtoaddress(reused_addr, 3.0)
        tx2 = wf.sendtoaddress(reused_addr, 4.0)
        self.generatetoaddress(node, 1, miner_pq)

        # Spend ONLY tx1 output back to funder to reveal reused_addr's pubkey
        u_reused = [u for u in wm.listunspent() if u["txid"] == tx1][0]
        raw = wm.createrawtransaction(
            [{"txid": u_reused["txid"], "vout": u_reused["vout"]}],
            {miner_pq: Decimal("2.999")},
        )
        signed = wm.signrawtransactionwithwallet(raw)
        assert signed["complete"]
        wm.sendrawtransaction(signed["hex"])
        self.generatetoaddress(node, 1, miner_pq)

        # Fund 8 distinct fresh (hashed, unrevealed) P2PKH addresses + 1 PQ address
        for _ in range(8):
            fresh = wm.getnewaddress("fresh", "legacy")
            wf.sendtoaddress(fresh, 1.0)
        pq_addr = wm.getnewpqaddress()["address"]
        wf.sendtoaddress(pq_addr, 5.0)
        self.generatetoaddress(node, 1, miner_pq)

        # Verify real UTXO accounting
        st = wm.getquantummigrationstatus()
        assert_equal(st["migration_enabled"], True)
        assert_equal(st["is_descriptor_wallet"], True)
        assert_equal(st["phase"], "active")
        assert_equal(st["exposure_is_lower_bound"], True)
        assert_equal(st["pq_balance"], Decimal("5.0"))
        assert_equal(st["pq_utxo_count"], 1)
        assert_equal(st["legacy_exposed_balance"], Decimal("4.0"))
        assert_equal(st["legacy_exposed_utxo_count"], 1)
        assert_equal(st["legacy_hashed_balance"], Decimal("8.0"))
        assert_equal(st["legacy_hashed_utxo_count"], 8)
        assert_equal(st["remaining_legacy_balance"], Decimal("12.0"))

        # P3-M6: extreme fee_rate must return clean RPC error (no int64 overflow)
        assert_raises_rpc_error(-8, "fee_rate", wm.migratetopq, "all", True, 100000000000)

        # Dry run default (exposed_first) must not move funds
        plan = wm.migratetopq()
        assert_equal(plan["dry_run"], True)
        assert_equal(plan["mode"], "exposed_first")
        assert_equal(plan["tx_count"], 1)
        assert_equal(plan["total_inputs"], 1)
        assert_equal(plan["total_input_value"], Decimal("4.0"))
        assert_equal(len(node.getrawmempool()), 0)

        # Locked wallet check: encrypt, verify locked fails on dry_run=false, unlock succeeds
        wm.encryptwallet("mig-pass")
        assert_raises_rpc_error(-13, "walletpassphrase", wm.migratetopq, "exposed_first", False)
        wm.walletpassphrase("mig-pass", 600)

        # Sweep exposed_first -> exposed becomes 0, hashed remains 8.0
        res_exp = wm.migratetopq("exposed_first", False)
        assert_equal(res_exp["dry_run"], False)
        assert_equal(res_exp["tx_count"], 1)
        assert_equal(res_exp["total_inputs"], 1)
        dest_exp = res_exp["batches"][0]["destination"]
        assert dest_exp.startswith("bcrt1z")
        self.generatetoaddress(node, 1, miner_pq)

        st2 = wm.getquantummigrationstatus()
        assert_equal(st2["legacy_exposed_balance"], Decimal("0"))
        assert_equal(st2["legacy_exposed_utxo_count"], 0)
        assert_equal(st2["legacy_hashed_balance"], Decimal("8.0"))
        assert_equal(st2["legacy_hashed_utxo_count"], 8)
        assert_equal(st2["pq_utxo_count"], 2)

        # Sweep remaining with small max_tx_weight=4000 to verify multi-batch + fresh wpq() per batch!
        res_all = wm.migratetopq("all", False, None, 4000)
        assert_equal(res_all["dry_run"], False)
        assert_equal(res_all["total_inputs"], 8)
        assert_greater_than(res_all["tx_count"], 1)
        dests = [b["destination"] for b in res_all["batches"]]
        assert_equal(len(dests), len(set(dests)))
        assert dest_exp not in dests
        for b in res_all["batches"]:
            assert b["weight"] <= 4000
        self.generatetoaddress(node, 1, miner_pq)

        st3 = wm.getquantummigrationstatus()
        assert_equal(st3["phase"], "migrated")
        assert_equal(st3["remaining_legacy_balance"], Decimal("0"))
        assert_equal(st3["legacy_exposed_utxo_count"], 0)
        assert_equal(st3["legacy_hashed_utxo_count"], 0)
        assert_greater_than(st3["pq_balance"], Decimal("16.9"))

        # P3-M5: uneconomical dust UTXO alongside a viable UTXO must be cleanly skipped
        # instead of draining value or failing the entire sweep!
        dust_addr = wm.getnewaddress("dust_leg", "legacy")
        good_addr = wm.getnewaddress("good_leg", "legacy")
        wf.sendtoaddress(dust_addr, Decimal("0.0001"))
        wf.sendtoaddress(good_addr, Decimal("1.0"))
        self.generatetoaddress(node, 1, miner_pq)
        # At 1000 sat/vB, spending a P2PKH input costs ~148,000 sat >> 10,000 sat dust!
        plan_dust = wm.migratetopq("all", True, 1000)
        assert_equal(plan_dust["tx_count"], 1)
        assert_equal(plan_dust["total_inputs"], 1)
        assert_equal(plan_dust["total_input_value"], Decimal("1.0"))
        assert_equal(plan_dust["created_new_pq_root"], False)

        # M3: Wallet created while H_pq=0 lacks wpq() descriptors; first migratetopq must
        # report has_pq_descriptors=False, backup_warning on dry-run, and created_new_pq_root=True
        # + backup_warning when sweeping live!
        pre_pq_addr = wi.getnewaddress("pre_pq", "legacy")
        pre_pq_bak = node_inactive.datadir_path / "pre_pq.dat"
        wi.backupwallet(pre_pq_bak)
        node.restorewallet("pre_pq_restored", pre_pq_bak)
        wpre = node.get_wallet_rpc("pre_pq_restored")
        wf.sendtoaddress(pre_pq_addr, Decimal("2.0"))
        self.generatetoaddress(node, 1, miner_pq)
        st_pre = wpre.getquantummigrationstatus()
        assert_equal(st_pre["has_pq_descriptors"], False)
        dry_pre = wpre.migratetopq("all", True)
        assert_equal(dry_pre["created_new_pq_root"], False)
        assert "backup_warning" in dry_pre
        live_pre = wpre.migratetopq("all", False)
        assert_equal(live_pre["created_new_pq_root"], True)
        assert "backup_warning" in live_pre
        assert_equal(wpre.getquantummigrationstatus()["has_pq_descriptors"], True)

        self.log.info("feature_pq_migration: ALL CHECKS PASSED")


if __name__ == "__main__":
    FeaturePQMigrationTest(__file__).main()
