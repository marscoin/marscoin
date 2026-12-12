#!/usr/bin/env python3
# Copyright (c) 2016-2022 The Bitcoin Core developers
# Copyright (c) 2026 The Marscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Verify Marscoin enforces buried deployments (no BIP9 versionbits signalling).

AuxPoW embeds the chain ID in the upper 16 bits of nVersion (fStrictChainId=true),
so BIP9 top bits (0x20000000) cannot be signalled and are rejected at header check.
"""
import re

from test_framework.blocktools import create_block, create_coinbase
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

VB_TOP_BITS = 0x20000000
VB_UNKNOWN_BIT = 27
VB_UNKNOWN_VERSION = VB_TOP_BITS | (1 << VB_UNKNOWN_BIT)
VB_PATTERN = re.compile("Unknown new rules activated.*versionbit")


class VersionBitsWarningTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1

    def run_test(self):
        node = self.nodes[0]
        addr = node.get_deterministic_priv_key().address
        self.generatetoaddress(node, 10, addr)

        # Every deployment reported by getdeploymentinfo is buried (zero BIP9).
        deps = node.getdeploymentinfo()["deployments"]
        for name, info in deps.items():
            assert_equal(info["type"], "buried")

        # A block carrying BIP9 top bits (0x20000000 | bit 27) violates AuxPoW strict
        # chain-ID verification and MUST be rejected via submitblock.
        tip_hash = node.getbestblockhash()
        height = node.getblockcount()
        ntime = node.getblockheader(tip_hash)["time"] + 1
        bad_block = create_block(int(tip_hash, 16), create_coinbase(height + 1), ntime, version=VB_UNKNOWN_VERSION)
        bad_block.solve()
        res = node.submitblock(bad_block.serialize().hex())
        assert res is not None, "BIP9 top-bits version should be rejected by strict AuxPoW chain ID"
        assert_equal(node.getblockcount(), height)

        # No spurious versionbits warnings under normal AuxPoW block versions.
        assert not VB_PATTERN.search(",".join(node.getmininginfo()["warnings"]))
        assert not VB_PATTERN.search(",".join(node.getnetworkinfo()["warnings"]))


if __name__ == '__main__':
    VersionBitsWarningTest(__file__).main()
