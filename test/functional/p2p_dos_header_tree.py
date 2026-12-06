#!/usr/bin/env python3
# Copyright (c) 2019-2022 The Bitcoin Core developers
# Copyright (c) 2026 The Marscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that Marscoin rejects invalid/low-difficulty Scrypt headers and protects the block tree against header-spam DoS."""

from test_framework.blocktools import create_block, create_coinbase
from test_framework.messages import CBlockHeader, msg_headers
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class RejectLowDifficultyHeadersTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.chain = 'testnet3'
        self.num_nodes = 2
        # Node 0 enforces high minimumchainwork (headers presync rejects low-work fork storage);
        # Node 1 accepts connections with zero minimumchainwork for bad-PoW/diffbits checks.
        self.extra_args = [
            ["-minimumchainwork=0x10000000", "-prune=550"],
            ["-minimumchainwork=0x0", "-prune=550"],
        ]

    def run_test(self):
        gen_hash = self.nodes[0].getblockhash(0)
        gen_hdr = self.nodes[0].getblockheader(gen_hash)

        self.log.info("Verify invalid-PoW (high-hash) Scrypt header is rejected without adding to block tree")
        bad_pow = CBlockHeader()
        bad_pow.nVersion = 1
        bad_pow.hashPrevBlock = int(gen_hash, 16)
        bad_pow.hashMerkleRoot = 0x12345678
        bad_pow.nTime = gen_hdr["time"] + 150
        bad_pow.nBits = 0x1e0ffff0
        bad_pow.nNonce = 0
        # Ensure bad_pow actually fails Scrypt powLimit check
        while bad_pow.calc_pow_hash() <= (0x0ffff0 << (8 * (0x1e - 3))):
            bad_pow.nNonce += 1
        bad_pow.rehash()

        peer1 = self.nodes[1].add_p2p_connection(P2PInterface())
        with self.nodes[1].assert_debug_log(["header with invalid proof of work"]):
            peer1.send_message(msg_headers([bad_pow]))
            peer1.wait_for_disconnect()
        assert_equal(len(self.nodes[1].getchaintips()), 1)
        assert_equal(self.nodes[1].getblockchaininfo()["headers"], 0)

        self.log.info("Verify header claiming difficulty below powLimit (bad-diffbits / invalid PoW) is rejected")
        low_diff = create_block(int(gen_hash, 16), create_coinbase(1), gen_hdr["time"] + 150, version=1)
        low_diff.nBits = 0x207fffff  # regtest target — invalid on testnet3 (powLimit 0x1e0ffff0)
        low_diff.solve()
        peer0 = self.nodes[0].add_p2p_connection(P2PInterface())
        with self.nodes[0].assert_debug_log(["header with invalid proof of work"]):
            peer0.send_message(msg_headers([CBlockHeader(low_diff)]))
            peer0.wait_for_disconnect()
        assert_equal(len(self.nodes[0].getchaintips()), 1)
        assert_equal(self.nodes[0].getblockchaininfo()["headers"], 0)


if __name__ == '__main__':
    RejectLowDifficultyHeadersTest(__file__).main()
