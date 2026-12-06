#!/usr/bin/env python3
# Copyright (c) 2019-2022 The Bitcoin Core developers
# Copyright (c) 2026 The Marscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test basic Marscoin Scrypt signet (BIP325) functionality."""

from decimal import Decimal

from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.key import ECKey
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
    ser_string,
    ser_uint256,
)
from test_framework.script import (
    CScript,
    CScriptOp,
    LegacySignatureHash,
    OP_0,
    OP_1,
    OP_2,
    OP_CHECKMULTISIG,
    OP_RETURN,
    SIGHASH_ALL,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

SIGNET_HEADER = b"\xec\xc7\xda\xa2"
SIGNET_GENESIS_HASH = "6a8d384fc91c0197d710b9400f9d4e48897b9e381a1ba0d69e580f32e433a7cc"
SIGNET_GENESIS_TIME = 1796428800
SIGNET_NBITS = 0x1f0fffff


def make_multisig_challenge(m_op, pk1, pk2):
    return bytes(CScript([m_op, pk1, pk2, OP_2, OP_CHECKMULTISIG]))


def build_signed_signet_block(prev_hash_hex, height, ntime, challenge, signing_key):
    cb = create_coinbase(height)
    block = create_block(int(prev_hash_hex, 16), cb, ntime=ntime, nbits=SIGNET_NBITS, version=0x20000000)
    add_witness_commitment(block)

    # BIP325 virtual to_spend / to_sign transactions (commit header + stripped merkle root)
    cb_stripped = CTransaction(block.vtx[0])
    cb_stripped.vout[-1].scriptPubKey = bytes(cb_stripped.vout[-1].scriptPubKey) + CScriptOp.encode_op_pushdata(SIGNET_HEADER)
    cb_stripped.rehash()
    stripped_root = block.get_merkle_root([ser_uint256(cb_stripped.sha256)])

    signet_data = (
        block.nVersion.to_bytes(4, "little", signed=True)
        + ser_uint256(block.hashPrevBlock)
        + ser_uint256(stripped_root)
        + block.nTime.to_bytes(4, "little")
    )
    to_spend = CTransaction()
    to_spend.version = 0
    to_spend.nLockTime = 0
    to_spend.vin = [CTxIn(COutPoint(0, 0xFFFFFFFF), b"\x00" + CScriptOp.encode_op_pushdata(signet_data), 0)]
    to_spend.vout = [CTxOut(0, challenge)]
    to_spend.rehash()

    to_sign = CTransaction()
    to_sign.version = 0
    to_sign.nLockTime = 0
    to_sign.vin = [CTxIn(COutPoint(to_spend.sha256, 0), b"", 0)]
    to_sign.vout = [CTxOut(0, bytes(CScript([OP_RETURN])))]

    sighash, err = LegacySignatureHash(CScript(challenge), to_sign, 0, SIGHASH_ALL)
    assert err is None, err
    sig = signing_key.sign_ecdsa(sighash) + bytes([SIGHASH_ALL])
    script_sig = bytes(CScript([OP_0, sig]))
    # BIP325 signet_solution = varstr(scriptSig) || scriptWitness (0 stack items = 0x00)
    solution = ser_string(script_sig) + b"\x00"

    block.vtx[0].vout[-1].scriptPubKey = bytes(block.vtx[0].vout[-1].scriptPubKey) + CScriptOp.encode_op_pushdata(SIGNET_HEADER + solution)
    block.vtx[0].rehash()
    block.hashMerkleRoot = block.calc_merkle_root()
    block.solve()
    return block


class SignetBasicTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "signet"
        self.num_nodes = 5
        self.setup_clean_chain = True

        self.key1 = ECKey()
        self.key1.set((101).to_bytes(32, "big"), True)
        self.key2 = ECKey()
        self.key2.set((202).to_bytes(32, "big"), True)
        pk1 = self.key1.get_pubkey().get_bytes()
        pk2 = self.key2.get_pubkey().get_bytes()
        self.challenge_1of2 = make_multisig_challenge(OP_1, pk1, pk2)
        self.challenge_2of2 = make_multisig_challenge(OP_2, pk1, pk2)

        self.extra_args = [
            ["-signetchallenge=51"],  # node 0: OP_TRUE
            ["-signetchallenge=51"],  # node 1: OP_TRUE peer
            [],                       # node 2: default signet challenge (genesis boot check)
            [f"-signetchallenge={self.challenge_1of2.hex()}"],  # node 3: 1-of-2
            [f"-signetchallenge={self.challenge_2of2.hex()}"],  # node 4: 2-of-2 (rejects 1-of-2 sig)
        ]

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(0, 1)

    def run_test(self):
        self.log.info("Verify default Marscoin Scrypt signet genesis boots cleanly")
        assert_equal(self.nodes[2].getblockhash(0), SIGNET_GENESIS_HASH)
        assert_equal(self.nodes[2].getblockcount(), 0)

        self.log.info("Basic tests using OP_TRUE challenge")
        mining_info = self.nodes[0].getmininginfo()
        assert_equal(mining_info['blocks'], 0)
        assert_equal(mining_info['chain'], 'signet')
        assert 'currentblocktx' not in mining_info
        assert 'currentblockweight' not in mining_info
        assert_equal(mining_info['networkhashps'], Decimal('0'))
        assert_equal(mining_info['pooledtx'], 0)

        self.generate(self.nodes[0], 1, sync_fun=lambda: self.sync_blocks(self.nodes[:2]))
        assert_equal(self.nodes[1].getblockcount(), 1)
        deps = self.nodes[0].getdeploymentinfo()["deployments"]
        assert_equal(deps["pqwitness"]["active"], True)
        assert_equal(deps["rescue"]["active"], True)

        self.log.info("Signed Scrypt signet blocks check (1-of-2 accepted)")
        prev_hash = SIGNET_GENESIS_HASH
        blocks = []
        for height in range(1, 4):
            blk = build_signed_signet_block(
                prev_hash,
                height,
                SIGNET_GENESIS_TIME + height * 150,
                self.challenge_1of2,
                self.key1,
            )
            blocks.append(blk)
            assert_equal(self.nodes[3].submitblock(blk.serialize().hex()), None)
            assert_equal(self.nodes[3].getblockcount(), height)
            prev_hash = blk.hash

        self.log.info("Signed Scrypt signet blocks check (incompatible 2-of-2 rejected)")
        assert_equal(self.nodes[4].submitblock(blocks[0].serialize().hex()), 'bad-signet-blksig')

        self.log.info("Test that signet logs the network magic on node start")
        with self.nodes[0].assert_debug_log(["Signet derived magic (message start)"]):
            self.restart_node(0)
        self.stop_node(0)
        self.nodes[0].assert_start_raises_init_error(
            extra_args=["-signetchallenge=abc"],
            expected_msg="Error: -signetchallenge must be hex, not 'abc'.",
        )
        self.nodes[0].assert_start_raises_init_error(
            extra_args=["-signetchallenge=abc"] * 2,
            expected_msg="Error: -signetchallenge cannot be multiple values.",
        )


if __name__ == '__main__':
    SignetBasicTest(__file__).main()
