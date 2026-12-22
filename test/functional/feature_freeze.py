#!/usr/bin/env python3
# Copyright (c) 2026 The Marscoin developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the freeze soft fork (doc/freeze.md).

- Upgraded nodes refuse spends of listed outpoints in the mempool at once,
  also from a saved mempool and in packages, without punishing the peer that
  relayed them.
- A block one below the activation height may still spend a listed outpoint;
  a block at the height may not.
- Peers that relay such a block after activation are not punished either.
- A frozen spend reorganized out from below the height cannot confirm again
  from the height on.
- getfreezeinfo and getdeploymentinfo report the freeze.
"""
from hashlib import sha256
import json

from test_framework.authproxy import JSONRPCException
from test_framework.blocktools import (
    create_block,
    create_coinbase,
)
from test_framework.messages import msg_block, msg_tx
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.wallet import (
    MiniWallet,
    MiniWalletMode,
)

FREEZE_HEIGHT = 120


class FreezeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[
            f'-testactivationheight=freeze@{FREEZE_HEIGHT}',
            '-acceptnonstdtxn=1',  # MiniWallet's raw OP_TRUE outputs are nonstandard
        ]]

    def block_spending(self, txs, height, time_offset=1):
        node = self.nodes[0]
        tip = node.getbestblockhash()
        assert_equal(node.getblockcount(), height - 1)
        block_time = node.getblockheader(tip)['mediantime'] + time_offset
        block = create_block(int(tip, 16), create_coinbase(height), block_time, txlist=txs)
        block.solve()
        return block

    def assert_refused_in_mempool(self, tx):
        node = self.nodes[0]
        assert_equal(node.testmempoolaccept([tx['hex']])[0]['reject-reason'], 'frozen-outpoint')
        assert_raises_rpc_error(-26, 'frozen-outpoint', node.sendrawtransaction, tx['hex'])

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node, mode=MiniWalletMode.RAW_OP_TRUE)
        self.generate(wallet, 10)
        self.generate(node, 100)

        self.log.info("Create two coins to freeze and one to leave alone")
        early = wallet.send_self_transfer(from_node=node)['new_utxo']
        late = wallet.send_self_transfer(from_node=node)['new_utxo']
        free = wallet.send_self_transfer(from_node=node)['new_utxo']
        self.generate(node, 1)
        for utxo in (early, late, free):
            wallet.get_utxo(txid=utxo['txid'], vout=utxo['vout'])  # spent only where this test says
        spend_early = wallet.create_self_transfer(utxo_to_spend=early)
        spend_late = wallet.create_self_transfer(utxo_to_spend=late)

        self.log.info("Before the upgrade, a spend of a coin to be frozen waits in the mempool")
        node.sendrawtransaction(spend_late['hex'])
        assert spend_late['txid'] in node.getrawmempool()

        self.log.info("A malformed -freezeoutpoint stops the node")
        self.stop_node(0)  # saves mempool.dat with spend_late in it
        node.assert_start_raises_init_error(
            extra_args=self.extra_args[0] + ['-freezeoutpoint=nonsense'],
            expected_msg=r'Invalid format \(nonsense\) for -freezeoutpoint',
            match=ErrorMatch.PARTIAL_REGEX,
        )

        frozen = [early, late]
        self.start_node(0, extra_args=self.extra_args[0] + [f"-freezeoutpoint={u['txid']}:{u['vout']}" for u in frozen])
        peer = node.add_p2p_connection(P2PInterface())

        self.log.info("A frozen spend in the saved mempool is not loaded")
        assert spend_late['txid'] not in node.getrawmempool()

        self.log.info("getfreezeinfo reports the list and its published hash")
        published = ''.join(f'{txid}:{n}\n' for txid, n in sorted((u['txid'], u['vout']) for u in frozen))
        assert_equal(node.getfreezeinfo(), {
            'height': FREEZE_HEIGHT,
            'active': False,
            'outpoints': 2,
            'sha256': sha256(published.encode()).hexdigest(),
        })
        assert_equal(node.getdeploymentinfo()['deployments']['freeze'], {
            'type': 'buried', 'active': False, 'height': FREEZE_HEIGHT,
        })

        self.log.info("The mempool refuses spends of frozen coins before activation")
        self.assert_refused_in_mempool(spend_early)
        self.assert_refused_in_mempool(spend_late)
        # One frozen input among others is enough.
        self.assert_refused_in_mempool(wallet.create_self_transfer_multi(utxos_to_spend=[free, late]))

        self.log.info("A package with a frozen parent is refused, child and all")
        child = wallet.create_self_transfer(utxo_to_spend=spend_late['new_utxo'])
        try:
            result = json.dumps(node.submitpackage([spend_late['hex'], child['hex']]))
        except JSONRPCException as error:
            result = str(error.error)
        assert 'frozen-outpoint' in result, result
        assert spend_late['txid'] not in node.getrawmempool()
        assert child['txid'] not in node.getrawmempool()

        self.log.info("A peer that relays a frozen spend is not punished")
        peer.send_and_ping(msg_tx(spend_late['tx']))
        assert peer.is_connected
        assert spend_late['txid'] not in node.getrawmempool()

        self.log.info("One block below the activation height may still spend a frozen coin")
        self.generate(node, FREEZE_HEIGHT - 2 - node.getblockcount())
        assert_equal(node.getfreezeinfo()['active'], False)
        last_free_block = self.block_spending([spend_early['tx']], FREEZE_HEIGHT - 1)
        peer.send_and_ping(msg_block(last_free_block))
        assert_equal(node.getbestblockhash(), last_free_block.hash)
        assert_equal(node.getfreezeinfo()['active'], True)  # the next block must follow the freeze

        self.log.info("At the activation height, a block spending a frozen coin is invalid")
        tip = node.getbestblockhash()
        block = self.block_spending([spend_late['tx']], FREEZE_HEIGHT)
        with node.assert_debug_log(expected_msgs=['bad-txns-frozen-outpoint']):
            peer.send_and_ping(msg_block(block))
        assert_equal(node.getbestblockhash(), tip)
        self.log.info("... and the peer that relayed it is not punished")
        assert peer.is_connected
        block = self.block_spending([spend_late['tx']], FREEZE_HEIGHT, time_offset=2)
        assert_equal(node.submitblock(block.serialize().hex()), 'bad-txns-frozen-outpoint')
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("Other spends are unaffected")
        spend_free = wallet.create_self_transfer(utxo_to_spend=free)
        block = self.block_spending([spend_free['tx']], FREEZE_HEIGHT)
        assert_equal(node.submitblock(block.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), block.hash)
        assert_equal(node.getdeploymentinfo()['deployments']['freeze']['active'], True)

        self.log.info("The mempool still refuses the frozen coin after activation")
        self.assert_refused_in_mempool(spend_late)

        self.log.info("getfreezeinfo verbose shows which frozen coins are left")
        info = node.getfreezeinfo(True)
        assert_equal(info['unspent'], 1)
        assert_equal(info['unspent_amount'], late['value'])
        listed = {(entry['txid'], entry['vout']): entry for entry in info['list']}
        assert_equal(listed[(early['txid'], early['vout'])]['unspent'], False)
        assert_equal(listed[(late['txid'], late['vout'])], {
            'txid': late['txid'], 'vout': late['vout'], 'unspent': True, 'amount': late['value'],
        })

        self.log.info("A frozen spend reorganized out from below the height cannot confirm from the height on")
        node.invalidateblock(last_free_block.hash)
        assert_equal(node.getblockcount(), FREEZE_HEIGHT - 2)
        assert spend_early['txid'] not in node.getrawmempool()  # refused when the block was disconnected
        assert_equal(node.getfreezeinfo(True)['unspent'], 2)
        replacement = self.block_spending([], FREEZE_HEIGHT - 1, time_offset=3)
        assert_equal(node.submitblock(replacement.serialize().hex()), None)
        block = self.block_spending([spend_early['tx']], FREEZE_HEIGHT, time_offset=3)
        assert_equal(node.submitblock(block.serialize().hex()), 'bad-txns-frozen-outpoint')
        assert_equal(node.getbestblockhash(), replacement.hash)


if __name__ == '__main__':
    FreezeTest(__file__).main()
