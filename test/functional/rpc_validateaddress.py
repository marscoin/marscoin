#!/usr/bin/env python3
# Copyright (c) 2023 The Bitcoin Core developers
# Copyright (c) 2026 The Marscoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test validateaddress for Marscoin main chain (mars HRP, incl. P2WPQH witness v2)."""

from test_framework.test_framework import BitcoinTestFramework

from test_framework.util import assert_equal

INVALID_DATA = [
    # Invalid HRPs (Bitcoin bc1, testnet tb1/tc1)
    (
        "tc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty",
        "Invalid or unsupported Segwit (Bech32) or Base58 encoding.",
        [],
    ),
    (
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        "Invalid or unsupported Segwit (Bech32) or Base58 encoding.",
        [],
    ),
    (
        "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sL5k7",
        "Invalid or unsupported Segwit (Bech32) or Base58 encoding.",
        [],
    ),
    (
        "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq",
        "Invalid or unsupported Segwit (Bech32) or Base58 encoding.",
        [],
    ),
    # BIP 173 / BIP 350 re-encoded for Marscoin mainnet HRP ("mars")
    ("mars1qw508d6qejxtdg4y5r3zarvary0c5xw7k4uk7dq", "Invalid Bech32 checksum", [43]),
    (
        "MARS1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7K4UK7dW",
        "Invalid character or mixed case",
        [42],
    ),
    (
        "mars1qw508d6qejxtdg4y5r3zarvary0c5xw7kqqxjgv",
        "Version 0 witness address must use Bech32 checksum",
        [],
    ),
    (
        "mars1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqepvede",
        "Version 1+ witness address must use Bech32m checksum",
        [],
    ),
    (
        "mars1zdu4vwpa02v7ca86ksqwq3tdhedjvlex77ldcwfawttuqjprn4kcstwc6xr",
        "Version 1+ witness address must use Bech32m checksum",
        [],
    ),
    (
        "MARS1SW50Q9QZ8K5",
        "Version 1+ witness address must use Bech32m checksum",
        [],
    ),
    (
        "MARS13QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQNLJUUR",
        "Invalid Bech32 address witness version",
        [],
    ),
    (
        "MARS1QQQQQQQQQQQQQQQQQQQQQQQQQQQK6F8T8",
        "Invalid Bech32 v0 address program size (16 bytes), per BIP141",
        [],
    ),
    ("mars1pw5448qdm", "Invalid Bech32 address program size (1 byte)", []),
    (
        "mars1pqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq45fs69",
        "Invalid Bech32 address program size (41 bytes)",
        [],
    ),
    ("mars1jn4dfm", "Empty Bech32 data section", []),
    (
        "mars1pqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq650h3q",
        "Invalid padding in Bech32 data section",
        [],
    ),
    (
        "mars1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqvaubgm",
        "Invalid Base 32 character",
        [61],
    ),
]

VALID_DATA = [
    # BIP 350 re-encoded for Marscoin mainnet HRP ("mars")
    (
        "MARS1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7K4UK7DW",
        "0014751e76e8199196d454941c45d1b3a323f1433bd6",
    ),
    (
        "mars1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qknpuk9",
        "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
    ),
    (
        "mars1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kf9fufq",
        "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6",
    ),
    ("MARS1SW50QSUJTNK", "6002751e"),
    ("mars1zw508d6qejxtdg4y5r3zarvaryv8mzluh", "5210751e76e8199196d454941c45d1b3a323"),
    (
        "mars1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvses69fjhl",
        "0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
    ),
    (
        "mars1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsessjfm0r",
        "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
    ),
    (
        "mars1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqvau4gm",
        "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    ),
    # PayToAnchor (P2A)
    (
        "mars1pfeesgjd00d",
        "51024e73",
    ),
    # Native P2WPQH (witness v2, 32-byte SLH-DSA program hash)
    (
        "mars1zdu4vwpa02v7ca86ksqwq3tdhedjvlex77ldcwfawttuqjprn4kcs7jgkrp",
        "52206f2ac707af533d8e9f56801c08adb7cb64cfe4def7db8727ae5af8090473adb1",
    ),
]


class ValidateAddressMainTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.chain = ""  # main
        self.num_nodes = 1
        self.extra_args = [["-prune=899"]] * self.num_nodes

    def check_valid(self, addr, spk):
        info = self.nodes[0].validateaddress(addr)
        assert_equal(info["isvalid"], True)
        assert_equal(info["scriptPubKey"], spk)
        assert "error" not in info
        assert "error_locations" not in info

    def check_invalid(self, addr, error_str, error_locations):
        res = self.nodes[0].validateaddress(addr)
        assert_equal(res["isvalid"], False)
        assert_equal(res["error"], error_str)
        assert_equal(res["error_locations"], error_locations)

    def test_validateaddress(self):
        for (addr, error, locs) in INVALID_DATA:
            self.check_invalid(addr, error, locs)
        for (addr, spk) in VALID_DATA:
            self.check_valid(addr, spk)

    def run_test(self):
        self.test_validateaddress()


if __name__ == "__main__":
    ValidateAddressMainTest(__file__).main()
