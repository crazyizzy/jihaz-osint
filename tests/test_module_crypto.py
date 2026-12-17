"""Fixture tests for jihaz.modules.crypto (validation, BTC mempool, ETH fallbacks)."""
from __future__ import annotations

import unittest

import support
from support import FakeHttp, finding_tuples, make_config, make_ctx, section_text
from jihaz.modules import crypto as crypto_module
from jihaz.net import HttpError

BTC = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
ETH_RAW = "0x52908400098527886E0F7030069857D2E4169EE7"
ETH = ETH_RAW.lower()

BTC_STATS = {
    "chain_stats": {"funded_txo_sum": 100_000_000, "spent_txo_sum": 0, "tx_count": 1},
    "mempool_stats": {"funded_txo_sum": 0, "spent_txo_sum": 0, "tx_count": 0},
}

BTC_TX = {
    "txid": "a" * 64,
    "vout": [{"scriptpubkey_address": BTC, "value": 100_000_000}],
    "vin": [],
    "fee": 1000,
    "status": {"confirmed": True, "block_height": 100},
}

ETH_TX_HASH = "0x" + "b" * 64


def blockchair_payload():
    return {
        "data": {
            ETH: {
                "address": {
                    "balance": "1000000000000000000",
                    "received_approximate": "2000000000000000000",
                    "spent_approximate": "1000000000000000000",
                    "transaction_count": 2,
                    "type": "account",
                },
                "calls": [
                    {
                        "transaction_hash": ETH_TX_HASH,
                        "block_id": 123,
                        "time": "2024-01-01 00:00:00",
                        "value": "500000000000000000",
                    }
                ],
            }
        }
    }


class CryptoFixtureTests(unittest.TestCase):
    def run_module(self, http, target):
        ctx = make_ctx(http, make_config())
        return crypto_module.MODULE.run(ctx, target, None)

    def test_bitcoin_address_and_transactions(self):
        http = FakeHttp(
            json_routes=[
                (f"mempool.space/api/address/{BTC}/txs", [BTC_TX]),
                (f"mempool.space/api/address/{BTC}", BTC_STATS),
            ]
        )
        result = self.run_module(http, BTC)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        findings = finding_tuples(result)
        self.assertIn(("wallet", BTC, "mempool.space"), findings)
        self.assertIn(("tx", "a" * 64, "mempool.space"), findings)
        self.assertIn(("url", f"https://mempool.space/address/{BTC}", "mempool.space"), findings)
        self.assertIn("Balance: 1.00000000 BTC", section_text(result, "BITCOIN ADDRESS"))
        self.assertIn("Total received: 1.00000000 BTC", section_text(result, "BITCOIN ADDRESS"))
        self.assertIn("Transaction count: 1", section_text(result, "BITCOIN ADDRESS"))
        tx_section = section_text(result, "RECENT TRANSACTIONS")
        self.assertIn("a" * 64, tx_section)
        self.assertIn("net 1.00000000 BTC", tx_section)
        self.assertIn("confirmed block 100", tx_section)
        # The address lookup endpoint is distinct from the transactions endpoint.
        self.assertTrue(http.calls_for(f"/txs?limit=25"))
        self.assertFalse(any("blockchair" in url for url in http.urls))

    def test_bitcoin_source_failures_are_reported_and_address_still_recorded(self):
        http = FakeHttp(json_default=HttpError("HTTP 500", status=500))
        result = self.run_module(http, BTC)
        self.assertEqual(result.status, "partial")
        errors = "\n".join(result.errors)
        self.assertIn("mempool.space address lookup", errors)
        self.assertIn("mempool.space transactions", errors)
        findings = finding_tuples(result)
        self.assertIn(("wallet", BTC, "crypto (validated address)"), findings)
        self.assertIn("Balance lookup failed", section_text(result, "BITCOIN ADDRESS"))
        self.assertIn("Transaction lookup failed", section_text(result, "RECENT TRANSACTIONS"))

    def test_ethereum_blockchair_success(self):
        http = FakeHttp(json_routes=[(f"api.blockchair.com/ethereum/dashboards/address/{ETH}", blockchair_payload())])
        result = self.run_module(http, ETH_RAW)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.errors, [])
        findings = finding_tuples(result)
        self.assertIn(("wallet", ETH, "Blockchair Ethereum"), findings)
        self.assertIn(("tx", ETH_TX_HASH, "Blockchair Ethereum"), findings)
        self.assertIn(("url", f"https://etherscan.io/address/{ETH}", "Etherscan"), findings)
        balance = section_text(result, "ETHEREUM BALANCE")
        self.assertIn("Source: Blockchair Ethereum", balance)
        self.assertIn("Balance: 1 ETH (1000000000000000000 wei)", balance)
        self.assertIn("Total received: 2 ETH (approximate, as reported)", balance)
        self.assertIn("Total spent: 1 ETH (approximate, as reported)", balance)
        self.assertIn("Transaction count: 2", balance)
        self.assertIn("Address type (source): account", balance)
        calls = section_text(result, "RECENT ETHEREUM CALLS")
        self.assertIn(ETH_TX_HASH, calls)
        self.assertIn("block 123", calls)
        self.assertIn("value 0.5 ETH", calls)
        # BlockCypher was not needed.
        self.assertFalse(any("blockcypher" in url for url in http.urls))

    def test_ethereum_blockcypher_fallback_when_blockchair_fails(self):
        http = FakeHttp(
            json_routes=[
                (f"api.blockchair.com/ethereum/dashboards/address/{ETH}", HttpError("HTTP 500", status=500)),
                (f"api.blockcypher.com/v1/eth/main/addrs/{ETH}/balance", {
                    "balance": "2000000000000000000",
                    "total_received": "3000000000000000000",
                    "total_sent": "1000000000000000000",
                    "n_tx": 5,
                }),
            ]
        )
        result = self.run_module(http, ETH_RAW)
        self.assertEqual(result.status, "partial")
        self.assertTrue(any("Blockchair" in error for error in result.errors))
        self.assertIn(("wallet", ETH, "BlockCypher Ethereum"), finding_tuples(result))
        balance = section_text(result, "ETHEREUM BALANCE")
        self.assertIn("Source: BlockCypher Ethereum", balance)
        self.assertIn("Balance: 2 ETH", balance)
        self.assertIn("Transaction count: 5", balance)
        self.assertNotIn("RECENT ETHEREUM CALLS", result.sections)

    def test_ethereum_both_sources_failing(self):
        result = self.run_module(FakeHttp(json_default=HttpError("HTTP 500", status=500)), ETH_RAW)
        self.assertEqual(result.status, "partial")
        errors = "\n".join(result.errors)
        self.assertIn("Blockchair", errors)
        self.assertIn("BlockCypher", errors)
        self.assertIn(("wallet", ETH, "crypto (validated address)"), finding_tuples(result))
        self.assertIn("No balance data could be retrieved", section_text(result, "ETHEREUM BALANCE"))

    def test_invalid_addresses_fail(self):
        for target in (
            "not-an-address", "", "tb1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "0x1234",
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdr", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb",
            "ltc1qexample",
        ):
            with self.subTest(target=target):
                result = self.run_module(FakeHttp(), target)
                self.assertEqual(result.status, "failed")
                self.assertTrue(result.errors)
                self.assertEqual(result.findings, [])

    def test_address_validation_helpers(self):
        self.assertEqual(crypto_module.classify_address(BTC), ("btc", BTC))
        self.assertEqual(crypto_module.classify_address(ETH_RAW), ("eth", ETH))
        self.assertEqual(
            crypto_module.classify_address("bitcoin:" + BTC + "?amount=1"), ("btc", BTC)
        )
        self.assertEqual(
            crypto_module.classify_address("ethereum:" + ETH_RAW + "?x=1"), ("eth", ETH)
        )
        self.assertTrue(crypto_module.validate_bech32_address("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"))
        self.assertTrue(crypto_module.validate_bech32_address("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq".upper()))
        self.assertFalse(crypto_module.validate_bech32_address("Bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"))
        self.assertTrue(crypto_module.validate_base58_address(BTC))
        self.assertFalse(crypto_module.validate_base58_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"))
        with self.assertRaises(ValueError):
            crypto_module.classify_address("")

    def test_parse_and_format_helpers(self):
        stats = crypto_module.parse_btc_address_stats(BTC_STATS)
        self.assertEqual(stats["balance_sats"], 100_000_000)
        self.assertEqual(stats["confirmed_balance_sats"], 100_000_000)
        self.assertEqual(stats["tx_count"], 1)
        txs = crypto_module.parse_btc_transactions([BTC_TX], BTC)
        self.assertEqual(txs[0]["net_sats"], 100_000_000)
        self.assertTrue(txs[0]["confirmed"])
        self.assertEqual(txs[0]["block_height"], 100)
        self.assertEqual(crypto_module.parse_btc_transactions({"txs": []}, BTC), [])
        with self.assertRaises(ValueError):
            crypto_module.parse_btc_transactions({"unexpected": 1}, BTC)
        with self.assertRaises(ValueError):
            crypto_module.parse_btc_address_stats({"no": "stats"})
        info = crypto_module.parse_blockchair_eth(blockchair_payload(), ETH)
        self.assertEqual(info["balance_wei"], 10 ** 18)
        self.assertEqual(info["tx_count"], 2)
        self.assertTrue(info["approx_received"])
        self.assertEqual(crypto_module.parse_blockchair_eth_calls(blockchair_payload(), ETH)[0]["tx_hash"], ETH_TX_HASH)
        with self.assertRaises(ValueError):
            crypto_module.parse_blockchair_eth({"data": {}}, ETH)
        cypher = crypto_module.parse_blockcypher_eth({"balance": "5", "n_tx": 1})
        self.assertEqual(cypher["balance_wei"], 5)
        with self.assertRaises(ValueError):
            crypto_module.parse_blockcypher_eth({"error": "bad address"})
        self.assertEqual(crypto_module.format_sats(100_000_000), "1.00000000")
        self.assertEqual(crypto_module.format_sats(-1), "-0.00000001")
        self.assertEqual(crypto_module.format_eth(10 ** 18), "1")
        self.assertEqual(crypto_module.format_eth(1_500_000_000_000_000_000), "1.5")
        self.assertEqual(crypto_module.format_eth(0), "0")


if __name__ == "__main__":
    unittest.main()
