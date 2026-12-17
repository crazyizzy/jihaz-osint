"""Cryptocurrency address intelligence for Bitcoin and Ethereum (read-only).

Validates address formats (Bech32/Bech32m, Base58Check, Ethereum hex) and
summarises public on-chain data from mempool.space, Blockchair and BlockCypher.
No keys, no transactions, no address generation.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import quote

from .base import ModuleContext, ModuleResult, OSINTModule
from ..util import strip_ansi

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
_BECH32M_CONST = 0x2BC830A3
_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BTC_LEGACY_RE = re.compile(r"^[13][1-9A-HJ-NP-Za-km-z]{25,34}$")
_ETH_RE = re.compile(r"^0[xX][0-9a-fA-F]{40}$")
_INT_RE = re.compile(r"^-?\d+$")
_ETH_TX_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")

MEMPOOL_BASE = "https://mempool.space"
MEMPOOL_ADDRESS_API = MEMPOOL_BASE + "/api/address/{address}"
MEMPOOL_TXS_API = MEMPOOL_BASE + "/api/address/{address}/txs?limit=25"
BLOCKCHAIR_ETH_API = "https://api.blockchair.com/ethereum/dashboards/address/{address}"
BLOCKCYPHER_ETH_API = "https://api.blockcypher.com/v1/eth/main/addrs/{address}/balance"
ETH_EXPLORER = "https://etherscan.io/address/{address}"


# -- address validation (pure, no network) -----------------------------------
def _bech32_polymod(values: list[int]) -> int:
    """BIP-173 bech32 checksum polynomial."""
    checksum = 1
    for value in values:
        top = checksum >> 25
        checksum = ((checksum & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            if (top >> i) & 1:
                checksum ^= _BECH32_GEN[i]
    return checksum


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(ch) >> 5 for ch in hrp] + [0] + [ord(ch) & 31 for ch in hrp]


def _convertbits(data: list[int], frombits: int, tobits: int, pad: bool = True) -> list[int] | None:
    """Re-group bit values (BIP-173 reference algorithm); None if invalid."""
    acc = 0
    bits = 0
    out: list[int] = []
    maxv = (1 << tobits) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if pad:
        if bits:
            out.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return out


def validate_bech32_address(address: str) -> bool:
    """Validate a mainnet Bitcoin SegWit address (Bech32 v0 / Bech32m v1+)."""
    if not address or len(address) > 90:
        return False
    if address.lower() != address and address.upper() != address:
        return False  # mixed case is invalid in bech32
    text = address.lower()
    pos = text.rfind("1")
    if pos < 1 or pos + 7 > len(text):
        return False
    hrp, encoded = text[:pos], text[pos + 1:]
    if hrp != "bc":
        return False
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in hrp):
        return False
    data: list[int] = []
    for ch in encoded:
        index = _BECH32_CHARSET.find(ch)
        if index == -1:
            return False
        data.append(index)
    residue = _bech32_polymod(_bech32_hrp_expand(hrp) + data)
    if residue == 1:
        bech32m = False
    elif residue == _BECH32M_CONST:
        bech32m = True
    else:
        return False
    payload = data[:-6]
    if not payload or payload[0] > 16:
        return False
    version = payload[0]
    program = _convertbits(payload[1:], 5, 8, pad=False)
    if program is None or not 2 <= len(program) <= 40:
        return False
    if version == 0:
        return not bech32m and len(program) in (20, 32)
    return bech32m


def validate_base58_address(address: str) -> bool:
    """Validate a mainnet Bitcoin P2PKH/P2SH Base58Check address."""
    if not _BTC_LEGACY_RE.match(address):
        return False
    zeroes = len(address) - len(address.lstrip("1"))
    number = 0
    for ch in address:
        index = _BASE58_ALPHABET.find(ch)
        if index == -1:
            return False
        number = number * 58 + index
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    raw = b"\x00" * zeroes + body
    if len(raw) != 25:
        return False
    payload, checksum = raw[:-4], raw[-4:]
    digest = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    if digest != checksum:
        return False
    return payload[0] in (0x00, 0x05)


def classify_address(value: Any) -> tuple[str, str]:
    """Return (coin, normalised address) or raise ValueError with a clear reason."""
    text = strip_ansi(value).strip()
    if not text:
        raise ValueError("empty address")
    for prefix in ("bitcoin:", "ethereum:"):
        if text.lower().startswith(prefix):
            text = text[len(prefix):].split("?", 1)[0].strip()
            break
    if not text:
        raise ValueError("empty address")
    if text.lower().startswith("0x"):
        if _ETH_RE.match(text):
            return "eth", "0x" + text[2:].lower()
        raise ValueError("invalid Ethereum address: expected 0x followed by 40 hex characters")
    lowered = text.lower()
    if lowered.startswith("bc1"):
        if validate_bech32_address(text):
            return "btc", lowered
        raise ValueError("invalid Bitcoin bech32/bech32m address (bad charset, checksum, or witness program)")
    if lowered.startswith(("tb1", "bcrt1")):
        raise ValueError("unsupported Bitcoin network: only mainnet (bc1...) addresses are supported")
    if text[0] in "13":
        if validate_base58_address(text):
            return "btc", text
        raise ValueError("invalid Bitcoin legacy address (bad length, charset, or Base58Check checksum)")
    if lowered.startswith(("ltc1", "tltc1", "bitcoincash:", "dogecoin:")):
        raise ValueError("unsupported coin: only Bitcoin (BTC) and Ethereum (ETH) are supported")
    raise ValueError(
        "unsupported coin or invalid address: supported formats are Bitcoin (1.../3.../bc1...) "
        "and Ethereum (0x followed by 40 hex characters)"
    )


# -- value formatting ---------------------------------------------------------
def format_sats(sats: int) -> str:
    """Format an integer satoshi amount as an exact BTC decimal string."""
    sign = "-" if sats < 0 else ""
    whole, fraction = divmod(abs(int(sats)), 100_000_000)
    return f"{sign}{whole}.{fraction:08d}"


def format_eth(wei: int) -> str:
    """Format an integer wei amount as an exact ETH decimal string (trailing zeros trimmed)."""
    sign = "-" if wei < 0 else ""
    whole, fraction = divmod(abs(int(wei)), 10 ** 18)
    text = f"{fraction:018d}".rstrip("0")
    return f"{sign}{whole}" + (f".{text}" if text else "")


def _to_int(value: Any) -> int | None:
    """Best-effort integer coercion for API values (numeric strings included)."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and _INT_RE.match(value.strip()):
        return int(value.strip())
    return None


def _first_int(mapping: dict[str, Any], *keys: str) -> int | None:
    for key in keys:
        result = _to_int(mapping.get(key))
        if result is not None:
            return result
    return None


# -- Bitcoin (mempool.space) parsing -----------------------------------------
def parse_btc_address_stats(payload: Any) -> dict[str, Any]:
    """Parse mempool.space ``/api/address/{addr}`` totals into integer satoshi fields."""
    if not isinstance(payload, dict):
        raise ValueError("unexpected mempool.space response (expected a JSON object)")
    chain_raw = payload.get("chain_stats")
    mempool_raw = payload.get("mempool_stats")
    if not isinstance(chain_raw, dict) and not isinstance(mempool_raw, dict):
        raise ValueError("mempool.space response has no chain_stats/mempool_stats")
    chain = chain_raw if isinstance(chain_raw, dict) else {}
    mempool = mempool_raw if isinstance(mempool_raw, dict) else {}
    known = {"funded_txo_sum", "spent_txo_sum", "tx_count"}
    if not any(key in chain or key in mempool for key in known):
        raise ValueError("mempool.space stats are missing funded_txo_sum/spent_txo_sum/tx_count")
    chain_funded = _to_int(chain.get("funded_txo_sum")) or 0
    chain_spent = _to_int(chain.get("spent_txo_sum")) or 0
    chain_txs = _to_int(chain.get("tx_count")) or 0
    mempool_funded = _to_int(mempool.get("funded_txo_sum")) or 0
    mempool_spent = _to_int(mempool.get("spent_txo_sum")) or 0
    mempool_txs = _to_int(mempool.get("tx_count")) or 0
    confirmed = chain_funded - chain_spent
    unconfirmed = mempool_funded - mempool_spent
    return {
        "confirmed_balance_sats": confirmed,
        "unconfirmed_balance_sats": unconfirmed,
        "balance_sats": confirmed + unconfirmed,
        "funded_sats": chain_funded + mempool_funded,
        "spent_sats": chain_spent + mempool_spent,
        "tx_count": chain_txs + mempool_txs,
        "chain_tx_count": chain_txs,
        "mempool_tx_count": mempool_txs,
    }


def parse_btc_tx(tx: Any, address: str) -> dict[str, Any] | None:
    """Summarise one mempool.space transaction relative to ``address`` (None if malformed)."""
    if not isinstance(tx, dict):
        return None
    txid = tx.get("txid")
    if not isinstance(txid, str) or not txid:
        return None
    received = 0
    for out in tx.get("vout") or []:
        if isinstance(out, dict) and out.get("scriptpubkey_address") == address:
            received += _to_int(out.get("value")) or 0
    spent: int | None = 0
    for vin in tx.get("vin") or []:
        if not isinstance(vin, dict) or vin.get("is_coinbase"):
            continue
        prevout = vin.get("prevout")
        value = _to_int(prevout.get("value")) if isinstance(prevout, dict) else None
        if value is None:
            spent = None  # input values unavailable: net effect cannot be computed
            continue
        if spent is not None and prevout.get("scriptpubkey_address") == address:
            spent += value
    status = tx.get("status") if isinstance(tx.get("status"), dict) else {}
    return {
        "txid": txid,
        "received_sats": received,
        "spent_sats": spent,
        "net_sats": None if spent is None else received - spent,
        "fee_sats": _to_int(tx.get("fee")),
        "confirmed": bool(status.get("confirmed")),
        "block_height": _to_int(status.get("block_height")),
    }


def parse_btc_transactions(payload: Any, address: str) -> list[dict[str, Any]]:
    """Parse mempool.space address transactions; accept a bare list or ``{"txs": [...]}``."""
    if isinstance(payload, list):
        items = payload
    elif isinstance(payload, dict) and isinstance(payload.get("txs"), list):
        items = payload["txs"]
    else:
        raise ValueError("unexpected mempool.space transactions response")
    parsed = [tx for tx in (parse_btc_tx(item, address) for item in items) if tx is not None]
    if items and not parsed:
        raise ValueError("mempool.space transactions could not be parsed")
    return parsed


# -- Ethereum (Blockchair + BlockCypher) parsing ------------------------------
def _blockchair_row(payload: Any, address: str) -> dict[str, Any]:
    """Return the per-address object from a Blockchair dashboard payload."""
    if not isinstance(payload, dict):
        raise ValueError("unexpected Blockchair response (expected a JSON object)")
    data = payload.get("data")
    if not isinstance(data, dict) or not data:
        context = payload.get("context")
        hint = ""
        if isinstance(context, dict):
            hint = str(context.get("error") or context.get("code") or "")
        raise ValueError("Blockchair returned no address data" + (f" ({hint})" if hint else ""))
    for key, value in data.items():
        if isinstance(value, dict) and str(key).lower() == address.lower():
            return value
    raise ValueError("address not present in Blockchair response")


def parse_blockchair_eth(payload: Any, address: str) -> dict[str, Any]:
    """Parse Blockchair's Ethereum address dashboard (wei amounts as numeric strings)."""
    row = _blockchair_row(payload, address)
    info = row.get("address")
    if not isinstance(info, dict) and "balance" in row:
        info = row  # tolerate a flattened schema with balance/tx fields at row level
    if not isinstance(info, dict):
        raise ValueError("Blockchair response has no address object")
    balance = _to_int(info.get("balance"))
    if balance is None:
        raise ValueError("Blockchair response is missing the wei balance")
    return {
        "balance_wei": balance,
        "received_wei": _first_int(info, "received_approximate", "received", "total_received"),
        "spent_wei": _first_int(info, "spent_approximate", "spent", "total_sent"),
        "tx_count": _first_int(info, "transaction_count", "call_count", "n_tx"),
        "approx_received": "received_approximate" in info,
        "approx_spent": "spent_approximate" in info,
        "address_type": info.get("type") if isinstance(info.get("type"), str) else None,
        "calls_available": isinstance(row.get("calls"), list),
    }


def parse_blockchair_eth_calls(payload: Any, address: str) -> list[dict[str, Any]]:
    """Extract recent Ethereum call summaries from a Blockchair dashboard payload."""
    try:
        row = _blockchair_row(payload, address)
    except ValueError:
        return []
    calls = row.get("calls")
    if not isinstance(calls, list):
        return []
    out: list[dict[str, Any]] = []
    for call in calls:
        if not isinstance(call, dict):
            continue
        tx_hash = call.get("transaction_hash")
        if not isinstance(tx_hash, str) or not _ETH_TX_RE.match(tx_hash):
            continue
        out.append({
            "tx_hash": tx_hash.lower(),
            "block_id": _to_int(call.get("block_id")),
            "time": call.get("time") if isinstance(call.get("time"), str) else None,
            "value_wei": _to_int(call.get("value")),
        })
        if len(out) >= 10:
            break
    return out


def parse_blockcypher_eth(payload: Any) -> dict[str, Any]:
    """Parse BlockCypher's ETH address balance response (wei amounts)."""
    if not isinstance(payload, dict):
        raise ValueError("unexpected BlockCypher response (expected a JSON object)")
    balance = _first_int(payload, "balance", "final_balance")
    if balance is None:
        error = payload.get("error")
        raise ValueError("BlockCypher response is missing the balance" + (f" ({error})" if error else ""))
    return {
        "balance_wei": balance,
        "received_wei": _first_int(payload, "total_received"),
        "spent_wei": _first_int(payload, "total_sent"),
        "tx_count": _first_int(payload, "n_tx", "transaction_count"),
        "approx_received": False,
        "approx_spent": False,
        "address_type": None,
        "calls_available": False,
    }


class CryptoModule(OSINTModule):
    """Validate BTC/ETH addresses and summarise public on-chain data."""

    key = "crypto"
    name = "CRYPTO WALLET TRACE"
    description = "Bitcoin/Ethereum address validation and public on-chain balance/transaction summary."
    category = "specialized"
    target_label = "BTC/ETH ADDRESS"
    option_help: dict[str, str] = {}
    order = 10

    def run(self, ctx: ModuleContext, target: str, options: dict[str, Any] | None = None) -> ModuleResult:
        raw = strip_ansi(target if target is not None else "").strip()
        res = self.result(raw)
        try:
            coin, address = classify_address(raw)
        except ValueError as exc:
            return res.fail(str(exc))
        res.title = f"{self.name}: {address}"
        if coin == "btc":
            self._bitcoin(ctx, res, address)
        else:
            self._ethereum(ctx, res, address)
        return res

    # -- Bitcoin ---------------------------------------------------------------
    def _bitcoin(self, ctx: ModuleContext, res: ModuleResult, address: str) -> None:
        explorer = f"{MEMPOOL_BASE}/address/{quote(address, safe='')}"
        res.add_section("BITCOIN ADDRESS", [
            "Chain: Bitcoin (BTC)",
            f"Address: {address}",
            f"Explorer: {explorer}",
        ])
        res.add_finding("url", explorer, "mempool.space", confidence="high", detail="Bitcoin address explorer")

        stats: dict[str, Any] | None = None
        try:
            payload = ctx.http.get_json(MEMPOOL_ADDRESS_API.format(address=quote(address, safe="")))
            stats = parse_btc_address_stats(payload)
        except Exception as exc:  # noqa: BLE001 - per-source failure
            res.error(f"mempool.space address lookup: {exc}")
            res.add_section("BITCOIN ADDRESS", [f"Balance lookup failed: {exc}"])
        if stats is not None:
            balance = format_sats(stats["balance_sats"])
            res.add_section("BITCOIN ADDRESS", [
                f"Balance: {balance} BTC (confirmed {format_sats(stats['confirmed_balance_sats'])} BTC, "
                f"unconfirmed {format_sats(stats['unconfirmed_balance_sats'])} BTC)",
                f"Total received: {format_sats(stats['funded_sats'])} BTC",
                f"Total spent: {format_sats(stats['spent_sats'])} BTC",
                f"Transaction count: {stats['tx_count']}",
            ])
            res.add_finding(
                "wallet", address, "mempool.space", confidence="high",
                detail=f"Bitcoin; balance {balance} BTC; tx_count {stats['tx_count']}",
            )
        else:
            res.add_finding(
                "wallet", address, "crypto (validated address)", confidence="high",
                detail="Bitcoin; on-chain lookup failed, address format validated",
            )
        self._bitcoin_transactions(ctx, res, address)
        res.add_section("LINKS", [
            f"mempool.space explorer: {explorer}",
            f"mempool.space API: {MEMPOOL_ADDRESS_API.format(address=quote(address, safe=''))}",
        ])

    def _bitcoin_transactions(self, ctx: ModuleContext, res: ModuleResult, address: str) -> None:
        try:
            payload = ctx.http.get_json(MEMPOOL_TXS_API.format(address=quote(address, safe="")))
            txs = parse_btc_transactions(payload, address)[:25]
        except Exception as exc:  # noqa: BLE001 - per-source failure
            res.error(f"mempool.space transactions: {exc}")
            res.add_section("RECENT TRANSACTIONS", [f"Transaction lookup failed: {exc}"])
            return
        if not txs:
            res.add_section("RECENT TRANSACTIONS", [
                "No transactions returned (address may be unused or the API returned an empty list).",
            ])
            return
        lines: list[str] = []
        for tx in txs:
            if tx["net_sats"] is not None:
                effect = f"net {format_sats(tx['net_sats'])} BTC"
            else:
                effect = f"received {format_sats(tx['received_sats'])} BTC (net unavailable: input values missing)"
            fee = f"fee {format_sats(tx['fee_sats'])} BTC" if tx["fee_sats"] is not None else "fee unknown"
            if tx["confirmed"] and tx["block_height"] is not None:
                state = f"confirmed block {tx['block_height']}"
            elif tx["confirmed"]:
                state = "confirmed"
            else:
                state = "unconfirmed/mempool"
            lines.append(f"{tx['txid']} | {effect} | {fee} | {state}")
            res.add_finding(
                "tx", tx["txid"], "mempool.space", confidence="high",
                detail=f"Bitcoin tx; {effect}; {state}",
            )
        res.add_section("RECENT TRANSACTIONS", lines)

    # -- Ethereum --------------------------------------------------------------
    def _ethereum(self, ctx: ModuleContext, res: ModuleResult, address: str) -> None:
        explorer = ETH_EXPLORER.format(address=address)
        res.add_section("ETHEREUM ADDRESS", [
            "Chain: Ethereum (ETH)",
            f"Address: {address}",
            f"Explorer: {explorer}",
            "Note: EIP-55 mixed-case checksum is not verified (keccak-256 is not available in the stdlib).",
        ])
        res.add_finding("url", explorer, "Etherscan", confidence="high", detail="Ethereum address explorer")

        info: dict[str, Any] | None = None
        source = ""
        blockchair_payload: Any = None
        try:
            payload = ctx.http.get_json(BLOCKCHAIR_ETH_API.format(address=quote(address, safe="")))
            info = parse_blockchair_eth(payload, address)
            source = "Blockchair Ethereum"
            blockchair_payload = payload
        except Exception as exc:  # noqa: BLE001 - per-source failure with fallback
            res.error(f"Blockchair: {exc}")
            res.add_section("ETHEREUM ADDRESS", [
                f"Blockchair lookup failed: {exc}; trying BlockCypher fallback",
            ])
        if info is None:
            try:
                payload = ctx.http.get_json(BLOCKCYPHER_ETH_API.format(address=quote(address, safe="")))
                info = parse_blockcypher_eth(payload)
                source = "BlockCypher Ethereum"
            except Exception as exc:  # noqa: BLE001 - per-source failure
                res.error(f"BlockCypher: {exc}")
                res.add_section("ETHEREUM ADDRESS", [f"BlockCypher fallback failed: {exc}"])
        if info is None:
            res.add_section("ETHEREUM BALANCE", [
                "No balance data could be retrieved from Blockchair or BlockCypher.",
            ])
            res.add_finding(
                "wallet", address, "crypto (validated address)", confidence="high",
                detail="Ethereum; on-chain lookup failed, address format validated",
            )
            res.add_section("LINKS", [f"Etherscan: {explorer}"])
            return
        self._eth_balance(res, address, info, source)
        calls = parse_blockchair_eth_calls(blockchair_payload, address) if blockchair_payload is not None else []
        if calls:
            self._eth_calls(res, calls)
        res.add_section("LINKS", [
            f"Etherscan: {explorer}",
            f"Blockchair: https://blockchair.com/ethereum/address/{address}",
        ])

    def _eth_balance(self, res: ModuleResult, address: str, info: dict[str, Any], source: str) -> None:
        balance = format_eth(info["balance_wei"])
        lines = [
            f"Source: {source}",
            f"Balance: {balance} ETH ({info['balance_wei']} wei)",
        ]
        if info.get("received_wei") is not None:
            qualifier = " (approximate, as reported)" if info.get("approx_received") else ""
            lines.append(f"Total received: {format_eth(info['received_wei'])} ETH{qualifier}")
        else:
            lines.append("Total received: unknown (not returned by source)")
        if info.get("spent_wei") is not None:
            qualifier = " (approximate, as reported)" if info.get("approx_spent") else ""
            lines.append(f"Total spent: {format_eth(info['spent_wei'])} ETH{qualifier}")
        if info.get("tx_count") is not None:
            lines.append(f"Transaction count: {info['tx_count']}")
        else:
            lines.append("Transaction count: unknown (not returned by source)")
        if info.get("address_type"):
            lines.append(f"Address type (source): {info['address_type']}")
        res.add_section("ETHEREUM BALANCE", lines)
        detail = f"Ethereum; balance {balance} ETH"
        if info.get("tx_count") is not None:
            detail += f"; tx_count {info['tx_count']}"
        res.add_finding("wallet", address, source, confidence="high", detail=detail)

    def _eth_calls(self, res: ModuleResult, calls: list[dict[str, Any]]) -> None:
        lines = ["Recent calls (Blockchair dashboard; time label as reported by the source):"]
        for call in calls:
            value = f" | value {format_eth(call['value_wei'])} ETH" if call.get("value_wei") is not None else ""
            block = f" | block {call['block_id']}" if call.get("block_id") is not None else ""
            when = f" | {call['time']}" if call.get("time") else ""
            lines.append(f"{call['tx_hash']}{block}{when}{value}")
            res.add_finding(
                "tx", call["tx_hash"], "Blockchair Ethereum", confidence="high",
                detail="transaction hash from recent address calls" + (f"; block {call['block_id']}" if block else ""),
            )
        res.add_section("RECENT ETHEREUM CALLS", lines)


MODULE = CryptoModule()
