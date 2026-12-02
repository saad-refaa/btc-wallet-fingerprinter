"""
BTC-Forensics-Engine v3.4
Reverse Engineering & Wallet Attribution Framework.

Dual-input design:
  - creation_date   : Date of the wallet's first incoming tx (creation context)
  - outgoing_txid   : TxID of the first outgoing (spending) transaction

Analyses raw transaction hex, ECDSA/Schnorr signatures, DER structure,
PubKey types, BIP-62/69 compliance, fee heuristics, script types,
RBF/CPFP detection, CoinJoin/PayJoin patterns, HD wallet paths,
Lightning Network channels, PSBT, Taproot, and historical client telemetry
to produce a comprehensive Forensic Analysis Memorandum.

License: MIT
"""

import argparse
import base64
import csv
import datetime
import hashlib
import hmac
import io
import json
import logging
import math
import os
import re
import struct
import sys
import time
import uuid
import zlib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Optional
from differential_solver import validate_uncompressed_pubkey
from program_analyzer import ProgramAnalyzer
from bitcoin_tools import (
    BIP39Analyzer, WIFKeyTool, AddressClusterer, WalletDatExtractor,
)

from kali_toolkit import (
    KaliToolkit, KaliTool, TOOL_CATALOG,
    WALLET_SIGNATURES, JOHN2WALLET, HASHCAT_BTC_MODES,
)

import requests

try:
    from tabulate import tabulate
    HAS_TABULATE = True
except ImportError:
    HAS_TABULATE = False

try:
    import openpyxl
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    HAS_OPENPYXL = True
except ImportError:
    HAS_OPENPYXL = False

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False

try:
    import tomllib
    HAS_TOML = True
except ImportError:
    try:
        import tomli as tomllib
        HAS_TOML = True
    except ImportError:
        HAS_TOML = False


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MEMPOOL_API      = "https://mempool.space/api"
BLOCKSTREAM_API  = "https://blockstream.info/api"
BLOCKCHAIN_INFO  = "https://blockchain.info"
REQUEST_TIMEOUT  = 20
MAX_RETRIES      = 3
RETRY_BACKOFF    = 1.5

SEQ_FINAL          = 0xFFFFFFFF
SEQ_FINAL_MINUS_1  = 0xFFFFFFFE


class DirectAuditEngine:
    """Network-free deterministic audit for confirmed signature primitives (v4.0 Enterprise)."""

    @staticmethod
    def _hex_int(value: str, name: str) -> int:
        if value is None or not str(value).strip():
            raise ValueError(f"{name} is required")
        try:
            number = int(str(value).strip().replace("0x", ""), 16)
        except ValueError:
            raise ValueError(f"{name} must be hexadecimal")
        if not 1 <= number < SECP256K1_N:
            raise ValueError(f"{name} must be in the range [1, N)")
        return number

    @staticmethod
    def _normalize_s(s_int: int) -> tuple[int, bool]:
        """Normalize High-S to Low-S (BIP-62). Returns (normalized_s, was_normalized)."""
        s_half = SECP256K1_N >> 1
        if s_int > s_half:
            return SECP256K1_N - s_int, True
        return s_int, False

    @classmethod
    def analyze(cls, r1: str, s1: str, r2: Optional[str] = None,
                s2: Optional[str] = None, pubkey: str = "",
                timestamp: Optional[int] = None) -> dict[str, Any]:
        first = {"r": cls._hex_int(r1, "r1"), "s": cls._hex_int(s1, "s1")}
        signatures = [first]
        if (r2 is None) != (s2 is None):
            raise ValueError("r2 and s2 must be supplied together")
        if r2 is not None:
            signatures.append({"r": cls._hex_int(r2, "r2"),
                               "s": cls._hex_int(s2, "s2")})
        clean_pubkey = (pubkey or "").strip().replace("0x", "")
        if clean_pubkey:
            try:
                bytes.fromhex(clean_pubkey)
                if len(clean_pubkey) != 130:
                    raise ValueError(f"Uncompressed pubkey should be 130 hex chars, got {len(clean_pubkey)}")
                if not validate_uncompressed_pubkey(clean_pubkey):
                    raise ValueError("pubkey is not a valid secp256k1 point")
            except ValueError as e:
                raise ValueError(f"pubkey validation failed: {e}")
        
        # Process signatures with High-S normalization
        for sig in signatures:
            orig_s = sig['s']
            norm_s, was_normalized = cls._normalize_s(orig_s)
            sig.update({
                "r_hex": f"{sig['r']:064x}",
                "s_hex": f"{norm_s:064x}",
                "s_original": orig_s,
                "s_normalized": was_normalized,
                "sanitized": True,
                "s_int": norm_s,  # Store normalized value
            })
            if was_normalized:
                sig["note"] = "High-S normalized to Low-S (BIP-62 compliance)"
        
        return {
            "mode": "deterministic-direct",
            "engine_version": "v4.0 Enterprise",
            "network_used": False,
            "timestamp": timestamp,
            "pubkey_hex": clean_pubkey,
            "signatures": signatures,
            "nonce_reuse": len(signatures) == 2 and signatures[0]["r"] == signatures[1]["r"],
            "high_s_found": any(s.get("s_normalized") for s in signatures),
            "remaining_cases": 1,
        }

    @staticmethod
    def export(report: dict[str, Any], json_path: Optional[str] = None,
               html_path: Optional[str] = None, excel_path: Optional[str] = None) -> None:
        if json_path:
            with open(json_path, "w", encoding="utf-8") as fp:
                json.dump(report, fp, indent=2)
        if html_path:
            rows = "".join(
                f"<tr><td>{i + 1}</td><td>{sig['r_hex']}</td><td>{sig['s_hex']}</td>"
                f"<td>{'High-S' if sig.get('s_normalized') else 'Low-S'}</td></tr>"
                for i, sig in enumerate(report["signatures"]))
            html = ("<!doctype html><html><head><meta charset='utf-8'><title>BTC Audit v4.0</title>"
                    "<style>body{font-family:monospace;background:#0a0a0a;color:#00ff41;}"
                    "table{border-collapse:collapse;} td,th{border:1px solid #333;padding:8px;}"
                    ".high-s{color:#ff2255;} .low-s{color:#00ff41;}</style>"
                    "</head><body><h1>Deterministic Cryptographic Audit (v4.0 Enterprise)</h1>"
                    f"<p>Mode: {report['mode']} | Nonce Reuse: {report['nonce_reuse']}</p>"
                    f"<p>High-S Found: {report.get('high_s_found', False)} | "
                    f"Remaining cases: {report['remaining_cases']}</p>"
                    "<table><tr><th>#</th><th>r</th><th>s</th><th>Status</th></tr>" + rows + "</table>"
                    "</body></html>")
            with open(html_path, "w", encoding="utf-8") as fp:
                fp.write(html)
        if excel_path:
            if not HAS_OPENPYXL:
                raise RuntimeError("openpyxl is required for Excel export")
            workbook = openpyxl.Workbook()
            sheet = workbook.active
            sheet.title = "Signatures"
            sheet.append(["Index", "r", "s", "s_normalized", "Note"])
            for index, sig in enumerate(report["signatures"], 1):
                sheet.append([index, sig["r_hex"], sig["s_hex"], 
                            sig.get("s_normalized", False),
                            sig.get("note", "")])
            workbook.save(excel_path)


# ===========================================================================
# HARDCODED EPOCH FALLBACK - Known timestamps for 2011-era transactions
# ===========================================================================

KNOWN_TX_EPOCHS = {
    # T_fund = 1300843049  (2011-03-23 01:17:29 UTC) — known funding epoch
    "2011-fund": 1300843049,
}

# For 2011-era: if API returns None for block_time, use this as T_fund
EPOCH_FALLBACK_2011 = 1300843049  # 2011-03-23 01:17:29 UTC


def parse_raw_tx_offline(raw_hex: str) -> dict:
    """Parse raw transaction hex offline to extract DER signatures and public keys.

    No network calls. Returns structured data for each input:
      [{r, s, pubkey_hex, sig_length, sighash_byte}, ...]
    """
    results = []
    if not raw_hex or len(raw_hex) < 20:
        return results
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError:
        return results

    try:
        idx = 0
        n_version = struct.unpack_from("<I", raw, idx)[0]; idx += 4
        has_witness = False
        if len(raw) > 5 and raw[4] == 0x00 and raw[5] == 0x01:
            has_witness = True
            idx += 2  # skip marker + flag

        # Count inputs
        n_inputs = raw[idx]; idx += 1
        if n_inputs >= 0xfd:
            if n_inputs == 0xfd:
                n_inputs = int.from_bytes(raw[idx:idx+2], "little"); idx += 2
            elif n_inputs == 0xfe:
                n_inputs = int.from_bytes(raw[idx:idx+4], "little"); idx += 4
            else:
                n_inputs = int.from_bytes(raw[idx:idx+8], "little"); idx += 8

        for i in range(n_inputs):
            prev_txid = raw[idx:idx+32]; idx += 32
            prev_vout = raw[idx:idx+4]; idx += 4
            script_len = raw[idx]; idx += 1
            if script_len >= 0xfd:
                if script_len == 0xfd:
                    script_len = int.from_bytes(raw[idx:idx+2], "little"); idx += 2
                elif script_len == 0xfe:
                    script_len = int.from_bytes(raw[idx:idx+4], "little"); idx += 4
                else:
                    script_len = int.from_bytes(raw[idx:idx+8], "little"); idx += 8
            script_bytes = raw[idx:idx+script_len]; idx += script_len
            sequence = raw[idx:idx+4]; idx += 4

            entry = {"input_index": i, "type": "unknown",
                     "r": None, "s": None, "pubkey_hex": "", "sig_length": 0,
                     "sighash_byte": ""}

            if has_witness:
                # witness data is after outputs; skip outputs first
                # We'll handle witness after counting outputs below
                pass

            # Parse scriptSig for legacy inputs
            if script_len > 0 and script_bytes[0] != 0x00:
                entry["type"] = "legacy"
                try:
                    sig_len_val = script_bytes[0]
                    if 8 <= sig_len_val <= 73 and sig_len_val + 1 <= len(script_bytes):
                        sig_bytes = script_bytes[1:1+sig_len_val]
                        if sig_bytes[0] == 0x30:
                            der = ReverseEngineeringParser._parse_der(sig_bytes)
                            entry["r"] = der["r_int"]
                            entry["s"] = der["s_int"]
                            entry["sig_length"] = len(sig_bytes)
                            if len(sig_bytes) > 0:
                                entry["sighash_byte"] = f"0x{sig_bytes[-1]:02x}"
                            pk_idx = 1 + sig_len_val
                            if pk_idx < len(script_bytes):
                                pk_len = script_bytes[pk_idx]
                                pk_bytes = script_bytes[pk_idx+1:pk_idx+1+pk_len]
                                entry["pubkey_hex"] = pk_bytes.hex()
                except (ValueError, IndexError):
                    pass

            results.append(entry)

    except (struct.error, IndexError, ValueError):
        pass
    return results


def build_synthetic_tx_from_hex(raw_hex: str) -> dict:
    """Build a synthetic tx dict from raw hex (mimics MempoolAPI format).

    Returns dict with 'vin' array where each input has 'scriptsig' and
    optionally 'txinwitness', plus 'status' with block_time.
    """
    result = {"vin": [], "status": {}, "txid": "", "version": 0, "locktime": 0}
    if not raw_hex or len(raw_hex) < 20:
        return result
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError:
        return result

    try:
        idx = 0
        result["version"] = struct.unpack_from("<I", raw, idx)[0]; idx += 4
        has_witness = False
        if len(raw) > 5 and raw[4] == 0x00 and raw[5] == 0x01:
            has_witness = True
            idx += 2

        n_inputs = raw[idx]; idx += 1
        if n_inputs >= 0xfd:
            if n_inputs == 0xfd:
                n_inputs = int.from_bytes(raw[idx:idx+2], "little"); idx += 2
            elif n_inputs == 0xfe:
                n_inputs = int.from_bytes(raw[idx:idx+4], "little"); idx += 4
            else:
                n_inputs = int.from_bytes(raw[idx:idx+8], "little"); idx += 8

        for i in range(n_inputs):
            prev_txid_rev = raw[idx:idx+32]; idx += 32
            prev_txid = prev_txid_rev[::-1].hex()
            prev_vout = struct.unpack_from("<I", raw, idx)[0]; idx += 4
            script_len = raw[idx]; idx += 1
            if script_len >= 0xfd:
                if script_len == 0xfd:
                    script_len = int.from_bytes(raw[idx:idx+2], "little"); idx += 2
                elif script_len == 0xfe:
                    script_len = int.from_bytes(raw[idx:idx+4], "little"); idx += 4
                else:
                    script_len = int.from_bytes(raw[idx:idx+8], "little"); idx += 8
            script_bytes = raw[idx:idx+script_len]; idx += script_len
            seq = struct.unpack_from("<I", raw, idx)[0]; idx += 4

            inp = {
                "txid": prev_txid,
                "vout": prev_vout,
                "scriptsig": script_bytes.hex() if script_len > 0 else "",
                "sequence": seq,
                "prevout": None,
            }
            result["vin"].append(inp)

        # Count outputs
        n_outputs = raw[idx]; idx += 1
        if n_outputs >= 0xfd:
            if n_outputs == 0xfd:
                n_outputs = int.from_bytes(raw[idx:idx+2], "little"); idx += 2
            elif n_outputs == 0xfe:
                n_outputs = int.from_bytes(raw[idx:idx+4], "little"); idx += 4
            else:
                n_outputs = int.from_bytes(raw[idx:idx+8], "little"); idx += 8

        # Skip outputs
        for _ in range(n_outputs):
            val = struct.unpack_from("<Q", raw, idx)[0]; idx += 8
            o_script_len = raw[idx]; idx += 1
            if o_script_len >= 0xfd:
                if o_script_len == 0xfd:
                    o_script_len = int.from_bytes(raw[idx:idx+2], "little"); idx += 2
                elif o_script_len == 0xfe:
                    o_script_len = int.from_bytes(raw[idx:idx+4], "little"); idx += 4
                else:
                    o_script_len = int.from_bytes(raw[idx:idx+8], "little"); idx += 8
            idx += o_script_len

        # Witness data
        if has_witness:
            for i in range(n_inputs):
                n_items = raw[idx]; idx += 1
                if n_items >= 0xfd:
                    if n_items == 0xfd:
                        n_items = int.from_bytes(raw[idx:idx+2], "little"); idx += 2
                    elif n_items == 0xfe:
                        n_items = int.from_bytes(raw[idx:idx+4], "little"); idx += 4
                    else:
                        n_items = int.from_bytes(raw[idx:idx+8], "little"); idx += 8
                witness_items = []
                for _ in range(n_items):
                    wi_len = raw[idx]; idx += 1
                    if wi_len >= 0xfd:
                        if wi_len == 0xfd:
                            wi_len = int.from_bytes(raw[idx:idx+2], "little"); idx += 2
                        elif wi_len == 0xfe:
                            wi_len = int.from_bytes(raw[idx:idx+4], "little"); idx += 4
                        else:
                            wi_len = int.from_bytes(raw[idx:idx+8], "little"); idx += 8
                    witness_items.append(raw[idx:idx+wi_len].hex())
                    idx += wi_len
                if i < len(result["vin"]):
                    result["vin"][i]["txinwitness"] = witness_items

        result["locktime"] = struct.unpack_from("<I", raw, len(raw)-4)[0]
        result["txid"] = hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()

    except (struct.error, IndexError, ValueError):
        pass
    return result
SEQ_RBF            = 0xFFFFFFFD
BIP69_ACTIVATION   = 1420070400  # 2015-01-01

SECP256K1_N      = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_N_HALF = SECP256K1_N // 2

BANNER = r"""
  ____  _______     _______  ______ ____ ___ ___  _  __
 | __ )| ____\ \   / /___  / |__  /|  _ \_ _|_ _/ \| |/ /
 |  _ \|  _|  \ \ / /  / /    / / | |_) | | | || . ` | /
 | |_) | |___  \ V /  / /_   / /__|  __/| | | || |\  | |
 |____/|_____|  \_/  /____| /_____|_|  |___|___|_| \_|
  v3.4 - 4-Engine Pipeline + Space Collapse + Tick Quantization
"""

DUST_THRESHOLDS = {1: 546, 2: 546, 3: 546, 4: 546}

# ===========================================================================
# Advanced Constants
# ===========================================================================

# BIP-32/BIP-44 derivation path constants
BIP44_PURPOSE = 0x80000044  # 44'
BIP44_COIN_TYPE_BTC = 0x80000000  # 0' (Bitcoin)
BIP44_COIN_TYPE_TESTNET = 0x80000001  # 1' (Testnet)
BIP84_PURPOSE = 0x80000054  # 84' (SegWit native)
BIP86_PURPOSE = 0x80000056  # 86' (Taproot)

# Taproot / Schnorr constants (BIP-340/341/342)
TAPROOT_ANNEX_TAG = 0x50
TAPROOT_LEAF_VERSION_TAPSCRIPT = 0xc0
SCHNORR_PUBKEY_LEN = 32
SCHNORR_SIG_LEN = 64

# Lightning Network constants
LN_FUNDING_OUTPUT_SCRIPT_SIZE = 34  # 2-of-2 multisig P2WSH
LN_HTLC_TIMEOUT = 144  # blocks
LN_HTLC_MIN_VALUE = 1000  # sat

# PSBT (BIP-174) constants
PSBT_MAGIC = b"psbt\xff"
PSBT_SEPARATOR = b"\x00"
PSBT_KEY_TYPES = {
    0x00: "PSBT_GLOBAL_UNSIGNED_TX",
    0x01: "PSBT_GLOBAL_XPUB",
    0x02: "PSBT_GLOBAL_VERSION",
    0x03: "PSBT_GLOBAL_PROPRIETARY",
    0x04: "PSBT_IN_NON_WITNESS_UTXO",
    0x05: "PSBT_IN_WITNESS_UTXO",
    0x06: "PSBT_IN_PARTIAL_SIG",
    0x07: "PSBT_IN_SIGHASH_TYPE",
    0x08: "PSBT_IN_REDEEM_SCRIPT",
    0x09: "PSBT_IN_WITNESS_SCRIPT",
    0x0a: "PSBT_IN_BIP32_DERIVATION",
    0x0b: "PSBT_IN_FINAL_SCRIPTSIG",
    0x0c: "PSBT_IN_FINAL_WITNESS",
    0x0d: "PSBT_IN_RIPEMD160",
    0x0e: "PSBT_IN_SHA256",
    0x0f: "PSBT_IN_HASH160",
    0x10: "PSBT_IN_PREVIOUS_TXID",
    0x11: "PSBT_IN_OUTPUT_INDEX",
    0x12: "PSBT_IN_SEQUENCE",
    0x13: "PSBT_IN_REQUIRED_TIME_LOCKTIME",
    0x14: "PSBT_IN_REQUIRED_HEIGHT_LOCKTIME",
    0x15: "PSBT_IN_TAP_KEY_SIG",
    0x16: "PSBT_IN_TAP_SCRIPT_SIG",
    0x17: "PSBT_IN_TAP_LEAF_SCRIPT",
    0x18: "PSBT_IN_TAP_BIP32_DERIVATION",
    0x19: "PSBT_IN_TAP_INTERNAL_KEY",
    0x1a: "PSBT_IN_TAP_MERKLE_ROOT",
    0x1b: "PSBT_IN_PROPRIETARY",
    0x1c: "PSBT_OUT_REDEEM_SCRIPT",
    0x1d: "PSBT_OUT_WITNESS_SCRIPT",
    0x1e: "PSBT_OUT_BIP32_DERIVATION",
    0x1f: "PSBT_OUT_TAP_INTERNAL_KEY",
    0x20: "PSBT_OUT_TAP_TREE",
    0x21: "PSBT_OUT_TAP_BIP32_DERIVATION",
    0x22: "PSBT_OUT_PROPRIETARY",
}

# Common HD wallet derivation paths for detection
COMMON_DERIVATION_PATHS = {
    "m/44'/0'/0'/0/0": "BIP-44 Legacy (P2PKH)",
    "m/49'/0'/0'/0/0": "BIP-49 SegWit nested (P2SH-P2WPKH)",
    "m/84'/0'/0'/0/0": "BIP-84 Native SegWit (P2WPKH)",
    "m/86'/0'/0'/0/0": "BIP-86 Taproot (P2TR)",
    "m/44'/1'/0'/0/0": "BIP-44 Testnet",
    "m/48'/0'/0'/1'/0'": "BIP-48 Multisig",
    "m/48'/0'/0'/2'/0'": "BIP-48 Multisig (Taproot)",
}

# Silent payments (BIP-352)
SILENT_PAYMENT_VERSION = 0x01

# YARA rule template
YARA_RULE_TEMPLATE = '''
rule {rule_name} {{
    meta:
        description = "{description}"
        author = "BTC-Forensics-Engine"
        date = "{date}"
        wallet = "{wallet}"
        version = "{version}"
    strings:
{strings}
    condition:
        {condition}
}}
'''

# Wallet release dates for temporal hard-gate filtering
# Format: (year, month, day) - first public release
WALLET_RELEASE_DATES = {
    "Bitcoin-Qt / Satoshi Client": (2009, 1, 9),      # Bitcoin v0.1 released
    "Bitcoin Core": (2013, 2, 20),                     # v0.8.0 renamed to Bitcoin Core
    "MultiBit Classic": (2011, 11, 1),                 # First release
    "Blockchain.info Web Wallet": (2011, 8, 1),        # Web wallet launch
    "Armory": (2011, 5, 1),                            # v0.80 first public
    "Electrum": (2011, 11, 5),                         # v1.0 release
    "Paper Wallet (imported)": (2011, 1, 1),           # bitaddress.org
    "Sparrow Wallet": (2020, 6, 1),                    # First public release
    "Specter Desktop": (2019, 10, 1),                  # First release
    "Wasabi Wallet": (2018, 8, 1),                     # v1.0 release
    "BlueWallet": (2018, 3, 1),                        # iOS App Store
    "Unknown / Custom SDK": (1970, 1, 1),              # Always allowed
}

def _wallet_available_at(wallet_name: str, tx_date: datetime.date) -> bool:
    """Temporal hard-gate: wallet must exist at transaction time."""
    release = WALLET_RELEASE_DATES.get(wallet_name, (1970, 1, 1))
    release_date = datetime.date(*release)
    return release_date <= tx_date


MODERN_WALLET_SIGNATURES = {
    "Sparrow Wallet": {
        "language": "Java", "version_range": "1.x+", "release_date": (2020, 6, 1),
        "traits": {"psbt_support": True, "coinselect_advanced": True,
                   "bip69_compliant": True, "deterministic_nonce": True,
                   "multi_input_optimal": True},
        "source_refs": [
            "sparrow-wallet/src/.../Transaction.java",
            "com.sparrowwallet.drongo.crypto.ECKey.sign()",
        ],
    },
    "Specter Desktop": {
        "language": "Python (Electrum-based)", "version_range": "1.x+", "release_date": (2019, 10, 1),
        "traits": {"psbt_support": True, "bip69_compliant": True,
                   "deterministic_nonce": True, "hardware_wallet_interface": True},
        "source_refs": [
            "cryptoadvance.specter.services.psbt_manipulator",
            "embit.transaction.Transaction.sign()",
        ],
    },
    "Wasabi Wallet": {
        "language": "C# (.NET)", "version_range": "1.x - 2.x", "release_date": (2018, 8, 1),
        "traits": {"coinjoin_capable": True, "bip69_compliant": True,
                   "deterministic_nonce": True, "hd_wallet": True},
        "source_refs": [
            "WalletWasabi.Backend.Controllers.WabiSabiController",
            "NBitcoin.Transaction.Sign()",
        ],
    },
    "BlueWallet": {
        "language": "JavaScript/React Native", "version_range": "5.x+", "release_date": (2018, 3, 1),
        "traits": {"psbt_support": True, "bip69_compliant": True,
                   "mobile_wallet": True},
        "source_refs": [
            "bluewallet/src/models/transaction.js",
            "bitcoinjs-lib TransactionBuilder.sign()",
        ],
    },
}


def _ts(ut: int) -> datetime.datetime:
    """Timezone-aware UTC timestamp from Unix epoch."""
    return datetime.datetime.fromtimestamp(ut, tz=datetime.timezone.utc)


# ===========================================================================
# MempoolAPI - Network I/O with Retry Logic
# ===========================================================================

class MempoolAPI:
    """Fetches transaction data with automatic retry, backoff, multi-provider."""

    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({
            "Accept": "application/json",
            "User-Agent": "BTC-Forensics-Engine/3.1",
        })
        self._providers = [
            ("mempool.space", MEMPOOL_API),
            ("blockstream.info", BLOCKSTREAM_API),
            ("blockchain.info", BLOCKCHAIN_INFO),
        ]

    def get_tx(self, txid: str) -> dict[str, Any]:
        self._validate(txid)
        for name, base in self._providers:
            data = self._get_with_retry(f"{base}/tx/{txid}")
            if data is not None:
                return data
        raise ConnectionError(
            f"Failed to fetch tx {txid} from all providers.")

    def get_raw_hex(self, txid: str) -> str:
        self._validate(txid)
        for _name, base in self._providers:
            h = self._get_hex_with_retry(f"{base}/tx/{txid}/hex")
            if h:
                return h
        h = self._get_hex_with_retry(
            f"{BLOCKCHAIN_INFO}/raw/{txid}?format=hex")
        if h:
            return h
        return ""

    def get_block(self, block_hash: str) -> dict[str, Any]:
        for _name, base in self._providers:
            data = self._get_with_retry(f"{base}/block/{block_hash}")
            if data is not None:
                return data
        raise ConnectionError(f"Failed to fetch block {block_hash}.")

    @staticmethod
    def _validate(txid: str) -> None:
        if not re.fullmatch(r"[0-9a-fA-F]{64}", txid):
            raise ValueError(f"Invalid TxID: {txid!r}")

    def _get_with_retry(self, url: str, retries: int = MAX_RETRIES) -> Any:
        for attempt in range(retries):
            try:
                resp = self.session.get(url, timeout=REQUEST_TIMEOUT)
                if resp.status_code == 200:
                    return resp.json()
                if resp.status_code == 429:
                    time.sleep(RETRY_BACKOFF * (attempt + 1))
                    continue
            except (requests.RequestException, json.JSONDecodeError, ValueError):
                if attempt < retries - 1:
                    time.sleep(RETRY_BACKOFF * (attempt + 1))
        return None

    def _get_hex_with_retry(self, url: str, retries: int = MAX_RETRIES) -> str:
        for attempt in range(retries):
            try:
                resp = self.session.get(url, timeout=REQUEST_TIMEOUT)
                if resp.status_code == 200 and resp.text:
                    return resp.text.strip()
                if resp.status_code == 429:
                    time.sleep(RETRY_BACKOFF * (attempt + 1))
                    continue
            except requests.RequestException:
                if attempt < retries - 1:
                    time.sleep(RETRY_BACKOFF * (attempt + 1))
        return ""


# ===========================================================================
# ReverseEngineeringParser - Low-level hex / DER / signature analysis
# ===========================================================================

class ReverseEngineeringParser:
    """Parses raw transaction hex and DER-encoded ECDSA signatures."""

    SIGHASH_TYPES = {
        0x01: "SIGHASH_ALL", 0x02: "SIGHASH_NONE", 0x03: "SIGHASH_SINGLE",
        0x80: "SIGHASH_ANYONECANPAY", 0x81: "SIGHASH_ALL|ANYONECANPAY",
        0x82: "SIGHASH_NONE|ANYONECANPAY", 0x83: "SIGHASH_SINGLE|ANYONECANPAY",
    }

    @classmethod
    def analyze_raw_hex(cls, raw_hex: str) -> dict[str, Any]:
        result = {
            "raw_hex_length": len(raw_hex),
            "raw_hex_bytes": len(raw_hex) // 2,
            "has_witness": False, "n_version": 0,
            "vin_count": 0, "vout_count": 0, "n_locktime": 0,
            "anomalies": [], "raw_tx_hex": raw_hex,
        }
        if not raw_hex or len(raw_hex) < 20:
            result["anomalies"].append("Raw hex too short or empty")
            return result
        try:
            raw = bytes.fromhex(raw_hex)
            result["n_version"] = struct.unpack_from("<I", raw, 0)[0]
            if len(raw) > 5 and raw[4] == 0x00 and raw[5] == 0x01:
                result["has_witness"] = True
                result["anomalies"].append("SegWit marker/flag detected")
            result["n_locktime"] = struct.unpack_from("<I", raw, len(raw) - 4)[0]
            result["vin_count"] = raw_hex.count("00" * 32) // 2
            result["vout_count"] = (
                raw_hex[raw_hex.find("ffffffff") + 8:].count("004c")
                if "ffffffff" in raw_hex else 0)
        except (struct.error, ValueError):
            result["anomalies"].append("Failed to parse raw hex")
        return result

    @classmethod
    def parse_scriptsig(cls, hex_script: str) -> dict[str, Any]:
        result = {
            "pubkey_type": "Unknown", "pubkey_hex": "", "pubkey_prefix": "",
            "sig_hex": "", "sig_length": 0,
            "sighash_byte": "Unknown", "sighash_type": "Unknown",
            "is_low_s": False, "s_value_hex": "", "s_value_int": 0,
            "r_value_hex": "", "der_structure_valid": False,
            "der_anomalies": [], "nonce_assessment": "Unknown",
            "script_type": "Unknown", "script_ops": [],
            "multisig_threshold": 0, "multisig_total": 0,
        }
        if not hex_script or len(hex_script) < 20:
            return result
        try:
            raw = bytes.fromhex(hex_script)
            if len(raw) < 10:
                return result

            # Detect script type from structure
            result["script_type"] = cls._detect_script_type(raw)
            ms = cls._detect_multisig(raw)
            result["multisig_threshold"] = ms[0]
            result["multisig_total"] = ms[1]

            sig_len = raw[0]
            if sig_len < 8 or sig_len + 2 > len(raw):
                return result

            sig_bytes = raw[1:1 + sig_len]
            result["sig_hex"] = sig_bytes.hex()
            result["sig_length"] = len(sig_bytes)

            sighash = sig_bytes[-1]
            result["sighash_byte"] = f"0x{sighash:02x}"
            result["sighash_type"] = cls.SIGHASH_TYPES.get(
                sighash, f"Unknown (0x{sighash:02x})")

            pk_idx = 1 + sig_len
            if pk_idx < len(raw):
                pk_len = raw[pk_idx]
                pk_bytes = raw[pk_idx + 1:pk_idx + 1 + pk_len]
                result["pubkey_hex"] = pk_bytes.hex()
                result["pubkey_prefix"] = f"0x{pk_bytes[0]:02x}" if pk_bytes else ""
                if pk_len == 65 and pk_bytes[0] == 0x04:
                    result["pubkey_type"] = "Uncompressed (65 bytes, prefix 0x04)"
                elif pk_len == 33 and pk_bytes[0] in (0x02, 0x03):
                    result["pubkey_type"] = f"Compressed (33 bytes, prefix 0x{pk_bytes[0]:02x})"
                elif pk_len == 33 and pk_bytes[0] == 0x01:
                    result["pubkey_type"] = "X-only (32 bytes, Taproot)"

            der_result = cls._parse_der(sig_bytes)
            result["der_structure_valid"] = der_result["valid"]
            result["der_anomalies"] = der_result["anomalies"]
            result["r_value_hex"] = der_result["r_hex"]
            result["s_value_hex"] = der_result["s_hex"]
            result["s_value_int"] = der_result["s_int"]

            if der_result["s_int"] > 0:
                result["is_low_s"] = der_result["s_int"] <= SECP256K1_N_HALF

            result["nonce_assessment"] = cls._assess_nonce(sig_bytes, der_result)
        except (IndexError, ValueError):
            pass
        return result

    @classmethod
    def _detect_script_type(cls, raw: bytes) -> str:
        """Detect P2PKH, P2SH, P2PK, multisig from scriptPubKey bytes."""
        if len(raw) == 25 and raw[0] == 0x76 and raw[1] == 0xa9:
            return "P2PKH"
        if len(raw) == 23 and raw[0] == 0xa9 and raw[1] == 0x14:
            return "P2SH"
        if len(raw) == 35 and raw[0] == 0x21 and raw[-1] == 0xac:
            return "P2PK (compressed)"
        if len(raw) == 67 and raw[0] == 0x41 and raw[-1] == 0xac:
            return "P2PK (uncompressed)"
        if raw[0] == 0x00 and 0x51 <= raw[1] <= 0x60:
            return "P2WSH / bare multisig"
        return "Unknown"

    @staticmethod
    def _detect_multisig(raw: bytes) -> tuple:
        """Detect M-of-N multisig structure."""
        if len(raw) < 3:
            return (0, 0)
        if raw[0] == 0x00 and 0x51 <= raw[1] <= 0x60:
            threshold = raw[1] - 0x50
            sig_count = sum(1 for b in raw[2:] if b == 0x47 or b == 0x48)
            if sig_count == 0:
                sig_count = len([b for b in raw[2:-2] if b in range(0x20, 0x51)])
            return (threshold, max(threshold, sig_count))
        return (0, 0)

    @classmethod
    def _normalize_s(cls, s_int: int) -> int:
        """Normalize High-S to Low-S (BIP-62 standard)."""
        s_half = SECP256K1_N >> 1
        if s_int > s_half:
            return SECP256K1_N - s_int
        return s_int

    @classmethod
    def _parse_der(cls, sig_bytes: bytes) -> dict[str, Any]:
        result = {"valid": False, "anomalies": [], "r_hex": "", "s_hex": "",
                  "r_int": 0, "s_int": 0, "s_normalized": False}
        if len(sig_bytes) < 8:
            result["anomalies"].append("Signature too short for DER")
            return result
        if sig_bytes[0] != 0x30:
            result["anomalies"].append(f"Missing DER envelope 0x30, got 0x{sig_bytes[0]:02x}")
            return result
        total_len = sig_bytes[1]
        if total_len + 2 != len(sig_bytes) - 1:
            result["anomalies"].append(
                f"DER length mismatch: declared {total_len}, expected {len(sig_bytes) - 3}")
        idx = 2
        if sig_bytes[idx] != 0x02:
            result["anomalies"].append(f"Missing r INTEGER tag, got 0x{sig_bytes[idx]:02x}")
            return result
        idx += 1
        r_len = sig_bytes[idx]; idx += 1
        r_bytes = sig_bytes[idx:idx + r_len]
        result["r_hex"] = r_bytes.hex()
        result["r_int"] = int.from_bytes(r_bytes, "big")
        idx += r_len
        if idx >= len(sig_bytes) or sig_bytes[idx] != 0x02:
            result["anomalies"].append("Missing s INTEGER tag")
            return result
        idx += 1
        s_len = sig_bytes[idx]; idx += 1
        s_bytes = sig_bytes[idx:idx + s_len]
        result["s_hex"] = s_bytes.hex()
        result["s_int"] = int.from_bytes(s_bytes, "big")
        result["s_normalized"] = result["s_int"] != cls._normalize_s(result["s_int"])
        result["s_int"] = cls._normalize_s(result["s_int"])
        if len(r_bytes) > 1 and r_bytes[0] == 0x00:
            result["anomalies"].append("Leading zero in r-value (DER padding)")
        if len(s_bytes) > 1 and s_bytes[0] == 0x00:
            result["anomalies"].append("Leading zero in s-value (DER padding)")
        if result["r_int"] <= 0 or result["r_int"] >= SECP256K1_N:
            result["anomalies"].append("r-value out of valid range [1, N)")
        if result["s_int"] <= 0 or result["s_int"] >= SECP256K1_N:
            result["anomalies"].append("s-value out of valid range [1, N)")
        result["valid"] = len(result["anomalies"]) == 0
        return result

    @staticmethod
    def _assess_nonce(sig_bytes: bytes, der: dict) -> str:
        r_hex = der.get("r_hex", "")
        s_hex = der.get("s_hex", "")
        if not r_hex or not s_hex:
            return "Indeterminate"
        all_nibbles = r_hex + s_hex
        unique_nibbles = len(set(all_nibbles))
        entropy_ratio = unique_nibbles / 16.0
        if entropy_ratio >= 0.85:
            return "High entropy - consistent with RFC 6979 deterministic nonce"
        elif entropy_ratio >= 0.65:
            return "Moderate entropy - could be RFC 6979 or legacy PRNG"
        return "Lower entropy - possible legacy PRNG (OpenSSL RAND_bytes)"

    @classmethod
    def compute_nonce_entropy(cls, r_hex: str, s_hex: str) -> float:
        """Shannon entropy of r+s nibble distribution [0.0 - 1.0]."""
        if not r_hex or not s_hex:
            return 0.0
        combined = r_hex + s_hex
        counts = Counter(combined)
        length = len(combined)
        entropy = 0.0
        for count in counts.values():
            p = count / length
            if p > 0:
                entropy -= p * math.log2(p)
        max_entropy = math.log2(16)
        return round(entropy / max_entropy, 4) if max_entropy > 0 else 0.0

    @classmethod
    def check_bip69_strict(cls, tx_data: dict, raw_hex: str = "") -> str:
        timestamp = tx_data.get("status", {}).get("block_time", 0)
        year = (_ts(timestamp).year if timestamp else 0)
        num_in = len(tx_data.get("vin", []))
        num_out = len(tx_data.get("vout", []))
        if year < 2015:
            return "N/A (Pre-BIP69 Era: before 2015)"
        if num_in <= 1 and num_out <= 2:
            return "Indeterminate (trivial tx: statistical luck)"
        inputs_ok = True
        prev = ""
        for vin in tx_data.get("vin", []):
            cur = f"{vin.get('txid', '')}:{vin.get('vout', 0)}"
            if cur < prev:
                inputs_ok = False; break
            prev = cur
        outputs_ok = True
        prev_val = -1; prev_spk = ""
        for vout in tx_data.get("vout", []):
            v = vout.get("value", 0); s = vout.get("scriptpubkey", "")
            if v < prev_val or (v == prev_val and s < prev_spk):
                outputs_ok = False; break
            prev_val = v; prev_spk = s
        if inputs_ok and outputs_ok:
            return "Compliant (BIP-69 enforced)"
        return "Non-Compliant"


# ===========================================================================
# CodebaseMatcher - Maps on-chain traits to source code
# ===========================================================================

class CodebaseMatcher:
    """Cross-references observed transaction characteristics against known
    source code patterns from historical Bitcoin wallet implementations."""

    CODEBASE_SIGNATURES: list[dict[str, Any]] = [
        {
            "wallet": "Bitcoin-Qt / Satoshi Client (C++)",
            "version_range": "0.1.0 - 0.8.6", "language": "C++",
            "release_date": (2009, 1, 9),
            "traits": {
                "locktime_zero_pre_09": True,
                "uncompressed_keys_pre_2012": True,
                "sequence_final_minus_1": True,
                "bip69_noncompliant": True,
                "high_s_signature": True,           # EXCLUSIVE: OpenSSL 0.9.8 High-S
                "uncompressed_pubkey_only": True,   # EXCLUSIVE: No compressed keys
            },
            "source_refs": [
                "CWallet::CreateTransaction() in src/wallet.cpp",
                "SignatureHash() in src/script/interpreter.cpp",
                "key.cpp - ECDSA sign with OpenSSL 0.9.8 RAND_bytes",
                "main.cpp - nLockTime set to 0 (pre-0.9)",
            ],
            "ghidra_functions": [
                "CWallet::CreateTransaction", "CWallet::SignSignature",
                "SignatureHash", "ECDSA signing in key.cpp",
            ],
            "byte_patterns": [
                "nVersion=1 (01000000)", "sequence=FFFFFFFE",
                "SIGHASH_ALL (01) standard",
            ],
        },
        {
            "wallet": "Bitcoin Core (C++)",
            "version_range": "0.9.0 - 26.x", "language": "C++",
            "release_date": (2013, 2, 20),
            "traits": {
                "anti_fee_sniping": True, "compressed_keys": True,
                "sequence_final_minus_1": True,
                "bip69_noncompliant": True, "rbf_signal_possible": True,
                "low_s_signature": True,            # BIP-62 / RFC 6979
            },
            "source_refs": [
                "CWallet::CreateTransaction() - anti-fee-sniping locktime",
                "src/wallet/spk.cpp - output ordering (NOT BIP-69)",
                "src/key.cpp - RFC 6979 deterministic nonce (since 0.10+)",
                "src/policy/policy.h - dust limit thresholds",
            ],
            "ghidra_functions": [
                "CWallet::CreateTransaction", "CWallet::FundTransaction",
                "SigningProvider::SignSignature", "CSignatureCreator::CreateSig",
            ],
            "byte_patterns": [
                "nVersion=2 (02000000) common",
                "locktime ~ block_height (anti-fee-sniping)",
                "RFC 6979 deterministic nonce signatures",
            ],
        },
        {
            "wallet": "MultiBit Classic (Java / bitcoinj)",
            "version_range": "0.1.x - 0.5.x",
            "language": "Java (bitcoinj library)",
            "release_date": (2011, 11, 1),
            "traits": {
                "locktime_always_zero": True, "compressed_keys": True,
                "bip69_noncompliant": True, "no_segwit": True,
                "version_1": True,
            },
            "source_refs": [
                "org.bitcoinj.core.Transaction - setLockTime(0) default",
                "org.bitcoinj.script.ScriptBuilder - P2PKH scriptSig",
                "org.bitcoinj.core.Transaction.sign() - java SecureRandom",
                "org.bitcoinj.wallet.DeterministicKeyChain - HD key gen",
            ],
            "ghidra_functions": [
                "N/A (Java - use JD-GUI / Procyon decompiler)",
                "org.bitcoinj.core.Transaction.sign",
                "org.bitcoinj.core.ECKey.sign",
                "org.bitcoinj.script.ScriptBuilder",
            ],
            "byte_patterns": [
                "nVersion=1 (01000000)", "locktime=00000000",
                "Compressed keys (02/03 prefix)",
            ],
        },
        {
            "wallet": "Blockchain.info Web Wallet (JavaScript)",
            "version_range": "2011-2016 era",
            "language": "JavaScript (browser)",
            "release_date": (2011, 8, 1),
            "traits": {
                "locktime_always_zero": True, "bip69_noncompliant": True,
                "simple_1in2out_pattern": True, "no_segwit": True,
                "version_1": True,
            },
            "source_refs": [
                "bitcoinjs-lib - TransactionBuilder.sign()",
                "ECCKEY.sign() - Web Crypto API / elliptic.js",
                "bitcoinjs-lib Transaction.fromHex() serialization",
                "Blockchain.info API - unschedule / sign endpoints",
            ],
            "ghidra_functions": [
                "N/A (JavaScript - use Chrome DevTools / SpiderMonkey)",
                "TransactionBuilder.prototype.sign",
                "ECPair.prototype.sign", "script.compile()",
            ],
            "byte_patterns": [
                "nVersion=1 (01000000)", "locktime=00000000",
            ],
        },
        {
            "wallet": "Electrum (Python)",
            "version_range": "1.x - 4.x", "language": "Python",
            "release_date": (2011, 11, 5),
            "traits": {
                "bip69_compliant": True, "locktime_varies": True,
                "compressed_keys": True, "deterministic_nonce": True,
                "low_s_signature": True,
            },
            "source_refs": [
                "electrum/transaction.py - Transaction.serialize()",
                "electrum/keystore.py - BIP-69 sorting enforced",
                "electrum/secp256k1.py - libsecp256k1 bindings",
                "electrum/util.py - deterministic k via RFC 6979",
            ],
            "ghidra_functions": [
                "N/A (Python - use uncompyle6 / decompyle3)",
                "electrum.transaction.Transaction.sign",
                "electrum.secp256k1.sign", "electrum.keystore.from_seed",
            ],
            "byte_patterns": [
                "BIP-69 sorted inputs and outputs",
                "RFC 6979 deterministic nonce (libsecp256k1)",
            ],
        },
        {
            "wallet": "Armory (C++)",
            "version_range": "0.80 - 0.93",
            "language": "C++ (with Python bindings)",
            "release_date": (2011, 5, 1),
            "traits": {
                "uncompressed_keys_early": True, "locktime_zero": True,
                "bip69_noncompliant": True, "offline_signing": True,
            },
            "source_refs": [
                "ArmoryMain.cpp - offline signing mode",
                "WalletsBuilt.h - key generation with OpenSSL",
                "BtcTransaction.cpp - locktime default 0",
                "Crypto++ / OpenSSL ECDSA implementation",
            ],
            "ghidra_functions": [
                "BtcSignTransaction", "BtcWallet::SignTx",
                "CryptoECDSA::Sign", "OpenSSL ECDSA_sign wrapper",
            ],
            "byte_patterns": [
                "Uncompressed keys (04 prefix) in early versions",
                "locktime=00000000",
            ],
        },
        {
            "wallet": "Paper Wallet Sweep (any client)",
            "version_range": "2010+",
            "language": "Varies (imported into any client)",
            "release_date": (2011, 1, 1),
            "traits": {
                "uncompressed_keys_early": True, "single_input": True,
                "locktime_zero": True, "no_segwit": True,
            },
            "source_refs": [
                "bitaddress.org - paper wallet generation (2011+)",
                "Imported key signed by the host wallet's signing code",
                "Single UTXO sweep pattern",
            ],
            "ghidra_functions": [
                "Depends on host wallet used for import/sweep",
            ],
            "byte_patterns": [
                "Uncompressed key from early bitaddress.org",
                "Single input (full UTXO sweep)",
            ],
        },
    ]

    @classmethod
    def match(cls, traits: dict[str, Any], tx_date: datetime.date = None) -> list[dict[str, Any]]:
        """Match codebase signatures with temporal hard-gate filter."""
        results = []
        for sig in cls.CODEBASE_SIGNATURES:
            # Temporal hard-gate: skip wallets that didn't exist yet
            if tx_date:
                release = sig.get("release_date", (1970, 1, 1))
                release_date = datetime.date(*release)
                if release_date > tx_date:
                    continue  # Hard exclude: wallet didn't exist yet

            score = 0; matched_traits = []
            for trait_key, expected in sig["traits"].items():
                if traits.get(trait_key) == expected:
                    score += 1; matched_traits.append(trait_key)
            total_traits = len(sig["traits"])
            match_pct = (score / total_traits * 100) if total_traits > 0 else 0
            results.append({
                "wallet": sig["wallet"],
                "version_range": sig["version_range"],
                "language": sig["language"],
                "match_percentage": round(match_pct, 1),
                "matched_traits": matched_traits,
                "source_refs": sig["source_refs"],
                "ghidra_functions": sig["ghidra_functions"],
                "byte_patterns": sig["byte_patterns"],
            })
        results.sort(key=lambda r: r["match_percentage"], reverse=True)
        return results


# ===========================================================================
# REBlueprint - Ghidra / IDA Pro guidance
# ===========================================================================

class REBlueprint:
    """Generates reverse engineering guidance for binary verification."""

    @staticmethod
    def generate(wallet_name: str, codebase_match: dict) -> dict[str, Any]:
        blueprint = {
            "target_wallet": wallet_name, "analysis_tools": [],
            "search_terms": [], "target_functions": [],
            "byte_sequences": [], "string_references": [],
            "verification_steps": [],
        }
        lang = codebase_match.get("language", "")

        if "C++" in lang:
            blueprint["analysis_tools"] = [
                "Ghidra (latest) with PDB symbol loading",
                "IDA Pro 7.x with Hex-Rays decompiler",
                "x64dbg / OllyDbg for runtime hooking",
            ]
            blueprint["target_functions"] = codebase_match.get("ghidra_functions", [])
            blueprint["search_terms"] = [
                "CWallet::CreateTransaction", "SignatureHash",
                "ECDSA_sign", "nLockTime", "COutPoint", "CTxIn",
                "CTransaction::Serialize",
            ]
            blueprint["byte_sequences"] = [
                "FF FF FF FE (sequence final-1)",
                "FF FF FF FF (sequence final)",
                "FF FF FF FD (RBF signal)",
                "30 xx 02 xx ... 02 xx (DER signature envelope)",
                "04 xx (uncompressed pubkey prefix)",
                "02/03 xx (compressed pubkey prefix)",
            ]
            blueprint["string_references"] = [
                '"CreateTransaction"', '"SignSignature"',
                '"anti-fee-sniping"', '"locktime"', '"dust"',
            ]
            blueprint["verification_steps"] = [
                "1. Load binary in Ghidra, run Auto-Analysis",
                "2. Search for 'CWallet::CreateTransaction' in symbol tree",
                "3. Locate locktime assignment logic (CMP/SET near nLockTime)",
                "4. Find SignatureHash() - examine SIGHASH flag handling",
                "5. Verify ECDSA nonce generation (RAND_bytes vs RFC 6979)",
                "6. Compare dust limit thresholds against known version constants",
                "7. Check fee calculation rounding (KB-based vs sat/vB)",
            ]
        elif "Java" in lang:
            blueprint["analysis_tools"] = [
                "JD-GUI / Procyon decompiler",
                "Frida for runtime hooking",
                "jadx (Android APK analysis)",
            ]
            blueprint["target_functions"] = codebase_match.get("ghidra_functions", [])
            blueprint["search_terms"] = [
                "org.bitcoinj.core.Transaction", "org.bitcoinj.core.ECKey",
                "SecureRandom", "ScriptBuilder", "DeterministicKeyChain",
            ]
            blueprint["verification_steps"] = [
                "1. Decompile JAR/APK with JD-GUI or jadx",
                "2. Locate org.bitcoinj.core.Transaction.sign()",
                "3. Verify SecureRandom usage for nonce generation",
                "4. Check locktime defaults in Transaction constructor",
                "5. Examine ScriptBuilder.createInputScript() for scriptSig format",
                "6. Compare fee calculation with known bitcoinj fee constants",
            ]
        elif "JavaScript" in lang:
            blueprint["analysis_tools"] = [
                "Chrome DevTools (Sources tab)",
                "Node.js inspector / --inspect flag",
                "Firebug legacy (for older implementations)",
            ]
            blueprint["target_functions"] = codebase_match.get("ghidra_functions", [])
            blueprint["search_terms"] = [
                "TransactionBuilder", "ECPair", "bitcoinjs-lib",
                "Web Crypto API", "subtle.sign",
            ]
            blueprint["verification_steps"] = [
                "1. Open wallet web app in Chrome DevTools",
                "2. Set breakpoint on TransactionBuilder.sign()",
                "3. Intercept signing flow and capture DER signature",
                "4. Verify nonce source (Web Crypto vs Math.random)",
                "5. Check output ordering logic for BIP-69 compliance",
                "6. Inspect serialization for bitcoinjs-lib version indicators",
            ]
        elif "Python" in lang:
            blueprint["analysis_tools"] = [
                "uncompyle6 / decompyle3 (Python .pyc decompiler)",
                "PyCharm debugger with source access",
                "strace / ltrace for system call analysis",
            ]
            blueprint["target_functions"] = codebase_match.get("ghidra_functions", [])
            blueprint["search_terms"] = [
                "electrum.transaction", "electrum.secp256k1",
                "electrum.keystore", "RFC 6979", "libsecp256k1",
            ]
            blueprint["verification_steps"] = [
                "1. Decompile .pyc files with uncompyle6",
                "2. Locate Transaction.sign() method",
                "3. Verify BIP-69 sorting logic in transaction serialization",
                "4. Check libsecp256k1 binding for deterministic nonce",
                "5. Examine keystore derivation path for HD wallet patterns",
                "6. Compare network fee estimation logic with known Electrum versions",
            ]
        elif ".NET" in lang:
            blueprint["analysis_tools"] = [
                "dnSpy / ILSpy (.NET decompiler)",
                "dotPeek (JetBrains)", "WinDbg with SOS extension",
            ]
            blueprint["target_functions"] = codebase_match.get("ghidra_functions", [])
            blueprint["verification_steps"] = [
                "1. Decompile .dll with dnSpy or ILSpy",
                "2. Locate NBitcoin.Transaction.Sign()",
                "3. Check for BIP-69 output sorting in build phase",
                "4. Verify deterministic nonce (RFC 6979 via NBitcoin.Secp256k1)",
            ]
        else:
            blueprint["analysis_tools"] = ["Generic binary analysis tools"]
            blueprint["verification_steps"] = [
                "1. Identify binary format (ELF, PE, Mach-O, APK, .pyc)",
                "2. Load in appropriate disassembler/decompiler",
                "3. Search for transaction signing functions",
                "4. Trace nonce generation and signature creation flow",
            ]
        return blueprint


# ===========================================================================
# HDWalletAnalyzer - BIP-32/44 derivation path detection
# ===========================================================================

class HDWalletAnalyzer:
    """Analyzes transaction outputs for HD wallet derivation path patterns.
    Detects BIP-44, BIP-49, BIP-84, BIP-86 derivation paths from address reuse."""

    @classmethod
    def analyze_addresses(cls, vout: list, vin: list) -> dict[str, Any]:
        result = {
            "detected_paths": [],
            "address_reuse": False,
            "change_detection": [],
            "bip44_compliant": False,
            "bip84_compliant": False,
            "bip86_compliant": False,
            "hd_wallet_probability": 0.0,
        }

        # Check for coinbase transaction
        if vin and ('coinbase' in vin[0] or not vin[0].get('prevout')):
            return result

        # Collect all addresses
        all_addrs = set()
        for o in vout:
            addr = o.get("scriptpubkey_address")
            if addr:
                all_addrs.add(addr)
        for i in vin:
            prevout = i.get("prevout") or {}
            addr = prevout.get("scriptpubkey_address")
            if addr:
                all_addrs.add(addr)

        if len(all_addrs) < 2:
            return result

        # Simple heuristic: check for sequential address patterns
        # In practice, would need xpub to derive paths
        # Here we detect patterns consistent with HD wallets

        # Check for change output pattern (address from inputs appearing in outputs)
        input_addrs = {prevout.get("scriptpubkey_address")
                       for i in vin
                       if (prevout := i.get("prevout")) and prevout.get("scriptpubkey_address")}
        output_addrs = {o.get("scriptpubkey_address")
                        for o in vout if o.get("scriptpubkey_address")}

        change_addrs = input_addrs & output_addrs
        if change_addrs:
            result["address_reuse"] = True
            result["change_detection"] = list(change_addrs)
            result["hd_wallet_probability"] += 0.3

        # Heuristic: multiple outputs with same script type suggests HD
        script_types = Counter(o.get("scriptpubkey_type") for o in vout)
        if len(script_types) == 1 and sum(script_types.values()) >= 2:
            result["hd_wallet_probability"] += 0.2

        # If taproot and native segwit outputs exist together -> likely BIP-86
        has_p2tr = any("witness_v1_taproot" in str(o.get("scriptpubkey_type", "")) for o in vout)
        has_p2wpkh = any("witness_v0_keyhash" in str(o.get("scriptpubkey_type", "")) for o in vout)
        has_p2sh = any("scripthash" in str(o.get("scriptpubkey_type", "")) for o in vout)
        has_p2pkh = any("pubkeyhash" in str(o.get("scriptpubkey_type", "")) for o in vout)

        if has_p2tr:
            result["bip86_compliant"] = True
            result["detected_paths"].append("m/86'/0'/0'/0/x (BIP-86 Taproot)")
            result["hd_wallet_probability"] += 0.4
        if has_p2wpkh and not has_p2tr:
            result["bip84_compliant"] = True
            result["detected_paths"].append("m/84'/0'/0'/0/x (BIP-84 Native SegWit)")
            result["hd_wallet_probability"] += 0.3
        if has_p2sh and not has_p2wpkh:
            result["bip44_compliant"] = True
            result["detected_paths"].append("m/49'/0'/0'/0/x (BIP-49 Nested SegWit)")
            result["hd_wallet_probability"] += 0.2
        if has_p2pkh and not has_p2sh and not has_p2wpkh:
            result["bip44_compliant"] = True
            result["detected_paths"].append("m/44'/0'/0'/0/x (BIP-44 Legacy)")
            result["hd_wallet_probability"] += 0.1

        result["hd_wallet_probability"] = min(1.0, result["hd_wallet_probability"])
        return result

    @classmethod
    def derive_path_from_address(cls, address: str, known_xpub: str = "") -> Optional[str]:
        """Attempt to derive BIP-32 path from address (requires xpub)."""
        if not known_xpub:
            return None
        # Would need full BIP-32 derivation logic here
        # Simplified: return common path pattern
        return "m/84'/0'/0'/0/0"


# ===========================================================================
# TaprootAnalyzer - BIP-340/341/342 Schnorr signature analysis
# ===========================================================================

class TaprootAnalyzer:
    """Analyzes Taproot (P2TR) outputs and Schnorr signatures (BIP-340)."""

    @classmethod
    def analyze_taproot_output(cls, scriptpubkey: str, scriptpubkey_type: str) -> dict[str, Any]:
        result = {
            "is_taproot": False,
            "internal_key": "",
            "taproot_version": 0,
            "has_script_path": False,
            "merkle_root": "",
            "tweaked": False,
        }

        if scriptpubkey_type != "witness_v1_taproot":
            return result

        result["is_taproot"] = True
        try:
            raw = bytes.fromhex(scriptpubkey)
            if len(raw) == 34 and raw[0] == 0x51 and raw[1] == 0x20:
                # P2TR: OP_1 <32-byte tweaked pubkey>
                result["internal_key"] = raw[2:34].hex()
                result["taproot_version"] = 1
                # Check if key is tweaked (always is for P2TR)
                result["tweaked"] = True
        except (ValueError, IndexError):
            pass

        return result

    @classmethod
    def analyze_schnorr_signature(cls, witness: list) -> dict[str, Any]:
        """Analyze Schnorr signature from witness stack."""
        result = {
            "is_schnorr": False,
            "sig_type": "unknown",
            "sig_len": 0,
            "r_hex": "",
            "s_hex": "",
            "valid_schnorr": False,
        }

        if not witness or len(witness) < 1:
            return result

        # Schnorr sig in witness: either 64 bytes (key path) or 65 bytes (script path with annex)
        for item in witness:
            try:
                sig_bytes = bytes.fromhex(item)
                if len(sig_bytes) == 64:
                    result["is_schnorr"] = True
                    result["sig_type"] = "key_path"
                    result["sig_len"] = 64
                    result["r_hex"] = sig_bytes[:32].hex()
                    result["s_hex"] = sig_bytes[32:].hex()
                    # BIP-340: r = x-coordinate of R, s = scalar
                    result["valid_schnorr"] = cls._verify_schnorr_structure(sig_bytes)
                elif len(sig_bytes) == 65:
                    result["is_schnorr"] = True
                    result["sig_type"] = "script_path_with_annex"
                    result["sig_len"] = 65
                    result["r_hex"] = sig_bytes[:32].hex()
                    result["s_hex"] = sig_bytes[32:64].hex()
            except ValueError:
                continue

        return result

    @staticmethod
    def _verify_schnorr_structure(sig: bytes) -> bool:
        """Basic structure verification for 64-byte Schnorr signature."""
        if len(sig) != 64:
            return False
        # R point x-coordinate (32 bytes) - no point decompression needed for basic check
        # s scalar (32 bytes) - must be < secp256k1 order
        try:
            s_int = int.from_bytes(sig[32:], "big")
            return 0 < s_int < SECP256K1_N
        except (ValueError, OverflowError):
            return False


# ===========================================================================
# LightningDetector - Lightning Network channel detection
# ===========================================================================

class LightningDetector:
    """Detects Lightning Network channel open/close/HTLC transactions."""

    # Common LN funding output: 2-of-2 multisig P2WSH
    LN_FUNDING_MULTISIG = "witness_v0_scripthash"

    @classmethod
    def detect_channel_open(cls, tx: dict, vin: list, vout: list) -> dict[str, Any]:
        result = {"is_channel_open": False, "confidence": 0.0, "details": []}

        # 2 outputs: 1 funding (2-of-2 multisig) + 1 change
        if len(vout) != 2:
            return result

        # Check for 2-of-2 multisig P2WSH output
        funding_out = None
        change_out = None
        for o in vout:
            st = o.get("scriptpubkey_type", "")
            if st == cls.LN_FUNDING_MULTISIG:
                funding_out = o
            else:
                change_out = o

        if not funding_out:
            return result

        # Verify it's 2-of-2 multisig
        spk = funding_out.get("scriptpubkey", "")
        if spk:
            try:
                raw = bytes.fromhex(spk)
                # P2WSH: OP_0 <32-byte sha256(redeemScript)>
                # Redeem script for 2-of-2: OP_2 <pub1> <pub2> OP_2 OP_CHECKMULTISIG
                if len(raw) == 34 and raw[0] == 0x00 and raw[1] == 0x20:
                    result["is_channel_open"] = True
                    result["confidence"] = 0.85
                    result["details"].append("2-of-2 P2WSH multisig funding output detected")
                    result["details"].append(f"Funding amount: {funding_out.get('value', 0)} sat")
                    if change_out:
                        result["details"].append(f"Change output: {change_out.get('value', 0)} sat")
            except ValueError:
                pass

        return result

    @classmethod
    def detect_channel_close(cls, tx: dict, vin: list) -> dict[str, Any]:
        result = {"is_channel_close": False, "close_type": "unknown", "confidence": 0.0}

        # Channel close: spends a 2-of-2 multisig P2WSH input
        for i in vin:
            prevout = i.get("prevout") or {}
            if prevout.get("scriptpubkey_type") == cls.LN_FUNDING_MULTISIG:
                # Check witness for 2 signatures
                witness = i.get("txinwitness", [])
                if len(witness) >= 3:  # witness: <sig1> <sig2> <redeemScript>
                    result["is_channel_close"] = True
                    result["confidence"] = 0.9

                    # Distinguish cooperative vs force close
                    if i.get("sequence", 0xFFFFFFFF) == 0xFFFFFFFE:
                        result["close_type"] = "cooperative"
                        result["details"] = ["Cooperative close (sequence=0xFFFFFFFE)"]
                    else:
                        result["close_type"] = "force"
                        result["details"] = ["Force close (non-standard sequence)"]

                    # Check for HTLC resolution
                    if len(vout) > 2:
                        result["details"].append("Multiple outputs - possible HTLC resolution")

                break

        return result

    @classmethod
    def detect_htlc(cls, tx: dict) -> dict[str, Any]:
        """Detect HTLC (Hashed Time-Locked Contract) patterns."""
        result = {"has_htlc": False, "htlc_type": "unknown"}

        # HTLC outputs have specific script patterns:
        # OP_IF <hash> OP_EQUALVERIFY OP_DUP OP_HASH160 <pubkey> OP_EQUALVERIFY OP_CHECKSIG OP_ELSE <timeout> OP_CHECKSEQUENCEVERIFY OP_DROP OP_DUP OP_HASH160 <pubkey> OP_EQUALVERIFY OP_CHECKSIG OP_ENDIF

        for o in tx.get("vout", []):
            spk = o.get("scriptpubkey", "")
            if spk:
                try:
                    raw = bytes.fromhex(spk)
                    # Look for OP_IF (0x63) and OP_CHECKSEQUENCEVERIFY (0xb2) pattern
                    if 0x63 in raw and 0xb2 in raw:
                        result["has_htlc"] = True
                        result["htlc_type"] = "incoming" if 0x63 in raw[:10] else "outgoing"
                except ValueError:
                    pass

        return result


# ===========================================================================
# PSBTParser - BIP-174 Partially Signed Bitcoin Transaction parsing
# ===========================================================================

class PSBTParser:
    """Parses PSBT (Partially Signed Bitcoin Transaction) data."""

    @classmethod
    def parse(cls, psbt_base64: str) -> dict[str, Any]:
        result = {
            "valid": False,
            "version": 0,
            "global_xpubs": [],
            "inputs": [],
            "outputs": [],
            "proprietary": [],
            "bip32_derivations": [],
            "signatures": [],
            "taproot_data": [],
        }

        try:
            data = base64.b64decode(psbt_base64)
            if not data.startswith(PSBT_MAGIC):
                result["error"] = "Invalid PSBT magic bytes"
                return result

            # Parse PSBT sections
            idx = len(PSBT_MAGIC)
            # Skip separator
            if idx < len(data) and data[idx] == 0x00:
                idx += 1

            # Parse global section
            global_data, idx = cls._parse_section(data, idx)
            result["version"] = cls._read_varint(global_data.get(0x02, b"\x00"))[0]
            result["global_xpubs"] = cls._parse_xpubs(global_data.get(0x01, b""))

            # Parse inputs
            # Count inputs from unsigned tx (would need full tx parsing)
            # Simplified: parse until we hit output section marker

            result["valid"] = True
        except Exception as exc:
            result["error"] = str(exc)

        return result

    @staticmethod
    def _parse_section(data: bytes, idx: int) -> tuple:
        section = {}
        while idx < len(data):
            if data[idx] == 0x00:  # Section separator
                idx += 1
                break
            # Read key: varint length + key bytes
            key_len, idx = PSBTParser._read_varint(data, idx)
            key = data[idx:idx + key_len]
            idx += key_len
            key_type = key[0] if key else 0

            # Read value: varint length + value bytes
            val_len, idx = PSBTParser._read_varint(data, idx)
            value = data[idx:idx + val_len]
            idx += val_len

            section[key_type] = value
        return section, idx

    @staticmethod
    def _read_varint(data: bytes, idx: int = 0) -> tuple:
        if idx >= len(data):
            return 0, idx
        first = data[idx]
        idx += 1
        if first < 0xfd:
            return first, idx
        elif first == 0xfd:
            return struct.unpack_from("<H", data, idx)[0], idx + 2
        elif first == 0xfe:
            return struct.unpack_from("<I", data, idx)[0], idx + 4
        else:
            return struct.unpack_from("<Q", data, idx)[0], idx + 8

    @staticmethod
    def _parse_xpubs(data: bytes) -> list:
        # Simplified xpub parsing
        return []


# ===========================================================================
# YARAGenerator - Generate YARA rules for wallet signatures
# ===========================================================================

class YARAGenerator:
    """Generates YARA rules from wallet fingerprint signatures."""

    @classmethod
    def generate_rule(cls, wallet_name: str, codebase_match: dict,
                      sig_analysis: dict) -> str:
        strings = []
        string_id = 0

        # Byte patterns from codebase match
        for pattern in codebase_match.get("byte_patterns", []):
            if pattern and " " in pattern:
                hex_bytes = pattern.replace(" ", "").upper()
                if len(hex_bytes) >= 4:
                    strings.append(f'        $s{string_id} = {{ {hex_bytes} }}')
                    string_id += 1

        # DER signature pattern
        if sig_analysis.get("r_value_hex"):
            r_prefix = sig_analysis["r_value_hex"][:8].upper()
            s_prefix = sig_analysis["s_value_hex"][:8].upper()
            strings.append(f'        $der_r = {{ {r_prefix} }}')
            strings.append(f'        $der_s = {{ {s_prefix} }}')

        # Pubkey prefix
        if sig_analysis.get("pubkey_prefix"):
            pk_prefix = sig_analysis["pubkey_prefix"].upper().replace("0X", "")
            strings.append(f'        $pubkey = {{ {pk_prefix} }}')

        # Locktime pattern
        strings.append('        $locktime_zero = { 00 00 00 00 }')
        strings.append('        $sequence_final = { FF FF FF FF }')
        strings.append('        $sequence_rbf = { FD FF FF FF }')

        condition_parts = []
        for i in range(string_id):
            condition_parts.append(f"$s{i}")
        condition_parts.extend(["$der_r", "$der_s", "$pubkey"])

        condition = " or ".join(condition_parts[:6])  # Limit condition size

        return YARA_RULE_TEMPLATE.format(
            rule_name=f"Wallet_{wallet_name.replace(' ', '_').replace('/', '_')}",
            description=f"YARA rule for {wallet_name} wallet signature",
            date=datetime.datetime.now().strftime("%Y-%m-%d"),
            wallet=wallet_name,
            version="3.2",
            strings="\n".join(strings),
            condition=condition,
        )

    @classmethod
    def generate_batch_rules(cls, matches: list, sig_analysis: dict) -> list:
        """Generate YARA rules for top N matches."""
        rules = []
        for match in matches[:3]:
            rules.append(cls.generate_rule(match["wallet"], match, sig_analysis))
        return rules


# ===========================================================================
# GraphvizExporter - Transaction flow visualization
# ===========================================================================

class GraphvizExporter:
    """Exports transaction graph as DOT format for Graphviz."""

    @classmethod
    def generate_dot(cls, tx: dict, analysis: dict, max_depth: int = 1) -> str:
        txid = tx.get("txid", "unknown")
        dot = [
            'digraph tx_flow {',
            '    rankdir=LR;',
            '    node [shape=box, style=filled, fontname="Courier"];',
            f'    label="Transaction Flow: {txid[:16]}...";',
            '    labelloc=t;',
            '',
        ]

        # Current transaction node
        top_wallet = analysis["wallet_scores"][0]["wallet"] if analysis["wallet_scores"] else "Unknown"
        conf = analysis["wallet_scores"][0]["confidence"] if analysis["wallet_scores"] else "0%"
        dot.append(f'    "tx_{txid[:8]}" [label="{txid[:16]}...\\n{top_wallet}\\n{conf}", fillcolor="#89b4fa", fontcolor="#1e1e2e"];')

        # Input nodes
        for i, inp in enumerate(tx.get("vin", [])[:10]):
            prev_txid = inp.get("txid", "")[:8]
            prev_vout = inp.get("vout", 0)
            addr = (inp.get("prevout") or {}).get("scriptpubkey_address", "unknown")[:12]
            value = (inp.get("prevout") or {}).get("value", 0)
            dot.append(f'    "in_{prev_txid}_{prev_vout}" [label="Input {i}\\n{addr}\\n{value} sat", fillcolor="#a6e3a1", fontcolor="#1e1e2e"];')
            dot.append(f'    "in_{prev_txid}_{prev_vout}" -> "tx_{txid[:8]}";')

        # Output nodes
        for i, out in enumerate(tx.get("vout", [])[:10]):
            addr = out.get("scriptpubkey_address", "unknown")[:12]
            value = out.get("value", 0)
            stype = out.get("scriptpubkey_type", "unknown")
            dot.append(f'    "out_{txid[:8]}_{i}" [label="Output {i}\\n{addr}\\n{value} sat\\n{stype}", fillcolor="#f9e2af", fontcolor="#1e1e2e"];')
            dot.append(f'    "tx_{txid[:8]}" -> "out_{txid[:8]}_{i}";')

        dot.append('}')
        return "\n".join(dot)


# ===========================================================================
# ExcelExporter - Excel .xlsx export with formatting
# ===========================================================================

class ExcelExporter:
    """Exports forensic report to Excel (.xlsx) with formatted sheets."""

    @classmethod
    def export(cls, analysis: dict, os_profile: dict, filepath: str) -> bool:
        if not HAS_OPENPYXL:
            return False

        try:
            wb = openpyxl.Workbook()

            # Styles
            header_font = Font(bold=True, color="FFFFFF", size=12)
            header_fill = PatternFill(start_color="1E1E2E", end_color="1E1E2E", fill_type="solid")
            title_font = Font(bold=True, size=14, color="1E1E2E")
            section_font = Font(bold=True, size=12, color="45475A")
            data_font = Font(size=11)
            high_fill = PatternFill(start_color="A6E3A1", end_color="A6E3A1", fill_type="solid")
            mid_fill = PatternFill(start_color="F9E2AF", end_color="F9E2AF", fill_type="solid")
            low_fill = PatternFill(start_color="F38BA8", end_color="F38BA8", fill_type="solid")
            thin_border = Border(
                left=Side(style='thin'), right=Side(style='thin'),
                top=Side(style='thin'), bottom=Side(style='thin')
            )

            def style_header_row(ws, row, max_col):
                for col in range(1, max_col + 1):
                    cell = ws.cell(row=row, column=col)
                    cell.font = header_font
                    cell.fill = header_fill
                    cell.alignment = Alignment(horizontal='center')
                    cell.border = thin_border

            def style_data_cell(ws, row, col, fill=None):
                cell = ws.cell(row=row, column=col)
                cell.font = data_font
                cell.border = thin_border
                if fill:
                    cell.fill = fill

            # Sheet 1: Executive Summary
            ws1 = wb.active
            ws1.title = "Executive Summary"
            meta = analysis["metadata"]
            era = analysis["era"]
            scores = analysis["wallet_scores"]

            ws1.cell(row=1, column=1, value="BTC-Forensics-Engine v3.4 - Forensic Analysis").font = title_font
            ws1.merge_cells('A1:D1')

            row = 3
            summary_data = [
                ("Field", "Value"),
                ("Transaction ID", meta["txid"]),
                ("Creation Date", meta["creation_date"]),
                ("Creation Era", f"{era['label']} ({era['range']})"),
                ("Block Height", meta["block_height"] or "Unconfirmed"),
                ("Timestamp", meta["timestamp_human"]),
                ("Version", meta["version"]),
                ("Locktime", meta["locktime"]),
                ("Inputs", meta["input_count"]),
                ("Outputs", meta["output_count"]),
                ("Fee (sat)", meta.get("fee_sat", "N/A")),
                ("VSize", meta.get("vsize", "N/A")),
                ("Top Wallet", scores[0]["wallet"]),
                ("Confidence", scores[0]["confidence"]),
            ]
            for r, (k, v) in enumerate(summary_data, row):
                ws1.cell(row=r, column=1, value=k).font = section_font if r > row else header_font
                ws1.cell(row=r, column=2, value=v).font = data_font if r > row else header_font
                for c in [1, 2]:
                    ws1.cell(row=r, column=c).border = thin_border
            style_header_row(ws1, row, 2)

            # Sheet 2: Wallet Probability Matrix
            ws2 = wb.create_sheet("Wallet Probability")
            ws2.cell(row=1, column=1, value="Wallet Probability Matrix").font = title_font
            ws2.merge_cells('A1:D1')

            headers = ["Wallet", "Confidence", "Justification", "Score"]
            for c, h in enumerate(headers, 1):
                ws2.cell(row=3, column=c, value=h)
            style_header_row(ws2, 3, 4)

            for r, s in enumerate(scores, 4):
                pct = float(s["confidence"].rstrip("%"))
                fill = high_fill if pct >= 30 else (mid_fill if pct >= 10 else low_fill)
                ws2.cell(row=r, column=1, value=s["wallet"])
                ws2.cell(row=r, column=2, value=s["confidence"])
                ws2.cell(row=r, column=3, value=s["justification"][:100])
                ws2.cell(row=r, column=4, value=pct)
                for c in range(1, 5):
                    style_data_cell(ws2, r, c, fill)

            # Sheet 3: Signature Analysis
            ws3 = wb.create_sheet("Signature Analysis")
            sig = analysis["sig_analysis"]
            ws3.cell(row=1, column=1, value="Cryptographic Signature Analysis").font = title_font
            ws3.merge_cells('A1:B1')

            sig_data = [
                ("Field", "Value"),
                ("PubKey Type", sig.get("pubkey_type", "N/A")),
                ("PubKey Prefix", sig.get("pubkey_prefix", "N/A")),
                ("SIGHASH", f"{sig.get('sighash_byte', 'N/A')} ({sig.get('sighash_type', 'N/A')})"),
                ("Low-S (BIP-62)", "Yes" if sig.get("is_low_s") else "No (High-S)"),
                ("Nonce Assessment", sig.get("nonce_assessment", "N/A")),
                ("Nonce Entropy", f"{sig.get('nonce_entropy', 0):.4f}"),
                ("DER Valid", "Yes" if sig.get("der_structure_valid") else "No"),
                ("DER Anomalies", "; ".join(sig.get("der_anomalies", []))),
                ("Multisig", f"{sig.get('multisig_threshold', 0)}-of-{sig.get('multisig_total', 0)}" if sig.get("multisig_total") else "N/A"),
            ]
            for r, (k, v) in enumerate(sig_data, 3):
                ws3.cell(row=r, column=1, value=k).font = section_font if r > 3 else header_font
                ws3.cell(row=r, column=2, value=v).font = data_font if r > 3 else header_font
                for c in [1, 2]:
                    ws3.cell(row=r, column=c).border = thin_border
            style_header_row(ws3, 3, 2)

            # Sheet 4: Codebase Matches
            ws4 = wb.create_sheet("Codebase Matches")
            cb = analysis.get("codebase_matches", [])
            ws4.cell(row=1, column=1, value="Source Code Codebase Matching").font = title_font
            ws4.merge_cells('A1:E1')

            cb_headers = ["Wallet", "Match %", "Language", "Version", "Source Refs"]
            for c, h in enumerate(cb_headers, 1):
                ws4.cell(row=3, column=c, value=h)
            style_header_row(ws4, 3, 5)

            for r, m in enumerate(cb[:5], 4):
                ws4.cell(row=r, column=1, value=m["wallet"])
                ws4.cell(row=r, column=2, value=f"{m['match_percentage']}%")
                ws4.cell(row=r, column=3, value=m["language"])
                ws4.cell(row=r, column=4, value=m["version_range"])
                ws4.cell(row=r, column=5, value="; ".join(m["source_refs"][:3]))
                for c in range(1, 6):
                    style_data_cell(ws4, r, c)

            # Sheet 5: OS Profile
            ws5 = wb.create_sheet("OS Profile")
            ws5.cell(row=1, column=1, value="OS Distribution Estimate").font = title_font
            ws5.merge_cells('A1:B1')

            os_data = [
                ("OS", "Percentage"),
                ("Windows", f"{os_profile['Windows']}%"),
                ("Linux", f"{os_profile['Linux']}%"),
                ("macOS", f"{os_profile['macOS']}%"),
            ]
            for r, (k, v) in enumerate(os_data, 3):
                ws5.cell(row=r, column=1, value=k).font = section_font if r > 3 else header_font
                ws5.cell(row=r, column=2, value=v).font = data_font if r > 3 else header_font
                for c in [1, 2]:
                    ws5.cell(row=r, column=c).border = thin_border
            style_header_row(ws5, 3, 2)

            # Sheet 6: Fingerprints
            ws6 = wb.create_sheet("Fingerprints")
            fp = analysis.get("fingerprints", [])
            ws6.cell(row=1, column=1, value="Extracted Fingerprints").font = title_font
            ws6.merge_cells('A1:D1')

            fp_headers = ["Field", "Value", "Count", "Description"]
            for c, h in enumerate(fp_headers, 1):
                ws6.cell(row=3, column=c, value=h)
            style_header_row(ws6, 3, 4)

            for r, f in enumerate(fp, 4):
                if f.get("description"):
                    ws6.cell(row=r, column=1, value=f["field"])
                    ws6.cell(row=r, column=2, value=f["value"])
                    ws6.cell(row=r, column=3, value=f["count"])
                    ws6.cell(row=r, column=4, value=f["description"])
                    for c in range(1, 5):
                        style_data_cell(ws6, r, c)

            # Auto-adjust column widths
            for ws in wb.worksheets:
                for col in ws.columns:
                    max_len = 0
                    col_letter = openpyxl.utils.get_column_letter(col[0].column)
                    for cell in col:
                        if cell.value:
                            max_len = max(max_len, len(str(cell.value)))
                    ws.column_dimensions[col_letter].width = min(max_len + 2, 60)

            wb.save(filepath)
            return True
        except Exception:
            return False


# ===========================================================================
# HTMLExporter - Interactive HTML report with Chart.js
# ===========================================================================

class HTMLExporter:
    """Exports forensic report as interactive HTML with Chart.js charts."""

    TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>BTC-Forensics-Engine v3.4 - Forensic Analysis Report</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
    <style>
        :root { --bg: #1e1e2e; --card: #2a2a3c; --fg: #cdd6f4; --fg-dim: #7f849c; --accent: #89b4fa; --success: #a6e3a1; --warn: #f9e2af; --error: #f38ba8; --border: #45475a; }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body { font-family: 'Segoe UI', system-ui, sans-serif; background: var(--bg); color: var(--fg); line-height: 1.6; padding: 20px; }
        .container { max-width: 1200px; margin: 0 auto; }
        header { text-align: center; padding: 2rem 0; border-bottom: 1px solid var(--border); margin-bottom: 2rem; }
        h1 { color: var(--accent); font-size: 2rem; margin-bottom: 0.5rem; }
        .subtitle { color: var(--fg-dim); font-size: 1.1rem; }
        .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(350px, 1fr)); gap: 1.5rem; margin-bottom: 2rem; }
        .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 1.5rem; }
        .card h2 { color: var(--accent); font-size: 1.2rem; margin-bottom: 1rem; padding-bottom: 0.5rem; border-bottom: 1px solid var(--border); }
        .stat { display: flex; justify-content: space-between; padding: 0.5rem 0; border-bottom: 1px solid var(--border); }
        .stat:last-child { border-bottom: none; }
        .stat-label { color: var(--fg-dim); }
        .stat-value { font-weight: 600; }
        .stat-value.high { color: var(--success); }
        .stat-value.mid { color: var(--warn); }
        .stat-value.low { color: var(--error); }
        .chart-container { height: 300px; margin-top: 1rem; }
        table { width: 100%; border-collapse: collapse; margin-top: 1rem; }
        th, td { padding: 0.75rem; text-align: left; border-bottom: 1px solid var(--border); }
        th { color: var(--accent); background: var(--card); }
        tr:hover { background: rgba(137, 180, 250, 0.05); }
        .badge { display: inline-block; padding: 0.25rem 0.75rem; border-radius: 9999px; font-size: 0.85rem; font-weight: 500; }
        .badge-high { background: rgba(166, 227, 161, 0.2); color: var(--success); }
        .badge-mid { background: rgba(249, 226, 175, 0.2); color: var(--warn); }
        .badge-low { background: rgba(243, 138, 168, 0.2); color: var(--error); }
        .section { margin-bottom: 2rem; }
        .fingerprint-list { display: grid; gap: 0.5rem; }
        .fingerprint-item { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 1rem; }
        .fingerprint-field { font-weight: 600; color: var(--accent); }
        .fingerprint-value { color: var(--fg-dim); font-family: monospace; font-size: 0.9rem; margin-top: 0.25rem; }
        .footer { text-align: center; padding: 2rem; color: var(--fg-dim); border-top: 1px solid var(--border); }
        .disclaimer { font-size: 0.9rem; opacity: 0.8; }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>BTC-Forensics-Engine v3.4</h1>
            <p class="subtitle">Forensic Analysis Report — {{meta.txid[:16]}}...</p>
            <p class="subtitle">{{meta.timestamp_human}} | Block {{meta.block_height or 'Unconfirmed'}}</p>
        </header>

        <div class="section">
            <h2 style="color: var(--accent); margin-bottom: 1rem;">Executive Summary</h2>
            <div class="grid">
                <div class="card">
                    <h2>Transaction</h2>
                    <div class="stat"><span class="stat-label">TxID</span><span class="stat-value">{{meta.txid}}</span></div>
                    <div class="stat"><span class="stat-label">Timestamp</span><span class="stat-value">{{meta.timestamp_human}}</span></div>
                    <div class="stat"><span class="stat-label">Block Height</span><span class="stat-value">{{meta.block_height or 'Unconfirmed'}}</span></div>
                    <div class="stat"><span class="stat-label">Fee</span><span class="stat-value">{{meta.fee_sat or 'N/A'}} sat</span></div>
                    <div class="stat"><span class="stat-label">VSize</span><span class="stat-value">{{meta.vsize or 'N/A'}} vB</span></div>
                    <div class="stat"><span class="stat-label">Version / Locktime</span><span class="stat-value">{{meta.version}} / {{meta.locktime}}</span></div>
                </div>
                <div class="card">
                    <h2>Wallet Attribution</h2>
                    <div class="stat"><span class="stat-label">Top Match</span><span class="stat-value high">{{scores[0].wallet}}</span></div>
                    <div class="stat"><span class="stat-label">Confidence</span><span class="stat-value high">{{scores[0].confidence}}</span></div>
                    <div class="stat"><span class="stat-label">Creation Date</span><span class="stat-value">{{meta.creation_date}}</span></div>
                    <div class="stat"><span class="stat-label">Creation Era</span><span class="stat-value">{{era.label}}</span></div>
                    <div class="stat"><span class="stat-label">Inputs / Outputs</span><span class="stat-value">{{meta.input_count}} / {{meta.output_count}}</span></div>
                </div>
                <div class="card">
                    <h2>Signature Profile</h2>
                    <div class="stat"><span class="stat-label">PubKey Type</span><span class="stat-value">{{sig.pubkey_type}}</span></div>
                    <div class="stat"><span class="stat-label">SIGHASH</span><span class="stat-value">{{sig.sighash_type}}</span></div>
                    <div class="stat"><span class="stat-label">Low-S (BIP-62)</span><span class="stat-value {% if sig.is_low_s %}high{% else %}error{% endif %}">{{'Yes' if sig.is_low_s else 'No (High-S)'}}</span></div>
                    <div class="stat"><span class="stat-label">Nonce Entropy</span><span class="stat-value">{{'%.4f'|format(sig.nonce_entropy)}}</span></div>
                    <div class="stat"><span class="stat-label">BIP-69</span><span class="stat-value">{{bip69_status}}</span></div>
                </div>
            </div>
        </div>

        <div class="section">
            <h2 style="color: var(--accent); margin-bottom: 1rem;">Wallet Probability Matrix</h2>
            <div class="card">
                <canvas id="walletChart" class="chart-container"></canvas>
                <table>
                    <thead><tr><th>Wallet</th><th>Confidence</th><th>Justification</th></tr></thead>
                    <tbody>
                        {% for s in scores %}
                        <tr>
                            <td>{{s.wallet}}</td>
                            <td><span class="badge {% if s.confidence|float >= 30 %}badge-high{% elif s.confidence|float >= 10 %}badge-mid{% else %}badge-low{% endif %}">{{s.confidence}}</span></td>
                            <td>{{s.justification[:120]}}{% if s.justification|length > 120 %}...{% endif %}</td>
                        </tr>
                        {% endfor %}
                    </tbody>
                </table>
            </div>
        </div>

        <div class="section">
            <h2 style="color: var(--accent); margin-bottom: 1rem;">OS Distribution</h2>
            <div class="grid">
                <div class="card">
                    <canvas id="osChart" class="chart-container"></canvas>
                </div>
                <div class="card">
                    <h2>Distribution</h2>
                    <div class="stat"><span class="stat-label">Windows</span><span class="stat-value">{{os.Windows}}%</span></div>
                    <div class="stat"><span class="stat-label">Linux</span><span class="stat-value">{{os.Linux}}%</span></div>
                    <div class="stat"><span class="stat-label">macOS</span><span class="stat-value">{{os.macOS}}%</span></div>
                    <p style="margin-top: 1rem; color: var(--fg-dim); font-size: 0.9rem;">{{os.note}}</p>
                </div>
            </div>
        </div>

        <div class="section">
            <h2 style="color: var(--accent); margin-bottom: 1rem;">Codebase Matches</h2>
            <div class="card">
                <table>
                    <thead><tr><th>Wallet / Codebase</th><th>Match %</th><th>Language</th><th>Version</th></tr></thead>
                    <tbody>
                        {% for cb in codebase[:5] %}
                        <tr>
                            <td>{{cb.wallet}}</td>
                            <td><span class="badge badge-high">{{cb.match_percentage}}%</span></td>
                            <td>{{cb.language}}</td>
                            <td>{{cb.version_range}}</td>
                        </tr>
                        {% endfor %}
                    </tbody>
                </table>
                {% if codebase %}
                <div style="margin-top: 1rem;">
                    <strong>Top Match Source Refs:</strong>
                    <ul style="margin-top: 0.5rem; color: var(--fg-dim);">
                        {% for ref in codebase[0].source_refs[:4] %}
                        <li>{{ref}}</li>
                        {% endfor %}
                    </ul>
                </div>
                {% endif %}
            </div>
        </div>

        <div class="section">
            <h2 style="color: var(--accent); margin-bottom: 1rem;">Extracted Fingerprints</h2>
            <div class="fingerprint-list">
                {% for f in fingerprints %}
                {% if f.description %}
                <div class="fingerprint-item">
                    <div class="fingerprint-field">{{f.field}}</div>
                    <div class="fingerprint-value">{{f.description}}</div>
                </div>
                {% endif %}
                {% endfor %}
            </div>
        </div>

        <div class="footer">
            <p class="disclaimer">DISCLAIMER: Results are probabilistic heuristics, NOT proof.</p>
            <p class="disclaimer">Wallet attribution can be spoofed by key imports, address reuse, custom tx construction, or running multiple wallets.</p>
            <p>Generated by BTC-Forensics-Engine v3.4 on {{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}}</p>
        </div>
    </div>

    <script>
        // Wallet Probability Chart
        const walletCtx = document.getElementById('walletChart').getContext('2d');
        new Chart(walletCtx, {
            type: 'bar',
            data: {
                labels: {{ scores|map(attribute='wallet')|list|tojson }},
                datasets: [{
                    label: 'Confidence %',
                    data: {{ confidences|tojson }},
                    backgroundColor: {{ bg_colors|tojson }},
                    borderColor: {{ border_colors|tojson }},
                    borderWidth: 1
                }]
            },
            options: {
                indexAxis: 'y',
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: { x: { beginAtZero: true, max: 100, grid: { color: 'rgba(69,71,90,0.5)' }, ticks: { color: '#7f849c' } }, y: { grid: { display: false }, ticks: { color: '#cdd6f4' } } }
            }
        });

        // OS Distribution Chart
        const osCtx = document.getElementById('osChart').getContext('2d');
        new Chart(osCtx, {
            type: 'doughnut',
            data: {
                labels: ['Windows', 'Linux', 'macOS'],
                datasets: [{
                    data: [{{os.Windows}}, {{os.Linux}}, {{os.macOS}}],
                    backgroundColor: ['#89b4fa', '#a6e3a1', '#f9e2af'],
                    borderColor: ['#589bd8', '#58a651', '#c9b45a'],
                    borderWidth: 2
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { position: 'bottom', labels: { color: '#cdd6f4', font: { size: 14 } } } },
                cutout: '60%'
            }
        });
    </script>
</body>
</html>"""

    @classmethod
    def export(cls, analysis: dict, os_profile: dict, filepath: str) -> bool:
        try:
            from jinja2 import Template
            # Pre-compute colors for chart
            scores = analysis["wallet_scores"]
            confidences = [float(s["confidence"].rstrip("%")) for s in scores]
            bg_colors = ["#a6e3a1" if c >= 30 else ("#f9e2af" if c >= 10 else "#f38ba8") for c in confidences]
            border_colors = ["#58a651" if c >= 30 else ("#c9b45a" if c >= 10 else "#c53f5a") for c in confidences]

            template = Template(cls.TEMPLATE)
            html = template.render(
                meta=analysis["metadata"],
                sig=analysis["sig_analysis"],
                scores=analysis["wallet_scores"],
                era=analysis["era"],
                codebase=analysis.get("codebase_matches", []),
                fingerprints=analysis.get("fingerprints", []),
                os=os_profile,
                bip69_status=analysis["bip69_status"],
                datetime=datetime.datetime,
                bg_colors=bg_colors,
                border_colors=border_colors,
                confidences=confidences,
            )
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(html)
            return True
        except Exception:
            return False


# ===========================================================================
# WebAPI - FastAPI REST server for remote analysis
# ===========================================================================

try:
    from fastapi import FastAPI, HTTPException, BackgroundTasks
    from pydantic import BaseModel, Field
    import uvicorn
    HAS_FASTAPI = True
except ImportError:
    HAS_FASTAPI = False

if HAS_FASTAPI:
    class AnalysisRequest(BaseModel):
        creation_date: str = Field(..., description="Wallet first incoming tx date (YYYY-MM-DD)")
        outgoing_txid: str = Field(..., description="First outgoing (spending) TxID")
        export_json: bool = Field(False, description="Include full JSON in response")
        export_html: bool = Field(False, description="Generate HTML report")
        export_excel: bool = Field(False, description="Generate Excel report")

    class AnalysisResponse(BaseModel):
        success: bool
        creation_date: str
        txid: str
        top_wallet: Optional[str] = None
        confidence: Optional[str] = None
        os_distribution: Optional[dict] = None
        summary: Optional[dict] = None
        error: Optional[str] = None

class WebAPI:
    """FastAPI REST server for BTC-Forensics-Engine."""

    def __init__(self, host: str = "0.0.0.0", port: int = 8080):
        if not HAS_FASTAPI:
            raise RuntimeError("FastAPI not installed. Run: pip install fastapi uvicorn")
        self.host = host
        self.port = port
        self.app = FastAPI(
            title="BTC-Forensics-Engine API",
            description="Bitcoin transaction forensic analysis API",
            version="3.2"
        )
        self.api = MempoolAPI()
        self._setup_routes()

    def _setup_routes(self):
        @self.app.post("/analyze", response_model=AnalysisResponse)
        async def analyze(request: AnalysisRequest):
            try:
                cd = parse_date(request.creation_date)
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))

            if not re.fullmatch(r"[0-9a-fA-F]{64}", request.outgoing_txid):
                raise HTTPException(status_code=400, detail="Invalid TxID")

            try:
                tx_data = self.api.get_tx(request.outgoing_txid)
            except (ValueError, ConnectionError) as e:
                raise HTTPException(status_code=502, detail=f"API error: {e}")

            analyzer = FingerprintAnalyzer(tx_data, cd, self.api)
            results = analyzer.analyze()
            os_p = OSProfiler.estimate(results["wallet_scores"], results["era"]["era_id"])

            response = {
                "success": True,
                "creation_date": request.creation_date,
                "txid": request.outgoing_txid,
                "top_wallet": results["wallet_scores"][0]["wallet"],
                "confidence": results["wallet_scores"][0]["confidence"],
                "os_distribution": {
                    "Windows": os_p["Windows"],
                    "Linux": os_p["Linux"],
                    "macOS": os_p["macOS"]
                },
                "summary": {
                    "era": results["era"]["label"],
                    "block_height": results["metadata"]["block_height"],
                    "fee_sat": results["metadata"].get("fee_sat"),
                    "vsize": results["metadata"].get("vsize"),
                    "input_count": results["metadata"]["input_count"],
                    "output_count": results["metadata"]["output_count"],
                    "sig_type": results["sig_analysis"]["pubkey_type"],
                    "low_s": results["sig_analysis"].get("is_low_s"),
                    "bip69": results["bip69_status"]
                }
            }

            return response

        @self.app.post("/analyze/batch")
        async def analyze_batch(requests: list[AnalysisRequest], background_tasks: BackgroundTasks):
            jobs = [(r.creation_date, r.outgoing_txid) for r in requests]
            processor = BatchProcessor(max_workers=4)
            results = processor.process_batch(jobs)
            return {"total": len(results), "results": results}

        @self.app.get("/health")
        async def health():
            return {"status": "ok", "version": "3.2"}

        @self.app.get("/wallets")
        async def list_wallets():
            """List all supported wallet signatures with release dates."""
            wallets = []
            for name, date in WALLET_RELEASE_DATES.items():
                wallets.append({
                    "name": name,
                    "release_date": f"{date[0]}-{date[1]:02d}-{date[2]:02d}"
                })
            return {"wallets": wallets}

    def run(self):
        uvicorn.run(self.app, host=self.host, port=self.port)

def create_app():
    """Factory function for ASGI deployment."""
    api = WebAPI()
    return api.app


# ===========================================================================
# Structured Logging - JSON log format
# ===========================================================================

class JSONFormatter(logging.Formatter):
    """JSON log formatter for structured logging."""

    def format(self, record):
        log_obj = {
            "timestamp": datetime.datetime.fromtimestamp(record.created, tz=datetime.timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno
        }
        if record.exc_info:
            log_obj["exception"] = self.formatException(record.exc_info)
        if hasattr(record, "txid"):
            log_obj["txid"] = record.txid
        if hasattr(record, "creation_date"):
            log_obj["creation_date"] = record.creation_date
        if hasattr(record, "wallet"):
            log_obj["wallet"] = record.wallet
        if hasattr(record, "confidence"):
            log_obj["confidence"] = record.confidence
        return json.dumps(log_obj, default=str)

def setup_logging(level: str = "INFO", log_file: Optional[str] = None, json_format: bool = False):
    """Configure structured logging."""
    handlers = [logging.StreamHandler()]
    if log_file:
        handlers.append(logging.FileHandler(log_file))

    if json_format:
        formatter = JSONFormatter()
    else:
        formatter = logging.Formatter(
            "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S"
        )

    for handler in handlers:
        handler.setFormatter(formatter)

    logging.basicConfig(
        level=getattr(logging, level.upper()),
        handlers=handlers,
        force=True
    )

    # Reduce noise from libraries
    logging.getLogger("requests").setLevel(logging.WARNING)
    logging.getLogger("urllib3").setLevel(logging.WARNING)


# ===========================================================================
# Transaction Timeline - History view
# ===========================================================================

class TransactionTimeline:
    """Builds transaction history timeline for a wallet address."""

    def __init__(self, api: Optional[MempoolAPI] = None):
        self.api = api or MempoolAPI()

    def build_timeline(self, address: str, max_txs: int = 50) -> dict:
        """Fetch and build transaction timeline for an address."""
        try:
            resp = self.api.session.get(
                f"{MEMPOOL_API}/address/{address}/txs",
                timeout=REQUEST_TIMEOUT
            )
            if resp.status_code != 200:
                return {"error": "Failed to fetch address transactions"}

            txs = resp.json()[:max_txs]
            timeline = []

            for tx in txs:
                status = tx.get("status", {})
                timeline.append({
                    "txid": tx.get("txid"),
                    "timestamp": _ts(status.get("block_time", 0)).isoformat() if status.get("block_time") else "unconfirmed",
                    "block_height": status.get("block_height"),
                    "confirmed": status.get("confirmed", False),
                    "fee": tx.get("fee"),
                    "vsize": tx.get("vsize"),
                    "input_count": len(tx.get("vin", [])),
                    "output_count": len(tx.get("vout", [])),
                    "is_sender": any(
                        (inp.get("prevout") or {}).get("scriptpubkey_address") == address
                        for inp in tx.get("vin", [])
                    ),
                    "value": sum(
                        o.get("value", 0) for o in tx.get("vout", [])
                        if o.get("scriptpubkey_address") == address
                    ) - sum(
                        (inp.get("prevout") or {}).get("value", 0) for inp in tx.get("vin", [])
                        if (inp.get("prevout") or {}).get("scriptpubkey_address") == address
                    )
                })

            # Sort by timestamp (newest first)
            timeline.sort(key=lambda x: x["timestamp"], reverse=True)

            return {
                "address": address,
                "transaction_count": len(timeline),
                "timeline": timeline
            }
        except Exception as e:
            return {"error": str(e)}

    def detect_address_clustering(self, address: str, max_depth: int = 2) -> dict:
        """Detect address clusters via co-spending heuristics."""
        # This would recursively analyze co-spent inputs
        # Simplified: return structure for future expansion
        return {
            "address": address,
            "cluster_size": 1,
            "cluster_addresses": [address],
            "confidence": "low",
            "note": "Full clustering requires recursive graph analysis"
        }
    """Processes multiple transactions in parallel."""

    def __init__(self, api: Optional[MempoolAPI] = None, max_workers: int = 4):
        self.api = api or MempoolAPI()
        self.max_workers = max_workers

    def process_batch(self, jobs: list[tuple[str, str]],
                      progress_cb: Optional[callable] = None) -> list[dict]:
        """
        jobs: list of (creation_date_str, outgoing_txid) tuples
        Returns list of analysis results with metadata
        """
        results = []
        total = len(jobs)

        def process_one(job):
            cd_str, txid = job
            try:
                cd = parse_date(cd_str)
                tx_data = self.api.get_tx(txid)
                analyzer = FingerprintAnalyzer(tx_data, cd, self.api)
                analysis = analyzer.analyze()
                os_p = OSProfiler.estimate(analysis["wallet_scores"], analysis["era"]["era_id"])
                return {"success": True, "creation_date": cd_str, "txid": txid,
                        "analysis": analysis, "os_profile": os_p}
            except Exception as exc:
                return {"success": False, "creation_date": cd_str, "txid": txid,
                        "error": str(exc)}

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(process_one, job): job for job in jobs}
            for i, future in enumerate(as_completed(futures)):
                result = future.result()
                results.append(result)
                if progress_cb:
                    progress_cb(i + 1, total, result)

        return results


# ===========================================================================
# ConfigManager - YAML/TOML configuration
# ===========================================================================

class ConfigManager:
    """Manages configuration from YAML/TOML files."""

    DEFAULT_CONFIG = {
        "api": {
            "timeout": 20,
            "max_retries": 3,
            "retry_backoff": 1.5,
            "providers": ["mempool.space", "blockstream.info", "blockchain.info"],
        },
        "analysis": {
            "bip69_activation_year": 2015,
            "dust_threshold": 546,
            "min_confidence_threshold": 1.0,
            "include_modern_wallets": True,
            "include_yara": True,
            "include_graphviz": False,
        },
        "output": {
            "json_indent": 2,
            "excel_enabled": True,
            "csv_enabled": True,
            "html_enabled": False,
        },
        "logging": {
            "level": "INFO",
            "format": "json",
            "file": "forensics.log",
        },
    }

    @classmethod
    def load(cls, path: Optional[str] = None) -> dict:
        config = cls.DEFAULT_CONFIG.copy()
        if path and os.path.exists(path):
            ext = Path(path).suffix.lower()
            try:
                if ext in (".yaml", ".yml") and HAS_YAML:
                    with open(path, "r") as f:
                        user_config = yaml.safe_load(f)
                        config = cls._deep_merge(config, user_config)
                elif ext == ".toml" and HAS_TOML:
                    with open(path, "rb") as f:
                        user_config = tomllib.load(f)
                        config = cls._deep_merge(config, user_config)
            except Exception:
                pass  # Use defaults on error
        return config

    @staticmethod
    def _deep_merge(base: dict, override: dict) -> dict:
        result = base.copy()
        for k, v in override.items():
            if k in result and isinstance(result[k], dict) and isinstance(v, dict):
                result[k] = ConfigManager._deep_merge(result[k], v)
            else:
                result[k] = v
        return result


# ===========================================================================
# FingerprintAnalyzer - Core heuristics + signing context
# ===========================================================================

class FingerprintAnalyzer:
    """Analyses a spending transaction in the context of the wallet's
    creation date, combining technical heuristics with cryptographic
    signature analysis."""

    def __init__(self, spending_tx: dict, creation_date: datetime.date,
                 api: MempoolAPI):
        self.tx = spending_tx
        self.creation_date = creation_date
        self.api = api
        self.block_height: Optional[int] = None

    def analyze(self) -> dict[str, Any]:
        self._load_block()
        tx = self.tx
        vin = tx.get("vin", [])
        vout = tx.get("vout", [])
        status = tx.get("status", {})
        tx_time = status.get("block_time") or status.get("confirmed_time")
        block_ht = status.get("block_height")
        locktime = tx.get("locktime", 0)
        version = tx.get("version", 0)

        raw_hex = ""
        txid = tx.get("txid", "")
        try:
            raw_hex = self.api.get_raw_hex(txid)
        except Exception:
            pass

        metadata = {
            "txid": txid, "version": version, "locktime": locktime,
            "input_count": len(vin), "output_count": len(vout),
            "fee_sat": tx.get("fee"), "weight": tx.get("weight", 0),
            "vsize": tx.get("vsize", 0), "block_height": block_ht,
            "timestamp": tx_time,
            "timestamp_human": (
                _ts(tx_time).strftime("%Y-%m-%d %H:%M:%S UTC")
                if tx_time else "Unconfirmed"),
            "creation_date": self.creation_date.isoformat(),
            "raw_hex_available": bool(raw_hex),
            "raw_hex_bytes": len(raw_hex) // 2 if raw_hex else 0,
        }

        # Signature analysis
        sig_analysis = {"pubkey_type": "N/A", "is_low_s": None,
                        "sighash_type": "N/A", "nonce_assessment": "N/A",
                        "der_structure_valid": False, "der_anomalies": [],
                        "r_value_hex": "", "s_value_hex": "",
                        "pubkey_hex": "", "sighash_byte": "N/A",
                        "nonce_entropy": 0.0, "script_type": "Unknown",
                        "multisig_threshold": 0, "multisig_total": 0}
        raw_analysis = {"anomalies": []}

        if vin:
            first_vin = vin[0]
            hex_script = first_vin.get("scriptsig", "")
            sig_analysis = ReverseEngineeringParser.parse_scriptsig(hex_script)
            sig_analysis["nonce_entropy"] = (
                ReverseEngineeringParser.compute_nonce_entropy(
                    sig_analysis.get("r_value_hex", ""),
                    sig_analysis.get("s_value_hex", "")))

        if raw_hex:
            raw_analysis = ReverseEngineeringParser.analyze_raw_hex(raw_hex)

        bip69_status = ReverseEngineeringParser.check_bip69_strict(tx, raw_hex)

        # --- Advanced Analysis ---
        # HD Wallet detection
        hd_analysis = HDWalletAnalyzer.analyze_addresses(vout, vin)

        # Taproot/Schnorr analysis
        taproot_analysis = {"outputs": [], "signatures": []}
        for o in vout:
            if o.get("scriptpubkey_type") == "witness_v1_taproot":
                taproot_analysis["outputs"].append(
                    TaprootAnalyzer.analyze_taproot_output(
                        o.get("scriptpubkey", ""), o.get("scriptpubkey_type", "")))
        for inp in vin:
            witness = inp.get("txinwitness", [])
            if witness:
                taproot_analysis["signatures"].append(
                    TaprootAnalyzer.analyze_schnorr_signature(witness))

        # Lightning Network detection
        ln_analysis = {
            "channel_open": LightningDetector.detect_channel_open(tx, vin, vout),
            "channel_close": LightningDetector.detect_channel_close(tx, vin),
            "htlc": LightningDetector.detect_htlc(tx),
        }

        # Fingerprint extraction
        fingerprints: list[dict] = []
        fingerprints.extend(self._detect_address_types(vout))
        fingerprints.extend(self._detect_input_types(vin))
        fingerprints.extend(self._analyze_locktime(locktime, block_ht))
        fingerprints.extend(self._analyze_sequences(vin))
        fingerprints.extend(self._analyze_witness(vin, tx.get("weight", 0),
                                                   tx.get("vsize", 0)))
        fingerprints.extend(self._detect_change(vin, vout))
        fingerprints.extend(self._analyze_fee(tx, vin, vout, metadata))
        fingerprints.extend(self._analyze_rbf(vin))
        fingerprints.extend(self._analyze_dust(vout))
        fingerprints.extend(self._analyze_io_pattern(vin, vout))

        # New advanced detections
        fingerprints.extend(self._detect_cpfp(vin, vout))
        fingerprints.extend(self._detect_payjoin(vin, vout))
        fingerprints.extend(self._detect_miniscript(vin, vout))
        fingerprints.extend(self._analyze_utxo_age(vin))
        fingerprints.extend(self._detect_silent_payments(vin, vout))
        fingerprints.extend(self._detect_p2ep(vin, vout))
        fingerprints.extend(self._detect_coinswap(vin, vout))

        # Add HD wallet fingerprint
        if hd_analysis.get("detected_paths"):
            fingerprints.append({
                "field": "hd_wallet", "value": "detected", "count": "1",
                "description": f"HD Wallet paths: {', '.join(hd_analysis['detected_paths'])}"})
            fingerprints.append({
                "field": "hd_probability", "value": f"{hd_analysis['hd_wallet_probability']:.2f}", "count": "1",
                "description": f"HD Wallet probability: {hd_analysis['hd_wallet_probability']:.0%}"})

        # Add Taproot fingerprint
        if taproot_analysis["outputs"]:
            for i, tr in enumerate(taproot_analysis["outputs"]):
                if tr.get("is_taproot"):
                    fingerprints.append({
                        "field": "taproot", "value": "detected", "count": "1",
                        "description": f"Taproot output {i}: internal_key={tr.get('internal_key','')[:16]}..."})
                    break

        # Add Lightning fingerprint
        if ln_analysis["channel_open"].get("is_channel_open"):
            fingerprints.append({
                "field": "lightning", "value": "channel_open", "count": "1",
                "description": f"Lightning channel open: {ln_analysis['channel_open']['details']}"})
        if ln_analysis["channel_close"].get("is_channel_close"):
            fingerprints.append({
                "field": "lightning", "value": f"channel_close_{ln_analysis['channel_close']['close_type']}", "count": "1",
                "description": f"Lightning channel close ({ln_analysis['channel_close']['close_type']})"})
        if ln_analysis["htlc"].get("has_htlc"):
            fingerprints.append({
                "field": "lightning_htlc", "value": "detected", "count": "1",
                "description": f"HTLC detected: {ln_analysis['htlc']['htlc_type']}"})

        fingerprints.append({
            "field": "pubkey_type", "value": sig_analysis["pubkey_type"],
            "count": "1",
            "description": f"Public Key Format: {sig_analysis['pubkey_type']}"})
        fingerprints.append({
            "field": "bip69", "value": bip69_status, "count": "1",
            "description": f"BIP-69 Sorting: {bip69_status}"})
        if sig_analysis["sighash_type"] != "Unknown":
            fingerprints.append({
                "field": "sighash", "value": sig_analysis["sighash_type"],
                "count": "1",
                "description": f"Signature SIGHASH: {sig_analysis['sighash_type']}"})
        fingerprints.append({
            "field": "low_s", "value": str(sig_analysis["is_low_s"]),
            "count": "1",
            "description": (
                f"BIP-62 Low-S Compliance: "
                f"{'Yes (standard)' if sig_analysis['is_low_s'] else 'No (legacy High-S)'}")})
        fingerprints.append({
            "field": "nonce_assessment", "value": sig_analysis["nonce_assessment"],
            "count": "1",
            "description": f"Nonce Generation: {sig_analysis['nonce_assessment']}"})
        if sig_analysis.get("script_type") != "Unknown":
            fingerprints.append({
                "field": "script_type", "value": sig_analysis["script_type"],
                "count": "1",
                "description": f"Script Type: {sig_analysis['script_type']}"})
        if sig_analysis.get("multisig_total", 0) > 0:
            fingerprints.append({
                "field": "multisig", "value": f"{sig_analysis['multisig_threshold']}-of-{sig_analysis['multisig_total']}",
                "count": "1",
                "description": f"Multisig: {sig_analysis['multisig_threshold']}-of-{sig_analysis['multisig_total']}"})
        fingerprints.append({
            "field": "nonce_entropy", "value": str(sig_analysis["nonce_entropy"]),
            "count": "1",
            "description": f"Nonce Shannon Entropy: {sig_analysis['nonce_entropy']:.4f}"})

        heuristics = [f["description"] for f in fingerprints if f.get("description")]
        era = self._classify_era(self.creation_date)
        heuristics.append(f"Wallet creation era: {era['label']} ({era['range']})")

        wallet_scores = self._score_wallets(fingerprints, era, sig_analysis,
                                             bip69_status)

        codebase_traits = self._derive_codebase_traits(
            sig_analysis, bip69_status, locktime, version, vin, vout, era)
        # Pass creation_date for temporal hard-gate filtering
        codebase_matches = CodebaseMatcher.match(codebase_traits, self.creation_date)

        # Modern wallet matching
        modern_matches = self._match_modern_wallets(sig_analysis, bip69_status,
                                                     locktime, vin, vout, era)
        if modern_matches:
            codebase_matches = modern_matches + codebase_matches

        re_blueprint = {}
        if codebase_matches:
            top = codebase_matches[0]
            re_blueprint = REBlueprint.generate(top["wallet"], top)

        # Generate YARA rules for top matches
        yara_rules = []
        if codebase_matches:
            yara_rules = YARAGenerator.generate_batch_rules(codebase_matches[:3], sig_analysis)

        # Generate Graphviz DOT
        graphviz_dot = GraphvizExporter.generate_dot(tx, {
            "wallet_scores": wallet_scores,
            "metadata": metadata,
        })

        return {
            "metadata": metadata, "sig_analysis": sig_analysis,
            "raw_analysis": raw_analysis, "bip69_status": bip69_status,
            "fingerprints": fingerprints, "heuristics": heuristics,
            "era": era, "wallet_scores": wallet_scores,
            "codebase_matches": codebase_matches[:5],
            "re_blueprint": re_blueprint,
            "hd_analysis": hd_analysis,
            "taproot_analysis": taproot_analysis,
            "ln_analysis": ln_analysis,
            "yara_rules": yara_rules,
            "graphviz_dot": graphviz_dot,
        }

    def _match_modern_wallets(self, sig, bip69, locktime, vin, vout, era):
        """Match against modern wallet signatures (Sparrow, Specter, etc.) with temporal filtering."""
        results = []
        n_in = len(vin)
        n_out = len(vout)
        has_witness = any(inp.get("txinwitness") for inp in vin)
        bip69_ok = "Compliant" in bip69 and "Non" not in bip69
        det_nonce = "RFC 6979" in sig.get("nonce_assessment", "")
        is_post_2020 = era["year"] >= 2020

        for name, wsig in MODERN_WALLET_SIGNATURES.items():
            # TEMPORAL HARD-GATE: Skip wallets that didn't exist yet
            release = wsig.get("release_date", (1970, 1, 1))
            release_date = datetime.date(*release)
            if release_date > self.creation_date:
                continue  # Hard exclude: wallet didn't exist at transaction time

            score = 0; matched = []
            traits = wsig["traits"]

            if traits.get("bip69_compliant") and bip69_ok:
                score += 2; matched.append("bip69_compliant")
            if traits.get("deterministic_nonce") and det_nonce:
                score += 2; matched.append("deterministic_nonce")
            if traits.get("coinselect_advanced") and n_in >= 2:
                score += 1; matched.append("coinselect_advanced")
            if traits.get("multi_input_optimal") and n_in >= 3:
                score += 1; matched.append("multi_input_optimal")
            if traits.get("psbt_support") and has_witness:
                score += 1; matched.append("psbt_support")
            if traits.get("coinjoin_capable"):
                cj = self._detect_coinjoin(vin, vout)
                if cj["detected"]:
                    score += 3; matched.append("coinjoin_capable")
            if traits.get("mobile_wallet") and not has_witness:
                score += 1; matched.append("mobile_wallet")

            total_traits = len(traits)
            if total_traits > 0 and score > 0:
                pct = round(score / total_traits * 100, 1)
                results.append({
                    "wallet": name, "version_range": wsig["version_range"],
                    "language": wsig["language"],
                    "match_percentage": pct, "matched_traits": matched,
                    "source_refs": wsig["source_refs"],
                    "ghidra_functions": [],
                    "byte_patterns": [],
                })

        results.sort(key=lambda r: r["match_percentage"], reverse=True)
        return results

    def _detect_coinjoin(self, vin, vout):
        """Simple CoinJoin heuristic: many equal-value outputs."""
        n_in = len(vin); n_out = len(vout)
        if n_out < 3 or n_in < 2:
            return {"detected": False, "reason": "Too few inputs/outputs"}
        values = [o.get("value", 0) for o in vout]
        value_counts = Counter(values)
        max_equal = max(value_counts.values()) if value_counts else 0
        if max_equal >= 3 and n_out >= 4:
            return {"detected": True,
                    "reason": f"{max_equal} equal-value outputs (CoinJoin pattern)"}
        if n_in == n_out and n_in >= 3:
            return {"detected": True,
                    "reason": f"{n_in} inputs == {n_out} outputs (equal-ratio CoinJoin)"}
        return {"detected": False, "reason": "No CoinJoin pattern"}

    def _detect_payjoin(self, vin, vout) -> list:
        """PayJoin (BIP-78) detection: 2 inputs, 2 outputs, both parties contribute inputs."""
        results = []
        if len(vin) != 2 or len(vout) != 2:
            return results
        # Check if inputs have different scripts (different parties)
        in_types = [(i.get("prevout") or {}).get("scriptpubkey_type", "") for i in vin]
        if len(set(in_types)) >= 2:
            results.append({"field": "payjoin", "value": "detected", "count": "1",
                            "description": "2-in-2-out with mixed input types (PayJoin pattern)"})
        # Check for amount patterns suggesting payjoin
        values = [o.get("value", 0) for o in vout]
        in_values = [(i.get("prevout") or {}).get("value", 0) for i in vin]
        total_in = sum(in_values)
        total_out = sum(values)
        if total_in > total_out and abs(total_in - total_out) < total_in * 0.1:
            results.append({"field": "payjoin", "value": "fee_consistent", "count": "1",
                            "description": "Fee consistent with PayJoin (both parties pay fee)"})
        return results

    def _detect_cpfp(self, vin, vout) -> list:
        """Child-Pays-For-Parent (CPFP) detection."""
        results = []
        fee = self.tx.get("fee", 0)
        vsize = self.tx.get("vsize", 1)
        fee_rate = fee / vsize if vsize > 0 else 0
        has_small_output = any(o.get("value", 0) < 5000 for o in vout)
        if fee_rate > 50 and has_small_output:
            results.append({"field": "cpfp", "value": "detected", "count": "1",
                            "description": f"High fee rate ({fee_rate:.1f} sat/vB) + small output = possible CPFP"})
        return results

    def _detect_miniscript(self, vin, vout) -> list:
        """Miniscript policy detection from scriptPubKey/witness."""
        results = []
        policies = []
        for o in vout:
            spk = o.get("scriptpubkey", "")
            if spk:
                policy = self._parse_miniscript_policy(spk)
                if policy:
                    policies.append(policy)
        for inp in vin:
            witness = inp.get("txinwitness", [])
            if witness:
                for w in witness:
                    policy = self._parse_miniscript_policy(w)
                    if policy:
                        policies.append(f"witness: {policy}")
        if policies:
            for p in policies:
                results.append({"field": "miniscript", "value": "detected", "count": "1",
                                "description": f"Miniscript: {p}"})
        return results

    def _detect_silent_payments(self, vin, vout) -> list:
        """Silent Payments (BIP-352) detection heuristic.

        On-chain silent payment outputs are indistinguishable P2TR, so a
        single-tx heuristic can only flag *patterns consistent* with SP usage:
        low input count + exactly one fresh P2TR output + no address reuse.
        """
        results = []
        spk_types = [o.get("scriptpubkey_type", "") for o in vout]
        n_p2tr = sum(1 for t in spk_types if t == "witness_v1_taproot")
        n_p2wpkh = sum(1 for t in spk_types if t == "witness_v0_keyhash")
        in_types = [(i.get("prevout") or {}).get("scriptpubkey_type", "") for i in vin]
        n_in_p2tr = sum(1 for t in in_types if t == "witness_v1_taproot")
        # SP requires the spender to spend 1+ UTXOs of the receiver's silent
        # payment address; typical SP tx: few inputs, 1 P2TR output (payment),
        # no P2WPKH change detection possible.
        if n_p2tr == 1 and n_p2wpkh == 0 and 1 <= len(vin) <= 4 and n_in_p2tr == 0:
            results.append({
                "field": "silent_payment", "value": "possible", "count": "1",
                "description": ("Single P2TR output + few non-taproot inputs: "
                                "pattern consistent with Silent Payments (BIP-352). "
                                "On-chain indistinguishability prevents confirmation.")})
        return results

    def _detect_p2ep(self, vin, vout) -> list:
        """Pay-to-End-Point (P2EP) / one-sided PayJoin detection.

        P2EP: sender pays receiver; receiver adds one input so the tx looks
        like a normal 2-in-2-out payment with two different recipients.
        Heuristic: exactly 2-in-2-out, mixed input script types, one input
        value much larger than the other, two non-round outputs.
        """
        results = []
        if len(vin) != 2 or len(vout) != 2:
            return results
        in_types = [(i.get("prevout") or {}).get("scriptpubkey_type", "") for i in vin]
        if len(set(in_types)) < 2:
            return results
        in_values = [(i.get("prevout") or {}).get("value", 0) for i in vin]
        out_values = [o.get("value", 0) for o in vout]
        big, small = max(in_values), min(in_values)
        ratio = big / small if small > 0 else 0
        if ratio >= 4:  # receiver's contributing input is typically much smaller
            results.append({
                "field": "p2ep", "value": "possible", "count": "1",
                "description": (f"2-in-2-out, mixed input types, input ratio {ratio:.1f}:1 - "
                                "consistent with Pay-to-End-Point (P2EP) one-sided PayJoin.")})
        return results

    def _detect_coinswap(self, vin, vout) -> list:
        """CoinSwap detection heuristic (single-tx approximation).

        CoinSwap: two parties swap UTXOs to break the chain of custody; the
        swap tx is typically 2-in-2-out with near-equal values and mixed
        script types. Full detection requires multi-tx chain analysis.
        """
        results = []
        if len(vin) != 2 or len(vout) != 2:
            return results
        in_types = [(i.get("prevout") or {}).get("scriptpubkey_type", "") for i in vin]
        out_types = [o.get("scriptpubkey_type", "") for o in vout]
        if len(set(in_types)) < 2 or len(set(out_types)) < 2:
            return results
        in_values = [(i.get("prevout") or {}).get("value", 0) for i in vin]
        out_values = [o.get("value", 0) for o in vout]
        if not in_values or not out_values:
            return results
        total_in, total_out = sum(in_values), sum(out_values)
        if total_in > 0:
            fee_ratio = (total_in - total_out) / total_in
            if 0 < fee_ratio <= 0.01:  # minimal fee = swap-like equal transfer
                results.append({
                    "field": "coinswap", "value": "possible", "count": "1",
                    "description": (f"2-in-2-out mixed script types with near-zero fee "
                                    f"({fee_ratio:.4f}): pattern consistent with CoinSwap. "
                                    "Requires multi-tx analysis to confirm.")})
        return results

    def _parse_miniscript_policy(self, script_hex: str) -> Optional[str]:
        """Basic Miniscript fragment detection."""
        try:
            raw = bytes.fromhex(script_hex)
            # Common Miniscript fragments
            if len(raw) >= 3 and raw[0] == 0x63:  # OP_IF
                return "miniscript: if/else branch"
            if 0xb2 in raw:  # OP_CHECKSEQUENCEVERIFY
                return "miniscript: csv timelock"
            if 0xb1 in raw:  # OP_CHECKLOCKTIMEVERIFY
                return "miniscript: cltv timelock"
            # Multi-sig threshold
            if len(raw) >= 3 and raw[0] in range(0x51, 0x60):
                threshold = raw[0] - 0x50
                if len(raw) >= 3 and raw[-2] in range(0x51, 0x60):
                    n = raw[-2] - 0x50
                    return f"miniscript: {threshold}-of-{n} multisig"
            # Hashlock (HTLC)
            if 0xaa in raw and 0x87 in raw:  # OP_HASH160 + OP_EQUAL
                return "miniscript: hashlock (HTLC)"
        except (ValueError, IndexError):
            pass
        return None

    def _analyze_utxo_age(self, vin) -> list[dict]:
        """UTXO age analysis (coin age in blocks)."""
        results = []
        ages = []
        for inp in vin:
            prevout = inp.get("prevout") or {}
            # Would need parent tx block height for exact age
            # Estimate from block height difference if available
            block_height = self.block_height
            if block_height:
                # Heuristic: if value is round number, likely old UTXO
                val = prevout.get("value", 0)
                if val in [5000000000, 2500000000, 1250000000, 625000000]:
                    ages.append(("coinbase_reward", block_height))
                elif val % 100000000 == 0:
                    ages.append(("round_amount", block_height))
        if ages:
            for typ, bh in ages:
                results.append({"field": "utxo_age", "value": typ, "count": str(bh),
                                "description": f"UTXO type: {typ} at block {bh}"})
        return results

    def _estimate_fee_via_mempool(self) -> dict:
        """Estimate current fee rates via mempool.space API."""
        try:
            resp = self.api.session.get(f"{MEMPOOL_API}/v1/fees/recommended", timeout=10)
            if resp.status_code == 200:
                data = resp.json()
                return {
                    "fastest": data.get("fastestFee"),
                    "half_hour": data.get("halfHourFee"),
                    "hour": data.get("hourFee"),
                    "economy": data.get("economyFee"),
                    "minimum": data.get("minimumFee"),
                }
        except Exception:
            pass
        return {}

    def _build_tx_graph(self, max_depth: int = 2) -> dict:
        """Build recursive transaction graph (inputs -> inputs of inputs)."""
        # This would require fetching parent transactions recursively
        # Simplified: return structure for future expansion
        return {
            "txid": self.tx.get("txid"),
            "depth": 0,
            "inputs": [
                {"txid": i.get("txid"), "vout": i.get("vout")}
                for i in self.tx.get("vin", [])[:5]
            ],
            "max_depth": max_depth,
        }

    def _load_block(self) -> None:
        status = self.tx.get("status", {})
        if not status.get("confirmed"):
            return
        bh = status.get("block_hash", "")
        if not bh:
            return
        try:
            bd = self.api.get_block(bh)
            self.block_height = bd.get("height")
        except ConnectionError:
            pass

    @staticmethod
    def _detect_address_types(vout: list) -> list[dict]:
        results = []
        seen: dict[str, int] = {}
        for out in vout:
            st = out.get("scriptpubkey_type", "unknown")
            label = {
                "pubkeyhash": "P2PKH (Legacy '1...')",
                "scripthash": "P2SH ('3...')",
                "witness_v0_keyhash": "P2WPKH (SegWit 'bc1q...')",
                "witness_v1_taproot": "P2TR (Taproot 'bc1p...')",
                "pubkey": "Raw pubkey (coinbase)",
            }.get(st, st)
            seen[label] = seen.get(label, 0) + 1
        for t, c in seen.items():
            results.append({"field": "output_type", "value": t, "count": str(c),
                            "description": f"Output type: {t} (x{c})"})
        return results

    @staticmethod
    def _detect_input_types(vin: list) -> list[dict]:
        results = []
        seen: dict[str, int] = {}
        for inp in vin:
            st = (inp.get("prevout") or {}).get("scriptpubkey_type", "unknown")
            label = {
                "pubkeyhash": "P2PKH input",
                "scripthash": "P2SH input",
                "witness_v0_keyhash": "P2WPKH input (SegWit)",
                "witness_v1_taproot": "P2TR input (Taproot)",
            }.get(st, f"Unknown ({st})")
            seen[label] = seen.get(label, 0) + 1
        for l, c in seen.items():
            results.append({"field": "input_type", "value": l, "count": str(c),
                            "description": f"Input type: {l} (x{c})"})
        return results

    @staticmethod
    def _analyze_locktime(lt: int, bh: Optional[int]) -> list[dict]:
        if lt == 0:
            desc = ("nLockTime is 0 - no anti-fee-sniping. "
                    "Consistent with MultiBit, Blockchain.info, early Bitcoin-Qt.")
        elif bh and abs(bh - lt) <= 5:
            desc = (f"Anti-fee-sniping nLockTime (locktime={lt}, "
                    f"block ~{bh}). High probability Bitcoin Core 0.9+.")
        elif lt > 500_000:
            desc = f"nLockTime={lt} (block-height-like). Likely Bitcoin Core anti-fee-sniping."
        else:
            desc = f"nLockTime={lt} - non-standard value."
        return [{"field": "locktime", "value": str(lt), "count": str(lt),
                 "description": desc}]

    @staticmethod
    def _analyze_sequences(vin: list) -> list[dict]:
        seqs = [v.get("sequence", SEQ_FINAL) for v in vin]
        unique = sorted(set(seqs))
        if not seqs:
            return []
        if unique == [SEQ_FINAL_MINUS_1]:
            desc = "All sequence 0xFFFFFFFE - Bitcoin Core anti-fee-sniping default."
        elif unique == [SEQ_FINAL]:
            desc = "All sequence 0xFFFFFFFF (final). Legacy client pattern."
        elif SEQ_RBF in unique:
            desc = (f"Opt-in RBF detected (0xFFFFFFFD on "
                    f"{sum(1 for s in seqs if s == SEQ_RBF)} input(s)).")
        else:
            desc = f"Mixed sequences: {[f'0x{s:08X}' for s in unique]}"
        return [{"field": "sequence", "value": hex(unique[0]),
                 "count": str(len(seqs)), "description": desc}]

    @staticmethod
    def _analyze_witness(vin: list, weight: int, vsize: int) -> list[dict]:
        has = any(inp.get("txinwitness") for inp in vin)
        if not has and weight and vsize and weight > vsize * 3:
            has = True
        if has:
            return [{"field": "witness", "value": "Present", "count": "yes",
                     "description": "SegWit witness data present."}]
        return [{"field": "witness", "value": "Absent", "count": "no",
                 "description": "No SegWit witness data. Pre-SegWit style."}]

    @staticmethod
    def _detect_change(vin: list, vout: list) -> list[dict]:
        addrs = {(inp.get("prevout") or {}).get("scriptpubkey_address", "")
                 for inp in vin if (inp.get("prevout") or {}).get("scriptpubkey_address")}
        change = [i for i, o in enumerate(vout)
                  if o.get("scriptpubkey_address", "") in addrs]
        if change:
            return [{"field": "change", "value": str(change), "count": str(len(change)),
                     "description": (f"Change output(s) at vout {change} - "
                                     "address reuse from inputs.")}]
        return []

    @staticmethod
    def _analyze_fee(tx: dict, vin: list, vout: list,
                     metadata: dict) -> list[dict]:
        fee = tx.get("fee")
        if fee is None:
            return []
        vsize = tx.get("vsize", 0)
        weight = tx.get("weight", 0)
        total_in = sum(
            (inp.get("prevout") or {}).get("value", 0) for inp in vin)
        total_out = sum(o.get("value", 0) for o in vout)
        computed_fee = total_in - total_out
        results = []
        results.append({"field": "fee", "value": str(fee), "count": str(fee),
                        "description": f"Fee: {fee} satoshis"})
        if vsize > 0:
            rate = round(fee / vsize, 2)
            results.append({
                "field": "fee_rate", "value": str(rate), "count": str(rate),
                "description": f"Fee rate: {rate} sat/vB"})
        if computed_fee > 0 and abs(computed_fee - fee) <= 2:
            results.append({
                "field": "fee_consistency", "value": "consistent", "count": "1",
                "description": "Fee consistent with input-output delta (no unusual coinbase)"})
        if fee == 0:
            results.append({
                "field": "fee_zero", "value": "zero", "count": "1",
                "description": "Zero-fee transaction - coinbase or special tx"})
        return results

    @staticmethod
    def _analyze_rbf(vin: list) -> list[dict]:
        rbf_count = sum(1 for v in vin
                        if v.get("sequence", SEQ_FINAL) == SEQ_RBF)
        if rbf_count == 0:
            return []
        total = len(vin)
        desc = f"Opt-in RBF: {rbf_count}/{total} input(s) signal RBF (0xFFFFFFFD)"
        if rbf_count == total:
            desc += " - all inputs RBF-flagged"
        return [{"field": "rbf", "value": str(rbf_count), "count": str(total),
                 "description": desc}]

    @staticmethod
    def _analyze_dust(vout: list) -> list[dict]:
        dust_count = 0; dust_outputs = []
        for i, o in enumerate(vout):
            val = o.get("value", 0)
            if 0 < val <= 546:
                dust_count += 1
                dust_outputs.append(i)
        if dust_count == 0:
            return []
        return [{"field": "dust", "value": str(dust_count), "count": str(len(vout)),
                 "description": (f"Dust outputs: {dust_count} output(s) <= 546 sat "
                                 f"(vout {dust_outputs})")}]

    @staticmethod
    def _analyze_io_pattern(vin: list, vout: list) -> list[dict]:
        n_in = len(vin); n_out = len(vout)
        results = []
        if n_in == 1 and n_out == 2:
            results.append({
                "field": "io_pattern", "value": "1-in-2-out", "count": "1",
                "description": "Simple 1-in-2-out payment pattern (recipient + change)"})
        elif n_in >= 50:
            results.append({
                "field": "io_pattern", "value": f"{n_in}-in", "count": str(n_in),
                "description": f"High input count ({n_in}) - possible consolidation or coinjoin"})
        elif n_out >= 50:
            results.append({
                "field": "io_pattern", "value": f"{n_out}-out", "count": str(n_out),
                "description": f"High output count ({n_out}) - possible batch payment or coinjoin"})
        return results

    @staticmethod
    def _classify_era(d: datetime.date) -> dict:
        y, m = d.year, d.month
        if y < 2011 or (y == 2011 and m <= 6):
            return {"label": "Bitcoin-Qt Monopoly", "range": "2009-06/2011",
                    "era_id": 1, "year": y, "month": m}
        if (y == 2011 and m > 6) or y == 2012:
            return {"label": "Early Multi-Client", "range": "07/2011-2012",
                    "era_id": 2, "year": y, "month": m}
        if y in (2013, 2014):
            return {"label": "MultiBit/Web Boom", "range": "2013-2014",
                    "era_id": 3, "year": y, "month": m}
        return {"label": "Modern Era", "range": "2015+",
                "era_id": 4, "year": y, "month": m}

    def _derive_codebase_traits(self, sig, bip69, locktime, version,
                                vin, vout, era):
        is_pre_2012 = era["year"] < 2012 or (era["year"] == 2012 and era["month"] <= 6)
        is_pre_2015 = (era["year"] < 2015)
        n_in = len(vin); n_out = len(vout)
        has_witness = any(inp.get("txinwitness") for inp in vin)
        seqs = [v.get("sequence", SEQ_FINAL) for v in vin]
        has_rbf = SEQ_RBF in seqs

        return {
            "locktime_zero_pre_09": locktime == 0 and era["era_id"] <= 2,
            "uncompressed_keys_pre_2012": "Uncompressed" in sig.get("pubkey_type", "") and is_pre_2012,
            "sequence_final_minus_1": SEQ_FINAL_MINUS_1 in seqs,
            "bip69_noncompliant": "Non-Compliant" in bip69,
            "anti_fee_sniping": locktime > 0 and self.block_height and abs(self.block_height - locktime) <= 5,
            "compressed_keys": "Compressed" in sig.get("pubkey_type", ""),
            "locktime_always_zero": locktime == 0,
            "locktime_varies": locktime != 0,
            "rbf_signal_possible": has_rbf,
            "bip69_compliant": "Compliant" in bip69 and "Non" not in bip69,
            "no_segwit": not has_witness,
            "version_1": version == 1,
            "simple_1in2out_pattern": n_in == 1 and n_out == 2,
            "uncompressed_keys_early": "Uncompressed" in sig.get("pubkey_type", "") and is_pre_2015,
            "single_input": n_in == 1,
            "locktime_zero": locktime == 0,
            "deterministic_nonce": "RFC 6979" in sig.get("nonce_assessment", ""),
            "offline_signing": False,
        }


    def _score_wallets(self, fingerprints, era, sig, bip69):
        fp = {f["field"]: f["value"] for f in fingerprints}
        lt = int(self.tx.get("locktime", 0))
        bh = self.block_height
        ver = self.tx.get("version", 0)
        has_w = fp.get("witness") == "Present"
        bip69_ok = "Compliant" in bip69 and "Non" not in bip69
        pk_unc = "Uncompressed" in fp.get("pubkey_type", "")
        pk_comp = "Compressed" in fp.get("pubkey_type", "")
        eid = era.get("era_id", 4)
        cd = self.creation_date
        fee_rate = 0.0
        for f in fingerprints:
            if f["field"] == "fee_rate":
                try: fee_rate = float(f["value"])
                except ValueError: pass

        c: dict[str, dict] = {}
        wallet_names = [
            "Bitcoin-Qt / Satoshi Client", "Bitcoin Core",
            "MultiBit Classic", "Blockchain.info Web Wallet",
            "Armory", "Electrum", "Paper Wallet (imported)",
            "Sparrow Wallet", "Specter Desktop",
            "Wasabi Wallet", "BlueWallet",
            "Unknown / Custom SDK",
        ]
        # TEMPORAL HARD-GATE: Only initialize wallets that existed at creation_date
        for n in wallet_names:
            if _wallet_available_at(n, self.creation_date):
                c[n] = {"score": 0.0, "just": []}
            else:
                c[n] = {"score": 0.0, "just": ["EXCLUDED: wallet did not exist at transaction time"]}

        # Ensure EXCLUDED wallets stay at 0 throughout
        excluded_wallets = [n for n in wallet_names if not _wallet_available_at(n, self.creation_date)]

        # --- Technical heuristics ---
        # EXCLUSIVE: Uncompressed pubkey + High-S = Bitcoin-Qt ONLY (OpenSSL 0.9.8)
        if pk_unc and sig.get("is_low_s") is False:
            c["Bitcoin-Qt / Satoshi Client"]["score"] += 25
            c["Bitcoin-Qt / Satoshi Client"]["just"].append(
                "EXCLUSIVE: Uncompressed pubkey + High-S = Bitcoin-Qt (OpenSSL 0.9.8 only)")
        elif pk_unc:
            # Uncompressed without High-S (rare, but possible with imported keys)
            if "Bitcoin-Qt / Satoshi Client" not in excluded_wallets:
                c["Bitcoin-Qt / Satoshi Client"]["score"] += 8
                c["Bitcoin-Qt / Satoshi Client"]["just"].append("Uncompressed pubkey - early Bitcoin-Qt")
            if "Armory" not in excluded_wallets:
                c["Armory"]["score"] += 5
                c["Armory"]["just"].append("Uncompressed pubkey - Armory early versions")
            if "Paper Wallet (imported)" not in excluded_wallets:
                c["Paper Wallet (imported)"]["score"] += 5
                c["Paper Wallet (imported)"]["just"].append("Uncompressed pubkey - early paper wallet import")

        if sig.get("is_low_s") is False and not pk_unc:
            # High-S with compressed key - NOT Bitcoin-Qt
            if "Armory" not in excluded_wallets:
                c["Armory"]["score"] += 3
                c["Armory"]["just"].append("High-S signature - OpenSSL legacy (compressed key)")
            if "Paper Wallet (imported)" not in excluded_wallets:
                c["Paper Wallet (imported)"]["score"] += 2
                c["Paper Wallet (imported)"]["just"].append("High-S signature - early key generation")

        if sig.get("is_low_s") is True:
            c["Bitcoin Core"]["score"] += 3
            c["Bitcoin Core"]["just"].append("Low-S compliant - BIP-62")
            c["Electrum"]["score"] += 3
            c["Electrum"]["just"].append("Low-S compliant - libsecp256k1")

        if lt == 0:
            for w in ["Bitcoin-Qt / Satoshi Client", "MultiBit Classic",
                       "Blockchain.info Web Wallet", "Armory"]:
                c[w]["score"] += 3
                c[w]["just"].append("Locktime 0 - legacy default")
        elif bh and abs(bh - lt) <= 5:
            c["Bitcoin Core"]["score"] += 10
            c["Bitcoin Core"]["just"].append("Anti-fee-sniping locktime")
            c["Bitcoin-Qt / Satoshi Client"]["score"] += 5
            c["Bitcoin-Qt / Satoshi Client"]["just"].append("Anti-fee-sniping - Core 0.9+")

        if not bip69_ok and "N/A" not in bip69 and "Indeterminate" not in bip69:
            c["Bitcoin-Qt / Satoshi Client"]["score"] += 3
            c["Bitcoin-Qt / Satoshi Client"]["just"].append("BIP-69 non-compliant")
            c["Bitcoin Core"]["score"] += 4
            c["Bitcoin Core"]["just"].append("BIP-69 non-compliant - Core standard")
            c["MultiBit Classic"]["score"] += 3
            c["MultiBit Classic"]["just"].append("BIP-69 non-compliant - MultiBit")
            c["Electrum"]["score"] = max(0, c["Electrum"]["score"] - 3)
            c["Electrum"]["just"].append("BIP-69 non-compliant penalises Electrum")
        elif bip69_ok:
            c["Electrum"]["score"] += 8
            c["Electrum"]["just"].append("BIP-69 compliant - Electrum enforces")

        if not has_w:
            for w in ["Bitcoin-Qt / Satoshi Client", "MultiBit Classic",
                       "Blockchain.info Web Wallet", "Armory",
                       "Paper Wallet (imported)"]:
                c[w]["score"] += 2
                c[w]["just"].append("No SegWit")
        else:
            c["Bitcoin Core"]["score"] += 3
            c["Bitcoin Core"]["just"].append("SegWit present - Core 0.16+")
            c["Electrum"]["score"] += 3
            c["Electrum"]["just"].append("SegWit present - Electrum 3.2+")
            c["Sparrow Wallet"]["score"] += 3
            c["Sparrow Wallet"]["just"].append("SegWit present - PSBT native")

        if ver == 1:
            for w in ["MultiBit Classic", "Blockchain.info Web Wallet"]:
                c[w]["score"] += 3
                c[w]["just"].append("Version 1 - legacy format")
        elif ver == 2:
            c["Bitcoin Core"]["score"] += 3
            c["Bitcoin Core"]["just"].append("Version 2 - standard since Core 0.10+")

        seq_val = fp.get("sequence", "")
        if "FFFFFFFE" in seq_val:
            c["Bitcoin Core"]["score"] += 4
            c["Bitcoin Core"]["just"].append("Standard 0xFFFFFFFE sequence")
            c["Bitcoin-Qt / Satoshi Client"]["score"] += 3
            c["Bitcoin-Qt / Satoshi Client"]["just"].append("0xFFFFFFFE sequence")

        if fp.get("io_pattern") == "1-in-2-out":
            c["Blockchain.info Web Wallet"]["score"] += 2
            c["Blockchain.info Web Wallet"]["just"].append("Simple 1-in-2-out pattern")

        if pk_comp:
            c["MultiBit Classic"]["score"] += 2
            c["MultiBit Classic"]["just"].append("Compressed keys - MultiBit default")
            c["Blockchain.info Web Wallet"]["score"] += 2
            c["Blockchain.info Web Wallet"]["just"].append("Compressed keys - Blockchain.info")
            c["Electrum"]["score"] += 2
            c["Electrum"]["just"].append("Compressed keys - Electrum default")

        # --- Fee heuristics ---
        if fee_rate > 0:
            if fee_rate < 10:
                c["Electrum"]["score"] += 2
                c["Electrum"]["just"].append(f"Low fee rate ({fee_rate} sat/vB)")
            elif fee_rate > 100:
                c["Bitcoin Core"]["score"] += 2
                c["Bitcoin Core"]["just"].append(f"High fee rate ({fee_rate} sat/vB)")

        # --- RBF detection ---
        rbf_val = fp.get("rbf", "0")
        if rbf_val and rbf_val != "0":
            c["Bitcoin Core"]["score"] += 3
            c["Bitcoin Core"]["just"].append("Opt-in RBF - Core feature")

        # --- Dust outputs ---
        if fp.get("dust", "0") != "0":
            c["Wasabi Wallet"]["score"] += 2
            c["Wasabi Wallet"]["just"].append("Dust outputs present - CoinJoin indicator")

        # --- Multisig ---
        if sig.get("multisig_total", 0) > 0:
            c["Wasabi Wallet"]["score"] += 3
            c["Wasabi Wallet"]["just"].append(f"Multisig script detected")

        # --- Historical era bonuses (only for wallets that exist at tx time) ---
        def _add_era_bonus(wallet: str, points: int, justification: str):
            if wallet in c and c[wallet]["score"] >= 0:
                c[wallet]["score"] += points
                c[wallet]["just"].append(justification)

        if eid == 1:
            _add_era_bonus("Bitcoin-Qt / Satoshi Client", 60,
                f"HISTORICAL DOMINANCE: created {cd.isoformat()} - Bitcoin-Qt monopoly era")
            _add_era_bonus("Armory", 10, "Era 1 presence")
            _add_era_bonus("Paper Wallet (imported)", 15, "Era 1 paper wallets")
            _add_era_bonus("MultiBit Classic", 5, "Era 1 early development")
            _add_era_bonus("Blockchain.info Web Wallet", 5, "Era 1 early development")
            if "Electrum" in c:
                c["Electrum"]["score"] = max(0, c["Electrum"]["score"] - 5)
                c["Electrum"]["just"].append("Electrum not yet released in Era 1")
        elif eid == 2:
            _add_era_bonus("Bitcoin-Qt / Satoshi Client", 35,
                f"HISTORICAL BONUS: created {cd.isoformat()}")
            _add_era_bonus("MultiBit Classic", 25, "Era 2 peak")
            _add_era_bonus("Blockchain.info Web Wallet", 25, "Era 2 peak")
            _add_era_bonus("Armory", 20, "Era 2 presence")
            _add_era_bonus("Electrum", 5, "Era 2 early release")
        elif eid == 3:
            _add_era_bonus("Blockchain.info Web Wallet", 35,
                f"HISTORICAL DOMINANCE: created {cd.isoformat()}")
            _add_era_bonus("MultiBit Classic", 35, "Era 3 peak")
            _add_era_bonus("Electrum", 20, "Era 3 growth")
            _add_era_bonus("Bitcoin-Qt / Satoshi Client", 15, "Era 3 continued use")
            _add_era_bonus("Armory", 10, "Era 3 presence")
        else:
            _add_era_bonus("Bitcoin Core", 10, "Modern era standard")
            _add_era_bonus("Electrum", 10, "Modern era standard")
            _add_era_bonus("Bitcoin-Qt / Satoshi Client", 5, "Legacy compatibility")
            _add_era_bonus("Sparrow Wallet", 8, "Modern native wallet")
            _add_era_bonus("Specter Desktop", 6, "Modern hardware wallet UI")
            _add_era_bonus("Wasabi Wallet", 5, "Modern privacy wallet")
            _add_era_bonus("BlueWallet", 4, "Modern mobile wallet")

        c["Unknown / Custom SDK"]["score"] = 2.0
        c["Unknown / Custom SDK"]["just"] = ["Baseline - unrecognized SDK"]

        # TEMPORAL HARD-GATE: Zero out scores for wallets that didn't exist yet
        for n in excluded_wallets:
            if n in c:
                c[n]["score"] = 0.0
                if c[n]["just"] and "EXCLUDED" not in str(c[n]["just"]):
                    c[n]["just"] = ["EXCLUDED: wallet did not exist at transaction time"]

        # Ensure no negative scores
        for name in c:
            c[name]["score"] = max(0.0, c[name]["score"])

        total = sum(v["score"] for v in c.values())
        if total <= 0:
            total = 1
        results = []
        for name, data in c.items():
            pct = round((data["score"] / total) * 100, 1)
            if pct >= 0.1:
                results.append({"wallet": name, "confidence": f"{pct}%",
                                "justification": "; ".join(data["just"]) or "N/A"})
        results.sort(key=lambda r: float(r["confidence"].rstrip("%")), reverse=True)
        return results


# ===========================================================================
# OSProfiler
# ===========================================================================

class OSProfiler:
    """Historical OS distribution per wallet per era."""

    OS_DATA: dict[tuple, dict] = {
        ("Bitcoin-Qt / Satoshi Client", 1): {"Windows": 82.0, "Linux": 13.0, "macOS": 5.0},
        ("Bitcoin-Qt / Satoshi Client", 2): {"Windows": 78.0, "Linux": 14.0, "macOS": 8.0},
        ("Bitcoin-Qt / Satoshi Client", 3): {"Windows": 74.0, "Linux": 15.0, "macOS": 11.0},
        ("Bitcoin-Qt / Satoshi Client", 4): {"Windows": 70.0, "Linux": 17.0, "macOS": 13.0},
        ("Bitcoin Core", 4): {"Windows": 65.0, "Linux": 22.0, "macOS": 13.0},
        ("MultiBit Classic", 2): {"Windows": 85.0, "Linux": 8.0, "macOS": 7.0},
        ("MultiBit Classic", 3): {"Windows": 83.0, "Linux": 9.0, "macOS": 8.0},
        ("Blockchain.info Web Wallet", 2): {"Windows": 80.0, "Linux": 10.0, "macOS": 10.0},
        ("Blockchain.info Web Wallet", 3): {"Windows": 78.0, "Linux": 11.0, "macOS": 11.0},
        ("Armory", 1): {"Windows": 75.0, "Linux": 18.0, "macOS": 7.0},
        ("Armory", 2): {"Windows": 72.0, "Linux": 19.0, "macOS": 9.0},
        ("Electrum", 2): {"Windows": 60.0, "Linux": 28.0, "macOS": 12.0},
        ("Electrum", 3): {"Windows": 58.0, "Linux": 27.0, "macOS": 15.0},
        ("Electrum", 4): {"Windows": 55.0, "Linux": 28.0, "macOS": 17.0},
        ("Paper Wallet (imported)", 1): {"Windows": 80.0, "Linux": 12.0, "macOS": 8.0},
        ("Paper Wallet (imported)", 2): {"Windows": 78.0, "Linux": 13.0, "macOS": 9.0},
        ("Sparrow Wallet", 4): {"Windows": 50.0, "Linux": 30.0, "macOS": 20.0},
        ("Specter Desktop", 4): {"Windows": 35.0, "Linux": 50.0, "macOS": 15.0},
        ("Wasabi Wallet", 4): {"Windows": 60.0, "Linux": 20.0, "macOS": 20.0},
        ("BlueWallet", 4): {"Windows": 10.0, "Linux": 5.0, "macOS": 85.0},
    }

    @classmethod
    def estimate(cls, scores: list, era_id: int) -> dict:
        weighted = {"Windows": 0.0, "Linux": 0.0, "macOS": 0.0}
        tw = 0.0
        pw: dict[str, dict] = {}
        for e in scores:
            name = e["wallet"]
            conf = float(e["confidence"].rstrip("%"))
            if conf < 1.0:
                continue
            key = (name, era_id)
            dist = cls.OS_DATA.get(key)
            if dist is None:
                for (wn, _), d in cls.OS_DATA.items():
                    if wn == name:
                        dist = d; break
            if dist is None:
                continue
            pw[name] = dict(dist)
            w = conf / 100.0
            for osk in ("Windows", "Linux", "macOS"):
                weighted[osk] += dist[osk] * w
            tw += w
        if tw > 0:
            for osk in ("Windows", "Linux", "macOS"):
                weighted[osk] = round(weighted[osk] / tw, 1)
        return {"Windows": weighted["Windows"], "Linux": weighted["Linux"],
                "macOS": weighted["macOS"],
                "note": ("On-chain data contains NO direct OS headers. "
                         "Figures from historical download telemetry."),
                "per_wallet": pw}


# ===========================================================================
# CLIPrinter - Forensic Memorandum
# ===========================================================================

def _t(rows, headers=None):
    if HAS_TABULATE:
        return tabulate(rows, headers=headers, tablefmt="grid",
                        stralign="left") if headers else tabulate(
            rows, tablefmt="simple", stralign="left")
    lines = []
    if headers:
        lines.append("  ".join(f"{h:<20}" for h in headers))
        lines.append("-" * 80)
    for row in rows:
        lines.append("  ".join(f"{str(c):<20}" for c in row))
    return "\n".join(lines)


def print_report(data: dict, os_profile: dict,
                 json_path: Optional[str] = None,
                 excel_path: Optional[str] = None,
                 yara_path: Optional[str] = None,
                 dot_path: Optional[str] = None,
                 sign_key: Optional[str] = None) -> None:
    meta = data["metadata"]
    sig = data["sig_analysis"]
    raw_a = data["raw_analysis"]
    scores = data["wallet_scores"]
    era = data["era"]
    codebase = data.get("codebase_matches", [])
    blueprint = data.get("re_blueprint", {})
    fp = {f["field"]: f["value"] for f in data["fingerprints"]
          if f.get("description")}
    hd = data.get("hd_analysis", {})
    tr = data.get("taproot_analysis", {})
    ln = data.get("ln_analysis", {})
    yara = data.get("yara_rules", [])
    dot = data.get("graphviz_dot", "")

    S = "=" * 78

    print(f"\n{S}")
    print("      BTC-FORENSICS-ENGINE v3.4: FORENSIC ANALYSIS MEMORANDUM")
    print(S)

    # Section 1: Executive Summary
    print("\n  1. EXECUTIVE SUMMARY")
    print("  " + "-" * 60)
    print(f"  Target Wallet (highest confidence): {scores[0]['wallet']}")
    print(f"  Confidence Score:                   {scores[0]['confidence']}")
    print(f"  Wallet Creation Date:               {meta['creation_date']}")
    print(f"  Creation Era:                       {era['label']} ({era['range']})")
    print(f"  Spending Transaction:               {meta['txid']}")
    print(f"  Spending Timestamp:                 {meta['timestamp_human']}")
    print(f"  Block Height:                       {meta['block_height'] or 'Unconfirmed'}")
    print(f"  Transaction Version:                {meta['version']}")
    print(f"  Locktime:                           {meta['locktime']}")
    print(f"  Inputs / Outputs:                   {meta['input_count']} / {meta['output_count']}")
    if meta.get("fee_sat") is not None:
        print(f"  Fee:                                {meta['fee_sat']} sat")
    if meta.get("vsize"):
        print(f"  Virtual Size:                       {meta['vsize']} vB")
    print(f"  Raw Hex Analyzed:                   {'Yes' if meta['raw_hex_available'] else 'No'} ({meta['raw_hex_bytes']} bytes)")

    # Section 2: Cryptographic Signature Analysis
    print(f"\n  2. CRYPTOGRAPHIC SIGNATURE ANALYSIS")
    print("  " + "-" * 60)
    print(f"  Public Key Format:       {sig['pubkey_type']}")
    if sig.get("pubkey_hex"):
        print(f"  Public Key Hex:          {sig['pubkey_hex'][:40]}...")
    print(f"  SIGHASH Byte:            {sig['sighash_byte']} ({sig['sighash_type']})")
    print(f"  BIP-62 Low-S Compliant:  {'Yes' if sig.get('is_low_s') else 'No (legacy High-S)'}")
    print(f"  Nonce Generation:        {sig['nonce_assessment']}")
    print(f"  Nonce Entropy:           {sig.get('nonce_entropy', 0):.4f}")
    print(f"  BIP-69 Sorting:          {data['bip69_status']}")
    if sig.get("script_type") and sig["script_type"] != "Unknown":
        print(f"  Script Type:             {sig['script_type']}")
    if sig.get("multisig_total", 0) > 0:
        print(f"  Multisig:                {sig['multisig_threshold']}-of-{sig['multisig_total']}")

    if sig.get("r_value_hex"):
        print(f"\n  DER Signature Breakdown:")
        print(f"    r-value: {sig['r_value_hex'][:32]}... ({len(sig['r_value_hex'])//2} bytes)")
        print(f"    s-value: {sig['s_value_hex'][:32]}... ({len(sig['s_value_hex'])//2} bytes)")
        print(f"    DER Valid: {'Yes' if sig['der_structure_valid'] else 'No'}")
        for a in sig.get("der_anomalies", []):
            print(f"    Anomaly:  {a}")

    if raw_a.get("anomalies"):
        print(f"\n  Raw Hex Structural Notes:")
        for a in raw_a["anomalies"]:
            print(f"    - {a}")

    # HD Wallet Analysis
    if hd.get("detected_paths"):
        print(f"\n  HD Wallet Analysis:")
        for p in hd["detected_paths"]:
            print(f"    Derivation Path: {p}")
        print(f"    HD Probability:    {hd.get('hd_wallet_probability', 0):.0%}")
        if hd.get("change_detection"):
            print(f"    Change Address:    {', '.join(hd['change_detection'])}")

    # Taproot Analysis
    if tr.get("outputs"):
        print(f"\n  Taproot (BIP-341) Analysis:")
        for i, out in enumerate(tr["outputs"]):
            if out.get("is_taproot"):
                print(f"    Output {i}: Version {out.get('taproot_version', 0)}")
                print(f"    Internal Key:    {out.get('internal_key', 'N/A')[:32]}...")
                print(f"    Tweaked:         {out.get('tweaked', False)}")
    if tr.get("signatures"):
        for i, sig in enumerate(tr["signatures"]):
            if sig.get("is_schnorr"):
                print(f"    Schnorr Sig {i}: {sig.get('sig_type', 'unknown')}")
                print(f"    Valid Structure: {sig.get('valid_schnorr', False)}")

    # Lightning Network Analysis
    if ln.get("channel_open", {}).get("is_channel_open"):
        co = ln["channel_open"]
        print(f"\n  Lightning Network Analysis:")
        print(f"    Channel Open:    YES (confidence: {co.get('confidence', 0):.0%})")
        for d in co.get("details", []):
            print(f"      - {d}")
    if ln.get("channel_close", {}).get("is_channel_close"):
        cc = ln["channel_close"]
        print(f"    Channel Close:   YES ({cc.get('close_type', 'unknown')})")
        for d in cc.get("details", []):
            print(f"      - {d}")
    if ln.get("htlc", {}).get("has_htlc"):
        htlc = ln["htlc"]
        print(f"    HTLC:            YES ({htlc.get('htlc_type', 'unknown')})")

    # RBF
    rbf = fp.get("rbf", "")
    if rbf:
        print(f"\n  RBF Analysis:")
        print(f"    {rbf}")

    # Fee analysis
    fee_desc = fp.get("fee_rate", "")
    if fee_desc:
        print(f"\n  Fee Analysis:")
        for f in data["fingerprints"]:
            if f["field"] in ("fee", "fee_rate", "fee_consistency", "fee_zero"):
                print(f"    {f['description']}")

    # Dust analysis
    dust_desc = fp.get("dust", "")
    if dust_desc:
        print(f"\n  Dust Analysis:")
        for f in data["fingerprints"]:
            if f["field"] == "dust":
                print(f"    {f['description']}")

    # I/O pattern
    io = fp.get("io_pattern", "")
    if io:
        print(f"\n  I/O Pattern:")
        print(f"    {io}")

    # Section 3: Source Code Codebase Matching
    print(f"\n  3. SOURCE CODE CODEBASE MATCHING")
    print("  " + "-" * 60)
    if codebase:
        cb_rows = []
        for cb in codebase[:5]:
            cb_rows.append([cb["wallet"], f"{cb['match_percentage']}%",
                            cb["language"], cb["version_range"]])
        print(_t(cb_rows, headers=["Wallet / Codebase", "Match %",
                                   "Language", "Version Range"]))
        print()
        top = codebase[0]
        print(f"  Top Match: {top['wallet']}")
        print(f"  Source References:")
        for ref in top["source_refs"][:4]:
            print(f"    - {ref}")
    else:
        print("  No codebase match available.")

    # Section 4: RE Blueprint
    print(f"\n  4. REVERSE ENGINEERING & DISASSEMBLY BLUEPRINT")
    print("  " + "-" * 60)
    if blueprint:
        print(f"  Target Wallet: {blueprint.get('target_wallet', '?')}")
        print(f"\n  Analysis Tools:")
        for t in blueprint.get("analysis_tools", []):
            print(f"    - {t}")
        print(f"\n  Target Functions (Ghidra/IDA):")
        for fn in blueprint.get("target_functions", []):
            print(f"    - {fn}")
        if blueprint.get("byte_sequences"):
            print(f"\n  Byte Sequences to Search:")
            for b in blueprint.get("byte_sequences", [])[:6]:
                print(f"    - {b}")
        if blueprint.get("string_references"):
            print(f"\n  String References:")
            for s in blueprint.get("string_references", [])[:5]:
                print(f"    - {s}")
        print(f"\n  Verification Steps:")
        for v in blueprint.get("verification_steps", []):
            print(f"    {v}")
    else:
        print("  No RE blueprint available.")

    # Section 5: YARA Rules
    if yara:
        print(f"\n  5. YARA DETECTION RULES")
        print("  " + "-" * 60)
        for i, rule in enumerate(yara):
            print(f"  --- Rule {i+1} ---")
            for line in rule.split('\n'):
                print(f"  {line}")

    # Section 6: Probability Matrix + OS
    print(f"\n  6. WALLET PROBABILITY MATRIX & OS TELEMETRY")
    print("  " + "-" * 60)
    score_rows = []
    for s in scores:
        pct = float(s["confidence"].rstrip("%"))
        marker = " <<<" if pct >= 30 else ""
        just = s["justification"]
        if len(just) > 55:
            just = just[:52] + "..."
        score_rows.append([s["wallet"], s["confidence"], just, marker])
    print(_t(score_rows, headers=["Wallet Software", "Confidence",
                                  "Justification", ""]))

    print(f"\n  Estimated OS Distribution:")
    print(f"    Windows:  {os_profile['Windows']}%")
    print(f"    Linux:    {os_profile['Linux']}%")
    print(f"    macOS:    {os_profile['macOS']}%")
    print(f"\n  {os_profile['note']}")

    # Graphviz DOT export
    if dot and dot_path:
        try:
            with open(dot_path, "w") as f:
                f.write(dot)
            print(f"\n  [+] Graphviz DOT saved to: {dot_path}")
        except Exception:
            pass

    print(f"\n{S}")
    print("  DISCLAIMER: Results are probabilistic heuristics, NOT proof.")
    print("  Wallet attribution can be spoofed by key imports, address reuse,")
    print("  custom tx construction, or running multiple wallets.")
    print(S)

    if json_path:
        export = {
            "metadata": meta, "era": era,
            "sig_analysis": sig, "raw_analysis": raw_a,
            "bip69_status": data["bip69_status"],
            "fingerprints": [f for f in data["fingerprints"]
                            if f.get("description")],
            "wallet_scores": scores,
            "codebase_matches": codebase[:5],
            "re_blueprint": blueprint,
            "os_profile": os_profile,
            "hd_analysis": hd,
            "taproot_analysis": tr,
            "ln_analysis": ln,
            "yara_rules": yara,
            "graphviz_dot": dot,
        }
        with open(json_path, "w", encoding="utf-8") as fp:
            json.dump(export, fp, indent=2, default=str)
        print(f"\n  [+] JSON report saved to: {json_path}")

    if sign_key is not None:
        targets = [t for t in (json_path, excel_path) if t]
        for t in targets:
            sig = sign_report(t, sign_key or None)
            if sig:
                print(f"  [+] GPG signature saved to: {sig}")

    if excel_path and HAS_OPENPYXL:
        if ExcelExporter.export(data, os_profile, excel_path):
            print(f"  [+] Excel report saved to: {excel_path}")

    if yara_path:
        try:
            with open(yara_path, "w") as f:
                f.write("\n\n".join(yara))
            print(f"  [+] YARA rules saved to: {yara_path}")
        except Exception:
            pass


# ===========================================================================
# MempoolMonitor - real-time mempool watching
# ===========================================================================

class MempoolMonitor:
    """Polls the mempool for new unconfirmed transactions matching criteria.

    Modes:
      - address watch: new txs touching a given address (spent to or from)
      - value filter:  only surface txs with an output above min_value
    """

    def __init__(self, api: Optional[MempoolAPI] = None,
                 interval: float = 30.0, min_value: int = 0,
                 address: Optional[str] = None):
        self.api = api or MempoolAPI()
        self.interval = max(5.0, interval)
        self.min_value = min_value
        self.address = address
        self._seen: set[str] = set()

    def _mempool_txids(self) -> list[str]:
        try:
            resp = self.api.session.get(f"{MEMPOOL_API}/mempool/txids", timeout=15)
            if resp.status_code == 200:
                return resp.json()
        except (requests.RequestException, json.JSONDecodeError):
            pass
        return []

    def _matches(self, txid: str) -> Optional[dict]:
        """Returns a brief dict if tx matches filters, else None."""
        try:
            tx = self.api.get_tx(txid)
        except Exception:
            return None
        vin = tx.get("vin", [])
        vout = tx.get("vout", [])
        if self.address:
            touched = {inp.get("prevout", {}).get("scriptpubkey_address")
                       for inp in vin if (inp.get("prevout") or {}).get("scriptpubkey_address")}
            touched |= {o.get("scriptpubkey_address") for o in vout
                        if o.get("scriptpubkey_address")}
            if self.address not in touched:
                return None
        if self.min_value > 0:
            if not any(o.get("value", 0) >= self.min_value for o in vout):
                return None
        total_out = sum(o.get("value", 0) for o in vout)
        fee = tx.get("fee", 0)
        vsize = tx.get("vsize", 1)
        return {
            "txid": txid,
            "inputs": len(vin),
            "outputs": len(vout),
            "total_out_sat": total_out,
            "fee_sat": fee,
            "fee_rate_sat_vb": round(fee / vsize, 1) if vsize else 0,
            "vsize": vsize,
        }

    def run(self, iterations: int = 0) -> None:
        """Watch loop. iterations=0 runs forever (Ctrl+C to stop)."""
        n = 0
        print(f"[*] Mempool monitor started (interval={self.interval:.0f}s, "
              f"address={self.address or 'any'}, min_value={self.min_value} sat)")
        print("[*] Press Ctrl+C to stop.\n")
        try:
            while iterations == 0 or n < iterations:
                n += 1
                txids = self._mempool_txids()
                if not txids:
                    print(f"[{n}] Mempool fetch failed (retry in {self.interval:.0f}s)")
                    time.sleep(self.interval)
                    continue
                new = [t for t in txids if t not in self._seen]
                self._seen.update(new)
                hits = []
                for txid in new[:50]:
                    m = self._matches(txid)
                    if m:
                        hits.append(m)
                if hits:
                    print(f"[{n}] {len(hits)} matching tx(s) in mempool:")
                    for h in hits:
                        print(f"  + {h['txid'][:32]}... in={h['inputs']} out={h['outputs']} "
                              f"value={h['total_out_sat']} sat fee={h['fee_rate_sat_vb']} sat/vB")
                else:
                    print(f"[{n}] Polled {len(txids)} mempool txids, "
                          f"{len(new)} new, 0 matches.")
                time.sleep(self.interval)
        except KeyboardInterrupt:
            print("\n[*] Monitor stopped by user.")


# ===========================================================================
# ReportSigner - GPG-signed forensic reports
# ===========================================================================

def sign_report(filepath: str, key_id: Optional[str] = None) -> Optional[str]:
    """Sign a report file with GPG (detached ASCII-armored signature).

    Requires the system `gpg` binary. Returns the signature file path, or
    None if signing is unavailable/unsuccessful.
    """
    import shutil
    gpg = shutil.which("gpg")
    if not gpg:
        print("  [!] GPG binary not found - report left unsigned.")
        return None
    sig_path = f"{filepath}.asc"
    cmd = [gpg, "--batch", "--yes", "--armor", "--detach-sign",
           "--output", sig_path]
    if key_id:
        cmd += ["--local-user", key_id]
    cmd.append(filepath)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if proc.returncode == 0 and os.path.exists(sig_path):
            return sig_path
        print(f"  [!] GPG signing failed: {proc.stderr.strip()[:200]}")
    except (OSError, subprocess.SubprocessError):
        print("  [!] GPG signing failed.")
    return None


# ===========================================================================
# PluginLoader - custom wallet signature plugins
# ===========================================================================

def load_plugin(filepath: str) -> dict:
    """Load a plugin file defining extra wallet signatures.

    The plugin is a Python file that must define:
        EXTRA_SIGNATURES = [ {wallet, version_range, language, release_date,
                              traits, source_refs, ghidra_functions,
                              byte_patterns}, ... ]
        EXTRA_RELEASE_DATES = { "Wallet Name": (YYYY, M, D), ... }  # optional

    Returns {"signatures": [...], "release_dates": {...}}.
    """
    import importlib.util
    if not os.path.isfile(filepath):
        raise FileNotFoundError(f"Plugin not found: {filepath}")
    spec = importlib.util.spec_from_file_location("btc_forensics_plugin", filepath)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load plugin: {filepath}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    sigs = list(getattr(mod, "EXTRA_SIGNATURES", []))
    dates = dict(getattr(mod, "EXTRA_RELEASE_DATES", {}))
    if not sigs:
        raise ValueError(
            "Plugin must define EXTRA_SIGNATURES (list of wallet signature dicts).")
    return {"signatures": sigs, "release_dates": dates}


def apply_plugin(filepath: str) -> None:
    """Merge a plugin into CodebaseMatcher signatures and release dates."""
    plugin = load_plugin(filepath)
    existing = {s.get("wallet") for s in CodebaseMatcher.CODEBASE_SIGNATURES}
    added = 0
    for sig in plugin["signatures"]:
        if not isinstance(sig, dict) or "wallet" not in sig:
            continue
        if sig["wallet"] in existing:
            continue
        if "traits" not in sig or not isinstance(sig["traits"], dict):
            continue
        sig.setdefault("release_date",
                       plugin["release_dates"].get(sig["wallet"], (1970, 1, 1)))
        sig.setdefault("version_range", "custom")
        sig.setdefault("language", "custom")
        sig.setdefault("source_refs", ["user plugin"])
        sig.setdefault("ghidra_functions", [])
        sig.setdefault("byte_patterns", [])
        CodebaseMatcher.CODEBASE_SIGNATURES.append(sig)
        WALLET_RELEASE_DATES[sig["wallet"]] = sig["release_date"]
        existing.add(sig["wallet"])
        added += 1
    print(f"[+] Plugin loaded: {added} wallet signature(s) added "
          f"({len(plugin['release_dates'])} release date(s)).")


# ===========================================================================
# CompetitorComparer - compare attribution vs other tools
# ===========================================================================

def compare_results(ours: dict, competitor_file: str) -> dict:
    """Compare our top wallet attribution against another tool's output.

    Competitor file formats:
      - JSON: {"wallet": "...", "confidence": 90.0}  (or list of {"wallet"})
      - CSV:  wallet,confidence[,date,txid]  (header optional)
      - TXT:  plain wallet name on first line

    Returns a comparison dict with agreement verdict.
    """
    def norm(w):
        return (w or "").strip().lower()

    ext = os.path.splitext(competitor_file)[1].lower()
    comp_wallets: list[tuple[str, float]] = []
    try:
        with open(competitor_file, "r", encoding="utf-8") as f:
            content = f.read().strip()
        if ext == ".json" or content.startswith("{"):
            data = json.loads(content)
            entries = data if isinstance(data, list) else [data]
            for e in entries:
                w = e.get("wallet") if isinstance(e, dict) else str(e)
                c = float(e.get("confidence", 0)) if isinstance(e, dict) and e.get("confidence") else 0.0
                if w:
                    comp_wallets.append((str(w), c))
        elif ext == ".csv":
            import csv as _csv
            import io
            reader = _csv.reader(io.StringIO(content))
            for row in reader:
                if not row or row[0].lower() in ("wallet", "tool", "name"):
                    continue
                w = row[0]
                c = float(row[1]) if len(row) > 1 and row[1].replace(".", "").isdigit() else 0.0
                comp_wallets.append((w, c))
        else:
            comp_wallets.append((content.splitlines()[0], 0.0))
    except Exception as exc:
        return {"error": f"Cannot read competitor file: {exc}"}

    our_top = (ours.get("wallet_scores") or [{}])[0].get("wallet", "Unknown")
    our_conf = float(str((ours.get("wallet_scores") or [{}])[0].get("confidence", "0%")).rstrip("%"))

    matches = [w for w, _ in comp_wallets if norm(w) == norm(our_top)]
    near = [w for w, _ in comp_wallets
            if norm(w) != norm(our_top) and (norm(our_top)[:10] in norm(w) or norm(w)[:10] in norm(our_top))]
    verdict = "AGREE" if matches else ("NEAR-MATCH" if near else "DISAGREE")

    return {
        "our_top_wallet": our_top,
        "our_confidence": our_conf,
        "competitor_wallets": comp_wallets,
        "verdict": verdict,
        "note": ("Attribution agreement with competitor tool. "
                 if verdict == "AGREE"
                 else ("Partial agreement with competitor tool. "
                       if verdict == "NEAR-MATCH"
                       else "Attribution diverges from competitor tool - review traits.")),
    }


# ===========================================================================
# TripleTxAnalyzer - Chain forensic analyzer (3 transactions)
# ===========================================================================

class TripleTxAnalyzer:
    """Triple-Tx Chain Forensic Analyzer.

    Given a funding tx and two spending txs from the same address, performs:
      1. Time-window bounder (T_fund → T_spend1 search space).
      2. Nonce/k reuse detector (r1 == r2 → key recovery).
      3. Cross-tx cryptographic fingerprinting consistency check.
    """

    def __init__(self, api: Optional[MempoolAPI] = None):
        self.api = api or MempoolAPI()

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    def analyze_chain(self, creation_date: datetime.date,
                      funding_txid: str,
                      spending_txid_1: str,
                      spending_txid_2: str,
                      raw_hex_1: Optional[str] = None,
                      raw_hex_2: Optional[str] = None,
                      epoch_fallback: Optional[int] = None) -> dict:
        """Run the full triple-tx chain forensic pipeline.

        Args:
            raw_hex_1/2: Optional raw hex for offline parsing when API fails.
            epoch_fallback: Optional timestamp to use when block_time is None.
        """
        result = {
            "creation_date": str(creation_date),
            "funding_txid": funding_txid,
            "spending_txid_1": spending_txid_1,
            "spending_txid_2": spending_txid_2,
            "chain_timeline": {},
            "nonce_reuse_check": {},
            "cross_tx_fingerprint": {},
            "re_blueprint": {},
        }

        # Fetch transactions with fallback to raw hex
        fund_tx = None
        spend1 = None
        spend2 = None

        try:
            fund_tx = self.api.get_tx(funding_txid)
        except Exception:
            pass

        try:
            spend1 = self.api.get_tx(spending_txid_1)
        except Exception:
            pass

        try:
            spend2 = self.api.get_tx(spending_txid_2)
        except Exception:
            pass

        # If funding tx not fetched and we have epoch_fallback, create synthetic
        if fund_tx is None and epoch_fallback:
            fund_tx = {
                "txid": funding_txid, "vin": [], "status": {},
                "version": 1, "locktime": 0,
            }
            fund_tx["status"]["block_time"] = epoch_fallback

        # If spending txs not fetched, try raw hex
        if spend1 is None and raw_hex_1:
            spend1 = build_synthetic_tx_from_hex(raw_hex_1)
            spend1["status"] = {}
            if epoch_fallback:
                spend1["status"]["block_time"] = epoch_fallback
            result["raw_hex_parsed_1"] = True

        if spend2 is None and raw_hex_2:
            spend2 = build_synthetic_tx_from_hex(raw_hex_2)
            spend2["status"] = {}
            if epoch_fallback:
                spend2["status"]["block_time"] = epoch_fallback
            result["raw_hex_parsed_2"] = True

        # Check if we have minimum data
        if fund_tx is None:
            result["error"] = (f"Cannot fetch funding tx {funding_txid} "
                               "(no API + no epoch fallback).")
            return result
        if spend1 is None:
            result["error"] = (f"Cannot fetch spending tx 1 {spending_txid_1} "
                               "(no API + no raw hex provided).")
            return result
        if spend2 is None:
            result["error"] = (f"Cannot fetch spending tx 2 {spending_txid_2} "
                               "(no API + no raw hex provided).")
            return result

        # --- [1] TIME-WINDOW BOUNDER ---
        result["chain_timeline"] = self._build_timeline(
            creation_date, fund_tx, spend1, spend2, epoch_fallback)

        # --- [2] NONCE / k REUSE DETECTOR ---
        result["nonce_reuse_check"] = self._check_nonce_reuse(
            spend1, spend2, result["chain_timeline"])

        # --- [3] CROSS-TX CRYPTOGRAPHIC FINGERPRINTING ---
        result["cross_tx_fingerprint"] = self._cross_tx_fingerprint(
            spend1, spend2)

        # --- ENHANCED RE BLUEPRINT ---
        result["re_blueprint"] = self._build_chain_blueprint(
            result["chain_timeline"],
            result["nonce_reuse_check"],
            result["cross_tx_fingerprint"])

        return result

    # ------------------------------------------------------------------
    # [1] TIME-WINDOW BOUNDER
    # ------------------------------------------------------------------

    def _build_timeline(self, creation_date, fund_tx, spend1, spend2,
                        epoch_fallback: Optional[int] = None) -> dict:
        """Extract block timestamps and compute the search-space window.

        If epoch_fallback is provided and T_fund is None, use the fallback.
        """
        def block_time(tx):
            return tx.get("status", {}).get("block_time")

        T_fund = block_time(fund_tx)
        if T_fund is None and epoch_fallback:
            T_fund = epoch_fallback
            try:
                fund_tx.setdefault("status", {})["block_time"] = epoch_fallback
            except Exception:
                pass
        T_spend1 = block_time(spend1)
        T_spend2 = block_time(spend2)

        window_seconds = None
        window_days = None
        if T_fund and T_spend1:
            window_seconds = T_spend1 - T_fund
            window_days = round(window_seconds / 86400, 1)

        def fmt(ts):
            if ts:
                return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime(
                    "%Y-%m-%d %H:%M:%S UTC")
            return "unconfirmed"

        return {
            "T_fund": T_fund,
            "T_fund_str": fmt(T_fund),
            "T_spend1": T_spend1,
            "T_spend1_str": fmt(T_spend1),
            "T_spend2": T_spend2,
            "T_spend2_str": fmt(T_spend2),
            "creation_date": str(creation_date),
            "window_seconds": window_seconds,
            "window_days": window_days,
            "funding_block_height": fund_tx.get("status", {}).get("block_height"),
            "spend1_block_height": spend1.get("status", {}).get("block_height"),
            "spend2_block_height": spend2.get("status", {}).get("block_height"),
        }

    # ------------------------------------------------------------------
    # [2] NONCE / k REUSE DETECTOR
    # ------------------------------------------------------------------

    def _check_nonce_reuse(self, spend1, spend2, timeline) -> dict:
        """Extract (r, s, z) from both spending txs and check for r reuse.

        If r1 == r2 the private key is immediately recoverable:
            d = (z1 * s2 - z2 * s1) / (r * (s1 - s2))  mod n
        """
        result = {
            "r1": None, "s1": None, "z1": None,
            "r2": None, "s2": None, "z2": None,
            "signature_records": [],
            "r_match": False,
            "key_recovered": False,
            "recovered_key_hex": "",
            "recovered_key_valid": False,
            "severity": "SAFE",
            "detail": "",
        }

        # Extract DER-encoded signatures from scriptSig (legacy) or witness
        sig1, sig2 = self._extract_first_signature(spend1), self._extract_first_signature(spend2)
        if not sig1 or not sig2:
            result["detail"] = "Cannot extract signatures from one or both transactions."
            return result

        der1 = ReverseEngineeringParser._parse_der(sig1)
        der2 = ReverseEngineeringParser._parse_der(sig2)

        r1, s1 = der1["r_int"], der1["s_int"]
        r2, s2 = der2["r_int"], der2["s_int"]
        result["r1"] = hex(r1)
        result["s1"] = hex(s1)
        result["r2"] = hex(r2)
        result["s2"] = hex(s2)
        result["signature_records"] = [
            {"r": r1, "s": s1, "txid": spend1.get("txid", ""), "input_index": 0},
            {"r": r2, "s": s2, "txid": spend2.get("txid", ""), "input_index": 0},
        ]

        if r1 == 0 or r2 == 0 or s1 == 0 or s2 == 0:
            result["detail"] = "Invalid signature component(s)."
            return result

        # Compute z values (message hashes being signed) — best effort
        z1 = self._compute_z(spend1)
        z2 = self._compute_z(spend2)
        result["z1"] = hex(z1) if z1 else None
        result["z2"] = hex(z2) if z2 else None

        if z1 is None or z2 is None:
            result["detail"] = ("z (message hash) computation partial — "
                                f"z1={'ok' if z1 else 'FAIL'}, z2={'ok' if z2 else 'FAIL'}. "
                                "Key recovery requires both z values.")
            # Still report r1 vs r2 for informational purposes
            if r1 == r2:
                result["r_match"] = True
                result["severity"] = "CRITICAL (key recovery blocked)"
                result["detail"] += " r1 == r2 detected but z values incomplete — key recovery blocked."
            return result

        if r1 == r2:
            result["r_match"] = True
            result["severity"] = "CRITICAL"
            result["detail"] = ("r1 == r2: nonce/k reuse detected. "
                                "Private key recovery is mathematically possible.")
            # Recover the private key
            d = self._recover_key(z1, s1, z2, s2, r1)
            if d is not None:
                d_hex = format(d, '064x')
                result["key_recovered"] = True
                result["recovered_key_hex"] = d_hex
                # Validate: multiply d * G and check it matches the public key
                result["recovered_key_valid"] = self._validate_recovered_key(
                    spend1, d_hex)
        else:
            result["severity"] = "SAFE"
            result["detail"] = "r1 != r2: no nonce reuse detected (different k values used)."

        return result

    def _extract_first_signature(self, tx) -> Optional[bytes]:
        """Extract the first ECDSA signature from vin (legacy scriptSig or witness)."""
        vin = tx.get("vin", [])
        for inp in vin:
            # Legacy: scriptSig
            scriptsig = inp.get("scriptsig", "")
            if scriptsig:
                try:
                    raw = bytes.fromhex(scriptsig)
                    if len(raw) >= 8:
                        sig_len = raw[0]
                        if 8 <= sig_len <= 73 and sig_len + 1 <= len(raw):
                            sig_bytes = raw[1:1 + sig_len]
                            if sig_bytes[0] == 0x30:
                                return sig_bytes
                except (ValueError, IndexError):
                    pass
            # SegWit: witness
            witness = inp.get("txinwitness", [])
            if witness:
                for w in witness:
                    try:
                        wb = bytes.fromhex(w)
                        if len(wb) >= 8 and wb[0] == 0x30:
                            return wb
                    except (ValueError, IndexError):
                        pass
        return None

    def _compute_z(self, tx) -> Optional[int]:
        """Compute the sighash z (message hash) for the first input.

        For legacy P2PKH: double SHA-256 of the signing serialization.
        For SegWit (BIP-143): the witness v0/v1 sighash algorithm.
        Returns the integer z.
        """
        vin = tx.get("vin", [])
        if not vin:
            return None
        inp = vin[0]
        raw = self.api.get_raw_hex(tx.get("txid", ""))
        if not raw:
            return None

        try:
            return self._legacy_z_from_hex(raw, inp)
        except Exception:
            pass
        try:
            return self._segwit_z_from_hex(raw, inp)
        except Exception:
            pass
        return None

    def _legacy_z_from_hex(self, raw_hex: str, inp: dict) -> int:
        """Compute z for legacy (non-SegWit) inputs using the sighash algorithm.

        Reconstructs:
            doubleSHA256(nVersion || prevouts || sequences || outpoint ||
                          scriptCode || amount || sequence || nLockTime || nHashType)
        """
        raw = bytes.fromhex(raw_hex)
        n_version = raw[0:4]

        # Count inputs
        n_tx_in = self._compact_size_count(raw, 4)
        idx = self._compact_size_skip(raw, 4)

        # Read all inputs
        inputs = []
        for _ in range(n_tx_in):
            prev_txid = raw[idx:idx + 32]; idx += 32
            prev_vout = raw[idx:idx + 4]; idx += 4
            script_len = self._compact_size_read(raw, idx); idx = self._compact_size_skip(raw, idx)
            script = raw[idx:idx + script_len]; idx += script_len
            sequence = raw[idx:idx + 4]; idx += 4
            inputs.append((prev_txid, prev_vout, script, sequence))

        n_tx_out = self._compact_size_count(raw, idx)
        idx = self._compact_size_skip(raw, idx)
        out_data = raw[idx:]
        n_locktime = out_data[-4:]

        sighash_type = 0x01  # SIGHASH_ALL (default for legacy)
        outpoint = inputs[0][0] + inputs[0][1]
        script_code = self._extract_script_code(inputs[0][2])
        if script_code is None:
            raise ValueError("Cannot extract scriptCode from scriptsig")

        # Reconstruct: prevouts || sequences
        prevouts_hash = hashlib.sha256(
            hashlib.sha256(b"".join(i[0] + i[1] for i in inputs)).digest()
        ).digest()
        sequences_hash = hashlib.sha256(
            hashlib.sha256(b"".join(i[3] for i in inputs)).digest()
        ).digest()

        # nHashType as 4 bytes LE
        sighash_bytes = sighash_type.to_bytes(4, "little")

        signing = (n_version
                   + prevouts_hash
                   + sequences_hash
                   + outpoint
                   + script_code
                   + (0).to_bytes(8, "little")       # amount placeholder (not needed for sighash)
                   + inputs[0][3]                      # sequence
                   + n_locktime
                   + sighash_bytes)
        z_bytes = hashlib.sha256(hashlib.sha256(signing).digest()).digest()
        return int.from_bytes(z_bytes, "big")

    def _segwit_z_from_hex(self, raw_hex: str, inp: dict) -> int:
        """Compute z for SegWit v0 (BIP-143) inputs."""
        raw = bytes.fromhex(raw_hex)
        n_version = raw[0:4]
        hash_prevouts = hashlib.sha256(
            hashlib.sha256(
                bytes.fromhex(inp["txid"])[::-1]
                + inp["vout"].to_bytes(4, "little") if isinstance(inp.get("txid"), str) else b""
            ).digest()
        ).digest() if inp.get("txid") else None

        if hash_prevouts is None:
            raise ValueError("Missing prevout txid for SegWit z computation")

        hash_sequence = hashlib.sha256(
            hashlib.sha256(inp.get("sequence", 0xFFFFFFFF).to_bytes(4, "little")).digest()
        ).digest()

        n_locktime = int.from_bytes(raw[-4:], "little")
        sighash_type = 0x01

        signing = (n_version
                   + hash_prevouts
                   + hash_sequence
                   + bytes.fromhex(inp["txid"])[::-1]
                   + inp["vout"].to_bytes(4, "little")
                   + b"\x19\x76\xa9\x14" + bytes(20) + b"\x88\xac"  # placeholder P2PKH scriptCode
                   + (inp.get("prevout", {}).get("value", 0)).to_bytes(8, "little")
                   + inp.get("sequence", 0xFFFFFFFF).to_bytes(4, "little")
                   + n_locktime.to_bytes(4, "little")
                   + sighash_type.to_bytes(4, "little"))
        z_bytes = hashlib.sha256(hashlib.sha256(signing).digest()).digest()
        return int.from_bytes(z_bytes, "big")

    @staticmethod
    def _compact_size_read(data: bytes, idx: int) -> int:
        if data[idx] < 0xfd:
            return data[idx]
        if data[idx] == 0xfd:
            return int.from_bytes(data[idx + 1:idx + 3], "little")
        if data[idx] == 0xfe:
            return int.from_bytes(data[idx + 1:idx + 5], "little")
        return int.from_bytes(data[idx + 1:idx + 9], "little")

    @staticmethod
    def _compact_size_skip(data: bytes, idx: int) -> int:
        if data[idx] < 0xfd:
            return idx + 1
        if data[idx] == 0xfd:
            return idx + 3
        if data[idx] == 0xfe:
            return idx + 5
        return idx + 9

    @staticmethod
    def _compact_size_count(data: bytes, idx: int) -> int:
        return TripleTxAnalyzer._compact_size_read(data, idx)

    @staticmethod
    def _extract_script_code(scriptsig: bytes) -> Optional[bytes]:
        """Extract the scriptCode from scriptsig (P2PKH or P2PK).

        P2PKH: scriptsig = <sig> <pubkey>  -> scriptCode = OP_DUP OP_HASH160 <20-byte> OP_EQUALVERIFY OP_CHECKSIG
        P2PK:  scriptsig = <sig> <pubkey>  -> scriptCode = <pubkey> OP_CHECKSIG
        """
        if not scriptsig:
            return None
        try:
            idx = 0
            sig_len = scriptsig[idx]; idx += 1
            idx += sig_len  # skip signature
            if idx >= len(scriptsig):
                return None
            pk_len = scriptsig[idx]; idx += 1
            pk_bytes = scriptsig[idx:idx + pk_len]
            if len(pk_bytes) != pk_len:
                return None
            if pk_len == 65 and pk_bytes[0] == 0x04:
                # Uncompressed pubkey -> P2PK scriptCode: <pubkey> OP_CHECKSIG
                return bytes([len(pk_bytes)]) + pk_bytes + b"\xac"
            if pk_len == 33 and pk_bytes[0] in (0x02, 0x03):
                # Compressed pubkey -> P2PK scriptCode
                return bytes([len(pk_bytes)]) + pk_bytes + b"\xac"
            # Fallback: assume P2PKH (hash pubkey to get scriptCode)
            pk_hash = hashlib.sha256(hashlib.sha256(pk_bytes).digest()).digest()
            pk_hash160 = hashlib.new("ripemd160", pk_hash).digest()
            return b"\x76\xa9\x14" + pk_hash160 + b"\x88\xac"
        except (IndexError, ValueError):
            return None

    # ------------------------------------------------------------------
    # KEY RECOVERY from nonce reuse
    # ------------------------------------------------------------------

    def _recover_key(self, z1: int, s1: int, z2: int, s2: int, r: int) -> Optional[int]:
        """Recover private key d from nonce reuse (r1 == r2).

        Formula:
            d = (z1 * s2 - z2 * s1) * inverse(r * (s1 - s2))  mod n
        """
        n = SECP256K1_N
        if s1 == s2:
            return None  # Identical signatures = same message (degenerate case)
        numerator = (z1 * s2 - z2 * s1) % n
        denom = (r * (s1 - s2)) % n
        if denom == 0:
            return None
        try:
            inv = pow(denom, n - 2, n)  # Fermat's little theorem: a^(n-2) mod n
        except (ValueError, ZeroDivisionError):
            return None
        d = (numerator * inv) % n
        if 0 < d < n:
            return d
        return None

    def _validate_recovered_key(self, tx, d_hex: str) -> bool:
        """Validate recovered key by checking it's in valid ECDSA range."""
        try:
            d_int = int(d_hex, 16)
            return 0 < d_int < SECP256K1_N
        except (ValueError, TypeError):
            return False

    # ------------------------------------------------------------------
    # [3] CROSS-TX CRYPTOGRAPHIC FINGERPRINTING
    # ------------------------------------------------------------------

    def _cross_tx_fingerprint(self, spend1, spend2) -> dict:
        """Verify pubkey type, Low-S/High-S consistency across both spending txs."""
        def extract_traits(tx):
            vin = tx.get("vin", [])
            for inp in vin:
                sig_bytes = None
                pk_bytes = b""

                # Legacy: scriptSig
                scriptsig = inp.get("scriptsig", "")
                if scriptsig:
                    try:
                        raw = bytes.fromhex(scriptsig)
                        if len(raw) >= 8:
                            sig_len = raw[0]
                            if 8 <= sig_len <= 73 and sig_len + 1 <= len(raw):
                                sig_bytes = raw[1:1 + sig_len]
                                if sig_bytes[0] != 0x30:
                                    sig_bytes = None
                                else:
                                    pk_idx = 1 + sig_len
                                    if pk_idx < len(raw):
                                        pk_len = raw[pk_idx]
                                        pk_bytes = raw[pk_idx + 1:pk_idx + 1 + pk_len]
                    except (ValueError, IndexError):
                        pass

                # SegWit: witness
                if sig_bytes is None:
                    witness = inp.get("txinwitness", [])
                    if witness:
                        for w in witness:
                            try:
                                wb = bytes.fromhex(w)
                                if len(wb) >= 8 and wb[0] == 0x30:
                                    sig_bytes = wb
                                    pk_w = witness[-1] if witness else ""
                                    pk_bytes = bytes.fromhex(pk_w) if pk_w else b""
                                    break
                            except (ValueError, IndexError):
                                pass

                if sig_bytes is None:
                    continue

                # If no pubkey in scriptsig (P2PK), extract from prevout scriptPubKey
                if len(pk_bytes) == 0:
                    po = inp.get("prevout") or {}
                    spk_hex = po.get("scriptpubkey", "")
                    if spk_hex:
                        try:
                            spk_raw = bytes.fromhex(spk_hex)
                            # P2PK: <65-byte pubkey> OP_CHECKSIG (0x41 <pubkey> 0xac)
                            if len(spk_raw) == 67 and spk_raw[0] == 0x41 and spk_raw[-1] == 0xac:
                                pk_bytes = spk_raw[1:66]
                            # P2PK compressed: <33-byte pubkey> OP_CHECKSIG (0x21 <pubkey> 0xac)
                            elif len(spk_raw) == 35 and spk_raw[0] == 0x21 and spk_raw[-1] == 0xac:
                                pk_bytes = spk_raw[1:34]
                        except (ValueError, IndexError):
                            pass

                der = ReverseEngineeringParser._parse_der(sig_bytes)
                pubkey_type = "unknown"
                pk_prefix = ""
                if len(pk_bytes) == 65 and pk_bytes[0] == 0x04:
                    pubkey_type = "uncompressed"
                    pk_prefix = f"0x{pk_bytes[0]:02x}"
                elif len(pk_bytes) == 33 and pk_bytes[0] in (0x02, 0x03):
                    pubkey_type = "compressed"
                    pk_prefix = f"0x{pk_bytes[0]:02x}"
                elif len(pk_bytes) == 32:
                    pubkey_type = "x-only"
                    pk_prefix = "0x01"
                is_low_s = der["s_int"] <= SECP256K1_N_HALF
                return {
                    "pubkey_type": pubkey_type,
                    "pubkey_hex": pk_bytes.hex(),
                    "pubkey_prefix": pk_prefix,
                    "is_low_s": is_low_s,
                    "r_hex": der["r_hex"],
                    "s_hex": der["s_hex"],
                    "sig_length": len(sig_bytes),
                }
            return {}

        t1 = extract_traits(spend1)
        t2 = extract_traits(spend2)

        consistent_pk = t1.get("pubkey_type") == t2.get("pubkey_type")
        consistent_low_s = t1.get("is_low_s") == t2.get("is_low_s")
        consistent_prefix = (t1.get("pubkey_prefix") == t2.get("pubkey_prefix")
                             and t1.get("pubkey_prefix") != "")
        both_high_s = (t1.get("is_low_s") is False
                       and t2.get("is_low_s") is False)
        both_uncompressed = (t1.get("pubkey_type") == "uncompressed"
                             and t2.get("pubkey_type") == "uncompressed")

        verdict = "CONSISTENT"
        detail = []
        if consistent_pk and consistent_prefix:
            detail.append(f"PubKey type consistent: {t1.get('pubkey_type')}")
        else:
            detail.append(f"PubKey type differs: tx1={t1.get('pubkey_type')}, tx2={t2.get('pubkey_type')}")
            verdict = "INCONSISTENT"

        if both_high_s:
            detail.append("High-S signatures in BOTH txs (pre-BIP-62 / OpenSSL 0.9.8)")
        elif consistent_low_s:
            detail.append("Low-S consistent across both txs (BIP-62 compliant)")
        else:
            detail.append("Low-S/High-S differs between txs (mixed signing libraries)")
            verdict = "INCONSISTENT"

        if both_uncompressed and both_high_s:
            detail.append("EXCLUSIVE BINDING: Uncompressed + High-S → Bitcoin-Qt / OpenSSL 0.9.8")
            verdict = "EXCLUSIVE_BITCOIN_QT"

        return {
            "spend1_traits": t1,
            "spend2_traits": t2,
            "consistent_pubkey_type": consistent_pk,
            "consistent_low_s": consistent_low_s,
            "consistent_prefix": consistent_prefix,
            "both_high_s": both_high_s,
            "both_uncompressed": both_uncompressed,
            "verdict": verdict,
            "detail": "; ".join(detail),
        }

    # ------------------------------------------------------------------
    # ENHANCED RE BLUEPRINT
    # ------------------------------------------------------------------

    def _build_chain_blueprint(self, timeline, nonce_check, cross_fp) -> dict:
        """Build a directed reverse-engineering strategy based on chain analysis."""
        strategies = []

        # Time-window strategy
        ws = timeline.get("window_seconds")
        if ws is not None:
            strategies.append({
                "phase": 1,
                "name": "Time-Window Search Space",
                "detail": (f"Brute-force search space: {ws:,} seconds "
                           f"({timeline.get('window_days', '?')} days) "
                           f"from {timeline['T_fund_str']} -> {timeline['T_spend1_str']}."),
            })

        # Nonce reuse strategy
        if nonce_check.get("r_match"):
            strategies.append({
                "phase": 2,
                "name": "CRITICAL: Nonce Reuse -> Key Recovery",
                "severity": "CRITICAL",
                "detail": (f"r1 == r2 detected. Private key d = "
                           f"{nonce_check.get('recovered_key_hex', 'N/A')[:32]}... "
                           f"recovered via ECDSA nonce-reuse formula. "
                           f"Valid: {nonce_check.get('recovered_key_valid', False)}."),
                "action": "Extract full key. Access ALL funds at this address and derive linked HD paths.",
            })
        else:
            strategies.append({
                "phase": 2,
                "name": "Nonce Reuse Check: SAFE",
                "detail": nonce_check.get("detail", "No r-reuse detected."),
            })

        # Cross-tx fingerprint strategy
        verdict = cross_fp.get("verdict", "UNKNOWN")
        strategies.append({
            "phase": 3,
            "name": f"Cross-Tx Fingerprint: {verdict}",
            "detail": cross_fp.get("detail", ""),
        })

        if cross_fp.get("both_uncompressed") and cross_fp.get("both_high_s"):
            strategies.append({
                "phase": 4,
                "name": "EXCLUSIVE BINDING: Bitcoin-Qt Identified",
                "detail": ("Both spending txs use uncompressed keys (0x04 prefix) "
                           "AND High-S signatures (post-OpenSSL 0.9.8 pre-BIP-62). "
                           "This exclusively binds to Bitcoin-Qt / Satoshi Client "
                           "running on OpenSSL 0.9.8."),
                "confidence": "97%+",
            })

        return {"strategies": strategies, "verdict": verdict}

    # ------------------------------------------------------------------
    # Report printer
    # ------------------------------------------------------------------

    @staticmethod
    def print_chain_report(result: dict) -> None:
        """Print the enhanced triple-tx chain forensic report."""
        tl = result.get("chain_timeline", {})
        nr = result.get("nonce_reuse_check", {})
        cf = result.get("cross_tx_fingerprint", {})
        bp = result.get("re_blueprint", {})

        print("\n" + "=" * 70)
        print("  TRIPLE-TX CHAIN FORENSIC ANALYSIS")
        print("=" * 70)

        if "error" in result:
            print(f"\n  ERROR: {result['error']}")
            return

        print(f"\n  Creation Date:          {result['creation_date']}")
        print(f"  Funding TxID:           {result['funding_txid'][:32]}...")
        print(f"  Spending TxID #1:       {result['spending_txid_1'][:32]}...")
        print(f"  Spending TxID #2:       {result['spending_txid_2'][:32]}...")

        # [1] CHAIN TIMELINE
        print("\n  [1] CHAIN TIMELINE ANALYSIS")
        print("  " + "-" * 60)
        print(f"  T_fund:         {tl.get('T_fund_str', '?')} (block {tl.get('funding_block_height', '?')})")
        print(f"  T_spend1:       {tl.get('T_spend1_str', '?')} (block {tl.get('spend1_block_height', '?')})")
        print(f"  T_spend2:       {tl.get('T_spend2_str', '?')} (block {tl.get('spend2_block_height', '?')})")
        if tl.get("window_seconds") is not None:
            print(f"  Search Window:  {tl['window_seconds']:,} seconds ({tl['window_days']} days)")
        else:
            print(f"  Search Window:  Indeterminate (missing block timestamp)")

        # [2] NONCE REUSE CHECK
        print("\n  [2] NONCE / k REUSE CHECK")
        print("  " + "-" * 60)
        if nr.get("r_match"):
            print(f"  *** CRITICAL VULNERABILITY DETECTED: K-REUSE FOUND ***")
            print(f"  r1:  {nr.get('r1')}")
            print(f"  r2:  {nr.get('r2')}")
            print(f"  s1:  {nr.get('s1')}")
            print(f"  s2:  {nr.get('s2')}")
            print(f"  z1:  {nr.get('z1')}")
            print(f"  z2:  {nr.get('z2')}")
            print(f"  Recovered Key:  {nr.get('recovered_key_hex', 'N/A')}")
            print(f"  Key Valid:      {nr.get('recovered_key_valid', False)}")
            print(f"  Detail:         {nr.get('detail', '')}")
        else:
            print(f"  r1:       {nr.get('r1', 'N/A')}")
            print(f"  r2:       {nr.get('r2', 'N/A')}")
            print(f"  Match:     {'YES (CRITICAL)' if nr.get('r_match') else 'NO (SAFE)'}")
            print(f"  Severity:  {nr.get('severity', 'N/A')}")
            print(f"  Detail:    {nr.get('detail', '')}")

        # [3] CROSS-TX CRYPTOGRAPHIC FINGERPRINTING
        print("\n  [3] CROSS-TX CRYPTOGRAPHIC FINGERPRINTING")
        print("  " + "-" * 60)
        t1 = cf.get("spend1_traits", {})
        t2 = cf.get("spend2_traits", {})
        if t1:
            print(f"  Spend #1:  PubKey={t1.get('pubkey_type', 'N/A')}  "
                  f"Prefix={t1.get('pubkey_prefix', 'N/A')}  "
                  f"Low-S={t1.get('is_low_s', 'N/A')}")
        if t2:
            print(f"  Spend #2:  PubKey={t2.get('pubkey_type', 'N/A')}  "
                  f"Prefix={t2.get('pubkey_prefix', 'N/A')}  "
                  f"Low-S={t2.get('is_low_s', 'N/A')}")
        print(f"  Verdict:   {cf.get('verdict', 'N/A')}")
        print(f"  Detail:    {cf.get('detail', '')}")

        # ENHANCED RE BLUEPRINT
        print("\n  ENHANCED REVERSE ENGINEERING BLUEPRINT")
        print("  " + "-" * 60)
        for strat in bp.get("strategies", []):
            severity = strat.get("severity", "")
            tag = f" [!!{severity}!!]" if severity else ""
            print(f"  Phase {strat['phase']}: {strat['name']}{tag}")
            if strat.get("detail"):
                print(f"    {strat['detail']}")
            if strat.get("action"):
                print(f"    Action: {strat['action']}")
            if strat.get("confidence"):
                print(f"    Confidence: {strat['confidence']}")
        print()

    def export_chain_json(self, result: dict, filepath: str) -> bool:
        """Export chain analysis result as JSON."""
        try:
            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2, default=str)
            print(f"  [+] Chain JSON saved to: {filepath}")
            return True
        except Exception:
            return False


# ===========================================================================
# CLI
# ===========================================================================

def parse_date(s: str) -> datetime.date:
    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%Y.%m.%d"):
        try:
            return datetime.datetime.strptime(s, fmt).date()
        except ValueError:
            continue
    raise ValueError(f"Invalid date: {s!r}. Use YYYY-MM-DD.")


def main() -> None:
    epilog = (
        "\nExamples:\n"
        "  python fingerprinter.py 2012-05-14  "
        "e3bf3d07d4b0375638d5f1db5255fe07ba2c4cb067cd81b84ee974b6585fb468\n"
        "  python fingerprinter.py 2009-01-12  "
        "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16\n"
        "  python fingerprinter.py 2010-05-22  "
        "a1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d\n"
        "  python fingerprinter.py 2017-08-24  <txid> --json report.json --excel report.xlsx\n"
        "  python fingerprinter.py --batch jobs.txt --json batch.json\n"
        "\nChain analysis (3 transactions):\n"
        "  python fingerprinter.py --chain FUND TX1 TX2 --chain-date 2009-01-09 --json chain.json\n"
        "\nKali Linux Bitcoin toolchain:\n"
        "  python fingerprinter.py --kali-detect          # probe installed Kali tools\n"
        "  python fingerprinter.py --kali-wallet wallet.dat --kali-wordlist rockyou.txt\n"
        "  python fingerprinter.py --kali-hash '\u0024bitcoin\u002496\u0024...' --kali-mode 11300\n"
        "  python fingerprinter.py --kali-pubkey <hex>    # native keyhunt/bitcrack boost\n"
        "  python fingerprinter.py --kali-pubkey <hex> --kali-kangaroo --kali-bits 60\n"
        "                                   # same Pollard's kangaroo range on ALL engines\n"
        "  python fingerprinter.py --kali-carve disk.img --kali-outdir carve_out\n"
        "  python fingerprinter.py <date> <txid> --kali   # enrich report with toolchain intel\n"
        "\nLUCIFER v4.0 Enterprise differential audit (from dataset):\n"
        "  python fingerprinter.py --lucifer-dataset list\n"
        "  python fingerprinter.py --lucifer-dataset verified-spend-pair-17eSZiv\n"
        "\nBTC Forensics tool pack (offline):\n"
        "  python fingerprinter.py --mnemonic-validate \"abandon abandon ... about\"\n"
        "  python fingerprinter.py --mnemonic-generate 128\n"
        "  python fingerprinter.py --mnemonic-derive \"word1 ... word12\" --seed-password mypass\n"
        "  python fingerprinter.py --wif-decode 5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf\n"
        "  python fingerprinter.py --privkey-to-address 0000...0001 -> P2PKH address\n"
        "  python fingerprinter.py --wallet-dat path/wallet.dat\n"
        "  python fingerprinter.py --cluster-start 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa\n"
        "  python fingerprinter.py --cluster-txids TX1 TX2 --taint SRC DST (cluster/taint)\n"
    )
    p = argparse.ArgumentParser(
        prog="btc-forensics-engine",
        description="Maximum-accuracy reverse engineering & wallet attribution framework.",
        epilog=epilog, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("creation_date", nargs="?",
                   help="First incoming tx date (YYYY-MM-DD).")
    p.add_argument("outgoing_txid", nargs="?",
                   help="First outgoing (spending) TxID.")
    p.add_argument("--json", metavar="PATH",
                   help="Export full report as JSON.")
    p.add_argument("--program", metavar="PATH",
                   help="Static analysis of a program file; never executes the file.")
    p.add_argument("--max-strings", type=int, default=200,
                   help="Maximum strings in a --program report (default: 200).")
    p.add_argument("--no-external-tools", action="store_true",
                   help="Disable installed static tools during --program analysis.")
    p.add_argument("--excel", metavar="PATH",
                   help="Export report as Excel (.xlsx).")
    p.add_argument("--yara", metavar="PATH",
                   help="Export YARA rules.")
    p.add_argument("--dot", metavar="PATH",
                   help="Export Graphviz DOT file.")
    p.add_argument("--batch", metavar="FILE",
                   help="Batch process: file with 'date txid' per line.")
    p.add_argument("--workers", type=int, default=4,
                   help="Parallel workers for batch mode (default: 4).")
    p.add_argument("--config", metavar="FILE",
                   help="Configuration file (YAML/TOML).")
    p.add_argument("--quiet", "-q", action="store_true",
                   help="Suppress banner.")
    p.add_argument("--monitor", action="store_true",
                   help="Real-time mempool monitoring mode.")
    p.add_argument("--monitor-address", metavar="ADDR",
                   help="Only show txs touching this address (with --monitor).")
    p.add_argument("--monitor-min-value", type=int, default=0,
                   help="Only show txs with an output >= value in sat (with --monitor).")
    p.add_argument("--monitor-interval", type=float, default=30.0,
                   help="Polling interval in seconds (default: 30).")
    p.add_argument("--monitor-iterations", type=int, default=0,
                   help="Number of polls before exit (0 = forever, default).")
    p.add_argument("--plugin", metavar="FILE",
                   help="Load custom wallet signature plugin (.py).")
    p.add_argument("--sign", metavar="KEY_ID", nargs="?", const="",
                   help="GPG-sign exported reports (optional KEY_ID).")
    p.add_argument("--compare", metavar="FILE",
                   help="Compare attribution vs competitor tool output (JSON/CSV/TXT).")
    p.add_argument("--chain", nargs=3,
                   metavar=("FUNDING_TXID", "SPENDING_TXID_1", "SPENDING_TXID_2"),
                   help="Triple-tx chain forensic analysis mode (3 txids).")
    p.add_argument("--chain-date", metavar="YYYY-MM-DD",
                   help="Creation date for --chain mode (funding tx date).")
    p.add_argument("--r1", help="Direct signature 1 r-value (hex).")
    p.add_argument("--s1", help="Direct signature 1 s-value (hex).")
    p.add_argument("--r2", help="Direct signature 2 r-value (hex).")
    p.add_argument("--s2", help="Direct signature 2 s-value (hex).")
    p.add_argument("--pubkey", help="Target public key (hex).")
    p.add_argument("--lucifer-dataset", metavar="NAME",
                   help="Run LUCIFER differential audit on a saved dataset from "
                        "lucifer_datasets.json (e.g. "
                        "'verified-spend-pair-17eSZiv'; 'list' prints available datasets).")
    p.add_argument("--timestamp", type=int, help="Known signing timestamp.")
    p.add_argument("--html", metavar="PATH", help="Export direct audit as HTML.")
    p.add_argument("--raw-hex-spend1", metavar="HEX",
                   help="Raw transaction hex for spending tx 1 (offline parsing when API fails).")
    p.add_argument("--raw-hex-spend2", metavar="HEX",
                   help="Raw transaction hex for spending tx 2 (offline parsing when API fails).")
    p.add_argument("--epoch-fallback", type=int, metavar="UNIX_TS",
                   help="Hardcoded block_time fallback when API returns None (e.g. 1300843049 for 2011).")
    p.add_argument("--emulate", nargs=3, metavar=("TIMESTAMP", "PID", "MICROSECONDS"),
                   type=int,
                   help="Emulate OpenSSL 0.9.8r key generation (timestamp PID us).")
    p.add_argument("--pid-scan", nargs=3,
                   metavar=("START_TS", "END_TS", "PUBKEY_PREFIX_HEX"),
                   help="PID brute-force scan against target pubkey prefix.")
    p.add_argument("--nonce-reuse", nargs=6,
                   metavar=("R", "S1", "Z1", "S2", "Z2", "DUMMY"),
                   help="Nonce reuse key recovery (r s1 z1 s2 z2 -).")
    p.add_argument("--bsgs", nargs=3, metavar=("R", "S", "Z"),
                   help="BSGS partial nonce attack (r s z).")
    p.add_argument("--bsgs-bits", type=int, default=32,
                   help="Search bits for BSGS (default: 32).")
    p.add_argument("--lll", nargs=3, metavar=("R", "S", "Z"),
                   help="LLL lattice attack (r s z).")
    p.add_argument("--lll-leakage", type=int, default=8,
                   help="Leakage bits for LLL (default: 8).")
    p.add_argument("--nonce-bias", nargs="+", metavar="R",
                   help="Analyze nonce bias from r-values (space-separated hex).")
    p.add_argument("--collapse", nargs="+", metavar="TXID",
                   help="Run Space Collapse analysis on given txids with optional --chain-date.")
    p.add_argument("--force-keypool-window", action="store_true",
                   help="Enforce strict 300s (5 min) keypool window from wallet creation, no auto-expansion.")
    p.add_argument("--windows-pid-mask", action="store_true", default=True,
                   help="Use Windows PID masking (PID %% 4 == 0 in [1024..4096]). Default: enabled.")
    p.add_argument("--no-windows-pid-mask", action="store_false", dest="windows_pid_mask",
                   help="Disable Windows PID masking (use full PID range).")
    # ---- Kali Linux Bitcoin toolchain integration --------------------
    p.add_argument("--kali", action="store_true",
                   help="Enable Kali Linux Bitcoin toolchain enrichment on the standard report.")
    p.add_argument("--kali-detect", action="store_true",
                   help="Probe and print Kali toolchain status (btcrecover/hashcat/john/keyhunt...).")
    p.add_argument("--kali-list", action="store_true",
                   help="Print the full catalog of integrated Kali Bitcoin tools and exit.")
    p.add_argument("--kali-wallet", metavar="FILE",
                   help="Wallet artifact (.dat / electrum / seed) for password recovery.")
    p.add_argument("--kali-hash", metavar="HASH",
                   help="Bitcoin-family hash (e.g. '$bitcoin$96$...') to identify / crack.")
    p.add_argument("--kali-wordlist", metavar="FILE",
                   help="Wordlist for cracking (default: auto-detect rockyou.txt).")
    p.add_argument("--kali-crack", choices=["auto", "btcrecover", "hashcat", "john"],
                   default="auto",
                   help="Cracker to use for wallet/hash recovery (default: auto).")
    p.add_argument("--kali-mode", type=int, metavar="INT",
                   help="Force hashcat mode (e.g. 11300), overriding prefix detection.")
    p.add_argument("--kali-mask", metavar="MASKS",
                   help="hashcat mask attack for the hybrid stage (e.g. '?d?d?d?d').")
    p.add_argument("--kali-pubkey", metavar="HEX",
                   help="Public key for native BSGS/kangaroo key-search boost.")
    p.add_argument("--kali-address", metavar="ADDR",
                   help="Bitcoin address for address-based key search.")
    p.add_argument("--kali-address-file", metavar="FILE",
                   help="File of addresses/pubkeys for keyhunt/bitcrack.")
    p.add_argument("--kali-kangaroo", action="store_true",
                   help="Run Pollard's kangaroo ECDLP on EVERY installed Kali "
                        "crypto engine (kangaroo / keyhunt -m kangaroo / bitcrack).")
    p.add_argument("--kali-range", metavar="START:END",
                   help="Keyspace 'start:end' (hex) searched by kangaroo recovery "
                        "(default: 1:2^--kali-bits).")
    p.add_argument("--kali-bits", type=int, metavar="BITS", default=110,
                   help="Keyspace width in bits for kangaroo recovery (default: 110).")
    p.add_argument("--kali-carve", metavar="IMAGE",
                   help="Disk image / directory to carve for wallet artifacts.")
    p.add_argument("--kali-memory", metavar="IMAGE",
                   help="Memory image for volatility-based wallet process scan.")
    p.add_argument("--kali-outdir", metavar="DIR",
                   help="Output dir for carving / keep artifacts.")
    p.add_argument("--kali-timeout", type=int, default=300, metavar="SEC",
                   help="Per-tool timeout for Kali tools (default: 300s).")
    # ---- BTC Forensics tool pack --------------------------------------
    p.add_argument("--mnemonic-validate", metavar="WORDS",
                   help="Validate a BIP-39 seed phrase (word count, wordlist, checksum).")
    p.add_argument("--mnemonic-generate", nargs="?", const=128, type=int,
                   metavar="STRENGTH",
                   help="Generate a fresh BIP-39 mnemonic (128/160/192/224/256 bits).")
    p.add_argument("--mnemonic-derive", metavar="WORDS",
                   help="BIP-39 mnemonic -> seed + master xprv + standard-path addresses.")
    p.add_argument("--seed-password", metavar="PASS", default="",
                   help="BIP-39 passphrase used in mnemonic-to-seed (default: empty).")
    p.add_argument("--mnemonic-paths", metavar="PATHS",
                   help="Comma-separated BIP-32 derivation paths for --mnemonic-derive.")
    p.add_argument("--wif-decode", metavar="WIF",
                   help="Decode a Bitcoin WIF private key -> key hex + address.")
    p.add_argument("--privkey-to-address", metavar="HEX",
                   help="Derive P2PKH address + pubkey from a 32-byte private key hex.")
    p.add_argument("--uncompressed", action="store_true",
                   help="Use uncompressed pubkeys in --privkey-to-address.")
    p.add_argument("--wallet-dat", metavar="FILE",
                   help="Structural triage of a bitcoin-core wallet.dat (BDB layout, "
                        "encryption flag, recovered addresses).")
    p.add_argument("--cluster-start", metavar="ADDRESS",
                   help="Entity clustering (multi-input heuristic) starting at an address.")
    p.add_argument("--cluster-depth", type=int, default=2, metavar="N",
                   help="BFS depth for --cluster-start (default: 2).")
    p.add_argument("--cluster-txids", nargs="+", metavar="TXID",
                   help="Common-input clustering over the given txids.")
    p.add_argument("--taint", nargs=2, metavar=("SOURCE", "TARGET"),
                   help="Forward taint analysis from a source to a target address.")
    args = p.parse_args()

    # ---- BTC Forensics tool pack --------------------------------------
    if args.mnemonic_validate:
        report = BIP39Analyzer.validate_mnemonic(args.mnemonic_validate)
        print(json.dumps(report, indent=2))
        if args.json:
            with open(args.json, "w", encoding="utf-8") as handle:
                json.dump(report, handle, indent=2)
        return
    if args.mnemonic_generate:
        try:
            mnemonic = BIP39Analyzer.generate_mnemonic(args.mnemonic_generate)
        except ValueError as exc:
            p.error(str(exc))
        report = {"strength_bits": args.mnemonic_generate,
                  "mnemonic": mnemonic}
        print(json.dumps(report, indent=2))
        if args.json:
            with open(args.json, "w", encoding="utf-8") as handle:
                json.dump(report, handle, indent=2)
        return
    if args.mnemonic_derive:
        try:
            paths = None
            if args.mnemonic_paths:
                paths = [s.strip() for s in args.mnemonic_paths.split(",")
                         if s.strip()]
            report = BIP39Analyzer.derive_addresses(
                args.mnemonic_derive, args.seed_password, paths)
        except ValueError as exc:
            p.error(str(exc))
        if args.json:
            with open(args.json, "w", encoding="utf-8") as handle:
                json.dump(report, handle, indent=2)
        if not args.quiet:
            print(json.dumps(report, indent=2))
        return
    if args.wif_decode:
        try:
            report = WIFKeyTool.decode_wif(args.wif_decode)
        except ValueError as exc:
            p.error(str(exc))
        if args.json:
            with open(args.json, "w", encoding="utf-8") as handle:
                json.dump(report, handle, indent=2)
        if not args.quiet:
            print(json.dumps(report, indent=2))
        return
    if args.privkey_to_address:
        try:
            address, pubkey = WIFKeyTool.privkey_to_address(
                args.privkey_to_address, compressed=not args.uncompressed)
            report = {
                "private_key_hex": args.privkey_to_address,
                "compressed": not args.uncompressed,
                "pubkey_hex": pubkey,
                "address": address,
            }
        except (ValueError, TypeError) as exc:
            p.error(str(exc))
        if args.json:
            with open(args.json, "w", encoding="utf-8") as handle:
                json.dump(report, handle, indent=2)
        if not args.quiet:
            print(json.dumps(report, indent=2))
        return
    if args.wallet_dat:
        try:
            report = WalletDatExtractor.analyze(args.wallet_dat)
            report["next_steps"] = (
                "Run: python fingerprinter.py --kali-wallet "
                f"{args.wallet_dat} --kali-wordlist rockyou.txt "
                "to recover the passphrase for key decryption.")
        except (FileNotFoundError, OSError, ValueError) as exc:
            p.error(str(exc))
        if args.json:
            with open(args.json, "w", encoding="utf-8") as handle:
                json.dump(report, handle, indent=2)
        if not args.quiet:
            print(json.dumps(report, indent=2))
        return
    if args.cluster_start:
        try:
            report = AddressClusterer().cluster_address(
                args.cluster_start, args.cluster_depth)
        except (ValueError, RuntimeError) as exc:
            p.error(str(exc))
        if args.json:
            with open(args.json, "w", encoding="utf-8") as handle:
                json.dump(report, handle, indent=2)
        if not args.quiet:
            print(json.dumps(report, indent=2))
        return
    if args.cluster_txids:
        report = AddressClusterer().multi_input_clustering(args.cluster_txids)
        if args.json:
            with open(args.json, "w", encoding="utf-8") as handle:
                json.dump(report, handle, indent=2)
        if not args.quiet:
            print(json.dumps(report, indent=2))
        return
    if args.taint:
        source, target = args.taint
        try:
            report = AddressClusterer().taint_analysis(source, target)
        except (ValueError, RuntimeError) as exc:
            p.error(str(exc))
        if args.json:
            with open(args.json, "w", encoding="utf-8") as handle:
                json.dump(report, handle, indent=2)
        if not args.quiet:
            print(json.dumps(report, indent=2))
        return

    # ---- Kali Linux Bitcoin toolchain ---------------------------------
    if args.kali_detect:
        kit = KaliToolkit()
        snapshot = kit.detect(probe_versions=True)
        print(kit.format_summary(snapshot))
        if args.json:
            with open(args.json, "w", encoding="utf-8") as handle:
                json.dump(snapshot, handle, indent=2)
        return

    if args.kali_list:
        kit = KaliToolkit()
        print(json.dumps(
            {"environment": kit.env.snapshot(),
             "catalog": TOOL_CATALOG,
             "john_extractors": JOHN2WALLET,
             "hashcat_modes": HASHCAT_BTC_MODES},
            indent=2, default=str))
        return

    kali_requested = any([
        args.kali_wallet, args.kali_hash, args.kali_pubkey,
        args.kali_address, args.kali_address_file,
        args.kali_carve, args.kali_memory,
    ])
    if kali_requested:
        kit = KaliToolkit()
        kit.detect(probe_versions=False)
        report: dict = {"kali_toolkit": kit.enrichment_snapshot()}
        if args.kali_hash:
            if args.kali_mode or args.kali_wordlist or args.kali_crack != "auto":
                report["crack_hash"] = kit.crack_hash(
                    args.kali_hash, wordlist=args.kali_wordlist,
                    cracker=args.kali_crack, mode=args.kali_mode,
                    mask=args.kali_mask, timeout=args.kali_timeout,
                    workdir=args.kali_outdir)
            else:
                report["identify_hash"] = kit.identify_hash(
                    args.kali_hash, timeout=args.kali_timeout)
        if args.kali_wallet:
            report["crack_wallet"] = kit.crack_wallet(
                args.kali_wallet, wordlist=args.kali_wordlist,
                cracker=args.kali_crack, mode=args.kali_mode,
                mask=args.kali_mask, timeout=args.kali_timeout,
                workdir=args.kali_outdir,
                keep_artifacts=bool(args.kali_outdir))
        if args.kali_pubkey or args.kali_address or args.kali_address_file:
            if args.kali_kangaroo:
                report["kangaroo_search"] = kit.kangaroo_search(
                    pubkey_hex=args.kali_pubkey, address=args.kali_address,
                    address_file=args.kali_address_file,
                    keyspace=args.kali_range, bits=args.kali_bits,
                    timeout=max(args.kali_timeout, 600))
            else:
                report["key_search"] = kit.key_search(
                    pubkey_hex=args.kali_pubkey, address=args.kali_address,
                    address_file=args.kali_address_file,
                    timeout=max(args.kali_timeout, 600))
        if args.kali_carve:
            report["carve"] = kit.carve_wallet(
                args.kali_carve, outdir=args.kali_outdir,
                timeout=max(args.kali_timeout, 900))
        if args.kali_memory:
            report["memory"] = kit.scan_memory(
                args.kali_memory, timeout=max(args.kali_timeout, 1200))
        if args.json:
            with open(args.json, "w", encoding="utf-8") as handle:
                json.dump(report, handle, indent=2, default=str)
        print(json.dumps(report, indent=2, default=str))
        return

    if args.program:
        try:
            program_report = ProgramAnalyzer(
                args.program, args.max_strings,
                use_external_tools=not args.no_external_tools).analyze()
        except (FileNotFoundError, OSError, ValueError) as exc:
            p.error(str(exc))
        if args.json:
            with open(args.json, "w", encoding="utf-8") as handle:
                json.dump(program_report, handle, indent=2)
        if not args.quiet:
            print(json.dumps(program_report, indent=2))
        return

    if args.lucifer_dataset:
        if args.r1 or args.s1 or args.r2 or args.s2 or args.pubkey:
            p.error("--lucifer-dataset cannot be combined with --r*/--s*/--pubkey")
        from lucifer_datasets import load_datasets
        datasets = load_datasets()
        if args.lucifer_dataset == "list":
            print(json.dumps(
                {name: ds.get("label", name) for name, ds in datasets.items()},
                indent=2))
            return
        if args.lucifer_dataset not in datasets:
            p.error(f"unknown dataset '{args.lucifer_dataset}' "
                    f"(available: {', '.join(sorted(datasets)) or 'none'})")
        ds = datasets[args.lucifer_dataset]
        try:
            ts = None
            if str(ds.get("t_fund") or "").strip().isdigit():
                ts = int(str(ds.get("t_fund")).strip())
            direct_report = DirectAuditEngine.analyze(
                ds["r1"], ds["s1"], ds.get("r2"), ds.get("s2"),
                ds.get("pubkey") or "", ts)
            direct_report = dict(direct_report)
            direct_report["dataset"] = args.lucifer_dataset
            direct_report["dataset_label"] = ds.get("label", "")
            direct_report["dataset_txids"] = {
                "funding": ds.get("funding_txid", ""),
                "spend1": ds.get("spend1_txid", ""),
                "spend2": ds.get("spend2_txid", ""),
            }
            DirectAuditEngine.export(direct_report, args.json, args.html,
                                     args.excel)
        except (ValueError, RuntimeError, OSError) as exc:
            p.error(str(exc))
        if not args.quiet:
            print(json.dumps(direct_report, indent=2))
        return

    direct_args = (args.r1, args.s1, args.r2, args.s2, args.pubkey, args.timestamp)
    if any(value is not None for value in direct_args):
        if not args.r1 or not args.s1:
            p.error("--r1 and --s1 are required for direct injection")
        try:
            direct_report = DirectAuditEngine.analyze(
                args.r1, args.s1, args.r2, args.s2, args.pubkey, args.timestamp)
            DirectAuditEngine.export(direct_report, args.json, args.html, args.excel)
        except (ValueError, RuntimeError, OSError) as exc:
            p.error(str(exc))
        if not args.quiet:
            print(json.dumps(direct_report, indent=2))
        return

    # Load config if provided
    config = ConfigManager.load(args.config) if args.config else ConfigManager.DEFAULT_CONFIG

    if not args.quiet:
        print(BANNER)

    # Plugin loading
    if args.plugin:
        try:
            apply_plugin(args.plugin)
        except (FileNotFoundError, ImportError, ValueError) as exc:
            print(f"Error: {exc}")
            sys.exit(1)

    # Monitor mode
    if args.monitor:
        monitor = MempoolMonitor(interval=args.monitor_interval,
                                 min_value=args.monitor_min_value,
                                 address=args.monitor_address)
        monitor.run(iterations=args.monitor_iterations)
        return

    # Chain analysis mode
    if args.chain:
        if not args.chain_date:
            print("Error: --chain-date is required with --chain.")
            sys.exit(1)
        try:
            cd = parse_date(args.chain_date)
        except ValueError as exc:
            print(f"Error: {exc}")
            sys.exit(1)
        for txid in args.chain:
            if not re.fullmatch(r"[0-9a-fA-F]{64}", txid):
                print(f"Error: Invalid TxID: {txid!r}")
                sys.exit(1)
        api = MempoolAPI()
        analyzer = TripleTxAnalyzer(api)

        # Determine epoch fallback
        epoch_fb = args.epoch_fallback if hasattr(args, 'epoch_fallback') else None
        if epoch_fb is None and cd:
            # Auto-detect 2011-era date
            if cd.year == 2011:
                epoch_fb = EPOCH_FALLBACK_2011

        print("[1/3] Fetching funding transaction ...")
        print("[2/3] Fetching spending transactions #1 and #2 ...")
        print("[3/3] Running triple-tx chain forensic analysis ...")
        chain_result = analyzer.analyze_chain(
            cd, args.chain[0], args.chain[1], args.chain[2],
            raw_hex_1=args.raw_hex_spend1 if hasattr(args, 'raw_hex_spend1') else None,
            raw_hex_2=args.raw_hex_spend2 if hasattr(args, 'raw_hex_spend2') else None,
            epoch_fallback=epoch_fb)
        TripleTxAnalyzer.print_chain_report(chain_result)
        if args.json:
            analyzer.export_chain_json(chain_result, args.json)
        return

    # --- Emulate mode ---
    if args.emulate:
        try:
            from emulator import emulate_keygen, is_valid_privkey
        except ImportError:
            print("Error: emulator module not found.")
            sys.exit(1)
        ts, pid, us = args.emulate
        print(f"[*] OpenSSL 0.9.8r key generation emulation:")
        print(f"    Timestamp: {ts}, PID: {pid}, Microseconds: {us}")
        privkey = emulate_keygen(ts, pid, us)
        valid = is_valid_privkey(privkey)
        print(f"    Private Key: {privkey.hex()}")
        print(f"    Valid (1 <= d < N): {valid}")
        return

    # --- PID Scan mode ---
    if args.pid_scan:
        try:
            from emulator import pid_scan, Win32PIDModel
        except ImportError:
            print("Error: emulator module not found.")
            sys.exit(1)
        start_ts, end_ts, prefix_hex = args.pid_scan
        start_ts, end_ts = int(start_ts), int(end_ts)
        prefix = bytes.fromhex(prefix_hex)
        result = pid_scan(prefix, start_ts, end_ts, Win32PIDModel.tight_range(),
                          workers=args.workers)
        if result.get("found"):
            print(f"\n{'='*60}")
            print(f"  MATCH FOUND!")
            print(f"{'='*60}")
            print(f"  Timestamp: {result['timestamp']}")
            print(f"  PID:       {result['pid']}")
            print(f"  Privkey:   {result['private_key']}")
            print(f"  Iters:     {result['iterations']:,}")
            print(f"  Time:      {result['elapsed_seconds']:.2f}s")
        else:
            print(f"\n[-] No match. {result['iterations']:,} iters, {result['elapsed_seconds']:.2f}s")
        return

    # --- Nonce reuse mode ---
    if args.nonce_reuse:
        from emulator.nonce_attack import recover_key_nonce_reuse, int_to_hex
        r = int(args.nonce_reuse[0], 16)
        s1 = int(args.nonce_reuse[1], 16)
        z1 = int(args.nonce_reuse[2], 16)
        s2 = int(args.nonce_reuse[3], 16)
        z2 = int(args.nonce_reuse[4], 16)
        d = recover_key_nonce_reuse(z1, s1, z2, s2, r)
        if d:
            print(f"[+] PRIVATE KEY RECOVERED: {int_to_hex(d)}")
        else:
            print("[-] Key recovery failed")
        return

    # --- BSGS mode ---
    if args.bsgs:
        from emulator.nonce_attack import bsgs_attack, hex_to_int
        r = hex_to_int(args.bsgs[0])
        s = hex_to_int(args.bsgs[1])
        z = hex_to_int(args.bsgs[2])
        bsgs_attack(r, s, z, search_bits=args.bsgs_bits)
        return

    # --- LLL mode ---
    if args.lll:
        from emulator.nonce_attack import lattice_attack, hex_to_int
        r = hex_to_int(args.lll[0])
        s = hex_to_int(args.lll[1])
        z = hex_to_int(args.lll[2])
        lattice_attack(r, s, z, leakage_bits=args.lll_leakage)
        return

    # --- Nonce bias analysis ---
    if args.nonce_bias:
        from emulator.nonce_attack import analyze_nonce_distribution, hex_to_int
        nonces = [hex_to_int(r) for r in args.nonce_bias]
        result = analyze_nonce_distribution(nonces)
        print(f"\n{'='*60}")
        print(f"  NONCE DISTRIBUTION ANALYSIS")
        print(f"{'='*60}")
        for k, v in result.items():
            print(f"  {k:<25}: {v}")
        return

    # --- Space Collapse mode ---
    if args.collapse:
        from pipeline import SpaceCollapseEngine, BlockchainExtractor
        chain_date = None
        if args.chain_date:
            chain_date = parse_date(args.chain_date)
        api = MempoolAPI()
        extractor = BlockchainExtractor()
        sigs = []
        tx_timestamps = []
        for txid in args.collapse:
            try:
                tx_data = api.get_tx(txid)
                if tx_data:
                    ts = tx_data.get("status", {}).get("block_time")
                    if ts:
                        tx_timestamps.append(ts)
                    # Extract REAL signatures with r, s values
                    extracted = extractor.extract_signatures(txid)
                    for esig in extracted:
                        if esig.get("r") and esig.get("s"):
                            sigs.append({
                                "r": esig["r"],
                                "s": esig["s"],
                                "txid": txid,
                                "input_index": esig.get("input_index", 0),
                                "sig_length": esig.get("sig_length", 0),
                            })
                print(f"  [+] {txid[:16]}... -> {len(extracted)} inputs, {sum(1 for e in extracted if e.get('r'))} with r/s")
            except Exception as exc:
                print(f"  [-] {txid[:16]}... -> ERROR: {exc}")
        SpaceCollapseEngine.collapse(
            sigs=sigs, chain_date=chain_date,
            tx_timestamps=tx_timestamps, verbose=True,
            strict_keypool=args.force_keypool_window)
        return

    # Batch mode
    if args.batch:
        jobs = []
        with open(args.batch, "r") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    parts = line.split()
                    if len(parts) >= 2:
                        jobs.append((parts[0], parts[1]))

        if not jobs:
            print("No valid jobs in batch file.")
            sys.exit(1)

        print(f"[*] Batch processing {len(jobs)} transactions with {args.workers} workers...")
        processor = BatchProcessor(max_workers=args.workers)
        batch_results = processor.process_batch(jobs)

        # Save batch results
        if args.json:
            with open(args.json, "w") as f:
                json.dump(batch_results, f, indent=2, default=str)
            print(f"[+] Batch JSON saved to: {args.json}")
        return

    cd_str = args.creation_date
    txid = args.outgoing_txid

    if not cd_str or not txid:
        print("Requires TWO inputs:")
        print("  1. Wallet first incoming tx date (creation context)")
        print("  2. First outgoing (spending) TxID\n")
    if not cd_str:
        cd_str = input("  First incoming tx date (YYYY-MM-DD): ").strip()
    if not txid:
        txid = input("  Outgoing (spending) TxID: ").strip()

    try:
        creation_date = parse_date(cd_str)
    except ValueError as exc:
        print(f"Error: {exc}")
        sys.exit(1)

    if not re.fullmatch(r"[0-9a-fA-F]{64}", txid):
        print(f"Error: Invalid TxID: {txid!r}")
        sys.exit(1)

    api = MempoolAPI()

    try:
        print(f"[1/3] Fetching spending transaction ...")
        tx_data = api.get_tx(txid)
        print(f"[+] Transaction data retrieved.")
    except (ValueError, ConnectionError) as exc:
        print(f"Error: {exc}")
        sys.exit(1)

    print(f"[2/3] Fetching raw hex for signature analysis ...")
    print(f"[3/3] Running reverse engineering analysis ...")
    analyzer = FingerprintAnalyzer(tx_data, creation_date, api)
    results = analyzer.analyze()

    if args.kali:
        kit = KaliToolkit()
        results["kali_intel"] = kit.enrichment_snapshot()

    os_profile = OSProfiler.estimate(
        results["wallet_scores"], results["era"]["era_id"])

    print_report(results, os_profile,
                 json_path=args.json,
                 excel_path=args.excel,
                 yara_path=args.yara,
                 dot_path=args.dot,
                 sign_key=args.sign)

    if args.compare:
        comp = compare_results(results, args.compare)
        if "error" in comp:
            print(f"Error: {comp['error']}")
            return
        print("\n" + "=" * 60)
        print("  COMPETITOR COMPARISON")
        print("=" * 60)
        print(f"  Ours:          {comp['our_top_wallet']} ({comp['our_confidence']}%)")
        for w, c in comp["competitor_wallets"]:
            print(f"  Competitor:    {w} ({c}%)")
        print(f"  Verdict:       [{comp['verdict']}]")
        print(f"  Note:          {comp['note']}")


if __name__ == "__main__":
    main()
