"""
bitcoin_tools.py -- BTC Forensics Tool Pack (v4.1)
===================================================
Pure-python helpers usable with zero external dependencies:

  * BIP39Analyzer     -- validate / generate / derive BIP39 seed phrases
  * WIFKeyTool        -- WIF-encode/decode, privkey -> P2PKH address
  * AddressClusterer  -- entity clustering & taint analysis via MempoolAPI
  * WalletDatExtractor-- bitcoin-core wallet.dat BDB triage (metadata only;
                        key decryption still requires the passphrase via Kali
                        2john / hashcat / john)

Also exports base58 / base58check / a minimal secp256k1 implementation so the
tools work on stock CPython without `ecdsa`, `bip32` or `coincurve`.
"""

import hashlib
import hmac
import json
import os
import re
import secrets
import struct
from collections import deque
from typing import Any, Dict, List, Optional

from bip39_words import BIP39_ENGLISH, BIP39_WORD_INDEX

# ---------------------------------------------------------------------------
# base58 / base58check
# ---------------------------------------------------------------------------

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_REVERSE = {c: i for i, c in enumerate(_B58_ALPHABET)}
_B58_BYTE_INDEX = bytes(_B58_ALPHABET, "ascii")


def b58encode(data: bytes) -> str:
    leading = len(data) - len(data.lstrip(b"\x00"))
    num = int.from_bytes(data, "big")
    groups = []
    while num > 0:
        num, rem = divmod(num, 58)
        groups.append(_B58_ALPHABET[rem])
    return "1" * leading + "".join(reversed(groups))


def b58decode(text: str) -> bytes:
    num = 0
    for char in text:
        if char not in _B58_REVERSE:
            raise ValueError(f"invalid base58 character: {char!r}")
        num = num * 58 + _B58_REVERSE[char]
    leading = len(text) - len(text.lstrip("1"))
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    return b"\x00" * leading + body


def b58check_encode(payload: bytes) -> str:
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return b58encode(payload + checksum)


def b58check_decode(text: str) -> bytes:
    raw = b58decode(text)
    if len(raw) < 5:
        raise ValueError("invalid base58check string (too short)")
    payload, checksum = raw[:-4], raw[-4:]
    double = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    if not hmac.compare_digest(double, checksum):
        raise ValueError("invalid base58check checksum")
    return payload


def hash160(data: bytes) -> bytes:
    return hashlib.new("ripemd160", hashlib.sha256(data).digest()).digest()


# ---------------------------------------------------------------------------
# minimal secp256k1 (double-and-add scalar multiplication)
# ---------------------------------------------------------------------------

_SECP_P = 2 ** 256 - 2 ** 32 - 977
_SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_SECP_A = 0
_SECP_B = 7


class _SecpPoint:
    __slots__ = ("x", "y", "inf")

    def __init__(self, x: int = 0, y: int = 0, inf: bool = True):
        self.x = x
        self.y = y
        self.inf = inf

    def __repr__(self):
        return "<inf>" if self.inf else f"<{self.x:x},{self.y:x}>"


def _secp_double(pt: _SecpPoint) -> _SecpPoint:
    if pt.inf or pt.y == 0:
        return _SecpPoint()
    lam = (3 * pt.x * pt.x + _SECP_A) * pow(2 * pt.y, -1, _SECP_P) % _SECP_P
    x3 = (lam * lam - 2 * pt.x) % _SECP_P
    y3 = (lam * (pt.x - x3) - pt.y) % _SECP_P
    return _SecpPoint(x3, y3, False)


def _secp_add(p: _SecpPoint, q: _SecpPoint) -> _SecpPoint:
    if p.inf:
        return q
    if q.inf:
        return p
    if p.x == q.x:
        if (p.y + q.y) % _SECP_P == 0:
            return _SecpPoint()
        return _secp_double(p)
    lam = (q.y - p.y) * pow((q.x - p.x) % _SECP_P, -1, _SECP_P) % _SECP_P
    x3 = (lam * lam - p.x - q.x) % _SECP_P
    y3 = (lam * (p.x - x3) - p.y) % _SECP_P
    return _SecpPoint(x3, y3, False)


def secp256k1_mul(scalar: int) -> _SecpPoint:
    scalar %= _SECP_N
    if scalar == 0:
        return _SecpPoint()
    g = _SecpPoint(_SECP_GX, _SECP_GY, False)
    result = _SecpPoint()
    while scalar:
        if scalar & 1:
            result = _secp_add(result, g)
        g = _secp_double(g)
        scalar >>= 1
    return result


def secp256k1_serialize_pubkey(privkey: int, compressed: bool = True) -> bytes:
    pt = secp256k1_mul(privkey)
    if pt.inf:
        raise ValueError("private key out of range")
    if compressed:
        prefix = b"\x02" if (pt.y & 1) == 0 else b"\x03"
        return prefix + pt.x.to_bytes(32, "big")
    return (b"\x04" + pt.x.to_bytes(32, "big")
            + pt.y.to_bytes(32, "big"))


def privkey_to_hash160(privkey_hex: str, compressed: bool = True) -> bytes:
    key = int(privkey_hex, 16)
    if not 1 <= key < _SECP_N:
        raise ValueError("private key must be in [1, N-1]")
    pub = secp256k1_serialize_pubkey(key, compressed)
    return hash160(pub)


# ---------------------------------------------------------------------------
# BIP-32 (minimal HD wallet derivation)
# ---------------------------------------------------------------------------

_HARDENED = 0x80000000
_XPRV_VERSION = bytes.fromhex("0488ade4")


def bip32_master(seed: bytes) -> Dict[str, bytes]:
    if len(seed) < 16 or len(seed) > 64:
        raise ValueError("seed must be 16..64 bytes")
    digest = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    return {"key": digest[:32], "chain": digest[32:]}


def bip32_derive_private(master: Dict[str, bytes],
                         path: str) -> Dict[str, bytes]:
    parts = path.strip().lstrip("m/").split("/") if path.strip() != "m" else []
    key = master["key"]
    chain = master["chain"]
    for raw in parts:
        hardened = raw.endswith("'") or raw.endswith("h")
        index = int(raw.rstrip("'h"))
        ser32 = struct.pack(">I", index | (_HARDENED if hardened else 0))
        if hardened:
            data = b"\x00" + key + ser32
        else:
            pub = secp256k1_serialize_pubkey(
                int.from_bytes(key, "big"), compressed=True)
            data = pub + ser32
        digest = hmac.new(chain, data, hashlib.sha512).digest()
        child = (int.from_bytes(digest[:32], "big")
                 + int.from_bytes(key, "big")) % _SECP_N
        key = child.to_bytes(32, "big")
        chain = digest[32:]
    return {"key": key, "chain": chain}


def serialize_xprv(key: bytes, chain: bytes) -> str:
    # version(4) + depth(1) + parent_fingerprint(4) + child_index(4)
    # + chain_code(32) + 0x00(1) + key(32)
    payload = _XPRV_VERSION + b"\x00" * 9 + chain + b"\x00" + key
    return b58check_encode(payload)


def pubkey_to_address(pubkey_bytes: bytes, mainnet: bool = True) -> str:
    version = b"\x00" if mainnet else b"\x6f"
    return b58check_encode(version + hash160(pubkey_bytes))


# ---------------------------------------------------------------------------
# BIP-39
# ---------------------------------------------------------------------------

VALID_MNEMONIC_LENGTHS = {12: 128, 15: 160, 18: 192, 21: 224, 24: 256}


class BIP39Analyzer:
    """Validate / generate / derive BIP-39 seed phrases (English)."""

    @staticmethod
    def validate_mnemonic(phrase: str) -> Dict[str, Any]:
        words = str(phrase).strip().split()
        result: Dict[str, Any] = {
            "words": words,
            "word_count": len(words),
            "valid": False,
            "errors": [],
        }
        if len(words) not in VALID_MNEMONIC_LENGTHS:
            result["errors"].append(
                f"invalid word count {len(words)} (expected "
                f"{'/'.join(map(str, sorted(VALID_MNEMONIC_LENGTHS)))})")
            return result
        indices: List[int] = []
        for idx, word in enumerate(words):
            if word not in BIP39_WORD_INDEX:
                result["errors"].append(
                    f"word #{idx + 1} not in BIP39 English list: {word!r}")
                return result
            indices.append(BIP39_WORD_INDEX[word])
        entropy_bits = VALID_MNEMONIC_LENGTHS[len(words)]
        checksum_bits = entropy_bits // 32
        total_bits = entropy_bits + checksum_bits
        number = 0
        for index in indices:
            number = (number << 11) | index
        entropy = number >> checksum_bits
        entropy_bytes = entropy.to_bytes(entropy_bits // 8, "big")
        checksum = number & ((1 << checksum_bits) - 1)
        digest = int.from_bytes(hashlib.sha256(entropy_bytes).digest(), "big")
        expected = digest >> (256 - checksum_bits)
        if checksum != expected:
            result["errors"].append(
                f"checksum mismatch (got {checksum}, expected {expected})")
            return result
        result.update({
            "valid": True,
            "entropy_hex": entropy_bytes.hex(),
            "entropy_bits": entropy_bits,
            "checksum_bits": checksum_bits,
            "language": "english",
        })
        return result

    @staticmethod
    def generate_mnemonic(strength: int = 128) -> str:
        if strength not in (128, 160, 192, 224, 256):
            raise ValueError("strength must be one of 128/160/192/224/256")
        entropy = secrets.token_bytes(strength // 8)
        checksum_bits = strength // 32
        digest = hashlib.sha256(entropy).digest()
        bits = (int.from_bytes(entropy, "big") << checksum_bits) | \
            (digest[0] >> (8 - checksum_bits))
        total_bits = strength + checksum_bits
        words = []
        shift = total_bits
        while shift >= 11:
            shift -= 11
            words.append(BIP39_ENGLISH[(bits >> shift) & 0x7FF])
        return " ".join(words)

    @staticmethod
    def mnemonic_to_seed(phrase: str, passphrase: str = "") -> bytes:
        result = BIP39Analyzer.validate_mnemonic(phrase)
        if not result["valid"]:
            raise ValueError("; ".join(result["errors"]))
        return hashlib.pbkdf2_hmac(
            "sha512", str(phrase).encode("utf-8"),
            ("mnemonic" + str(passphrase)).encode("utf-8"),
            2048, dklen=64)

    @staticmethod
    def derive_addresses(phrase: str, passphrase: str = "",
                         paths: Optional[List[str]] = None) -> Dict[str, Any]:
        if paths is None:
            paths = [
                "m/44'/0'/0'/0/0", "m/44'/0'/0'/0/1", "m/49'/0'/0'/0/0",
                "m/84'/0'/0'/0/0", "m/86'/0'/0'/0/0",
            ]
        seed = BIP39Analyzer.mnemonic_to_seed(phrase, passphrase)
        master = bip32_master(seed)
        derived = []
        for path in paths:
            try:
                node = bip32_derive_private(master, path)
                pub = secp256k1_serialize_pubkey(
                    int.from_bytes(node["key"], "big"), compressed=True)
                derived.append({
                    "path": path,
                    "wif": WIFKeyTool.encode_wif(node["key"].hex(),
                                                  compressed=True),
                    "pubkey": pub.hex(),
                    "address": pubkey_to_address(pub),
                })
            except ValueError as exc:
                derived.append({"path": path, "error": str(exc)})
        now = os.environ.get("LUCIFER_TIMESTAMP", str(int(__import__("time").time())))
        return {
            "mnemonic": str(phrase).strip(),
            "passphrase": passphrase,
            "seed_hex": seed.hex(),
            "master_xprv": serialize_xprv(master["key"], master["chain"]),
            "entropy_hex": BIP39Analyzer.validate_mnemonic(phrase)["entropy_hex"],
            "derived": derived,
            "generated_at": now,
        }


# ---------------------------------------------------------------------------
# WIF
# ---------------------------------------------------------------------------

class WIFKeyTool:
    """Wire-format (WIF) private key encoding / decoding."""

    VERSION_MAIN = 0x80
    VERSION_TEST = 0xEF

    @staticmethod
    def decode_wif(wif: str) -> Dict[str, Any]:
        raw = b58check_decode(str(wif).strip())
        if len(raw) not in (33, 34):
            raise ValueError(
                f"invalid WIF payload length {len(raw)} (expected 33 or 34)")
        version = raw[0]
        key_bytes = raw[1:33]
        compressed = len(raw) == 34 and raw[33] == 0x01
        if len(raw) == 34 and raw[33] != 0x01:
            raise ValueError("WIF compression byte must be 0x01")
        network = "mainnet" if version == WIFKeyTool.VERSION_MAIN else \
            "testnet" if version == WIFKeyTool.VERSION_TEST else "unknown"
        return {
            "wif": str(wif).strip(),
            "valid": True,
            "network": network,
            "version": f"0x{version:02x}",
            "compressed": compressed,
            "private_key_hex": key_bytes.hex(),
            "address": WIFKeyTool.privkey_to_address(
                key_bytes.hex(), compressed=compressed)[0] if network == "mainnet" else None,
        }

    @staticmethod
    def encode_wif(privkey_hex: str, compressed: bool = True,
                   testnet: bool = False) -> str:
        key_bytes = bytes.fromhex(privkey_hex)
        if len(key_bytes) != 32:
            raise ValueError("private key must be exactly 32 bytes")
        version = WIFKeyTool.VERSION_TEST if testnet else WIFKeyTool.VERSION_MAIN
        payload = bytes([version]) + key_bytes
        if compressed:
            payload += b"\x01"
        return b58check_encode(payload)

    @staticmethod
    def privkey_to_address(privkey_hex: str, compressed: bool = True,
                           mainnet: bool = True) -> List[str]:
        key = int(privkey_hex, 16)
        if not 1 <= key < _SECP_N:
            raise ValueError("private key must be in [1, N-1]")
        pub = secp256k1_serialize_pubkey(key, compressed)
        return [
            pubkey_to_address(pub, mainnet),
            pub.hex(),
        ]


# ---------------------------------------------------------------------------
# Address clustering / taint
# ---------------------------------------------------------------------------

class AddressClusterer:
    """On-chain entity clustering (multi-input heuristic) + taint analysis."""

    KNOWN_LABELS = {
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa": "Satoshi (Genesis)",
        "1eHhWvaS6jjA28ihsHXnxGGnJ5fkBtzHh": "Hal Finney (early)",
        "1dice8EMZmqKvrGE4Qc9bUFf9PX3xaYDp": "SatoshiDice (gambling)",
        "1BitcoinEaterAddressDontSendf59kuE": "Bitcoin Eater",
        "1XPTgDRhN8RFnzniMBPwTgUBqK8Zv1vC": "Laszlo (Pizza)",
        "1BoatSLRHtKNngkdXEeobR76b53LETtpyT": "Bitfinex 2016 Hack",
    }

    def __init__(self, api: Any = None):
        if api is None:
            from fingerprinter import MempoolAPI  # deferred to avoid cycle
            api = MempoolAPI()
        self.api = api

    def _get_address_txs(self, address: str) -> List[Dict[str, Any]]:
        getter = getattr(self.api, "get_address_transactions", None)
        if getter is not None:
            return getter(address)
        session = getattr(self.api, "session", None)
        if session is not None:
            from fingerprinter import MEMPOOL_API
            resp = session.get(f"{MEMPOOL_API}/address/{address}/txs",
                               timeout=15)
            if resp.status_code == 200:
                return resp.json()
        raise RuntimeError(f"no address transaction source for {address}")

    def cluster_address(self, address: str, max_depth: int = 3,
                        max_txs: int = 300) -> Dict[str, Any]:
        cluster = set([address])
        frontier = set([address])
        visited_txs = set()
        visited_addrs = set([address])
        tx_log: List[Dict[str, Any]] = []
        depth_reached = 0
        for depth in range(max_depth):
            next_frontier = set()
            for addr in list(frontier):
                try:
                    txs = self._get_address_txs(addr)
                except Exception as exc:
                    tx_log.append({"depth": depth, "address": addr,
                                   "error": str(exc)})
                    continue
                for tx in txs:
                    txid = tx.get("txid")
                    if not txid or txid in visited_txs:
                        continue
                    visited_txs.add(txid)
                    for vin in tx.get("vin", []):
                        prevout = vin.get("prevout") or {}
                        peer = prevout.get("scriptpubkey_address")
                        if not peer:
                            continue
                        if peer != addr and peer not in cluster:
                            cluster.add(peer)
                            if peer not in visited_addrs:
                                visited_addrs.add(peer)
                                next_frontier.add(peer)
                    if len(visited_txs) >= max_txs:
                        break
                if len(visited_txs) >= max_txs:
                    break
            frontier = next_frontier
            depth_reached = depth + 1
            if not frontier:
                break
        labels = {a: self.KNOWN_LABELS.get(a) for a in cluster}
        return {
            "seed_address": address,
            "cluster_size": len(cluster),
            "addresses": sorted(cluster),
            "known_labels": {a: lab for a, lab in labels.items() if lab},
            "depth_reached": depth_reached,
            "txs_visited": len(visited_txs),
            "max_txs_cap": max_txs,
            "warnings": tx_log,
        }

    def taint_analysis(self, source: str, target: str,
                       max_hops: int = 3, max_txs: int = 200) -> Dict[str, Any]:
        """Follow spends of `source` forwards, tracking value to `target`."""
        inflow: Dict[str, float] = {source: 1.0}
        frontier = [source]
        txs_seen = set()
        paths_found = []
        for hop in range(max_hops):
            next_frontier = set()
            for addr in frontier:
                try:
                    txs = self._get_address_txs(addr)
                except Exception:
                    continue
                for tx in txs:
                    txid = tx.get("txid")
                    if not txid or txid in txs_seen:
                        continue
                    txs_seen.add(txid)
                    next_frontier |= self._propagate_taint(
                        tx, addr, inflow, target, paths_found, hop + 1)
                    if len(txs_seen) >= max_txs:
                        break
                if len(txs_seen) >= max_txs:
                    break
            frontier = [a for a in sorted(next_frontier)
                        if a != target][:20]
            if not frontier:
                break
        direct = inflow.get(target, 0.0)
        return {
            "source": source,
            "target": target,
            "taint_direct_to_target": round(direct, 4),
            "paths_found": paths_found,
            "txs_visited": len(txs_seen),
            "max_hops": max_hops,
        }

    def _propagate_taint(self, tx: Dict[str, Any], source: str,
                         inflow: Dict[str, float], target: str,
                         paths: List[Dict[str, Any]], hop: int) -> set:
        vins = tx.get("vin", [])
        inputs = [v.get("prevout") or {} for v in vins]
        in_vals = [float(v.get("value") or 0) for v in inputs]
        total_in = sum(in_vals) or 1.0
        input_taint = sum(inflow.get(v.get("scriptpubkey_address"), 0.0)
                          for v in inputs) if inputs else 0.0
        next_frontier = set()
        for vout in tx.get("vout", []):
            dest = vout.get("scriptpubkey_address")
            value = float(vout.get("value") or 0)
            if not dest:
                continue
            frac = value / total_in
            taint = input_taint * frac
            if dest == source:
                continue
            inflow[dest] = inflow.get(dest, 0.0) + taint
            next_frontier.add(dest)
            if dest == target:
                paths.append({
                    "hop": hop,
                    "via_tx": tx.get("txid", ""),
                    "value_to_target": round(value, 8),
                    "taint_share": round(taint, 6),
                })
        return next_frontier

    def multi_input_clustering(self, txids: List[str]) -> Dict[str, Any]:
        raw_groups: List[List[str]] = []
        errors = []
        for txid in txids:
            try:
                tx = self.api.get_tx(txid)
            except Exception as exc:
                errors.append({"txid": txid, "error": str(exc)})
                continue
            group = sorted({(v.get("prevout") or {}).get("scriptpubkey_address")
                            for v in tx.get("vin", [])
                            if (v.get("prevout") or {}).get("scriptpubkey_address")})
            if group:
                raw_groups.append(group)
        merged = []
        for group in raw_groups:
            union = set(group)
            remaining = []
            for existing in merged:
                if existing & union:
                    union |= existing
                else:
                    remaining.append(existing)
            merged.append(union)
            merged = remaining + [union]
        return {
            "txids_input": txids,
            "heuristic": "common-input spending (multi-input heuristic)",
            "clusters": [sorted(g) for g in merged],
            "error_txids": errors,
        }


# ---------------------------------------------------------------------------
# wallet.dat BDB triage
# ---------------------------------------------------------------------------

class WalletDatExtractor:
    """Scan bitcoin-core wallet.dat for BDB layout + recoverable metadata.

    NOTE: this performs structural triage only. Private keys are usually
    encrypted (DBKEY/mkey). Use --kali-wallet with bitcoin2john/john/hashcat
    to recover the passphrase, then decrypt the blobs offline.
    """

    RECORD_TYPE_MARKERS = {
        b"ckey": "encrypted_private_key",
        b"key": "unencrypted_key_record",
        b"mkey": "master_key",
        b"wkey": "watch_only_key",
        b"tx": "transaction",
        b"pool": "keypool_entry",
        b"name": "address_label",
        b"version": "wallet_version",
        b"bestblock": "best_block",
        b"defaultkey": "default_derivation_key",
        b"hdseed": "hd_seed",
        b"hd chain": "hd_chain",
    }

    @staticmethod
    def analyze(wallet_path: str) -> Dict[str, Any]:
        path = os.path.abspath(wallet_path)
        if not os.path.isfile(path):
            raise FileNotFoundError(f"wallet.dat not found: {path}")
        size = os.path.getsize(path)
        with open(path, "rb") as handle:
            data = handle.read()
        header = data[:16]
        little = data[:4] == bytes.fromhex("0005316200000000")[:4] or \
            data[:4] in (b"\x62\x31\x05\x00", b"\x00\x05\x31\x62")
        meta: Dict[str, Any] = {
            "file": path,
            "size_bytes": size,
            "bdb_detected": bool(little),
            "raw_magic": header[:4].hex() if not little else "0x00053162 (LE)",
            "record_counts": {},
            "records": [],
            "recovered_addresses": [],
            "wallet_version": None,
            "encrypted": None,
        }
        counts: Dict[str, int] = {}
        pos = 0
        while pos < len(data) - 8:
            matched = None
            for marker, label in WalletDatExtractor.RECORD_TYPE_MARKERS.items():
                idx = data.find(marker, pos)
                if 0 <= idx < pos + 1:
                    matched = (marker, label, idx)
                    break
            if matched is None:
                pos += 1
                continue
            marker, label, idx = matched
            if idx > pos:
                pos = idx + 1
                continue
            counts[label] = counts.get(label, 0) + 1
            meta["records"].append({
                "type": label,
                "offset": idx,
                "marker": marker.decode("ascii", "replace"),
                "surrounding_hex": data[idx:idx + 24].hex(),
            })
            if label == "wallet_version":
                off = idx + len(marker)
                if off < len(data) and data[off] == 0:
                    off += 1
                vbytes = data[off:off + 4]
                if len(vbytes) == 4:
                    meta["wallet_version"] = struct.unpack("<I", vbytes)[0]
            if label == "encrypted_private_key":
                meta["encrypted"] = True
            if label == "unencrypted_key_record":
                meta["encrypted"] = False
            pos += len(marker)

        addr_re = re.compile(rb"[13][a-km-zA-HJ-NP-Z1-9]+")
        bech32_chars = set("023456789acdefghjklmnpqrstuvwxyz")
        scan_pos = 0
        while True:
            match = addr_re.search(data, scan_pos)
            if not match:
                break
            run = match.group(0)
            resolved = False
            for length in range(min(35, len(run)), 25, -1):
                candidate = run[:length].decode("ascii")
                try:
                    payload = b58check_decode(candidate)
                    valid = (len(payload) == 21
                             and payload[0] in (0x00, 0x05))
                except (ValueError, UnicodeDecodeError):
                    valid = False
                if valid:
                    if candidate not in meta["recovered_addresses"]:
                        meta["recovered_addresses"].append(candidate)
                    scan_pos = match.start() + length
                    resolved = True
                    break
            if not resolved:
                scan_pos = max(match.start() + 1, match.end())
        for match in re.finditer(rb"bc1[tq]([a-z0-9]{38}|[a-z0-9]{58})", data):
            candidate = match.group(0).decode("ascii")
            if candidate not in meta["recovered_addresses"]:
                meta["recovered_addresses"].append(candidate)
        meta["record_counts"] = counts
        if meta["wallet_version"] is not None:
            meta["version_hint"] = (
                ">=0.16 (wallets encrypted by default)" 
                if meta["wallet_version"] >= 110000 else "legacy HD")
        meta["recovered_addresses"] = meta["recovered_addresses"][:200]
        meta["summary"] = {
            "encrypted_keys": counts.get("encrypted_private_key", 0),
            "keypool_entries": counts.get("keypool_entry", 0),
            "transactions": counts.get("transaction", 0),
            "labels": counts.get("address_label", 0),
            "is_encrypted": meta["encrypted"],
        }
        return meta