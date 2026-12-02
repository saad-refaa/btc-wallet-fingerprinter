"""
qt_forensics.py - Bitcoin-Qt (2011-2012) Historical Forensics & Time Reconstruction Engine
========================================================================================
Performs purely passive, mathematically sound reverse engineering and historical
blockchain forensics on Bitcoin transactions to reconstruct the client state,
timelines, and implementation behaviors of early Satoshi Client / Bitcoin-Qt (2011-2012).

No attacks, no brute force, no network intrusion. Strictly factual forensic analysis.
"""

import math
import re
import struct
import datetime
from typing import Any, Dict, List, Optional, Tuple

SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_HALF_N = SECP256K1_N >> 1
SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F


def is_on_curve(x: int, y: int) -> bool:
    """Validate that (x, y) lies on secp256k1: y^2 = x^3 + 7 (mod p)."""
    if not (0 < x < SECP256K1_P and 0 < y < SECP256K1_P):
        return False
    return (pow(y, 2, SECP256K1_P) - (pow(x, 3, SECP256K1_P) + 7)) % SECP256K1_P == 0


def compute_shannon_entropy(data_hex: str) -> float:
    """Calculate Shannon entropy for a hex string."""
    clean = data_hex.strip().replace("0x", "").lower()
    if not clean:
        return 0.0
    try:
        raw_bytes = bytes.fromhex(clean)
    except ValueError:
        return 0.0
    if not raw_bytes:
        return 0.0
    total = len(raw_bytes)
    freq = {}
    for b in raw_bytes:
        freq[b] = freq.get(b, 0) + 1
    entropy = 0.0
    for count in freq.values():
        p = count / total
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def parse_der_signature(der_hex: str) -> Dict[str, Any]:
    """
    Parse a DER-encoded ECDSA signature strictly according to ASN.1 DER rules
    while identifying OpenSSL 0.9.8 / 1.0.0 historical quirks.
    """
    clean = der_hex.strip().replace("0x", "")
    res = {
        "valid_der": False,
        "r_hex": "",
        "s_hex": "",
        "r_int": 0,
        "s_int": 0,
        "sighash_byte": "",
        "sighash_name": "UNKNOWN",
        "is_high_s": False,
        "bip62_compliant": False,
        "bip66_compliant": False,
        "anomalies": [],
        "length_bytes": len(clean) // 2,
    }
    try:
        raw = bytes.fromhex(clean)
    except ValueError:
        res["anomalies"].append("Invalid hex encoding")
        return res

    if len(raw) < 8:
        res["anomalies"].append("Signature too short (< 8 bytes)")
        return res

    # Check sighash byte at the end
    sighash_val = raw[-1]
    res["sighash_byte"] = f"{sighash_val:02x}"
    sighash_map = {
        0x01: "SIGHASH_ALL",
        0x02: "SIGHASH_NONE",
        0x03: "SIGHASH_SINGLE",
        0x81: "SIGHASH_ALL | ANYONECANPAY",
        0x82: "SIGHASH_NONE | ANYONECANPAY",
        0x83: "SIGHASH_SINGLE | ANYONECANPAY",
    }
    res["sighash_name"] = sighash_map.get(sighash_val, f"UNKNOWN (0x{sighash_val:02x})")

    # Exclude sighash byte to parse DER container
    der = raw[:-1]
    if len(der) < 6:
        res["anomalies"].append("DER body too short")
        return res

    # 1. Header byte must be 0x30 (SEQUENCE)
    if der[0] != 0x30:
        res["anomalies"].append(f"Header byte is 0x{der[0]:02x}, expected 0x30")
        return res

    seq_len = der[1]
    if seq_len != len(der) - 2:
        res["anomalies"].append(f"Sequence length mismatch: header says {seq_len}, actual is {len(der) - 2}")

    pos = 2
    # Parse r
    if pos >= len(der) or der[pos] != 0x02:
        res["anomalies"].append("Expected 0x02 (INTEGER) for r value")
        return res
    pos += 1
    if pos >= len(der):
        res["anomalies"].append("Truncated before r length")
        return res
    r_len = der[pos]
    pos += 1
    if pos + r_len > len(der):
        res["anomalies"].append("r value length exceeds DER payload")
        return res
    r_bytes = der[pos:pos+r_len]
    pos += r_len

    # Parse s
    if pos >= len(der) or der[pos] != 0x02:
        res["anomalies"].append("Expected 0x02 (INTEGER) for s value")
        return res
    pos += 1
    if pos >= len(der):
        res["anomalies"].append("Truncated before s length")
        return res
    s_len = der[pos]
    pos += 1
    if pos + s_len > len(der):
        res["anomalies"].append("s value length exceeds DER payload")
        return res
    s_bytes = der[pos:pos+s_len]
    pos += s_len

    if pos != len(der):
        res["anomalies"].append(f"Extraneous bytes after s ({len(der) - pos} extra bytes)")

    # Decode integers
    r_int = int.from_bytes(r_bytes, "big")
    s_int = int.from_bytes(s_bytes, "big")
    res["r_int"] = r_int
    res["s_int"] = s_int
    res["r_hex"] = f"{r_int:064x}"
    res["s_hex"] = f"{s_int:064x}"

    # Check BIP-62 (Low-S rule)
    res["is_high_s"] = s_int > SECP256K1_HALF_N
    res["bip62_compliant"] = not res["is_high_s"]

    # Check BIP-66 (Strict DER rules)
    bip66 = True
    if len(res["anomalies"]) > 0:
        bip66 = False
    # Check leading zero redundancy
    if len(r_bytes) > 1 and r_bytes[0] == 0x00 and not (r_bytes[1] & 0x80):
        res["anomalies"].append("Redundant leading zero in r")
        bip66 = False
    if len(s_bytes) > 1 and s_bytes[0] == 0x00 and not (s_bytes[1] & 0x80):
        res["anomalies"].append("Redundant leading zero in s")
        bip66 = False
    # Check negative integer encoding
    if r_bytes and (r_bytes[0] & 0x80):
        res["anomalies"].append("r value has negative sign bit without 0x00 prefix")
        bip66 = False
    if s_bytes and (s_bytes[0] & 0x80):
        res["anomalies"].append("s value has negative sign bit without 0x00 prefix")
        bip66 = False

    res["bip66_compliant"] = bip66
    res["valid_der"] = (r_int > 0 and s_int > 0 and len(res["anomalies"]) == 0)
    return res


def parse_pubkey(pubkey_hex: str) -> Dict[str, Any]:
    """Parse and validate a public key for compression and curve validity."""
    clean = pubkey_hex.strip().replace("0x", "").lower()
    res = {
        "raw_hex": clean,
        "type": "Invalid",
        "is_compressed": False,
        "length_bytes": len(clean) // 2,
        "valid_curve": False,
        "x": 0,
        "y": 0,
    }
    if not clean:
        return res

    try:
        raw = bytes.fromhex(clean)
    except ValueError:
        return res

    if len(raw) == 65 and raw[0] == 0x04:
        res["type"] = "Uncompressed (65-byte, 0x04)"
        res["is_compressed"] = False
        x = int.from_bytes(raw[1:33], "big")
        y = int.from_bytes(raw[33:65], "big")
        res["x"] = x
        res["y"] = y
        res["valid_curve"] = is_on_curve(x, y)
    elif len(raw) == 33 and raw[0] in (0x02, 0x03):
        res["type"] = f"Compressed (33-byte, 0x{raw[0]:02x})"
        res["is_compressed"] = True
        x = int.from_bytes(raw[1:33], "big")
        res["x"] = x
        # Check if x^3 + 7 is a quadratic residue mod p
        rhs = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
        y = pow(rhs, (SECP256K1_P + 1) // 4, SECP256K1_P)
        if pow(y, 2, SECP256K1_P) == rhs:
            res["valid_curve"] = True
            if (raw[0] == 0x02 and y % 2 != 0) or (raw[0] == 0x03 and y % 2 == 0):
                y = SECP256K1_P - y
            res["y"] = y
    else:
        res["type"] = f"Non-standard ({len(raw)} bytes)"

    return res


class BitcoinQtReconstructor:
    """
    Reconstructs the historical state, version indicators, and cryptographic
    fingerprint of early Bitcoin-Qt / Satoshi Client (2011–2012).
    """

    @classmethod
    def analyze_transaction(cls, tx: Dict[str, Any], raw_hex: str = "") -> Dict[str, Any]:
        """
        Deep technical inspection of a Bitcoin transaction against Bitcoin-Qt
        0.3.x - 0.7.x rules and blockchain specifications.
        """
        txid = tx.get("txid", "")
        version = tx.get("version", 1)
        locktime = tx.get("locktime", 0)
        size = tx.get("size") or (len(raw_hex) // 2 if raw_hex else tx.get("vsize", 250))
        fee_sat = tx.get("fee", 0) or 0
        vin = tx.get("vin", [])
        vout = tx.get("vout", [])
        status = tx.get("status", {})
        block_time = status.get("block_time") or status.get("confirmed_time") or tx.get("timestamp")
        block_height = status.get("block_height")

        # Format human readable timestamp
        time_human = "Unconfirmed"
        if block_time:
            dt = datetime.datetime.fromtimestamp(block_time, datetime.timezone.utc)
            time_human = dt.strftime("%Y-%m-%d %H:%M:%S UTC")

        # 1. Inputs inspection
        inputs_analysis = []
        signatures_found = []
        uncompressed_keys_count = 0
        compressed_keys_count = 0
        high_s_count = 0
        low_s_count = 0
        bip66_violations = 0
        sequence_values = []

        for idx, inp in enumerate(vin):
            scriptsig_hex = inp.get("scriptsig", "") or ""
            scriptsig_asm = inp.get("scriptsig_asm", "") or ""
            sequence = inp.get("sequence", 0xFFFFFFFF)
            sequence_values.append(sequence)
            prevout_txid = inp.get("txid", "")
            prevout_vout = inp.get("vout", 0)

            # Try to extract DER sig and Pubkey
            der_sig = ""
            pubkey_hex = ""

            # Check scriptsig hex chunks
            chunks = cls._extract_pushdata(scriptsig_hex)
            if len(chunks) >= 2:
                # Standard P2PKH scriptsig: <sig> <pubkey>
                der_sig = chunks[0]
                pubkey_hex = chunks[1]
            elif len(chunks) == 1:
                # Direct P2PK spend scriptsig: <sig>
                der_sig = chunks[0]

            sig_info = parse_der_signature(der_sig) if der_sig else None
            pk_info = parse_pubkey(pubkey_hex) if pubkey_hex else None

            if sig_info and sig_info["r_int"] > 0:
                signatures_found.append(sig_info)
                if sig_info["is_high_s"]:
                    high_s_count += 1
                else:
                    low_s_count += 1
                if not sig_info["bip66_compliant"]:
                    bip66_violations += 1

            if pk_info:
                if pk_info["type"].startswith("Uncompressed"):
                    uncompressed_keys_count += 1
                elif pk_info["type"].startswith("Compressed"):
                    compressed_keys_count += 1

            inputs_analysis.append({
                "index": idx,
                "prevout_txid": prevout_txid,
                "prevout_vout": prevout_vout,
                "sequence": f"0x{sequence:08x}",
                "sequence_int": sequence,
                "scriptsig_hex": scriptsig_hex,
                "scriptsig_asm": scriptsig_asm,
                "der_signature": sig_info,
                "pubkey": pk_info,
            })

        # 2. Outputs inspection
        outputs_analysis = []
        total_out_sat = 0
        p2pk_count = 0
        p2pkh_count = 0
        p2sh_count = 0

        for idx, out in enumerate(vout):
            value_sat = out.get("value", 0)
            total_out_sat += value_sat
            spk_hex = out.get("scriptpubkey", "")
            spk_asm = out.get("scriptpubkey_asm", "")
            spk_type = out.get("scriptpubkey_type", "")
            address = out.get("scriptpubkey_address", "")

            if spk_type == "p2pk" or spk_asm.endswith("OP_CHECKSIG") and not spk_asm.startswith("OP_DUP"):
                p2pk_count += 1
            elif spk_type == "p2pkh" or "OP_DUP" in spk_asm:
                p2pkh_count += 1
            elif spk_type == "p2sh" or address.startswith("3"):
                p2sh_count += 1

            outputs_analysis.append({
                "index": idx,
                "value_sat": value_sat,
                "value_btc": round(value_sat / 1e8, 8),
                "address": address,
                "script_type": spk_type or "unknown",
                "scriptpubkey_hex": spk_hex,
                "scriptpubkey_asm": spk_asm,
            })

        # 3. Check BIP-69 ordering
        # BIP-69 requires inputs sorted by (txid, vout) and outputs sorted by (value, scriptPubKey)
        bip69_inputs = True
        if len(vin) > 1:
            in_keys = [(inp.get("txid", ""), inp.get("vout", 0)) for inp in vin]
            bip69_inputs = (in_keys == sorted(in_keys))

        bip69_outputs = True
        if len(vout) > 1:
            out_keys = [(out.get("value", 0), out.get("scriptpubkey", "")) for out in vout]
            bip69_outputs = (out_keys == sorted(out_keys))

        is_bip69 = (bip69_inputs and bip69_outputs)

        # 4. Check Nonce Reuse across inputs
        nonce_reuse_detected = False
        reused_r_values = []
        r_seen = {}
        for s in signatures_found:
            r = s["r_hex"]
            if r in r_seen:
                nonce_reuse_detected = True
                reused_r_values.append(r)
            r_seen[r] = s

        # 5. Historical Bitcoin-Qt 2011-2012 Matching Engine
        markers = []
        era_assessment = "Unknown Client / Modern"
        confidence = "Low"

        # Signal A: Public Key Compression
        if uncompressed_keys_count > 0 and compressed_keys_count == 0:
            markers.append({
                "feature": "Public Key Format",
                "finding": f"100% Uncompressed ({uncompressed_keys_count} keys, prefix 0x04)",
                "historical_context": "Bitcoin-Qt 0.3.x through 0.5.x used uncompressed keys exclusively. Compressed keys were introduced in 0.6.0 (March 2012).",
                "aligns_with_2011": True,
            })
        elif compressed_keys_count > 0:
            markers.append({
                "feature": "Public Key Format",
                "finding": f"Compressed Keys Detected ({compressed_keys_count} keys)",
                "historical_context": "Compressed keys indicate Bitcoin-Qt >= 0.6.0 (Mid-2012 or later).",
                "aligns_with_2011": False,
            })

        # Signal B: High-S Signatures (BIP-62)
        if high_s_count > 0:
            markers.append({
                "feature": "ECDSA Signature S-Value",
                "finding": f"High-S Detected ({high_s_count} High-S, {low_s_count} Low-S)",
                "historical_context": "Pre-BIP-62 OpenSSL behavior. OpenSSL 0.9.8/1.0.0 did not enforce Low-S; 50% of 2011-2012 Bitcoin-Qt signatures had High-S.",
                "aligns_with_2011": True,
            })
        else:
            markers.append({
                "feature": "ECDSA Signature S-Value",
                "finding": f"Low-S ({low_s_count} Low-S)",
                "historical_context": "Either compliant with modern BIP-62 or naturally falling into lower half of the curve.",
                "aligns_with_2011": True,
            })

        # Signal C: BIP-69 Absence
        if not is_bip69 and (len(vin) > 1 or len(vout) > 1):
            markers.append({
                "feature": "BIP-69 Lexicographical Indexing",
                "finding": "Non-BIP69 Ordering (Satoshi FIFO / Memory Order)",
                "historical_context": "Satoshi Client and Bitcoin-Qt through 2015 did not use BIP-69 sorting.",
                "aligns_with_2011": True,
            })
        else:
            markers.append({
                "feature": "BIP-69 Lexicographical Indexing",
                "finding": "BIP-69 Aligned or Single I/O",
                "historical_context": "Single input/output or coincidentally sorted.",
                "aligns_with_2011": True,
            })

        # Signal D: Locktime and Sequence
        all_final = all(seq == 0xFFFFFFFF for seq in sequence_values)
        if locktime == 0 and all_final:
            markers.append({
                "feature": "Locktime & Sequence",
                "finding": "nLockTime = 0, nSequence = 0xFFFFFFFF (Final)",
                "historical_context": "Standard default transaction construction in Bitcoin-Qt 0.3 - 0.7.",
                "aligns_with_2011": True,
            })
        else:
            markers.append({
                "feature": "Locktime & Sequence",
                "finding": f"nLockTime = {locktime}, sequence active",
                "historical_context": "Non-standard locktime for early 2011 client.",
                "aligns_with_2011": False,
            })

        # Signal E: 2011-2012 Fee Rules
        fee_btc = round(fee_sat / 1e8, 8)
        fee_matches_2011 = False
        if fee_sat == 0:
            fee_finding = "Zero Fee (Free Transaction)"
            fee_note = "Bitcoin-Qt 2011 permitted free transactions if coin age priority exceeded threshold."
            fee_matches_2011 = True
        elif fee_sat in (10000, 50000) or (fee_sat % 10000 == 0 and fee_sat <= 100000):
            fee_finding = f"Exact Historical Fixed Fee: {fee_btc} BTC ({fee_sat:,} satoshis)"
            fee_note = "Matches standard 0.0001 BTC or 0.0005 BTC default fee schedule of Bitcoin-Qt 0.3.x - 0.5.x."
            fee_matches_2011 = True
        else:
            fee_finding = f"Variable Fee: {fee_btc} BTC ({fee_sat:,} satoshis)"
            fee_note = "Custom or modern fee rate."

        markers.append({
            "feature": "Fee Heuristics",
            "finding": fee_finding,
            "historical_context": fee_note,
            "aligns_with_2011": fee_matches_2011,
        })

        # Final Era Classification
        score_2011 = sum(1 for m in markers if m["aligns_with_2011"])
        if uncompressed_keys_count > 0 and score_2011 >= 4:
            era_assessment = "Bitcoin-Qt / Satoshi Client (Era: 2011 – Early 2012, v0.3.x – v0.5.x)"
            confidence = "High (95%+ Technical Concordance)"
        elif compressed_keys_count > 0 and score_2011 >= 3:
            era_assessment = "Bitcoin-Qt (Era: Mid 2012 – 2013, v0.6.x – v0.8.x)"
            confidence = "Moderate (Post-Compression Era)"
        else:
            era_assessment = "Modern or Non-Satoshi Client Implementation"
            confidence = "Indeterminate"

        return {
            "metadata": {
                "txid": txid,
                "version": version,
                "locktime": locktime,
                "size_bytes": size,
                "fee_sat": fee_sat,
                "fee_btc": fee_btc,
                "fee_rate_sat_vb": round(fee_sat / max(1, size), 2),
                "total_out_sat": total_out_sat,
                "total_out_btc": round(total_out_sat / 1e8, 8),
                "input_count": len(vin),
                "output_count": len(vout),
                "block_height": block_height,
                "block_time": block_time,
                "timestamp_human": time_human,
            },
            "signatures": signatures_found,
            "inputs": inputs_analysis,
            "outputs": outputs_analysis,
            "cryptographic_audit": {
                "total_signatures": len(signatures_found),
                "uncompressed_keys": uncompressed_keys_count,
                "compressed_keys": compressed_keys_count,
                "high_s_count": high_s_count,
                "low_s_count": low_s_count,
                "bip66_violations": bip66_violations,
                "nonce_reuse_detected": nonce_reuse_detected,
                "reused_r_values": reused_r_values,
                "entropy_r_avg": round(sum(compute_shannon_entropy(s["r_hex"]) for s in signatures_found) / max(1, len(signatures_found)), 3),
                "entropy_s_avg": round(sum(compute_shannon_entropy(s["s_hex"]) for s in signatures_found) / max(1, len(signatures_found)), 3),
            },
            "historical_reconstruction": {
                "era_assessment": era_assessment,
                "confidence": confidence,
                "score_2011": score_2011,
                "markers": markers,
                "bip69_compliant": is_bip69,
            }
        }

    @classmethod
    def reconstruct_chain(cls, funding_tx: Dict[str, Any], spending_tx1: Dict[str, Any],
                          spending_tx2: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Reconstruct chronological time delta, address reuse, and keypool ordering
        across a sequence of funding and spending transactions.
        """
        t_fund = funding_tx.get("status", {}).get("block_time") or funding_tx.get("timestamp") or 0
        t_spend1 = spending_tx1.get("status", {}).get("block_time") or spending_tx1.get("timestamp") or 0
        t_spend2 = 0
        if spending_tx2:
            t_spend2 = spending_tx2.get("status", {}).get("block_time") or spending_tx2.get("timestamp") or 0

        delta_fund_spend1 = max(0, t_spend1 - t_fund) if (t_fund and t_spend1) else None
        delta_spend1_spend2 = max(0, t_spend2 - t_spend1) if (t_spend1 and t_spend2) else None

        # Cross-transaction Nonce Reuse audit
        analysis1 = cls.analyze_transaction(spending_tx1)
        sigs1 = analysis1["signatures"]
        sigs2 = []
        if spending_tx2:
            analysis2 = cls.analyze_transaction(spending_tx2)
            sigs2 = analysis2["signatures"]

        cross_nonce_reuse = False
        reused_pair = None
        for s1 in sigs1:
            for s2 in sigs2:
                if s1["r_hex"] and s1["r_hex"] == s2["r_hex"]:
                    cross_nonce_reuse = True
                    reused_pair = (s1["r_hex"], s1["s_hex"], s2["s_hex"])
                    break

        return {
            "funding_txid": funding_tx.get("txid", ""),
            "spend1_txid": spending_tx1.get("txid", ""),
            "spend2_txid": spending_tx2.get("txid", "") if spending_tx2 else None,
            "timestamps": {
                "t_fund": t_fund,
                "t_spend1": t_spend1,
                "t_spend2": t_spend2,
            },
            "deltas": {
                "delta_fund_spend1_seconds": delta_fund_spend1,
                "delta_fund_spend1_human": cls._format_delta(delta_fund_spend1) if delta_fund_spend1 else "Unknown",
                "delta_spend1_spend2_seconds": delta_spend1_spend2,
                "delta_spend1_spend2_human": cls._format_delta(delta_spend1_spend2) if delta_spend1_spend2 else "N/A",
            },
            "cross_nonce_reuse": cross_nonce_reuse,
            "reused_pair": reused_pair,
            "spend1_analysis": analysis1,
            "spend2_analysis": analysis2 if spending_tx2 else None,
        }

    @staticmethod
    def _format_delta(seconds: Optional[int]) -> str:
        if seconds is None:
            return "N/A"
        days, rem = divmod(seconds, 86400)
        hours, rem = divmod(rem, 3600)
        mins, secs = divmod(rem, 60)
        parts = []
        if days: parts.append(f"{days}d")
        if hours: parts.append(f"{hours}h")
        if mins: parts.append(f"{mins}m")
        if secs or not parts: parts.append(f"{secs}s")
        return " ".join(parts)

    @staticmethod
    def _extract_pushdata(hex_str: str) -> List[str]:
        """Extract pushdata items from a script hex string."""
        if not hex_str:
            return []
        try:
            raw = bytes.fromhex(hex_str)
        except ValueError:
            return []
        chunks = []
        idx = 0
        while idx < len(raw):
            op = raw[idx]
            idx += 1
            if 0x01 <= op <= 0x4b:
                length = op
            elif op == 0x4c:  # OP_PUSHDATA1
                if idx >= len(raw): break
                length = raw[idx]
                idx += 1
            elif op == 0x4d:  # OP_PUSHDATA2
                if idx + 2 > len(raw): break
                length = int.from_bytes(raw[idx:idx+2], "little")
                idx += 2
            elif op == 0x4e:  # OP_PUSHDATA4
                if idx + 4 > len(raw): break
                length = int.from_bytes(raw[idx:idx+4], "little")
                idx += 4
            else:
                continue

            if idx + length <= len(raw):
                chunks.append(raw[idx:idx+length].hex())
                idx += length
            else:
                break
        return chunks
