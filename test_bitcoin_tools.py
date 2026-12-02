"""Tests for the BTC Forensics Tool Pack (bitcoin_tools.py)."""

import json
import os
import struct
import subprocess
import sys

import pytest

from bitcoin_tools import (
    BIP39Analyzer, WIFKeyTool, AddressClusterer, WalletDatExtractor,
    b58check_decode, bip32_master, bip32_derive_private, secp256k1_mul,
    b58check_encode,
)

_FP = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                   "fingerprinter.py")
_ALL_ABANDON_12 = " ".join(["abandon"] * 11) + " about"
_ALL_ABANDON_24 = " ".join(["abandon"] * 23) + " art"


# ---------------------------------------------------------------------------
# BIP-39
# ---------------------------------------------------------------------------

def test_bip39_validate_known_vector():
    res = BIP39Analyzer.validate_mnemonic(_ALL_ABANDON_12)
    assert res["valid"] is True
    assert res["entropy_hex"] == "00000000000000000000000000000000"
    assert res["word_count"] == 12


def test_bip39_validate_bad_checksum():
    bad = _ALL_ABANDON_12.split()
    bad[-1] = "ability" if bad[-1] != "ability" else "abandon"
    res = BIP39Analyzer.validate_mnemonic(" ".join(bad))
    assert res["valid"] is False
    assert any("checksum" in e for e in res["errors"])


def test_bip39_validate_non_list_word():
    res = BIP39Analyzer.validate_mnemonic(
        "abandon abandon abandon abandon abandon abandon "
        "abandon abandon abandon abandon abandon zzzzz")
    assert res["valid"] is False
    assert any("not in BIP39" in e for e in res["errors"])


def test_bip39_generate_roundtrip():
    for strength, count in ((128, 12), (160, 15), (256, 24)):
        m = BIP39Analyzer.generate_mnemonic(strength)
        assert len(m.split()) == count
        assert BIP39Analyzer.validate_mnemonic(m)["valid"] is True


def test_bip39_seed_matches_24word_vector():
    seed = BIP39Analyzer.mnemonic_to_seed(_ALL_ABANDON_24)
    assert seed.hex() == (
        "408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf70"
        "5489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840")


def test_bip39_derive_master_xprv_matches_known():
    d = BIP39Analyzer.derive_addresses(_ALL_ABANDON_12, "", ["m/44'/0'/0'/0/0"])
    assert d["master_xprv"] == (
        "xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriD"
        "vSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu")
    assert d["derived"][0]["path"] == "m/44'/0'/0'/0/0"
    assert d["derived"][0]["address"].startswith("1")


def test_bip32_official_vector_1():
    """BIP-32 test vector 1: seed 000102030405060708090a0b0c0d0e0f."""
    seed = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    master = bip32_master(seed)

    def xprv_fields(xprv):
        payload = b58check_decode(xprv)
        return payload[13:45], payload[46:78]  # chain, key

    m_chain, m_key = xprv_fields(
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkV"
        "vvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi")
    assert master["chain"] == m_chain
    assert master["key"] == m_key

    n0 = bip32_derive_private(master, "m/0'")
    c0_chain, c0_key = xprv_fields(
        "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1r"
        "GL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7")
    assert n0["key"] == c0_key
    assert n0["chain"] == c0_chain

    n1 = bip32_derive_private(master, "m/0'/1")
    c1_chain, c1_key = xprv_fields(
        "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53"
        "Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs")
    assert n1["key"] == c1_key
    assert n1["chain"] == c1_chain


def test_bip39_passphrase_changes_seed():
    plain = BIP39Analyzer.mnemonic_to_seed(_ALL_ABANDON_12)
    protected = BIP39Analyzer.mnemonic_to_seed(_ALL_ABANDON_12, "hunter2")
    assert plain != protected


# ---------------------------------------------------------------------------
# WIF / addresses
# ---------------------------------------------------------------------------

def test_wif_klassieken():
    key1 = "0000000000000000000000000000000000000000000000000000000000000001"
    assert WIFKeyTool.encode_wif(key1, compressed=True) == \
        "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
    assert WIFKeyTool.encode_wif(key1, compressed=False) == \
        "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf"


def test_wif_decode_roundtrip():
    wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
    dec = WIFKeyTool.decode_wif(wif)
    assert dec["valid"] is True
    assert dec["private_key_hex"] == \
        "0000000000000000000000000000000000000000000000000000000000000001"
    assert dec["compressed"] is True
    assert dec["network"] == "mainnet"
    assert WIFKeyTool.encode_wif(dec["private_key_hex"]) == wif


def test_wif_decode_uncompressed():
    dec = WIFKeyTool.decode_wif("5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf")
    assert dec["private_key_hex"].endswith("01")
    assert dec["compressed"] is False


def test_wif_bad_checksum_raises():
    wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"[:-1] + "Z"
    with pytest.raises(ValueError):
        WIFKeyTool.decode_wif(wif)


def test_privkey_to_address_known():
    address, pub = WIFKeyTool.privkey_to_address(
        "0000000000000000000000000000000000000000000000000000000000000001")
    assert address == "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
    assert pub == ("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
    addr_u, pub_u = WIFKeyTool.privkey_to_address(
        "0000000000000000000000000000000000000000000000000000000000000001",
        compressed=False)
    assert addr_u == "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm"


def test_privkey_out_of_range_raises():
    with pytest.raises(ValueError):
        WIFKeyTool.privkey_to_address("00" * 32)
    with pytest.raises(ValueError):
        WIFKeyTool.privkey_to_address("ff" * 32)


def test_base58check_known():
    assert b58check_encode(b"\x00" * 21) == "1111111111111111111114oLvT2"
    assert b58check_decode("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH")[:1] == b"\x00"


def test_ec_matches_reference_vectors():
    """Cross-check scalar multiplication against published 2G / 3G points."""
    two = secp256k1_mul(2)
    assert two.x == 0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5
    three = secp256k1_mul(3)
    assert three.x == 0xF9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9


def test_ec_cross_check_ecdsa_lib():
    import ecdsa
    from ecdsa import SECP256k1, SigningKey
    import secrets
    from bitcoin_tools import _SECP_N
    for _ in range(2):
        k = secrets.randbelow(_SECP_N - 1) + 1
        pt = secp256k1_mul(k)
        vk = SigningKey.from_secret_exponent(k, curve=SECP256k1).verifying_key
        assert pt.x == vk.pubkey.point.x()
        assert pt.y == vk.pubkey.point.y()


# ---------------------------------------------------------------------------
# wallet.dat triage
# ---------------------------------------------------------------------------

def _make_fake_wallet(path):
    parts = [bytes.fromhex("00053162"), b"\x00" * 40,
             b"ckey\x00" + os.urandom(32),
             b"mkey\x00" + os.urandom(32),
             b"version" + struct.pack("<I", 130000),
             b"1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
             b"17eSZivDJpuJp9TxezTXVxkgLbsr3XZM1i",
             b"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
             b"bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
             b"pool", b"\x00" * 40]
    with open(path, "wb") as handle:
        for p in parts:
            handle.write(p)


def test_wallet_dat_analysis(tmp_path):
    target = tmp_path / "wallet.dat"
    _make_fake_wallet(str(target))
    res = WalletDatExtractor.analyze(str(target))
    assert res["bdb_detected"] is True
    assert res["encrypted"] is True
    assert res["wallet_version"] == 130000
    assert res["record_counts"]["encrypted_private_key"] == 1
    assert res["record_counts"]["master_key"] == 1
    assert res["record_counts"]["keypool_entry"] == 1
    assert res["record_counts"].get("transaction", 0) == 0
    assert "1BoatSLRHtKNngkdXEeobR76b53LETtpyT" in res["recovered_addresses"]
    assert "17eSZivDJpuJp9TxezTXVxkgLbsr3XZM1i" in res["recovered_addresses"]
    assert "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa" in res["recovered_addresses"]
    assert "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh" in res["recovered_addresses"]


def test_wallet_dat_missing_raises():
    with pytest.raises(FileNotFoundError):
        WalletDatExtractor.analyze("C:/definitely/not/here/wallet.dat")


def test_wallet_dat_non_bdb_file(tmp_path):
    target = tmp_path / "notwallet.dat"
    target.write_bytes(b"\x00" * 512)
    res = WalletDatExtractor.analyze(str(target))
    assert res["bdb_detected"] is False
    assert res["record_counts"] == {}


# ---------------------------------------------------------------------------
# Address clustering / taint (mocked MempoolAPI)
# ---------------------------------------------------------------------------

class _FakeAPI:
    def __init__(self, address_txs, tx_map):
        self._addr = address_txs
        self._tx = tx_map

    def get_address_transactions(self, address):
        return self._addr.get(address, [])

    def get_tx(self, txid):
        if txid not in self._tx:
            raise RuntimeError(f"unknown tx {txid}")
        return self._tx[txid]


def _tx(txid, inputs, outputs):
    return {
        "txid": txid,
        "vin": [{"prevout": {"scriptpubkey_address": a, "value": v}}
                for a, v in inputs],
        "vout": [{"scriptpubkey_address": a, "value": v} for a, v in outputs],
    }


def test_multi_input_clustering():
    api = _FakeAPI(
        {},
        {"aaa": _tx("aaa", [("A", 1.0), ("B", 2.0)],
                    [("X", 3.0)]),
         "bbb": _tx("bbb", [("B", 1.0), ("C", 1.0)],
                    [("Y", 2.0)])})
    res = AddressClusterer(api).multi_input_clustering(["aaa", "bbb"])
    merged = {tuple(sorted(g)) for g in res["clusters"]}
    assert ("A", "B", "C") in merged
    assert res["heuristic"].startswith("common-input spending")


def test_cluster_address_bfs_breadth():
    api = _FakeAPI(
        {"X": [_tx("t1", [("X", 1.0), ("Y", 2.0)], [("O", 3.0)])],
         "Y": [_tx("t2", [("Y", 1.0), ("Z", 1.0)], [("O2", 2.0)])]},
        {})
    res = AddressClusterer(api).cluster_address("X", max_depth=2)
    assert "X" in res["addresses"]
    assert "Y" in res["addresses"]
    assert "Z" in res["addresses"]
    assert res["txs_visited"] == 2
    assert res["cluster_size"] == 3


def test_taint_analysis_share():
    api = _FakeAPI(
        {"S": [_tx("t3", [("S", 2.0)],
                    [("A", 1.0), ("B", 1.0)])]},
        {})
    res = AddressClusterer(api).taint_analysis("S", "A", max_hops=1)
    assert res["taint_direct_to_target"] == pytest.approx(0.5)
    assert res["paths_found"]
    assert res["paths_found"][0]["taint_share"] == pytest.approx(0.5)


# ---------------------------------------------------------------------------
# CLI wiring
# ---------------------------------------------------------------------------

def test_cli_mnemonic_generate():
    out = subprocess.run(
        [sys.executable, _FP, "--mnemonic-generate", "128"],
        capture_output=True, text=True)
    assert out.returncode == 0
    report = json.loads(out.stdout)
    assert len(report["mnemonic"].split()) == 12


def test_cli_wif_decode():
    out = subprocess.run(
        [sys.executable, _FP, "--wif-decode",
         "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"],
        capture_output=True, text=True)
    assert out.returncode == 0
    report = json.loads(out.stdout)
    assert report["address"] == "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"


def test_cli_privkey_to_address():
    key = "00" * 31 + "01"
    out = subprocess.run(
        [sys.executable, _FP, "--privkey-to-address", key],
        capture_output=True, text=True)
    assert out.returncode == 0
    report = json.loads(out.stdout)
    assert report["address"] == "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
    assert report["compressed"] is True


def test_cli_wallet_dat(tmp_path):
    target = tmp_path / "wallet.dat"
    _make_fake_wallet(str(target))
    out = subprocess.run(
        [sys.executable, _FP, "--wallet-dat", str(target)],
        capture_output=True, text=True)
    assert out.returncode == 0
    report = json.loads(out.stdout)
    assert report["encrypted"] is True
    assert report["wallet_version"] == 130000


def test_cli_wallet_dat_missing_fails():
    out = subprocess.run(
        [sys.executable, _FP, "--wallet-dat", "C:/not/here/wallet.dat"],
        capture_output=True, text=True)
    assert out.returncode != 0