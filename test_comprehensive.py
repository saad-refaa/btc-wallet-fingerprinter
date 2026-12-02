"""Comprehensive test suite for BTC-Forensics-Engine v3.4."""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(__file__))

from fingerprinter import (
    MempoolAPI, FingerprintAnalyzer, OSProfiler, print_report,
    parse_date, ReverseEngineeringParser, CodebaseMatcher, REBlueprint,
    BANNER,
)

# Test transactions (famous + diverse)
TEST_CASES = [
    {
        "name": "Satoshi to Hal Finney (first P2P tx)",
        "txid": "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16",
        "date": "2009-01-12",
        "expect_wallet": "Bitcoin-Qt",
        "expect_no_warnings": True,
    },
    {
        "name": "Bitcoin Pizza (first commercial tx)",
        "txid": "a1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d",
        "date": "2010-05-22",
        "expect_wallet": "Bitcoin-Qt",
    },
    {
        "name": "First multisig (P2MS)",
        "txid": "60a20bd93aa49ab4b28d514ec10b06e1829ce6818ec06cd3aabd013ebcdc4bb1",
        "date": "2012-01-30",
        "expect_wallet": "Bitcoin-Qt",
    },
    {
        "name": "First P2SH output",
        "txid": "9c08a4d78931342b37fd5f72900fb9983087e6f46c4a097d8a1f52c74e28eaf6",
        "date": "2012-03-07",
        "expect_wallet": "Bitcoin-Qt",
    },
    {
        "name": "First P2PKH tx",
        "txid": "6f7cf9580f1c2dfb3c4d5d043cdbb128c640e3f20161245aa7372e9666168516",
        "date": "2009-01-16",
        "expect_wallet": "Bitcoin-Qt",
    },
]


def test_parse_date():
    """Test date parsing."""
    print("[TEST] Date parsing ...")
    d = parse_date("2012-05-14")
    assert d.year == 2012 and d.month == 5 and d.day == 14
    d2 = parse_date("2009/01/12")
    assert d2.year == 2009
    d3 = parse_date("2010.05.22")
    assert d3.year == 2010
    try:
        parse_date("invalid")
        assert False, "Should raise"
    except ValueError:
        pass
    print("[PASS] Date parsing OK")


def test_der_parsing():
    """Test DER signature parsing."""
    print("[TEST] DER parsing ...")
    # Valid DER: 30 44 02 20 <r:32bytes> 02 20 <s:32bytes> <sighash:1byte>
    r = bytes(range(1, 33))  # 32 bytes
    s = bytes(range(1, 17)) + bytes(16)  # 32 bytes, small value
    # total_len = 2 + 32 + 2 + 32 = 68
    sig_bytes = bytes([0x30, 68, 0x02, 32]) + r + bytes([0x02, 32]) + s + bytes([0x01])
    result = ReverseEngineeringParser._parse_der(sig_bytes)
    assert result["valid"], f"DER invalid: {result['anomalies']}"
    assert result["r_int"] > 0
    assert result["s_int"] > 0
    print("[PASS] DER parsing OK")


def test_entropy():
    """Test nonce entropy calculation."""
    print("[TEST] Nonce entropy ...")
    e = ReverseEngineeringParser.compute_nonce_entropy(
        "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",
        "f1e2d3c4b5a6f7e8d9c0b1a2f3e4d5c6")
    assert 0.0 <= e <= 1.0, f"Entropy out of range: {e}"
    e_empty = ReverseEngineeringParser.compute_nonce_entropy("", "")
    assert e_empty == 0.0
    print(f"[PASS] Entropy OK (sample: {e:.4f})")


def test_script_type_detection():
    """Test script type detection."""
    print("[TEST] Script type detection ...")
    # P2PKH: 76 a9 14 <20 bytes> 88 ac
    p2pkh = bytes([0x76, 0xa9, 0x14]) + bytes(20) + bytes([0x88, 0xac])
    assert ReverseEngineeringParser._detect_script_type(p2pkh) == "P2PKH"
    # P2SH: a9 14 <20 bytes> 87
    p2sh = bytes([0xa9, 0x14]) + bytes(20) + bytes([0x87])
    assert ReverseEngineeringParser._detect_script_type(p2sh) == "P2SH"
    print("[PASS] Script type detection OK")


def test_codebase_matcher():
    """Test codebase matching."""
    print("[TEST] Codebase matcher ...")
    traits = {
        "locktime_zero_pre_09": True,
        "uncompressed_keys_pre_2012": True,
        "bip69_noncompliant": True,
        "no_segwit": True,
    }
    matches = CodebaseMatcher.match(traits)
    assert len(matches) > 0
    assert matches[0]["match_percentage"] > 0
    print(f"[PASS] Codebase matcher OK (top: {matches[0]['wallet']} @ {matches[0]['match_percentage']}%)")


def test_re_blueprint():
    """Test RE Blueprint generation."""
    print("[TEST] RE Blueprint ...")
    bp = REBlueprint.generate("Bitcoin-Qt / Satoshi Client (C++)", {
        "language": "C++",
        "ghidra_functions": ["CWallet::CreateTransaction"],
    })
    assert len(bp["analysis_tools"]) > 0
    assert len(bp["verification_steps"]) > 0
    bp2 = REBlueprint.generate("Electrum (Python)", {"language": "Python"})
    assert "Python" in bp2["analysis_tools"][0] or "uncompyle6" in bp2["analysis_tools"][0]
    print("[PASS] RE Blueprint OK")


def test_os_profiler():
    """Test OS profiler."""
    print("[TEST] OS profiler ...")
    scores = [
        {"wallet": "Bitcoin-Qt / Satoshi Client", "confidence": "50.0%"},
        {"wallet": "Armory", "confidence": "15.0%"},
    ]
    os_p = OSProfiler.estimate(scores, 1)
    assert os_p["Windows"] > 0
    assert os_p["Linux"] > 0
    assert os_p["macOS"] > 0
    print(f"[PASS] OS profiler OK (Win={os_p['Windows']}%, Linux={os_p['Linux']}%, Mac={os_p['macOS']}%)")


def test_live_tx(tc, api, tmpdir):
    """Test a single live transaction."""
    name = tc["name"]
    print(f"[TEST] Live: {name} ...")
    try:
        tx_data = api.get_tx(tc["txid"])
        cd = parse_date(tc["date"])
        analyzer = FingerprintAnalyzer(tx_data, cd, api)
        result = analyzer.analyze()
        os_p = OSProfiler.estimate(result["wallet_scores"], result["era"]["era_id"])

        # Basic sanity
        assert result["metadata"]["txid"] == tc["txid"]
        assert len(result["wallet_scores"]) > 0
        assert result["wallet_scores"][0]["confidence"].endswith("%")
        assert result["era"]["era_id"] > 0

        # JSON export
        json_path = os.path.join(tmpdir, f"test_{tc['txid'][:8]}.json")
        export = {
            "metadata": result["metadata"],
            "era": result["era"],
            "sig_analysis": result["sig_analysis"],
            "bip69_status": result["bip69_status"],
            "wallet_scores": result["wallet_scores"],
            "codebase_matches": result.get("codebase_matches", []),
            "re_blueprint": result.get("re_blueprint", {}),
            "os_profile": os_p,
        }
        with open(json_path, "w", encoding="utf-8") as fp:
            json.dump(export, fp, indent=2, default=str)

        # Verify JSON round-trip
        with open(json_path, "r", encoding="utf-8") as fp:
            loaded = json.load(fp)
        assert loaded["metadata"]["txid"] == tc["txid"]

        top_wallet = result["wallet_scores"][0]["wallet"]
        top_conf = result["wallet_scores"][0]["confidence"]
        has_hex = result["metadata"]["raw_hex_available"]
        sig_type = result["sig_analysis"]["pubkey_type"]
        bip69 = result["bip69_status"]

        print(f"  Top: {top_wallet} ({top_conf})")
        print(f"  Hex: {'Yes' if has_hex else 'No'} | Sig: {sig_type} | BIP-69: {bip69}")
        print(f"  JSON export OK: {json_path}")
        print(f"[PASS] {name}")
        return True
    except Exception as exc:
        print(f"[FAIL] {name}: {exc}")
        return False


test_live_tx.__test__ = False


def main():
    print("=" * 60)
    print("  BTC-Forensics-Engine v3.4 - Comprehensive Test Suite")
    print("=" * 60)
    print()

    passed = 0; failed = 0

    # Unit tests
    for test_fn in [test_parse_date, test_der_parsing, test_entropy,
                    test_script_type_detection, test_codebase_matcher,
                    test_re_blueprint, test_os_profiler]:
        try:
            test_fn()
            passed += 1
        except Exception as exc:
            print(f"[FAIL] {test_fn.__name__}: {exc}")
            failed += 1

    print()

    # Live transaction tests
    api = MempoolAPI()
    with tempfile.TemporaryDirectory() as tmpdir:
        for tc in TEST_CASES:
            try:
                ok = test_live_tx(tc, api, tmpdir)
                if ok:
                    passed += 1
                else:
                    failed += 1
            except Exception as exc:
                print(f"[FAIL] {tc['name']}: {exc}")
                failed += 1

    # Banner test
    print()
    print("[TEST] Banner ...")
    assert "v3.4" in BANNER
    assert "Space Collapse" in BANNER
    passed += 1
    print("[PASS] Banner OK")

    print()
    print("=" * 60)
    print(f"  RESULTS: {passed} passed, {failed} failed")
    print("=" * 60)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
