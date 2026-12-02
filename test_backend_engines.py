import os
import sys
import unittest

sys.path.insert(0, os.path.abspath("."))

from fingerprinter import (
    parse_date, OSProfiler, DirectAuditEngine, parse_raw_tx_offline
)
from pipeline import SpaceCollapseEngine, ForensicsPipeline
from differential_solver import space_breakdown, validate_input_format, normalize_s
from lucifer_datasets import load_datasets, validate_dataset
from kali_toolkit import KaliToolkit
from bitcoin_tools import (
    BIP39Analyzer, WIFKeyTool, AddressClusterer, WalletDatExtractor
)
from program_analyzer import ProgramAnalyzer
from bitcoin_core_vulns import load_cached_catalog

class TestAllBackendEngines(unittest.TestCase):
    def test_01_fingerprinter_components(self):
        # parse_date
        d = parse_date("2011-03-23")
        self.assertEqual(d.year, 2011)

        # OSProfiler
        scores = [{"wallet": "Bitcoin-Qt / Satoshi Client", "confidence": "50.0%"}]
        os_p = OSProfiler.estimate(scores, 1)
        self.assertIn("Windows", os_p)
        self.assertIn("Linux", os_p)
        self.assertIn("macOS", os_p)

        # DirectAuditEngine
        r1 = "21564344093959273760431448834925703770335012351745480746973347918349544716912"
        s1 = "29437142422031317424694463073748259021469036988891462002517871633519808389659"
        report = DirectAuditEngine.analyze(hex(int(r1))[2:], hex(int(s1))[2:])
        self.assertEqual(len(report["signatures"]), 1)

    def test_02_differential_solver(self):
        bd = space_breakdown(241)
        self.assertIn("bounded_candidates", bd)
        self.assertIn("openssl_estimate", bd)

        norm_s = normalize_s(0x1234)
        self.assertEqual(norm_s, 0x1234)

    def test_03_lucifer_datasets(self):
        datasets = load_datasets()
        self.assertTrue(len(datasets) > 0)
        for name, ds in datasets.items():
            ok, issues = validate_dataset(ds)
            self.assertIsInstance(ok, bool)
            self.assertIsInstance(issues, list)

    def test_04_kali_toolkit(self):
        kit = KaliToolkit()
        detected = kit.detect(probe_versions=False)
        self.assertIsInstance(detected, dict)
        summary = kit.format_summary(detected)
        self.assertIsInstance(summary, str)

    def test_05_bitcoin_tools(self):
        # BIP39
        m12 = BIP39Analyzer.generate_mnemonic(128)
        self.assertEqual(len(m12.split()), 12)
        res = BIP39Analyzer.validate_mnemonic(m12)
        self.assertTrue(res["valid"])
        derived = BIP39Analyzer.derive_addresses(m12, "")
        self.assertIn("master_xprv", derived)
        self.assertTrue(len(derived["derived"]) > 0)

        # WIF
        wif = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ"
        dec = WIFKeyTool.decode_wif(wif)
        self.assertEqual(dec["network"], "mainnet")
        self.assertFalse(dec["compressed"])

        addr, pub = WIFKeyTool.privkey_to_address(dec["private_key_hex"], compressed=False)
        self.assertEqual(addr, dec["address"])

    def test_06_program_analyzer(self):
        pa = ProgramAnalyzer("gui.py", max_strings=20, use_external_tools=False)
        rep = pa.analyze()
        self.assertEqual(rep["metadata"]["name"], "gui.py")
        self.assertIn("sha256", rep["metadata"])
        self.assertIn("strings", rep)

    def test_07_bitcoin_core_vulns(self):
        catalog = load_cached_catalog()
        self.assertIsNotNone(catalog)
        self.assertIn("records", catalog)
        self.assertTrue(len(catalog["records"]) > 0)

    def test_08_emulator(self):
        from emulator import OpenSSLEmulator, NonceAnalyzer
        em = OpenSSLEmulator()
        k_bytes = em.rand_bytes(32)
        self.assertEqual(len(k_bytes), 32)
        k_int = int.from_bytes(k_bytes, "big")
        self.assertGreater(k_int, 0)
        res = NonceAnalyzer.analyze([k_int, k_int ^ 0x5555])
        self.assertEqual(res["sample_count"], 2)

if __name__ == "__main__":
    unittest.main()
