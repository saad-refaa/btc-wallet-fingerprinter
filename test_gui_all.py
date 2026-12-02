import sys
import os
import unittest
from unittest.mock import MagicMock, patch
import tkinter as tk

# Ensure current directory is in path
sys.path.insert(0, os.path.abspath("."))

from gui import ForensicsGUI, THEMES

class TestAllGuiFunctions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = tk.Tk()
        cls.root.withdraw()  # Don't show GUI window during tests
        cls.app = ForensicsGUI(cls.root)

    @classmethod
    def tearDownClass(cls):
        try:
            cls.root.destroy()
        except Exception:
            pass

    def test_01_themes(self):
        print("Testing themes...")
        for theme_name in THEMES:
            self.app._apply_theme(theme_name)
        print("Themes OK")

    def test_02_tab_switching(self):
        print("Testing tab switching...")
        tabs = ["standard", "chain", "reverse", "kali", "tools", "program", "vulnerabilities"]
        for tab in tabs:
            self.app._switch_tab(tab)
            self.assertEqual(self.app.tab_var.get(), tab)
        print("Tab switching OK")

    def test_03_standard_tab(self):
        print("Testing standard tab controls...")
        self.app._switch_tab("standard")
        # Validation with empty input
        self.app.date_var.set("")
        self.app.txid_var.set("")
        with patch("tkinter.messagebox.showwarning") as mock_warn:
            val = self.app._validate_standard()
            self.assertIsNone(val)
            mock_warn.assert_called_once()

        # Validation with invalid date
        self.app.date_var.set("invalid-date")
        self.app.txid_var.set("0" * 64)
        with patch("tkinter.messagebox.showerror") as mock_err:
            val = self.app._validate_standard()
            self.assertIsNone(val)
            mock_err.assert_called_once()

        # Validation with valid data
        self.app.date_var.set("2011-03-23")
        self.app.txid_var.set("a" * 64)
        val = self.app._validate_standard()
        self.assertIsNotNone(val)
        self.assertEqual(val[1], "a" * 64)

        # Clear button
        self.app._on_clear()
        self.assertEqual(self.app.date_var.get(), "")
        self.assertEqual(self.app.txid_var.get(), "")

        # Export buttons when no data
        with patch("tkinter.messagebox.showinfo") as mock_info:
            self.app._on_save_json()
            mock_info.assert_called_once()
        with patch("tkinter.messagebox.showinfo") as mock_info:
            self.app._on_save_csv()
            mock_info.assert_called_once()
        print("Standard tab OK")

    def test_04_chain_tab(self):
        print("Testing chain tab controls...")
        self.app._switch_tab("chain")
        self.app.chain_date_var.set("")
        with patch("tkinter.messagebox.showwarning") as mock_warn:
            val = self.app._validate_chain()
            self.assertIsNone(val)
            mock_warn.assert_called_once()

        self.app.chain_date_var.set("2011-03-23")
        self.app.chain_fund_var.set("1" * 64)
        self.app.chain_spend1_var.set("2" * 64)
        self.app.chain_spend2_var.set("3" * 64)
        val = self.app._validate_chain()
        self.assertIsNotNone(val)
        self.assertEqual(val[1], "1" * 64)

        self.app._on_chain_clear()
        self.assertEqual(self.app.chain_date_var.get(), "")

        with patch("tkinter.messagebox.showinfo") as mock_info:
            self.app._on_chain_save_json()
            mock_info.assert_called_once()
        print("Chain tab OK")

    def test_05_reverse_tab(self):
        print("Testing reverse tab controls...")
        self.app._switch_tab("reverse")
        # Load dataset
        if self.app.reverse_datasets:
            first_ds = list(self.app.reverse_datasets.keys())[0]
            self.app.reverse_dataset_var.set(first_ds)
            self.app._on_reverse_dataset_load()
            self.assertTrue(bool(self.app.reverse_r1_var.get()))

        # Reload list
        self.app._on_reverse_dataset_reload()

        # Export when no result
        with patch("tkinter.messagebox.showinfo") as mock_info:
            self.app._on_reverse_export("html")
            mock_info.assert_called_once()

        # Run differential audit validation
        self.app.reverse_mode_var.set("Deterministic differential audit")
        # Run differential audit with currently loaded dataset
        if self.app.reverse_r1_var.get():
            with patch.object(self.app, "_launch_exact_bounded_scan") as mock_scan:
                self.app._on_reverse_analyze()
                self.assertIsNotNone(self.app.reverse_result)
                mock_scan.assert_called_once()
        print("Reverse tab OK")

    def test_06_kali_tab(self):
        print("Testing Kali tab controls...")
        self.app._switch_tab("kali")
        # Detect toolchain (runs synchronous part)
        self.app._run_kali_detect()

        # Crack without wallet file
        self.app.kali_wallet_var.set("")
        with patch("tkinter.messagebox.showwarning") as mock_warn:
            self.app._on_kali_crack()
            mock_warn.assert_called_once()

        # Keysearch without pubkey
        self.app.kali_pubkey_var.set("")
        with patch("tkinter.messagebox.showwarning") as mock_warn:
            self.app._on_kali_key_search()
            mock_warn.assert_called_once()

        # Kangaroo without pubkey
        with patch("tkinter.messagebox.showwarning") as mock_warn:
            self.app._on_kali_kangaroo()
            mock_warn.assert_called_once()
        print("Kali tab OK")

    def test_07_tools_tab(self):
        print("Testing tools pack tab...")
        self.app._switch_tab("tools")

        # BIP39 validate empty
        self.app.tools_mnemonic_var.set("")
        with patch("tkinter.messagebox.showwarning") as mock_warn:
            self.app._on_tools_bip39_validate()
            mock_warn.assert_called_once()

        # BIP39 generate 12 and 24
        from bitcoin_tools import BIP39Analyzer
        m12 = BIP39Analyzer.generate_mnemonic(128)
        self.assertEqual(len(m12.split()), 12)
        m24 = BIP39Analyzer.generate_mnemonic(256)
        self.assertEqual(len(m24.split()), 24)

        # BIP39 validate valid
        self.app._run_tools_bip39_validate(m12)

        # BIP39 derive
        self.app._run_tools_bip39_derive(m12, "")

        # WIF decode
        wif_test = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ"
        self.app.tools_wif_var.set(wif_test)
        self.app._run_tools_wif_decode(wif_test)

        # Privkey to address
        privkey_hex = "0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be8983019c6700814"
        self.app.tools_privkey_var.set(privkey_hex)
        self.app._run_tools_privkey_to_address(privkey_hex, True)

        # Cluster address
        self.app._run_tools_cluster("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "1")

        # Taint
        self.app._run_tools_taint("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX")

        print("Tools pack tab OK")

    def test_08_program_tab(self):
        print("Testing program analysis tab...")
        self.app._switch_tab("program")

        # Empty file path
        self.app.program_path_var.set("")
        with patch("tkinter.messagebox.showwarning") as mock_warn:
            self.app._on_program_analyze()
            mock_warn.assert_called_once()

        # Analyze current file (gui.py)
        self.app.program_path_var.set("gui.py")
        self.app._run_program_analysis("gui.py", 50, False)
        self.assertIsNotNone(self.app.program_report)
        self.assertEqual(self.app.program_report["metadata"]["name"], "gui.py")
        print("Program analysis tab OK")

    def test_09_vulnerabilities_tab(self):
        print("Testing vulnerabilities tab...")
        self.app._switch_tab("vulnerabilities")
        self.app._render_vulnerability_catalog()
        self.assertTrue(len(self.app.vulnerability_records) > 0)

        # Filter
        self.app.vuln_filter_var.set("denial")
        self.app._on_vulnerability_filter()
        self.app.vuln_filter_var.set("")
        self.app._on_vulnerability_filter()

        # Selection
        if self.app.vulnerability_records:
            self.app.vuln_tree.selection_set("0")
            self.app._on_vulnerability_select()
            detail_content = self.app.vuln_detail.get("1.0", tk.END)
            self.assertTrue(len(detail_content) > 10)
        print("Vulnerabilities tab OK")

    def test_10_all_button_widgets_have_valid_commands(self):
        print("Testing all button widgets have commands...")
        buttons_found = []
        def _find_buttons(widget):
            if isinstance(widget, tk.Button):
                buttons_found.append(widget)
            for child in widget.winfo_children():
                _find_buttons(child)

        _find_buttons(self.root)
        self.assertGreater(len(buttons_found), 15)
        for btn in buttons_found:
            cmd = btn.cget("command")
            text = btn.cget("text")
            self.assertTrue(bool(cmd), f"Button '{text}' has no command assigned!")
        print(f"Verified {len(buttons_found)} Button widgets OK")

    def test_11_invoke_every_button_safely(self):
        print("Testing safe invocation of every button...")
        with patch("tkinter.messagebox.showwarning"), \
             patch("tkinter.messagebox.showerror"), \
             patch("tkinter.messagebox.showinfo"), \
             patch("tkinter.simpledialog.askstring", return_value="test_dataset_save"), \
             patch("tkinter.filedialog.askopenfilename", return_value="gui.py"), \
             patch("tkinter.filedialog.asksaveasfilename", return_value="test_out.tmp"), \
             patch("lucifer_datasets.save_dataset"), \
             patch("webbrowser.open"), \
             patch("threading.Thread") as mock_thread:

            mock_thread.side_effect = lambda target, *args, **kwargs: MagicMock(start=lambda: None)

            self.app.date_var.set("2011-03-23")
            self.app.txid_var.set("0" * 64)
            self.app.chain_date_var.set("2011-03-23")
            self.app.chain_fund_var.set("1" * 64)
            self.app.chain_spend1_var.set("2" * 64)
            self.app.chain_spend2_var.set("3" * 64)

            buttons = []
            def _find_buttons(w):
                if isinstance(w, tk.Button):
                    buttons.append(w)
                for child in w.winfo_children():
                    _find_buttons(child)
            _find_buttons(self.root)

            for b in buttons:
                state = b.cget("state")
                if state == tk.DISABLED or state == "disabled":
                    b.config(state=tk.NORMAL)
                b.invoke()
                self.root.update_idletasks()
        print("All buttons safely invoked OK")

if __name__ == "__main__":
    unittest.main()
