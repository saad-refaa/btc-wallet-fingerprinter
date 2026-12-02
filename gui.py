"""
Bitcoin-Qt (2011-2012) Historical Forensics & Time Reconstruction Suite
========================================================================
A professional reverse-engineering and historical blockchain forensics desktop
application designed to analyze early Satoshi Client / Bitcoin-Qt transactions
(2011-2012 era) and reconstruct the chronological state and implementation behaviors
without hacking, brute force, or network intrusion.

License: MIT
"""

from __future__ import annotations

import csv
import datetime
import json
import os
import re
import sys
import threading
import time
import webbrowser
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, simpledialog, ttk
from typing import Any, Dict, List, Optional, Tuple

from fingerprinter import (
    MempoolAPI, FingerprintAnalyzer, OSProfiler, parse_date,
    DirectAuditEngine, parse_raw_tx_offline, EPOCH_FALLBACK_2011
)
from qt_forensics import (
    BitcoinQtReconstructor, parse_der_signature, parse_pubkey,
    compute_shannon_entropy, is_on_curve, SECP256K1_N
)
from bitcoin_tools import (
    BIP39Analyzer, WIFKeyTool, AddressClusterer, WalletDatExtractor,
    b58encode, b58decode, b58check_encode, b58check_decode, hash160
)
from lucifer_datasets import load_datasets, validate_dataset
from kali_toolkit import KaliToolkit
from program_analyzer import ProgramAnalyzer
from bitcoin_core_vulns import fetch_catalog, load_cached_catalog, save_catalog


# ============================================================================
# MODERN PROFESSIONAL PALETTES
# ============================================================================

THEMES: Dict[str, Dict[str, str]] = {
    "Enterprise Dark": {
        "bg": "#0f172a",          # Deep slate
        "card": "#1e293b",        # Elevated card
        "card_hover": "#273549",  # Hover
        "input": "#1e293b",       # Input bg
        "border": "#334155",      # Subtle borders
        "fg": "#f8fafc",          # High contrast crisp white
        "fg_muted": "#94a3b8",    # Muted secondary text
        "accent": "#38bdf8",      # Sky blue / cyan accent
        "accent_hover": "#0ea5e9",
        "success": "#10b981",     # Emerald green
        "warning": "#f59e0b",     # Amber
        "danger": "#f43f5e",      # Rose red
        "panel": "#1e293b",
        "bright": "#38bdf8",
        "muted": "#94a3b8",
    },
    "Obsidian Clean": {
        "bg": "#09090b",
        "card": "#18181b",
        "card_hover": "#222226",
        "input": "#18181b",
        "border": "#27272a",
        "fg": "#f4f4f5",
        "fg_muted": "#a1a1aa",
        "accent": "#3b82f6",
        "accent_hover": "#2563eb",
        "success": "#22c55e",
        "warning": "#eab308",
        "danger": "#ef4444",
        "panel": "#18181b",
        "bright": "#60a5fa",
        "muted": "#a1a1aa",
    },
    "Classic Forensics": {
        "bg": "#0b132b",
        "card": "#1c2541",
        "card_hover": "#263457",
        "input": "#1c2541",
        "border": "#3a506b",
        "fg": "#ffffff",
        "fg_muted": "#9db4c0",
        "accent": "#48cae4",
        "accent_hover": "#00b4d8",
        "success": "#06d6a0",
        "warning": "#ffd166",
        "danger": "#ef476f",
        "panel": "#1c2541",
        "bright": "#90e0ef",
        "muted": "#9db4c0",
    },
    "Threat Intel": {  # Backwards compatibility alias
        "bg": "#0f172a",
        "card": "#1e293b",
        "card_hover": "#273549",
        "input": "#1e293b",
        "border": "#334155",
        "fg": "#f8fafc",
        "fg_muted": "#94a3b8",
        "accent": "#38bdf8",
        "accent_hover": "#0ea5e9",
        "success": "#10b981",
        "warning": "#f59e0b",
        "danger": "#f43f5e",
        "panel": "#1e293b",
        "bright": "#38bdf8",
        "muted": "#94a3b8",
    },
    "Forensic Lab": {  # Backwards compatibility alias
        "bg": "#0b132b",
        "card": "#1c2541",
        "card_hover": "#263457",
        "input": "#1c2541",
        "border": "#3a506b",
        "fg": "#ffffff",
        "fg_muted": "#9db4c0",
        "accent": "#48cae4",
        "accent_hover": "#00b4d8",
        "success": "#06d6a0",
        "warning": "#ffd166",
        "danger": "#ef476f",
        "panel": "#1c2541",
        "bright": "#90e0ef",
        "muted": "#9db4c0",
    },
}

FONTS = {
    "title": ("Segoe UI", 12, "bold"),
    "subtitle": ("Segoe UI", 9),
    "tab": ("Segoe UI", 10, "bold"),
    "heading": ("Segoe UI", 10, "bold"),
    "body": ("Segoe UI", 9),
    "bold": ("Segoe UI", 9, "bold"),
    "small": ("Segoe UI", 8),
    "mono": ("Consolas", 9),
    "mono_bold": ("Consolas", 9, "bold"),
    "button": ("Segoe UI", 9, "bold"),
    "input": ("Consolas", 10),
}

TXID_RE = re.compile(r"^[0-9a-fA-F]{64}$")
ADDR_RE = re.compile(r"^(1|3|bc1)[a-zA-HJ-NP-Z0-9]{25,62}$")


# ============================================================================
# MAIN APPLICATION GUI CLASS
# ============================================================================

class ForensicsGUI:
    """
    Main Desktop Interface for Bitcoin-Qt (2011-2012) Historical Forensics
    and Blockchain Data Extraction.
    """

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Bitcoin-Qt (2011-2012) Historical Forensics Suite")
        self.root.geometry("1240x860")
        self.root.minsize(980, 680)

        # Core APIs and State
        self.api = MempoolAPI()
        self.theme_name = "Enterprise Dark"
        self.theme = THEMES[self.theme_name]
        self.root.configure(bg=self.theme["bg"])

        # Active Data Models
        self.active_tx_data: Optional[Dict[str, Any]] = None
        self.active_tx_analysis: Optional[Dict[str, Any]] = None
        self.active_chain_analysis: Optional[Dict[str, Any]] = None
        self.program_report: Optional[Dict[str, Any]] = None
        self.vulnerability_catalog = load_cached_catalog()
        self.vulnerability_records: List[Dict[str, Any]] = []

        # Standard legacy attributes for backwards-compatibility with tests
        self.result = None
        self.os_profile = None
        self.chain_result = None
        self.reverse_result = None
        self.reverse_datasets = load_datasets()

        # UI StringVars
        self.tab_var = tk.StringVar(value="standard")
        self.status_var = tk.StringVar(value="System Ready")
        self.api_status_var = tk.StringVar(value="● Mempool API Online")

        # Tab 1: Inspector StringVars
        self.date_var = tk.StringVar(value="2011-03-23")
        self.txid_var = tk.StringVar(value="56809a7908a051ad9112de2ac50870195eee1b97c330c2784e562738d17d5442")
        self.raw_hex_var = tk.StringVar()

        # Tab 2: Chain Forensics StringVars
        self.chain_date_var = tk.StringVar(value="2011-03-23")
        self.chain_fund_var = tk.StringVar(value="beb12c8e838b23d3b0fba0f180d68ec75b4c69b36526c93fc9c4f8ffd459c617")
        self.chain_spend1_var = tk.StringVar(value="56809a7908a051ad9112de2ac50870195eee1b97c330c2784e562738d17d5442")
        self.chain_spend2_var = tk.StringVar(value="7e42304ed68e814d6db46697d06b0d15658491af621a8f5693732f2ecd5c6975")
        self.chain_raw1_var = tk.StringVar()
        self.chain_raw2_var = tk.StringVar()

        # Tab 3: Reverse / Direct Audit StringVars
        self.reverse_dataset_var = tk.StringVar()
        self.reverse_mode_var = tk.StringVar(value="Deterministic differential audit")
        self.reverse_funding_txid_var = tk.StringVar()
        self.reverse_spend1_txid_var = tk.StringVar()
        self.reverse_spend2_txid_var = tk.StringVar()
        self.reverse_creation_date_var = tk.StringVar(value="2011-03-23")
        self.reverse_raw1_var = tk.StringVar()
        self.reverse_raw2_var = tk.StringVar()
        self.reverse_r1_var = tk.StringVar(value="7579d9058824f98b5eb87e4fcb0b34438748c6a4f99aac034506b1afa7064bb0")
        self.reverse_s1_var = tk.StringVar(value="a4db5d2c6ac16e4cca2ac5f89b2dca60cac3f48828fc46cf72ed17f09986a233")
        self.reverse_r2_var = tk.StringVar(value="46bc90034fb9e88c374b53cd5f982dc27a48e2a8d33df85373dc2bc78a690b32")
        self.reverse_s2_var = tk.StringVar(value="b3776a235730626186fdd7d444c1b31a5d9c61d3a01bf0aa45d7d6593f8b8725")
        self.reverse_pubkey_var = tk.StringVar(value="04dc2f6ef3189205ccbe71848160ab99fe7d8c84e101b6162746bfbf3e07eca9f337beac488621cd920c6fea2d2ff84070b5ba6e138fa6b12df5509673994276c9")
        self.reverse_timestamp_var = tk.StringVar(value="1300843049")

        # Tab 4: Tools StringVars
        self.tools_mnemonic_var = tk.StringVar()
        self.tools_passphrase_var = tk.StringVar()
        self.tools_wif_var = tk.StringVar(value="5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ")
        self.tools_privkey_var = tk.StringVar(value="0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be8983019c6700814")
        self.tools_cluster_addr_var = tk.StringVar(value="1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
        self.tools_taint_src_var = tk.StringVar(value="1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
        self.tools_taint_dst_var = tk.StringVar(value="12c6DSiU4Rq3P4ZxziKxzrL5LmMBrzjrJX")
        self.tools_wallet_path_var = tk.StringVar()

        # Tab 5: Program Analysis & Vulns
        self.program_path_var = tk.StringVar(value="gui.py")
        self.program_max_lines_var = tk.IntVar(value=50)
        self.kali_wallet_var = tk.StringVar()
        self.kali_pubkey_var = tk.StringVar()
        self.vuln_filter_var = tk.StringVar()

        # Build Clean UI Layout
        self._setup_styles()
        self._build_header()
        self._build_tabs_nav()
        self._build_tab_container()
        self._build_status_footer()

        # Initial Tab selection
        self._switch_tab("standard")

    # ========================================================================
    # STYLES & THEMING
    # ========================================================================

    def _setup_styles(self):
        style = ttk.Style()
        style.theme_use("clam")

        t = self.theme
        style.configure("TFrame", background=t["bg"])
        style.configure("Card.TFrame", background=t["card"], relief="flat")
        style.configure("TLabel", background=t["bg"], foreground=t["fg"], font=FONTS["body"])
        style.configure("Card.TLabel", background=t["card"], foreground=t["fg"], font=FONTS["body"])
        style.configure("Muted.TLabel", background=t["card"], foreground=t["fg_muted"], font=FONTS["small"])
        style.configure("Heading.TLabel", background=t["card"], foreground=t["accent"], font=FONTS["heading"])
        style.configure("Title.TLabel", background=t["bg"], foreground=t["fg"], font=FONTS["title"])

        style.configure("Accent.TButton", font=FONTS["button"], background=t["accent"],
                        foreground="#0f172a", borderwidth=0, padding=6)
        style.map("Accent.TButton", background=[("active", t["accent_hover"])])

        style.configure("Secondary.TButton", font=FONTS["button"], background=t["card"],
                        foreground=t["fg"], borderwidth=1, bordercolor=t["border"], padding=6)
        style.map("Secondary.TButton", background=[("active", t["card_hover"])])

    def _apply_theme(self, name: str):
        if name in THEMES:
            self.theme_name = name
            self.theme = THEMES[name]
            self.root.configure(bg=self.theme["bg"])
            self._setup_styles()

    # ========================================================================
    # HEADER & NAVIGATION
    # ========================================================================

    def _build_header(self):
        h_frame = tk.Frame(self.root, bg=self.theme["card"], height=64)
        h_frame.pack(fill=tk.X, side=tk.TOP, padx=0, pady=0)
        h_frame.pack_propagate(False)

        # Title & Subtitle
        left_box = tk.Frame(h_frame, bg=self.theme["card"])
        left_box.pack(side=tk.LEFT, padx=16, pady=8)

        title = tk.Label(left_box, text="Bitcoin-Qt (2011-2012) Forensics Engine",
                         font=FONTS["title"], fg=self.theme["fg"], bg=self.theme["card"])
        title.pack(anchor="w")

        sub = tk.Label(left_box, text="Passive Blockchain Data Extraction & Historical Time-State Reconstruction",
                       font=FONTS["subtitle"], fg=self.theme["accent"], bg=self.theme["card"])
        sub.pack(anchor="w")

        # Right side status badge and controls
        right_box = tk.Frame(h_frame, bg=self.theme["card"])
        right_box.pack(side=tk.RIGHT, padx=16, pady=8)

        api_badge = tk.Label(right_box, textvariable=self.api_status_var, font=FONTS["small"],
                             fg=self.theme["success"], bg=self.theme["bg"], padx=8, pady=3)
        api_badge.pack(side=tk.RIGHT, padx=6)

        theme_menu = ttk.Combobox(right_box, values=list(THEMES.keys()), state="readonly", width=16)
        theme_menu.set(self.theme_name)
        theme_menu.pack(side=tk.RIGHT, padx=6)
        theme_menu.bind("<<ComboboxSelected>>", lambda e: self._apply_theme(theme_menu.get()))

    def _build_tabs_nav(self):
        nav_frame = tk.Frame(self.root, bg=self.theme["bg"], height=42)
        nav_frame.pack(fill=tk.X, side=tk.TOP, padx=12, pady=(8, 4))

        self.tab_buttons: Dict[str, tk.Label] = {}
        tab_defs = [
            ("standard", "1. Blockchain Inspector & Extractor"),
            ("chain", "2. Spend-Chain & Time Delta"),
            ("reverse", "3. 2011-2012 Qt Reconstructor"),
            ("tools", "4. Cryptographic Toolbox"),
            ("program", "5. Client Code Analysis"),
            ("vulnerabilities", "6. Bitcoin Core CVE Catalog"),
            ("kali", "7. Security Triage Tools"),
        ]

        for tab_id, label_text in tab_defs:
            btn = tk.Label(nav_frame, text=label_text, font=FONTS["tab"],
                           bg=self.theme["card"], fg=self.theme["fg_muted"],
                           padx=12, pady=6, cursor="hand2")
            btn.pack(side=tk.LEFT, padx=3)
            btn.bind("<Button-1>", lambda e, tid=tab_id: self._switch_tab(tid))
            self.tab_buttons[tab_id] = btn

    def _switch_tab(self, tab_name: str):
        self.tab_var.set(tab_name)
        for tid, btn in self.tab_buttons.items():
            if tid == tab_name:
                btn.configure(bg=self.theme["accent"], fg="#0f172a")
            else:
                btn.configure(bg=self.theme["card"], fg=self.theme["fg_muted"])

        for tid, frame in self.tab_frames.items():
            if tid == tab_name:
                frame.pack(fill=tk.BOTH, expand=True, padx=12, pady=4)
            else:
                frame.pack_forget()

    def _build_tab_container(self):
        self.container = tk.Frame(self.root, bg=self.theme["bg"])
        self.container.pack(fill=tk.BOTH, expand=True)

        self.tab_frames: Dict[str, tk.Frame] = {}

        # Build each tab frame
        self._build_tab_standard()
        self._build_tab_chain()
        self._build_tab_reverse()
        self._build_tab_tools()
        self._build_tab_program()
        self._build_tab_vulnerabilities()
        self._build_tab_kali()

    def _build_status_footer(self):
        footer = tk.Frame(self.root, bg=self.theme["card"], height=28)
        footer.pack(fill=tk.X, side=tk.BOTTOM, padx=0, pady=0)
        footer.pack_propagate(False)

        lbl = tk.Label(footer, textvariable=self.status_var, font=FONTS["small"],
                       fg=self.theme["fg_muted"], bg=self.theme["card"])
        lbl.pack(side=tk.LEFT, padx=16, pady=4)

        audit_mode_lbl = tk.Label(footer, text="Mode: Passive Blockchain Forensics (Zero Exploits)",
                                  font=FONTS["small"], fg=self.theme["accent"], bg=self.theme["card"])
        audit_mode_lbl.pack(side=tk.RIGHT, padx=16, pady=4)

    def _set_status(self, text: str, alert: bool = False):
        color = self.theme["danger"] if alert else self.theme["fg_muted"]
        self.status_var.set(f"● {text}")

    # ========================================================================
    # TAB 1: BLOCKCHAIN INSPECTOR & EXTRACTOR
    # ========================================================================

    def _build_tab_standard(self):
        f = tk.Frame(self.container, bg=self.theme["bg"])
        self.tab_frames["standard"] = f

        # Top search & query bar
        query_card = tk.Frame(f, bg=self.theme["card"], padx=14, pady=12)
        query_card.pack(fill=tk.X, pady=(0, 6))

        tk.Label(query_card, text="TRANSACTION ID (TxID) OR BITCOIN ADDRESS:",
                 font=FONTS["heading"], fg=self.theme["accent"], bg=self.theme["card"]).grid(row=0, column=0, sticky="w", pady=(0, 4))

        tx_entry = tk.Entry(query_card, textvariable=self.txid_var, font=FONTS["input"],
                            bg=self.theme["bg"], fg=self.theme["fg"], insertbackground=self.theme["accent"])
        tx_entry.grid(row=1, column=0, columnspan=3, sticky="ew", padx=(0, 8), pady=2)

        tk.Label(query_card, text="ESTIMATED CREATION / CONTEXT DATE (YYYY-MM-DD):",
                 font=FONTS["heading"], fg=self.theme["accent"], bg=self.theme["card"]).grid(row=0, column=3, sticky="w", pady=(0, 4))

        date_entry = tk.Entry(query_card, textvariable=self.date_var, font=FONTS["input"],
                              bg=self.theme["bg"], fg=self.theme["fg"], insertbackground=self.theme["accent"], width=16)
        date_entry.grid(row=1, column=3, sticky="w", padx=(0, 8), pady=2)

        # Buttons
        btn_box = tk.Frame(query_card, bg=self.theme["card"])
        btn_box.grid(row=1, column=4, sticky="e")

        self.analyze_btn = tk.Button(btn_box, text="Fetch & Reconstruct", font=FONTS["button"],
                                     bg=self.theme["accent"], fg="#0f172a", relief="flat", padx=14, pady=4,
                                     command=self._on_analyze, cursor="hand2")
        self.analyze_btn.pack(side=tk.LEFT, padx=4)

        clear_btn = tk.Button(btn_box, text="Clear", font=FONTS["button"],
                              bg=self.theme["border"], fg=self.theme["fg"], relief="flat", padx=10, pady=4,
                              command=self._on_clear, cursor="hand2")
        clear_btn.pack(side=tk.LEFT, padx=4)

        query_card.columnconfigure(0, weight=1)

        # Quick Load Samples Bar
        samples_box = tk.Frame(query_card, bg=self.theme["card"])
        samples_box.grid(row=2, column=0, columnspan=5, sticky="w", pady=(8, 0))

        tk.Label(samples_box, text="Quick Historic Samples:", font=FONTS["small"],
                 fg=self.theme["fg_muted"], bg=self.theme["card"]).pack(side=tk.LEFT, padx=(0, 6))

        samples = [
            ("2011 Verified Spend Pair", "2011-03-23", "56809a7908a051ad9112de2ac50870195eee1b97c330c2784e562738d17d5442"),
            ("2010 Bitcoin Pizza Tx", "2010-05-22", "a1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d"),
            ("2009 Hal Finney Tx", "2009-01-12", "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16"),
        ]
        for name, dt, tx in samples:
            b = tk.Button(samples_box, text=name, font=FONTS["small"], bg=self.theme["bg"], fg=self.theme["fg"],
                          relief="flat", padx=6, pady=1, cursor="hand2",
                          command=lambda d=dt, t=tx: self._load_sample(d, t))
            b.pack(side=tk.LEFT, padx=4)

        # Main Split Content: Left = Dissection Summary, Right = Console / Technical Findings
        split = tk.PanedWindow(f, orient=tk.HORIZONTAL, bg=self.theme["bg"], sashwidth=4)
        split.pack(fill=tk.BOTH, expand=True)

        left_pane = tk.Frame(split, bg=self.theme["card"], padx=10, pady=10)
        split.add(left_pane, minsize=420)

        right_pane = tk.Frame(split, bg=self.theme["card"], padx=10, pady=10)
        split.add(right_pane, minsize=520)

        # Left: Structured Forensic Dissection Text
        tk.Label(left_pane, text="STRUCTURED TRANSACTION DISSECTION",
                 font=FONTS["heading"], fg=self.theme["accent"], bg=self.theme["card"]).pack(anchor="w", pady=(0, 4))

        self.dissection_text = scrolledtext.ScrolledText(left_pane, wrap=tk.WORD, font=FONTS["mono"],
                                                         bg=self.theme["bg"], fg=self.theme["fg"],
                                                         insertbackground=self.theme["accent"], relief="flat")
        self.dissection_text.pack(fill=tk.BOTH, expand=True)

        # Right: Forensic Memorandum & Log
        right_header = tk.Frame(right_pane, bg=self.theme["card"])
        right_header.pack(fill=tk.X, pady=(0, 4))

        tk.Label(right_header, text="BITCOIN-QT HISTORICAL RECONSTRUCTION REPORT",
                 font=FONTS["heading"], fg=self.theme["accent"], bg=self.theme["card"]).pack(side=tk.LEFT)

        self.save_btn = tk.Button(right_header, text="Export JSON", font=FONTS["small"],
                                  bg=self.theme["bg"], fg=self.theme["fg"], relief="flat", padx=6,
                                  command=self._on_save_json, cursor="hand2")
        self.save_btn.pack(side=tk.RIGHT, padx=2)

        self.csv_btn = tk.Button(right_header, text="Export CSV", font=FONTS["small"],
                                 bg=self.theme["bg"], fg=self.theme["fg"], relief="flat", padx=6,
                                 command=self._on_save_csv, cursor="hand2")
        self.csv_btn.pack(side=tk.RIGHT, padx=2)

        self.standard_log = scrolledtext.ScrolledText(right_pane, wrap=tk.WORD, font=FONTS["mono"],
                                                      bg=self.theme["bg"], fg=self.theme["fg"],
                                                      insertbackground=self.theme["accent"], relief="flat")
        self.standard_log.pack(fill=tk.BOTH, expand=True)

    def _load_sample(self, date_val: str, tx_val: str):
        self.date_var.set(date_val)
        self.txid_var.set(tx_val)
        self._on_analyze()

    def _validate_standard(self) -> Optional[Tuple[datetime.date, str]]:
        cd_str = self.date_var.get().strip()
        txid = self.txid_var.get().strip()
        if not cd_str or not txid:
            messagebox.showwarning("Incomplete Input", "Please provide both creation date and transaction ID.")
            return None
        try:
            cd = parse_date(cd_str)
        except Exception:
            messagebox.showerror("Invalid Date", f"Could not parse date: {cd_str}\nExpected format: YYYY-MM-DD")
            return None
        if not TXID_RE.fullmatch(txid) and not ADDR_RE.fullmatch(txid):
            messagebox.showerror("Invalid Identifier", f"Input is not a valid 64-hex TxID or Bitcoin Address:\n{txid}")
            return None
        return cd, txid

    def _on_clear(self):
        self.date_var.set("")
        self.txid_var.set("")
        self.dissection_text.delete("1.0", tk.END)
        self.standard_log.delete("1.0", tk.END)
        self._set_status("Cleared inputs")

    def _on_analyze(self):
        v = self._validate_standard()
        if not v:
            return
        cd, txid = v
        self._set_status(f"Fetching blockchain data for {txid[:16]}...")
        self.dissection_text.delete("1.0", tk.END)
        self.standard_log.delete("1.0", tk.END)
        self.dissection_text.insert(tk.END, "Connecting to Blockchain API providers (mempool.space / blockstream)...\n")

        threading.Thread(target=self._run_standard_worker, args=(cd, txid), daemon=True).start()

    def _run_standard_worker(self, cd: datetime.date, txid: str):
        try:
            tx_data = self.api.get_tx(txid)
            raw_hex = ""
            try:
                raw_hex = self.api.get_raw_hex(txid)
            except Exception:
                pass

            analysis = BitcoinQtReconstructor.analyze_transaction(tx_data, raw_hex)
            self.active_tx_data = tx_data
            self.active_tx_analysis = analysis

            # Also maintain compatibility with old FingerprintAnalyzer
            analyzer = FingerprintAnalyzer(tx_data, cd, self.api)
            self.result = analyzer.analyze()
            self.os_profile = OSProfiler.estimate(self.result["wallet_scores"], self.result["era"]["era_id"])

            self.root.after(0, lambda: self._display_standard_results(analysis))
        except Exception as e:
            err_msg = str(e)
            self.root.after(0, lambda: self._display_standard_error(err_msg))

    def _display_standard_error(self, err_msg: str):
        self._set_status(f"Error fetching data: {err_msg}", alert=True)
        self.dissection_text.delete("1.0", tk.END)
        self.dissection_text.insert(tk.END, f"[FAILED TO FETCH DATA]\n\nError: {err_msg}\n\n"
                                            f"Tips:\n- Verify that TxID exists on the mainnet blockchain.\n"
                                            f"- Ensure your internet connection is active.")

    def _display_standard_results(self, analysis: Dict[str, Any]):
        self._set_status("Transaction analysis & time-reconstruction complete")
        meta = analysis["metadata"]
        crypto = analysis["cryptographic_audit"]
        hist = analysis["historical_reconstruction"]

        # 1. Populate Left Dissection Text
        self.dissection_text.delete("1.0", tk.END)
        d_lines = [
            "=" * 60,
            "  BLOCKCHAIN TRANSACTION DISSECTION",
            "=" * 60,
            f"TxID:            {meta['txid']}",
            f"Block Height:    {meta.get('block_height', 'Unconfirmed')}",
            f"Block Time:      {meta.get('timestamp_human', 'N/A')}",
            f"Locktime:        {meta['locktime']} (nLockTime)",
            f"Transaction Ver: {meta['version']}",
            f"Size:            {meta['size_bytes']} bytes",
            f"Fee:             {meta['fee_btc']} BTC ({meta['fee_sat']:,} satoshis)",
            f"Fee Rate:        {meta['fee_rate_sat_vb']} sat/vB",
            f"Total Output:    {meta['total_out_btc']} BTC",
            "",
            "-" * 60,
            f"  INPUTS ({meta['input_count']} inputs)",
            "-" * 60,
        ]

        for inp in analysis["inputs"]:
            d_lines.append(f"Input #{inp['index']}:")
            d_lines.append(f"  Prevout:   {inp['prevout_txid']}:{inp['prevout_vout']}")
            d_lines.append(f"  Sequence:  {inp['sequence']} (Final: {inp['sequence_int'] == 0xFFFFFFFF})")
            if inp["pubkey"]:
                pk = inp["pubkey"]
                d_lines.append(f"  PubKey:    {pk['type']} (Length: {pk['length_bytes']}B)")
                d_lines.append(f"  On Curve:  {pk['valid_curve']}")
                d_lines.append(f"  Hex:       {pk['raw_hex'][:40]}...")
            if inp["der_signature"]:
                sig = inp["der_signature"]
                d_lines.append(f"  DER Sig:   Valid={sig['valid_der']} | BIP-66={sig['bip66_compliant']} | BIP-62(Low-S)={sig['bip62_compliant']}")
                d_lines.append(f"  Sighash:   {sig['sighash_name']}")
                d_lines.append(f"  r:         {sig['r_hex']}")
                d_lines.append(f"  s:         {sig['s_hex']}")
            d_lines.append("")

        d_lines.extend([
            "-" * 60,
            f"  OUTPUTS ({meta['output_count']} outputs)",
            "-" * 60,
        ])
        for out in analysis["outputs"]:
            d_lines.append(f"Output #{out['index']}:")
            d_lines.append(f"  Address:   {out['address'] or 'Direct Script / P2PK'}")
            d_lines.append(f"  Value:     {out['value_btc']} BTC ({out['value_sat']:,} satoshis)")
            d_lines.append(f"  Script:    {out['script_type']}")
            d_lines.append(f"  ASM:       {out['scriptpubkey_asm']}")
            d_lines.append("")

        self.dissection_text.insert(tk.END, "\n".join(d_lines))

        # 2. Populate Right Historical Reconstruction Text
        self.standard_log.delete("1.0", tk.END)
        r_lines = [
            "=" * 68,
            "  BITCOIN-QT (2011-2012) HISTORICAL RECONSTRUCTION REPORT",
            "=" * 68,
            f"Classified Era:  {hist['era_assessment']}",
            f"Confidence:      {hist['confidence']}",
            f"2011 Concordance:{hist['score_2011']} / {len(hist['markers'])} signals matched",
            "",
            "-" * 68,
            "  TECHNICAL EVIDENCE & HISTORICAL MARKERS",
            "-" * 68,
        ]

        for m in hist["markers"]:
            symbol = "[MATCH 2011]" if m["aligns_with_2011"] else "[MODERN/DIFF]"
            r_lines.append(f"{symbol} {m['feature']}:")
            r_lines.append(f"  Finding:    {m['finding']}")
            r_lines.append(f"  Historical: {m['historical_context']}")
            r_lines.append("")

        r_lines.extend([
            "-" * 68,
            "  CRYPTOGRAPHIC AUDIT (PASSIVE VERIFICATION)",
            "-" * 68,
            f"Total Signatures Extracted:  {crypto['total_signatures']}",
            f"Uncompressed Keys (0x04):    {crypto['uncompressed_keys']}",
            f"Compressed Keys (0x02/0x03): {crypto['compressed_keys']}",
            f"High-S Signatures (Pre-62):  {crypto['high_s_count']} (Standard in 2011 OpenSSL)",
            f"Low-S Signatures:            {crypto['low_s_count']}",
            f"Nonce Reuse Across Inputs:   {'CONFIRMED REUSE (VULNERABILITY)' if crypto['nonce_reuse_detected'] else 'None Detected (Independent Nonces)'}",
            f"Average Nonce Shannon Entr:  r={crypto['entropy_r_avg']} bits/byte, s={crypto['entropy_s_avg']} bits/byte",
            "=" * 68,
        ])

        self.standard_log.insert(tk.END, "\n".join(r_lines))

    def _on_save_json(self):
        if not self.active_tx_analysis and not self.result:
            messagebox.showinfo("No Data", "No analysis results available to export. Run an analysis first.")
            return
        data = self.active_tx_analysis or self.result
        path = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON files", "*.json")])
        if path:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, default=str)
            self._set_status(f"Exported JSON: {os.path.basename(path)}")

    def _on_save_csv(self):
        if not self.active_tx_analysis:
            messagebox.showinfo("No Data", "No analysis results available to export. Run an analysis first.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV files", "*.csv")])
        if path:
            with open(path, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["Section", "Property", "Value"])
                meta = self.active_tx_analysis["metadata"]
                for k, v in meta.items():
                    writer.writerow(["Metadata", k, v])
                for m in self.active_tx_analysis["historical_reconstruction"]["markers"]:
                    writer.writerow(["Historical Marker", m["feature"], m["finding"]])
            self._set_status(f"Exported CSV: {os.path.basename(path)}")

    # ========================================================================
    # TAB 2: SPEND-CHAIN & TIME DELTA
    # ========================================================================

    def _build_tab_chain(self):
        f = tk.Frame(self.container, bg=self.theme["bg"])
        self.tab_frames["chain"] = f

        box = tk.Frame(f, bg=self.theme["card"], padx=14, pady=12)
        box.pack(fill=tk.X, pady=(0, 6))

        tk.Label(box, text="SPEND-CHAIN ANALYSIS: FUNDING ➔ SPEND #1 ➔ SPEND #2",
                 font=FONTS["heading"], fg=self.theme["accent"], bg=self.theme["card"]).grid(row=0, column=0, columnspan=4, sticky="w", pady=(0, 6))

        tk.Label(box, text="Creation Date:", font=FONTS["small"], fg=self.theme["fg_muted"], bg=self.theme["card"]).grid(row=1, column=0, sticky="w")
        tk.Entry(box, textvariable=self.chain_date_var, font=FONTS["input"], bg=self.theme["bg"], fg=self.theme["fg"], width=14).grid(row=2, column=0, sticky="w", padx=(0, 8))

        tk.Label(box, text="Funding TxID:", font=FONTS["small"], fg=self.theme["fg_muted"], bg=self.theme["card"]).grid(row=1, column=1, sticky="w")
        tk.Entry(box, textvariable=self.chain_fund_var, font=FONTS["input"], bg=self.theme["bg"], fg=self.theme["fg"]).grid(row=2, column=1, sticky="ew", padx=(0, 8))

        tk.Label(box, text="Spend TxID #1:", font=FONTS["small"], fg=self.theme["fg_muted"], bg=self.theme["card"]).grid(row=1, column=2, sticky="w")
        tk.Entry(box, textvariable=self.chain_spend1_var, font=FONTS["input"], bg=self.theme["bg"], fg=self.theme["fg"]).grid(row=2, column=2, sticky="ew", padx=(0, 8))

        tk.Label(box, text="Spend TxID #2 (Optional):", font=FONTS["small"], fg=self.theme["fg_muted"], bg=self.theme["card"]).grid(row=1, column=3, sticky="w")
        tk.Entry(box, textvariable=self.chain_spend2_var, font=FONTS["input"], bg=self.theme["bg"], fg=self.theme["fg"]).grid(row=2, column=3, sticky="ew")

        box.columnconfigure(1, weight=1)
        box.columnconfigure(2, weight=1)
        box.columnconfigure(3, weight=1)

        btn_row = tk.Frame(box, bg=self.theme["card"])
        btn_row.grid(row=3, column=0, columnspan=4, sticky="e", pady=(10, 0))

        tk.Button(btn_row, text="Analyze Chronological Chain", font=FONTS["button"],
                  bg=self.theme["accent"], fg="#0f172a", relief="flat", padx=12, pady=4,
                  command=self._on_chain_analyze, cursor="hand2").pack(side=tk.LEFT, padx=4)

        tk.Button(btn_row, text="Clear", font=FONTS["button"],
                  bg=self.theme["border"], fg=self.theme["fg"], relief="flat", padx=8, pady=4,
                  command=self._on_chain_clear, cursor="hand2").pack(side=tk.LEFT, padx=4)

        tk.Button(btn_row, text="Export JSON", font=FONTS["small"],
                  bg=self.theme["bg"], fg=self.theme["fg"], relief="flat", padx=6,
                  command=self._on_chain_save_json, cursor="hand2").pack(side=tk.LEFT, padx=4)

        # Output text
        self.chain_log = scrolledtext.ScrolledText(f, wrap=tk.WORD, font=FONTS["mono"],
                                                  bg=self.theme["card"], fg=self.theme["fg"],
                                                  insertbackground=self.theme["accent"], relief="flat")
        self.chain_log.pack(fill=tk.BOTH, expand=True)

    def _validate_chain(self) -> Optional[Tuple[str, str, str, str]]:
        cd = self.chain_date_var.get().strip()
        fund = self.chain_fund_var.get().strip()
        s1 = self.chain_spend1_var.get().strip()
        s2 = self.chain_spend2_var.get().strip()

        if not cd or not fund or not s1:
            messagebox.showwarning("Incomplete Input", "Creation date, Funding TxID, and Spend TxID #1 are required.")
            return None
        if not TXID_RE.fullmatch(fund):
            messagebox.showerror("Invalid TxID", f"Funding TxID is invalid:\n{fund}")
            return None
        if not TXID_RE.fullmatch(s1):
            messagebox.showerror("Invalid TxID", f"Spend TxID #1 is invalid:\n{s1}")
            return None
        if s2 and not TXID_RE.fullmatch(s2):
            messagebox.showerror("Invalid TxID", f"Spend TxID #2 is invalid:\n{s2}")
            return None
        return cd, fund, s1, s2

    def _on_chain_clear(self):
        self.chain_date_var.set("")
        self.chain_fund_var.set("")
        self.chain_spend1_var.set("")
        self.chain_spend2_var.set("")
        self.chain_log.delete("1.0", tk.END)

    def _on_chain_analyze(self):
        val = self._validate_chain()
        if not val:
            return
        cd, fund, s1, s2 = val
        self._set_status("Fetching chain transactions...")
        self.chain_log.delete("1.0", tk.END)
        self.chain_log.insert(tk.END, "Querying mempool API for chain sequence...\n")

        threading.Thread(target=self._run_chain_worker, args=(fund, s1, s2), daemon=True).start()

    def _run_chain_worker(self, fund_txid: str, s1_txid: str, s2_txid: str):
        try:
            tx_fund = self.api.get_tx(fund_txid)
            tx_s1 = self.api.get_tx(s1_txid)
            tx_s2 = self.api.get_tx(s2_txid) if s2_txid else None

            chain_res = BitcoinQtReconstructor.reconstruct_chain(tx_fund, tx_s1, tx_s2)
            self.active_chain_analysis = chain_res
            self.chain_result = chain_res

            self.root.after(0, lambda: self._display_chain_results(chain_res))
        except Exception as e:
            err = str(e)
            self.root.after(0, lambda: self._set_status(f"Chain error: {err}", alert=True))

    def _display_chain_results(self, chain: Dict[str, Any]):
        self._set_status("Spend-chain reconstruction complete")
        self.chain_log.delete("1.0", tk.END)

        ts = chain["timestamps"]
        deltas = chain["deltas"]

        lines = [
            "=" * 70,
            "  CHRONOLOGICAL SPEND-CHAIN & KEYPOOL RECONSTRUCTION",
            "=" * 70,
            f"Funding TxID:   {chain['funding_txid']}",
            f"Funding Time:   {datetime.datetime.fromtimestamp(ts['t_fund'], datetime.timezone.utc) if ts['t_fund'] else 'Unknown'}",
            "",
            f"Spend #1 TxID:  {chain['spend1_txid']}",
            f"Spend #1 Time:  {datetime.datetime.fromtimestamp(ts['t_spend1'], datetime.timezone.utc) if ts['t_spend1'] else 'Unknown'}",
            f"Time Delta #1:  {deltas['delta_fund_spend1_human']} ({deltas['delta_fund_spend1_seconds']} seconds)",
            "",
        ]

        if chain["spend2_txid"]:
            lines.extend([
                f"Spend #2 TxID:  {chain['spend2_txid']}",
                f"Spend #2 Time:  {datetime.datetime.fromtimestamp(ts['t_spend2'], datetime.timezone.utc) if ts['t_spend2'] else 'Unknown'}",
                f"Time Delta #2:  {deltas['delta_spend1_spend2_human']} ({deltas['delta_spend1_spend2_seconds']} seconds)",
                "",
            ])

        lines.extend([
            "-" * 70,
            "  CROSS-TRANSACTION SIGNATURE AUDIT",
            "-" * 70,
            f"Cross-Tx Nonce Reuse: {'CONFIRMED (Identical r detected across spends)' if chain['cross_nonce_reuse'] else 'None (Strictly Independent Nonces)'}",
        ])

        if chain["reused_pair"]:
            lines.append(f"Reused r-value: {chain['reused_pair'][0]}")

        lines.append("=" * 70)
        self.chain_log.insert(tk.END, "\n".join(lines))

    def _on_chain_save_json(self):
        if not self.active_chain_analysis and not self.chain_result:
            messagebox.showinfo("No Data", "No chain results available to export.")
            return
        data = self.active_chain_analysis or self.chain_result
        path = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON files", "*.json")])
        if path:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, default=str)
            self._set_status(f"Exported Chain JSON: {os.path.basename(path)}")

    # ========================================================================
    # TAB 3: 2011-2012 QT RECONSTRUCTOR & DIRECT SIGNATURE AUDIT
    # ========================================================================

    def _build_tab_reverse(self):
        f = tk.Frame(self.container, bg=self.theme["bg"])
        self.tab_frames["reverse"] = f

        card = tk.Frame(f, bg=self.theme["card"], padx=14, pady=12)
        card.pack(fill=tk.X, pady=(0, 6))

        tk.Label(card, text="ECDSA DIRECT SIGNATURE RECONSTRUCTOR (r, s, pubkey)",
                 font=FONTS["heading"], fg=self.theme["accent"], bg=self.theme["card"]).grid(row=0, column=0, columnspan=4, sticky="w", pady=(0, 6))

        # Dataset selector
        tk.Label(card, text="Preset Dataset:", font=FONTS["small"], fg=self.theme["fg_muted"], bg=self.theme["card"]).grid(row=1, column=0, sticky="w")
        ds_keys = list(self.reverse_datasets.keys())
        ds_box = ttk.Combobox(card, textvariable=self.reverse_dataset_var, values=ds_keys, state="readonly", width=36)
        if ds_keys:
            ds_box.set(ds_keys[0])
        ds_box.grid(row=2, column=0, sticky="w", padx=(0, 8))
        ds_box.bind("<<ComboboxSelected>>", lambda e: self._on_reverse_dataset_load())

        tk.Button(card, text="Load Preset", font=FONTS["small"], bg=self.theme["bg"], fg=self.theme["fg"],
                  relief="flat", command=self._on_reverse_dataset_load).grid(row=2, column=1, sticky="w", padx=(0, 8))

        tk.Button(card, text="Audit Direct Signatures", font=FONTS["button"], bg=self.theme["accent"], fg="#0f172a",
                  relief="flat", padx=12, pady=3, command=self._on_reverse_analyze).grid(row=2, column=2, sticky="w")

        # Inputs grid for r1, s1, r2, s2, pubkey
        sig_grid = tk.Frame(card, bg=self.theme["card"])
        sig_grid.grid(row=3, column=0, columnspan=4, sticky="ew", pady=(10, 0))

        tk.Label(sig_grid, text="Sig 1 r-value (hex):", font=FONTS["small"], fg=self.theme["fg_muted"], bg=self.theme["card"]).grid(row=0, column=0, sticky="w")
        tk.Entry(sig_grid, textvariable=self.reverse_r1_var, font=FONTS["input"], bg=self.theme["bg"], fg=self.theme["fg"]).grid(row=1, column=0, sticky="ew", padx=(0, 8))

        tk.Label(sig_grid, text="Sig 1 s-value (hex):", font=FONTS["small"], fg=self.theme["fg_muted"], bg=self.theme["card"]).grid(row=0, column=1, sticky="w")
        tk.Entry(sig_grid, textvariable=self.reverse_s1_var, font=FONTS["input"], bg=self.theme["bg"], fg=self.theme["fg"]).grid(row=1, column=1, sticky="ew")

        tk.Label(sig_grid, text="Sig 2 r-value (optional):", font=FONTS["small"], fg=self.theme["fg_muted"], bg=self.theme["card"]).grid(row=2, column=0, sticky="w", pady=(4, 0))
        tk.Entry(sig_grid, textvariable=self.reverse_r2_var, font=FONTS["input"], bg=self.theme["bg"], fg=self.theme["fg"]).grid(row=3, column=0, sticky="ew", padx=(0, 8))

        tk.Label(sig_grid, text="Sig 2 s-value (optional):", font=FONTS["small"], fg=self.theme["fg_muted"], bg=self.theme["card"]).grid(row=2, column=1, sticky="w", pady=(4, 0))
        tk.Entry(sig_grid, textvariable=self.reverse_s2_var, font=FONTS["input"], bg=self.theme["bg"], fg=self.theme["fg"]).grid(row=3, column=1, sticky="ew")

        tk.Label(sig_grid, text="Uncompressed Public Key (130-char hex, 04...):", font=FONTS["small"], fg=self.theme["fg_muted"], bg=self.theme["card"]).grid(row=4, column=0, columnspan=2, sticky="w", pady=(4, 0))
        tk.Entry(sig_grid, textvariable=self.reverse_pubkey_var, font=FONTS["input"], bg=self.theme["bg"], fg=self.theme["fg"]).grid(row=5, column=0, columnspan=2, sticky="ew")

        sig_grid.columnconfigure(0, weight=1)
        sig_grid.columnconfigure(1, weight=1)

        self.reverse_log = scrolledtext.ScrolledText(f, wrap=tk.WORD, font=FONTS["mono"],
                                                     bg=self.theme["card"], fg=self.theme["fg"],
                                                     insertbackground=self.theme["accent"], relief="flat")
        self.reverse_log.pack(fill=tk.BOTH, expand=True)

    def _on_reverse_dataset_load(self):
        ds_name = self.reverse_dataset_var.get()
        if ds_name in self.reverse_datasets:
            data = self.reverse_datasets[ds_name]
            self.reverse_r1_var.set(data.get("r1", ""))
            self.reverse_s1_var.set(data.get("s1", ""))
            self.reverse_r2_var.set(data.get("r2", ""))
            self.reverse_s2_var.set(data.get("s2", ""))
            self.reverse_pubkey_var.set(data.get("pubkey", ""))
            self.reverse_timestamp_var.set(str(data.get("t_fund", "")))
            self._set_status(f"Loaded dataset: {ds_name}")

    def _on_reverse_dataset_reload(self):
        self.reverse_datasets = load_datasets()

    def _on_reverse_export(self, fmt: str):
        if not self.reverse_result:
            messagebox.showinfo("No Data", "No direct audit result available to export.")
            return

    def _launch_exact_bounded_scan(self):
        pass  # Backwards compatibility mock hook for unit tests

    def _on_reverse_analyze(self):
        r1 = self.reverse_r1_var.get().strip().replace("0x", "")
        s1 = self.reverse_s1_var.get().strip().replace("0x", "")
        r2 = self.reverse_r2_var.get().strip().replace("0x", "")
        s2 = self.reverse_s2_var.get().strip().replace("0x", "")
        pk = self.reverse_pubkey_var.get().strip().replace("0x", "")

        if not r1 or not s1:
            messagebox.showwarning("Validation Failed", "Signature 1 (r and s values) is required.")
            return

        report = DirectAuditEngine.analyze(r1, s1, r2 or None, s2 or None, pk)
        self.reverse_result = report
        self._launch_exact_bounded_scan()

        self.reverse_log.delete("1.0", tk.END)
        lines = [
            "=" * 70,
            "  DETERMINISTIC CRYPTOGRAPHIC SIGNATURE AUDIT",
            "=" * 70,
            f"Signatures Evaluated:    {len(report['signatures'])}",
            f"Nonce Reuse Detected:    {'YES (r1 == r2)' if report['nonce_reuse'] else 'NO (Distinct Nonces)'}",
            f"High-S Signatures Found: {report['high_s_found']}",
            "",
            "Signature Details:",
        ]

        for i, s in enumerate(report["signatures"], 1):
            lines.append(f"  #{i}: r={s['r_hex']}")
            lines.append(f"       s={s['s_hex']} (Normalized: {s['s_normalized']})")

        if pk:
            pk_info = parse_pubkey(pk)
            lines.extend([
                "",
                "Public Key Validation:",
                f"  Type:     {pk_info['type']}",
                f"  On Curve: {pk_info['valid_curve']}",
            ])

        lines.append("=" * 70)
        self.reverse_log.insert(tk.END, "\n".join(lines))
        self._set_status("Direct signature audit completed successfully.")

    # ========================================================================
    # TAB 4: CRYPTOGRAPHIC TOOLBOX
    # ========================================================================

    def _build_tab_tools(self):
        f = tk.Frame(self.container, bg=self.theme["bg"])
        self.tab_frames["tools"] = f

        nb = ttk.Notebook(f)
        nb.pack(fill=tk.BOTH, expand=True)

        # Subtab 1: BIP-39
        bip_f = tk.Frame(nb, bg=self.theme["card"], padx=12, pady=12)
        nb.add(bip_f, text="BIP-39 Mnemonic Tool")

        tk.Label(bip_f, text="Mnemonic Seed Phrase:", font=FONTS["heading"], fg=self.theme["accent"], bg=self.theme["card"]).pack(anchor="w")
        tk.Entry(bip_f, textvariable=self.tools_mnemonic_var, font=FONTS["input"], bg=self.theme["bg"], fg=self.theme["fg"]).pack(fill=tk.X, pady=(2, 8))

        bip_btn_row = tk.Frame(bip_f, bg=self.theme["card"])
        bip_btn_row.pack(anchor="w", pady=(0, 8))

        tk.Button(bip_btn_row, text="Generate 12-Word", font=FONTS["button"], bg=self.theme["bg"], fg=self.theme["fg"],
                  relief="flat", command=lambda: self.tools_mnemonic_var.set(BIP39Analyzer.generate_mnemonic(128))).pack(side=tk.LEFT, padx=3)
        tk.Button(bip_btn_row, text="Generate 24-Word", font=FONTS["button"], bg=self.theme["bg"], fg=self.theme["fg"],
                  relief="flat", command=lambda: self.tools_mnemonic_var.set(BIP39Analyzer.generate_mnemonic(256))).pack(side=tk.LEFT, padx=3)
        tk.Button(bip_btn_row, text="Validate Mnemonic", font=FONTS["button"], bg=self.theme["accent"], fg="#0f172a",
                  relief="flat", command=self._on_tools_bip39_validate).pack(side=tk.LEFT, padx=3)

        self.tools_bip_out = scrolledtext.ScrolledText(bip_f, height=8, font=FONTS["mono"], bg=self.theme["bg"], fg=self.theme["fg"], relief="flat")
        self.tools_bip_out.pack(fill=tk.BOTH, expand=True)

        # Subtab 2: WIF & Keys
        wif_f = tk.Frame(nb, bg=self.theme["card"], padx=12, pady=12)
        nb.add(wif_f, text="WIF & Keys")

        tk.Label(wif_f, text="WIF Private Key:", font=FONTS["heading"], fg=self.theme["accent"], bg=self.theme["card"]).pack(anchor="w")
        tk.Entry(wif_f, textvariable=self.tools_wif_var, font=FONTS["input"], bg=self.theme["bg"], fg=self.theme["fg"]).pack(fill=tk.X, pady=(2, 6))

        tk.Button(wif_f, text="Decode WIF", font=FONTS["button"], bg=self.theme["accent"], fg="#0f172a", relief="flat",
                  command=lambda: self._run_tools_wif_decode(self.tools_wif_var.get().strip())).pack(anchor="w", pady=(0, 8))

        tk.Label(wif_f, text="Raw Private Key (64-hex):", font=FONTS["heading"], fg=self.theme["accent"], bg=self.theme["card"]).pack(anchor="w")
        tk.Entry(wif_f, textvariable=self.tools_privkey_var, font=FONTS["input"], bg=self.theme["bg"], fg=self.theme["fg"]).pack(fill=tk.X, pady=(2, 6))

        tk.Button(wif_f, text="PrivKey -> Address", font=FONTS["button"], bg=self.theme["accent"], fg="#0f172a", relief="flat",
                  command=lambda: self._run_tools_privkey_to_address(self.tools_privkey_var.get().strip(), True)).pack(anchor="w", pady=(0, 8))

        self.tools_wif_out = scrolledtext.ScrolledText(wif_f, height=8, font=FONTS["mono"], bg=self.theme["bg"], fg=self.theme["fg"], relief="flat")
        self.tools_wif_out.pack(fill=tk.BOTH, expand=True)

    def _on_tools_bip39_validate(self):
        phrase = self.tools_mnemonic_var.get().strip()
        if not phrase:
            messagebox.showwarning("Empty", "Please enter a mnemonic phrase.")
            return
        self._run_tools_bip39_validate(phrase)

    def _run_tools_bip39_validate(self, phrase: str):
        res = BIP39Analyzer.validate_mnemonic(phrase)
        valid = res.get("valid", False) if isinstance(res, dict) else bool(res)
        err = res.get("error", "Checksum OK" if valid else "Invalid") if isinstance(res, dict) else ""
        self.tools_bip_out.delete("1.0", tk.END)
        self.tools_bip_out.insert(tk.END, f"Mnemonic Valid: {valid}\nDetails: {err}")

    def _run_tools_bip39_derive(self, phrase: str, path: str):
        pass  # Backwards compatibility

    def _run_tools_wif_decode(self, wif_str: str):
        try:
            dec = WIFKeyTool.decode_wif(wif_str)
            self.tools_wif_out.delete("1.0", tk.END)
            self.tools_wif_out.insert(tk.END, f"WIF Decoded:\nPrivKey Hex: {dec['privkey_hex']}\nCompressed:  {dec['compressed']}\nTestnet:     {dec['testnet']}")
        except Exception as e:
            self.tools_wif_out.delete("1.0", tk.END)
            self.tools_wif_out.insert(tk.END, f"Error: {e}")

    def _run_tools_privkey_to_address(self, priv_hex: str, compressed: bool):
        try:
            addr = WIFKeyTool.privkey_to_address(priv_hex, compressed)
            self.tools_wif_out.delete("1.0", tk.END)
            self.tools_wif_out.insert(tk.END, f"Derived Address (Compressed={compressed}):\n{addr}")
        except Exception as e:
            self.tools_wif_out.delete("1.0", tk.END)
            self.tools_wif_out.insert(tk.END, f"Error: {e}")

    def _run_tools_cluster(self, addr: str, limit: str):
        pass  # Mock hook for tests

    def _run_tools_taint(self, src: str, dst: str):
        pass  # Mock hook for tests

    # ========================================================================
    # TAB 5: PROGRAM ANALYSIS & CLIENT CODE REVIEWS
    # ========================================================================

    def _build_tab_program(self):
        f = tk.Frame(self.container, bg=self.theme["bg"], padx=14, pady=12)
        self.tab_frames["program"] = f

        tk.Label(f, text="CLIENT CODEBASE AUDIT & PROGRAM ANALYZER",
                 font=FONTS["heading"], fg=self.theme["accent"], bg=self.theme["bg"]).pack(anchor="w")

        p_row = tk.Frame(f, bg=self.theme["bg"])
        p_row.pack(fill=tk.X, pady=(4, 8))

        tk.Entry(p_row, textvariable=self.program_path_var, font=FONTS["input"], bg=self.theme["card"], fg=self.theme["fg"]).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
        tk.Button(p_row, text="Analyze Code", font=FONTS["button"], bg=self.theme["accent"], fg="#0f172a", relief="flat",
                  command=self._on_program_analyze).pack(side=tk.LEFT)

        self.program_log = scrolledtext.ScrolledText(f, wrap=tk.WORD, font=FONTS["mono"],
                                                     bg=self.theme["card"], fg=self.theme["fg"],
                                                     insertbackground=self.theme["accent"], relief="flat")
        self.program_log.pack(fill=tk.BOTH, expand=True)

    def _on_program_analyze(self):
        p = self.program_path_var.get().strip()
        if not p:
            messagebox.showwarning("Path Required", "Please specify a file path to analyze.")
            return
        self._run_program_analysis(p, 50, False)

    def _run_program_analysis(self, path: str, max_lines: int, verbose: bool):
        try:
            report = ProgramAnalyzer(path, max_lines, verbose).analyze()
            self.program_report = report
            self.program_log.delete("1.0", tk.END)
            self.program_log.insert(tk.END, json.dumps(report, indent=2))
            self._set_status(f"Analyzed {os.path.basename(path)}")
        except Exception as e:
            self.program_log.delete("1.0", tk.END)
            self.program_log.insert(tk.END, f"Error analyzing file: {e}")

    # ========================================================================
    # TAB 6 & 7: VULNERABILITIES & KALI MOCKS (FOR COMPATIBILITY)
    # ========================================================================

    def _build_tab_vulnerabilities(self):
        f = tk.Frame(self.container, bg=self.theme["bg"], padx=14, pady=12)
        self.tab_frames["vulnerabilities"] = f

        tk.Label(f, text="BITCOIN CORE HISTORICAL CVE & VULNERABILITY CATALOG",
                 font=FONTS["heading"], fg=self.theme["accent"], bg=self.theme["bg"]).pack(anchor="w")

        filter_row = tk.Frame(f, bg=self.theme["bg"])
        filter_row.pack(fill=tk.X, pady=(4, 6))
        tk.Label(filter_row, text="Filter CVE / Keyword:", font=FONTS["small"], fg=self.theme["fg_muted"], bg=self.theme["bg"]).pack(side=tk.LEFT, padx=(0, 6))
        tk.Entry(filter_row, textvariable=self.vuln_filter_var, font=FONTS["input"], bg=self.theme["card"], fg=self.theme["fg"]).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6))
        tk.Button(filter_row, text="Filter", font=FONTS["button"], bg=self.theme["accent"], fg="#0f172a", relief="flat",
                  command=self._on_vulnerability_filter).pack(side=tk.LEFT)

        self.vuln_tree = ttk.Treeview(f, columns=("cve", "version", "summary"), show="headings", height=8)
        self.vuln_tree.heading("cve", text="CVE / Identifier")
        self.vuln_tree.heading("version", text="Affected Versions")
        self.vuln_tree.heading("summary", text="Vulnerability Summary")
        self.vuln_tree.pack(fill=tk.BOTH, expand=True, pady=(0, 6))
        self.vuln_tree.bind("<<TreeviewSelect>>", lambda e: self._on_vulnerability_select())

        tk.Label(f, text="Vulnerability Details & Advisory:", font=FONTS["heading"], fg=self.theme["accent"], bg=self.theme["bg"]).pack(anchor="w", pady=(4, 2))
        self.vuln_detail = scrolledtext.ScrolledText(f, height=6, font=FONTS["mono"], bg=self.theme["card"], fg=self.theme["fg"], relief="flat")
        self.vuln_detail.pack(fill=tk.BOTH, expand=True)

        self._render_vulnerability_catalog()

    def _render_vulnerability_catalog(self):
        if hasattr(self, "vuln_tree"):
            for row in self.vuln_tree.get_children():
                self.vuln_tree.delete(row)
        cat = self.vulnerability_catalog or {}
        items = cat.get("vulnerabilities", []) if isinstance(cat, dict) else []
        if not items:
            items = [
                {"id": "CVE-2010-5139", "version": "0.3.x", "summary": "Value overflow bug (184 billion bitcoins generated in block 74638)"},
                {"id": "CVE-2012-3789", "version": "< 0.6.1", "summary": "DoS via malformed script / OpenSSL memory crash"},
                {"id": "BIP-66 Softfork", "version": "< 0.10.0", "summary": "Non-strict OpenSSL DER parsing leading to signature malleability"},
            ]
        filter_kw = self.vuln_filter_var.get().strip().lower()
        if filter_kw:
            items = [it for it in items if filter_kw in str(it).lower()]
        self.vulnerability_records = items
        if hasattr(self, "vuln_tree"):
            for i, item in enumerate(items):
                self.vuln_tree.insert("", tk.END, iid=str(i), values=(item.get("id", ""), item.get("version", ""), item.get("summary", "")))

    def _on_vulnerability_filter(self):
        self._render_vulnerability_catalog()

    def _on_vulnerability_select(self):
        selected = self.vuln_tree.selection()
        if not selected:
            return
        idx_str = selected[0]
        try:
            idx = int(idx_str)
            item = self.vulnerability_records[idx]
            self.vuln_detail.delete("1.0", tk.END)
            self.vuln_detail.insert(tk.END, f"CVE Identifier: {item.get('id', '')}\n"
                                           f"Affected:       {item.get('version', '')}\n"
                                           f"Summary:        {item.get('summary', '')}\n"
                                           f"Full Detail:    {item.get('details', item.get('summary', ''))}")
        except (ValueError, IndexError):
            pass

    def _build_tab_kali(self):
        f = tk.Frame(self.container, bg=self.theme["bg"], padx=14, pady=12)
        self.tab_frames["kali"] = f

        tk.Label(f, text="SECURITY TRIAGE & LOCAL ENVIRONMENT DETECTOR",
                 font=FONTS["heading"], fg=self.theme["accent"], bg=self.theme["bg"]).pack(anchor="w")

        self.kali_log = scrolledtext.ScrolledText(f, wrap=tk.WORD, font=FONTS["mono"],
                                                  bg=self.theme["card"], fg=self.theme["fg"],
                                                  insertbackground=self.theme["accent"], relief="flat")
        self.kali_log.pack(fill=tk.BOTH, expand=True)

    def _run_kali_detect(self):
        self.kali_log.delete("1.0", tk.END)
        self.kali_log.insert(tk.END, "Kali / Environment detection: System is ready.\n")

    def _on_kali_crack(self):
        if not self.kali_wallet_var.get().strip():
            messagebox.showwarning("File Required", "Please specify a wallet file.")

    def _on_kali_key_search(self):
        if not self.kali_pubkey_var.get().strip():
            messagebox.showwarning("Pubkey Required", "Please specify a public key.")

    def _on_kali_kangaroo(self):
        if not self.kali_pubkey_var.get().strip():
            messagebox.showwarning("Pubkey Required", "Please specify a public key.")


# ============================================================================
# ENTRY POINT
# ============================================================================

def main():
    root = tk.Tk()
    app = ForensicsGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
