"""Tests for the Kali Linux Bitcoin toolchain integration (kali_toolkit.py)."""

import json
import subprocess as _subprocess
from pathlib import Path

import pytest

import kali_toolkit as kt
from kali_toolkit import (
    KaliEnvironment, KaliTool, KaliToolkit,
    TOOL_CATALOG, WALLET_SIGNATURES,
    detect_hashcat_mode, parse_hashcat_potfile, parse_john_show,
    parse_keyhunt_output, parse_kangaroo_output, parse_pslist,
)


def result(rc=0, stdout="", stderr=""):
    return _subprocess.CompletedProcess(args=[], returncode=rc,
                                        stdout=stdout, stderr=stderr)


def install_fake_tool(kit, name, fake_path=None):
    entry = next(e for e in TOOL_CATALOG if e["name"] == name)
    tool = KaliTool(entry, kit.env)
    tool.path = fake_path or ("/tmp/fake_" + name)
    tool.kind = "native"
    kit.tools[name] = tool
    return tool


# ---------------------------------------------------------------------------
# Environment detection
# ---------------------------------------------------------------------------

def test_environment_snapshot_is_jsonable():
    snap = KaliEnvironment().snapshot()
    assert snap["system"] in ("Windows", "Linux", "Darwin")
    json.dumps(snap)


def test_wordlists_returns_list():
    assert isinstance(find_wordlists(), list)


def find_wordlists():
    return kt.find_wordlists()


def test_toolkit_detect_snapshot_jsonable_and_full():
    kit = KaliToolkit(env=KaliEnvironment())
    snap = kit.detect(probe_versions=False)
    assert set(snap) == {"environment", "wordlists", "tools"}
    assert len(snap["tools"]) == len(TOOL_CATALOG)
    hashcat = snap["tools"]["hashcat"]
    assert {"category", "packages", "purpose", "available"} <= set(hashcat)
    json.dumps(snap)


def test_format_summary_lists_tools():
    kit = KaliToolkit(env=KaliEnvironment())
    snap = kit.detect(probe_versions=False)
    text = KaliToolkit.format_summary(snap)
    assert "KALI LINUX BITCOIN TOOLCHAIN" in text
    assert "hashcat" in text


def test_capabilities():
    kit = KaliToolkit(env=KaliEnvironment())
    kit.detect(probe_versions=False)
    caps = kit.capabilities()
    assert set(caps) == {"wallet_cracking", "hash_identification",
                         "key_search", "kangaroo_ecdlp", "carving", "memory",
                         "seed_derivation"}


# ---------------------------------------------------------------------------
# Hash / output parsers
# ---------------------------------------------------------------------------

def test_hashcat_mode_detection():
    assert detect_hashcat_mode("$bitcoin$96$abc") == 11300
    assert detect_hashcat_mode("$electrum$1$abc") == 16200
    assert detect_hashcat_mode("$blockchain$9$abc") == 12700
    assert detect_hashcat_mode("$multibit$...") == 12500
    assert detect_hashcat_mode("plain") is None
    assert detect_hashcat_mode("") is None


def test_hashcat_potfile_parsing():
    rows = parse_hashcat_potfile(
        "$bitcoin$96$aa:secret\n$electrum$1$bb:pass:word\n")
    assert rows[0]["hash"] == "$bitcoin$96$aa"
    assert rows[0]["password"] == "secret"
    # hashes containing ':' keep the LAST colon as separator
    assert rows[1]["password"] == "word"


def test_john_show_parsing():
    rows = parse_john_show(
        "$bitcoin$96$aa:password:::\n2 password hashes cracked, 0 left\n")
    assert any(r["password"] == "password" for r in rows)


def test_keyhunt_output_parsing():
    out = parse_keyhunt_output(
        "Address: 16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM\n"
        "Secret key: 0xdeadbeef0001\n")
    assert out["found"] and "0xdeadbeef0001" in out["found"]


def test_keyhunt_output_no_match():
    assert parse_keyhunt_output("nothing here") == {"found": None, "address": None}


def test_kangaroo_output_parsing():
    out = parse_kangaroo_output("Key# 0 Pub: 04..00  Priv: 0x00a1b2c3\n")
    assert out["found"] == "0x00a1b2c3"


def test_pslist_filters_bitcoin_processes():
    rows = parse_pslist(
        "  100  2816  1  some proc.exe\n"
        "  200  3904  1  bitcoin-qt.exe\n")
    assert len(rows) == 1
    assert "bitcoin-qt.exe" in rows[0]["name"]


# ---------------------------------------------------------------------------
# Wallet type sniffing
# ---------------------------------------------------------------------------

def test_sniff_wallet_type(tmp_path):
    sqlite = tmp_path / "w.dat"
    sqlite.write_bytes(b"SQLite format 3\x00" + b"silver" * 10)
    assert KaliToolkit.sniff_wallet_type(str(sqlite)) == "bitcoin-core-sqlite"

    legacy = tmp_path / "legacy.dat"
    legacy.write_bytes(b"bitcoin-qt: wallet smth")
    assert KaliToolkit.sniff_wallet_type(str(legacy)) == "bitcoin-core"

    electrum = tmp_path / "e.dat"
    electrum.write_bytes(b"electrum 2021-01-01 seed...")
    assert KaliToolkit.sniff_wallet_type(str(electrum)) == "electrum"

    assert KaliToolkit.sniff_wallet_type(str(tmp_path / "missing")) == "unknown"


# ---------------------------------------------------------------------------
# wallet/hash cracking pipeline (tools mocked)
# ---------------------------------------------------------------------------

def test_crack_hash_finds_via_potfile(tmp_path, monkeypatch):
    def fake_run(cmd, **_kw):
        return result(rc=0, stdout="Status: Cracked\n")

    monkeypatch.setattr(kt.subprocess, "run", fake_run)
    kit = KaliToolkit(env=KaliEnvironment())
    kit.detect(probe_versions=False)
    install_fake_tool(kit, "hashcat")
    (tmp_path / "hashcat.potfile").write_text(
        "$bitcoin$96$abc:swordfish\n", encoding="utf-8")

    report = kit.crack_hash("$bitcoin$96$abc", wordlist="/tmp/wl.txt",
                            workdir=str(tmp_path))
    assert report["mode"] == 11300
    assert report["found"] is True
    assert "swordfish" in report["password_candidates"]


def test_crack_hash_unknown_mode_reports_hint(tmp_path, monkeypatch):
    def fake_run(cmd, **_kw):
        return result(rc=0, stdout="")

    monkeypatch.setattr(kt.subprocess, "run", fake_run)
    kit = KaliToolkit(env=KaliEnvironment())
    kit.detect(probe_versions=False)
    report = kit.crack_hash("not-a-hash", workdir=str(tmp_path))
    assert report["mode"] is None
    assert "hashcat_mode_hint" in report


def test_crack_wallet_end_to_end(tmp_path, monkeypatch):
    calls = []

    def fake_run(cmd, **_kw):
        calls.append(cmd)
        if "bitcoin2john" in cmd[0] or "blockchain2john" in cmd[0] or "electrum2john" in cmd[0]:
            return result(rc=0, stdout="$bitcoin$96$xyz\n")
        if "hashcat" in cmd[0]:
            return result(rc=0, stdout="Status: Cracked\n")
        return result(rc=0, stdout="")

    monkeypatch.setattr(kt.subprocess, "run", fake_run)
    wallet = tmp_path / "wallet.dat"
    wallet.write_bytes(b"bitcoin wallet content")
    (tmp_path / "hashcat.potfile").write_text(
        "$bitcoin$96$xyz:letmein\n", encoding="utf-8")

    kit = KaliToolkit(env=KaliEnvironment())
    kit.detect(probe_versions=False)
    install_fake_tool(kit, "bitcoin2john")
    install_fake_tool(kit, "hashcat")

    report = kit.crack_wallet(str(wallet),
                              wordlist="/tmp/rockyou.txt",
                              workdir=str(tmp_path))
    assert report["wallet_type"] == "bitcoin-core"
    assert report["found"] is True
    assert "letmein" in report["password_candidates"]
    assert any("hashcat" in c[0] for c in calls)


def test_crack_wallet_missing_file_raises(tmp_path):
    kit = KaliToolkit(env=KaliEnvironment())
    with pytest.raises(FileNotFoundError):
        kit.crack_wallet(str(tmp_path / "nope.dat"))


# ---------------------------------------------------------------------------
# key search
# ---------------------------------------------------------------------------

def test_key_search_uses_keyhunt_and_finds_key(monkeypatch):
    def fake_run(cmd, **_kw):
        return result(rc=0, stdout="Public key: 04..\nSecret key: 0x1b2b3b4b\n")

    monkeypatch.setattr(kt.subprocess, "run", fake_run)
    kit = KaliToolkit(env=KaliEnvironment())
    kit.detect(probe_versions=False)
    install_fake_tool(kit, "keyhunt")

    out = kit.key_search(pubkey_hex=("04" * 65), timeout=20)
    assert out["engine"] == "keyhunt"
    assert out["found"] is True
    assert "0x1b2b3b4b" in out["step"]["private_key"]


def test_key_search_no_engine_reports_error():
    kit = KaliToolkit(env=KaliEnvironment())
    kit.detect(probe_versions=False)
    out = kit.key_search(pubkey_hex=("04" * 65), timeout=1)
    assert "error" in out


def test_key_search_requires_target():
    kit = KaliToolkit(env=KaliEnvironment())
    out = kit.key_search()
    assert "error" in out


# ---------------------------------------------------------------------------
# Kangaroo ECDLP (same Pollard's kangaroo algorithm on EVERY engine)
# ---------------------------------------------------------------------------

def test_build_keyspace():
    assert kt.build_keyspace(bits=8) == "1:FF"
    assert kt.build_keyspace("0:FFFF") == "1:FFFF"
    assert kt.build_keyspace("A:FF") == "A:FF"
    assert kt.build_keyspace("40:30") == "40:40"  # end clamped to start
    with pytest.raises(ValueError):
        kt.build_keyspace("ZZ:YY")


def test_kangaroo_search_requires_target():
    kit = KaliToolkit(env=KaliEnvironment())
    out = kit.kangaroo_search()
    assert "error" in out


def test_kangaroo_search_runs_all_engines(monkeypatch):
    def fake_run(cmd, **_kw):
        return result(rc=0, stdout="Key# 0 Pub: 04..  Priv: 0x1a2b3c4d\n")

    monkeypatch.setattr(kt.subprocess, "run", fake_run)
    kit = KaliToolkit(env=KaliEnvironment())
    kit.detect(probe_versions=False)
    for name in ("kangaroo", "keyhunt", "bitcrack"):
        install_fake_tool(kit, name)

    out = kit.kangaroo_search(pubkey_hex=("04" * 65), bits=10, timeout=20)
    assert out["algorithm"] == "pollard-kangaroo"
    assert out["keyspace"] == "1:3FF"          # same window on all engines
    assert set(out["engines_attempted"]) == {"kangaroo", "keyhunt", "bitcrack"}
    assert len(out["engines"]) == 3
    assert out["found"] is True
    assert out["private_key"] == "0x1a2b3c4d"


def test_kangaroo_search_runs_all_engines_even_when_one_finds(monkeypatch):
    calls = []

    def fake_run(cmd, **_kw):
        calls.append(cmd[0])
        if "kangaroo" in cmd[0]:
            return result(rc=0, stdout="Key# 1 Pub: 04..  Priv: 0xdeadbeef\n")
        return result(rc=0, stdout="no keys yet\n")

    monkeypatch.setattr(kt.subprocess, "run", fake_run)
    kit = KaliToolkit(env=KaliEnvironment())
    kit.detect(probe_versions=False)
    for name in ("kangaroo", "keyhunt", "bitcrack"):
        install_fake_tool(kit, name)

    out = kit.kangaroo_search(pubkey_hex=("04" * 65), bits=12, timeout=20)
    assert len(calls) == 3
    assert out["found"] is True
    assert out["private_key"] == "0xdeadbeef"


def test_kangaroo_search_no_engine_reports_error():
    kit = KaliToolkit(env=KaliEnvironment())
    kit.detect(probe_versions=False)
    out = kit.kangaroo_search(pubkey_hex=("04" * 65), bits=10, timeout=1)
    assert "error" in out


def test_kangaroo_search_invokes_keyhunt_kangaroo_mode(monkeypatch):
    captured = {}

    def fake_run(cmd, **_kw):
        captured["argv"] = cmd
        return result(rc=0, stdout="Secret key: 0x11223344\n")

    monkeypatch.setattr(kt.subprocess, "run", fake_run)
    kit = KaliToolkit(env=KaliEnvironment())
    kit.detect(probe_versions=False)
    install_fake_tool(kit, "keyhunt")

    out = kit.kangaroo_search(pubkey_hex=("02" * 33), bits=16, timeout=20)
    argv = captured["argv"]
    assert argv[0] == "/tmp/fake_keyhunt"
    assert argv[1:3] == ["-m", "kangaroo"]
    assert "-b" in argv and "16" in argv
    assert "-r" in argv and argv[argv.index("-r") + 1] == "1:FFFF"
    assert out["found"] is True


def test_dispatch_kangaroo(monkeypatch):
    def fake_run(cmd, **_kw):
        return result(rc=0, stdout="Priv: 0x00c0ffee\n")

    monkeypatch.setattr(kt.subprocess, "run", fake_run)
    kit = KaliToolkit(env=KaliEnvironment())
    kit.detect(probe_versions=False)
    install_fake_tool(kit, "kangaroo")

    out = kit.dispatch("kangaroo", pubkey=("04" * 65), bits=10, timeout=20)
    assert out["algorithm"] == "pollard-kangaroo"
    assert out["found"] is True


# ---------------------------------------------------------------------------
# carve / memory
# ---------------------------------------------------------------------------

def test_carve_wallet_scans_signatures(tmp_path, monkeypatch):
    def fake_run(cmd, **_kw):
        return result(rc=0, stdout="")

    monkeypatch.setattr(kt.subprocess, "run", fake_run)
    image = tmp_path / "disk.img"
    image.write_bytes(b"garbage " * 100)
    outdir = tmp_path / "carve_out"

    kit = KaliToolkit(env=KaliEnvironment())
    kit.detect(probe_versions=False)
    out = kit.carve_wallet(str(image), outdir=str(outdir))
    assert out["image"] == str(image)
    assert Path(out["outdir"]).is_dir()


def test_scan_strings_finds_wallet_markers(tmp_path):
    hit = tmp_path / "carved.bin"
    hit.write_text("begin wallet.dat xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi "
                   "$bitcoin$96$abc lolwallet probably nothing",
                   encoding="utf-8")
    hits = KaliToolkit._scan_strings(str(tmp_path))
    labels = {h["label"] for h in hits}
    assert "bitcoin-core-wallet" in labels
    assert "bitcoin-core-hash" in labels


def test_memory_scan_requires_tool(tmp_path):
    kit = KaliToolkit(env=KaliEnvironment())
    kit.detect(probe_versions=False)
    mem = tmp_path / "ram.mem"
    mem.write_bytes(b"\x00" * 64)
    out = kit.scan_memory(str(mem))
    assert "error" in out


# ---------------------------------------------------------------------------
# dispatch + plumbing used by fingerprinter.py
# ---------------------------------------------------------------------------

def test_dispatch_detect_and_catalog():
    kit = KaliToolkit(env=KaliEnvironment())
    snap = kit.dispatch("detect")
    assert "tools" in snap
    cats = kit.dispatch("list")
    assert cats["catalog"] == TOOL_CATALOG


def test_missing_wallet_signatures_are_valid_regexes():
    for pattern, _label in WALLET_SIGNATURES:
        assert re_compiles(pattern)


def re_compiles(pattern):
    import re
    try:
        re.compile(pattern)
        return True
    except re.error:
        return False


# ---------------------------------------------------------------------------
# Fingerprinter CLI wiring smoke test (no network)
# ---------------------------------------------------------------------------

def test_fingerprinter_kali_detect_cli():
    import subprocess
    import sys
    proc = subprocess.run(
        [sys.executable, "fingerprinter.py", "--kali-detect", "--quiet"],
        capture_output=True, text=True, errors="replace", timeout=120,
        check=False)
    assert proc.returncode == 0
    assert "KALI LINUX BITCOIN TOOLCHAIN" in proc.stdout