"""
BTC-Forensics-Engine v3.5 - Kali Linux Bitcoin Toolchain Integration
=====================================================================

Turns every Kali-Linux-class Bitcoin / cryptocurrency forensics binary
into a pluggable engine of this framework. Nothing is required up-front:
each tool is probed, and only the ones present on disk (native Linux, or
through WSL on Windows) are advertised and used. Pure-Python fallbacks
keep every existing workflow alive when no system binaries exist.

Tool families covered
---------------------
  Wallet password recovery   btcrecover, hashcat (modes 11300/12700/15200/
                             13800/16200/16600/25100), john + bitcoin2john /
                             electrum2john / blockchain2john
  Hash identification        hashid, hash-identifier
  Key search (BSGS/kangaroo) keyhunt, bitcrack, kangaroo, vanitysearch
  Carving / memory           binwalk, foremost, bulk-extractor, volatility3, strings
  Crypto / stego / seeds     openssl, gpg, steghide, bx (libbitcoin), electrum,
                             bip_utils (python)

The module only depends on the Python standard library (os, subprocess,
shutil, platform, json, re, tempfile).

CLI integration lives in fingerprinter.py / pipeline.py:

  python fingerprinter.py --kali-detect
  python fingerprinter.py --kali-list
  python fingerprinter.py --kali --kali-wallet wallet.dat --kali-wordlist rockyou.txt
  python fingerprinter.py --kali-hash '$bitcoin$96$...' --kali-mode 11300
  python fingerprinter.py --kali-pubkey <hex> --kali-timeout 600
  python fingerprinter.py --kali-pubkey <hex> --kali-kangaroo --kali-bits 60
                       # runs the SAME Pollard's kangaroo range search on every
                       # installed engine (kangaroo, keyhunt -m kangaroo, bitcrack)
  python fingerprinter.py --kali-carve disk.img --kali-outdir carve_out
  python fingerprinter.py --kali-memory RAM.mem

License: MIT
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# Catalog of Kali-class Bitcoin / crypto forensics tools
# ---------------------------------------------------------------------------

TOOL_CATALOG: List[Dict[str, Any]] = [
    {
        "name": "btcrecover",
        "category": "wallet-recovery",
        "binaries": ["btcrecover", "btcrecover.py"],
        "packages": ["btcrecover"],
        "purpose": "Recover passwords for wallet.dat, BIP39, Electrum and Blockchain seeds.",
        "home": "https://github.com/3rdIteration/btcrecover",
        "version_flags": ["--version"],
    },
    {
        "name": "hashcat",
        "category": "wallet-recovery",
        "binaries": ["hashcat"],
        "packages": ["hashcat"],
        "purpose": "GPU/CPU password recovery; Bitcoin wallet modes 11300/12700/15200/13800/16200/16600/25100.",
        "home": "https://hashcat.net/hashcat/",
        "version_flags": ["--version"],
    },
    {
        "name": "john",
        "category": "wallet-recovery",
        "binaries": ["john"],
        "packages": ["john"],
        "purpose": "John the Ripper core; cracks hashes produced by the *2john extractors.",
        "home": "https://www.openwall.com/john/",
        "version_flags": ["--version"],
    },
    {
        "name": "bitcoin2john",
        "category": "wallet-recovery",
        "binaries": ["bitcoin2john", "bitcoin2john.py"],
        "packages": ["john"],
        "purpose": "Extract bitcoin Core / multibit wallet hashes for john / hashcat.",
        "home": "https://www.openwall.com/john/",
        "version_flags": [],
    },
    {
        "name": "electrum2john",
        "category": "wallet-recovery",
        "binaries": ["electrum2john", "electrum2john.py"],
        "packages": ["john"],
        "purpose": "Extract Electrum wallet hashes for john / hashcat.",
        "home": "https://www.openwall.com/john/",
        "version_flags": [],
    },
    {
        "name": "blockchain2john",
        "category": "wallet-recovery",
        "binaries": ["blockchain2john", "blockchain2john.py"],
        "packages": ["john"],
        "purpose": "Extract Blockchain.com wallet hashes for john / hashcat.",
        "home": "https://www.openwall.com/john/",
        "version_flags": [],
    },
    {
        "name": "hashid",
        "category": "hash-identification",
        "binaries": ["hashid"],
        "packages": ["hashid"],
        "purpose": "Identify unknown hash types (xxHash, bitcoin, electrum, ...).",
        "home": "https://github.com/psypanda/hashID",
        "version_flags": [],
    },
    {
        "name": "hash-identifier",
        "category": "hash-identification",
        "binaries": ["hash-identifier"],
        "packages": ["hash-identifier"],
        "purpose": "Classic interactive hash identification helper.",
        "home": "https://gitlab.com/kalilinux/packages/hash-identifier",
        "version_flags": [],
    },
    {
        "name": "keyhunt",
        "category": "key-search",
        "binaries": ["keyhunt"],
        "packages": ["keyhunt"],
        "purpose": "Multi-algorithm private-key search (BSGS / kangaroo / rmd) against pubkeys or addresses.",
        "home": "https://github.com/albertobsd/keyhunt",
        "version_flags": ["--help"],
    },
    {
        "name": "bitcrack",
        "category": "key-search",
        "binaries": ["bitcrack", "KeySearch", "keysearch"],
        "packages": ["bitcrack-toolkit"],
        "purpose": "OpenCL/CUDA Bitcoin private-key search (BSGS / sequential range).",
        "home": "https://github.com/brichard19/BitCrack",
        "version_flags": ["--help"],
    },
    {
        "name": "kangaroo",
        "category": "key-search",
        "binaries": ["kangaroo", "Kangaroo", "cudaKangaroo"],
        "packages": ["kangaroo"],
        "purpose": "Pollard's kangaroo (ECDLP) for keys inside a known range.",
        "home": "https://github.com/JeanLucPons/Kangaroo",
        "version_flags": ["--help"],
    },
    {
        "name": "vanitysearch",
        "category": "key-search",
        "binaries": ["VanitySearch", "vanitysearch"],
        "packages": ["vanitysearch"],
        "purpose": "GPU address/prefix vanity search (and BSGS pool option).",
        "home": "https://github.com/JeanLucPons/VanitySearch",
        "version_flags": ["--help"],
    },
    {
        "name": "binwalk",
        "category": "carving",
        "binaries": ["binwalk"],
        "packages": ["binwalk"],
        "purpose": "Extract embedded files / wallet artifacts from disk images.",
        "home": "https://github.com/ReFirmLabs/binwalk",
        "version_flags": ["--version"],
    },
    {
        "name": "foremost",
        "category": "carving",
        "binaries": ["foremost"],
        "packages": ["foremost"],
        "purpose": "Foremost file carver to recover wallet.dat / keys from images.",
        "home": "https://www.kali.org/tools/foremost/",
        "version_flags": ["-V"],
    },
    {
        "name": "bulk_extractor",
        "category": "carving",
        "binaries": ["bulk_extractor"],
        "packages": ["bulk-extractor"],
        "purpose": "High-speed bulk extraction of crypto / base58 / wallet features.",
        "home": "https://github.com/simsong/bulk_extractor",
        "version_flags": ["-h"],
    },
    {
        "name": "volatility3",
        "category": "memory",
        "binaries": ["vol", "vol.py", "volatility3", "volatility3.py"],
        "packages": ["volatility3"],
        "purpose": "Memory forensics; pslist/procs to spot wallet processes.",
        "home": "https://github.com/volatilityfoundation/volatility3",
        "version_flags": ["--help"],
    },
    {
        "name": "strings",
        "category": "carving",
        "binaries": ["strings"],
        "packages": ["binutils"],
        "purpose": "Dump printable strings used for wallet feature scanning.",
        "home": "https://www.gnu.org/software/binutils/",
        "version_flags": [],
    },
    {
        "name": "openssl",
        "category": "crypto-utils",
        "binaries": ["openssl"],
        "packages": ["openssl"],
        "purpose": "ECDSA / DER utilities, legacy key derivation checks.",
        "home": "https://www.openssl.org/",
        "version_flags": ["version"],
    },
    {
        "name": "gpg",
        "category": "crypto-utils",
        "binaries": ["gpg"],
        "packages": ["gnupg"],
        "purpose": "Report / evidence signing and key material validation.",
        "home": "https://www.gnupg.org/",
        "version_flags": ["--version"],
    },
    {
        "name": "steghide",
        "category": "stego",
        "binaries": ["steghide"],
        "packages": ["steghide"],
        "purpose": "Extract hidden wallet backup data embedded in images/audio.",
        "home": "https://steghide.sourceforge.net/",
        "version_flags": ["--version"],
    },
    {
        "name": "bx",
        "category": "seeds",
        "binaries": ["bx"],
        "packages": ["libbitcoin-explorer"],
        "purpose": "Libbitcoin explorer; BIP32/xpub derivation and HD path walking.",
        "home": "https://github.com/libbitcoin/libbitcoin-explorer",
        "version_flags": ["--version"],
    },
    {
        "name": "electrum",
        "category": "seeds",
        "binaries": ["electrum"],
        "packages": ["electrum"],
        "purpose": "Electrum wallet CLI; create / restore / inspect wallets.",
        "home": "https://electrum.org/",
        "version_flags": ["-v"],
    },
]

# hashcat bitcoin-family modes keyed by hash prefix
HASHCAT_BTC_MODES: Dict[str, int] = {
    "$bitcoin$": 11300,        # Bitcoin Core / wallet.dat / MultiBit
    "$electrum$": 16200,       # Electrum wallet (with seeds)
    "$blockchain$": 12700,     # Blockchain.com (V2: 15200)
    "$multibit": 12500,        # MultiBit Classic .wallet
    "$btc$": 11300,
}

JOHN2WALLET = {
    "bitcoin2john": ("bitcoin", "$bitcoin$"),
    "electrum2john": ("electrum", "$electrum$"),
    "blockchain2john": ("blockchain", "$blockchain$"),
}

COMMON_WORDLISTS: List[str] = [
    "/usr/share/wordlists/rockyou.txt",
    "/usr/share/wordlists/rockyou.txt.gz",
    "/usr/share/wordlists/fasttrack.txt",
    "/usr/share/john/password.lst",
    "/usr/share/wordlists",
]

COMMON_TOOL_DIRS: List[str] = [
    "/usr/bin", "/usr/local/bin", "/usr/sbin", "/opt", "/usr/share",
    "/usr/share/john", "/snap/bin",
]

# engines that can recover a private key inside a known range using the
# Pollard's kangaroo (ECDLP) strategy; we run EVERY available one.
KANGAROO_ENGINES: List[str] = [
    "kangaroo",     # JeanLucPons Kangaroo (true Pollard's kangaroo)
    "keyhunt",      # keyhunt -m kangaroo (kangaroo mode)
    "bitcrack",     # bounded-keyspace BSGS fallback
]

DEFAULT_KANGAROO_BITS: int = 110


def build_keyspace(keyspace: Optional[str] = None, bits: Optional[int] = None,
                   default_bits: int = DEFAULT_KANGAROO_BITS) -> str:
    """Normalise a 'start:end' private-key range (hex, no 0x prefixes).

    ``keyspace`` may be 'start:end' or a bare end point; when omitted the
    range becomes ``1:(2**bits - 1)`` so every engine searches the SAME
    window regardless of its CLI quirks.
    """
    if keyspace and keyspace.strip():
        cleaned = keyspace.strip()
        try:
            if ":" in cleaned:
                start, _, end = cleaned.partition(":")
                s = int(start.strip(), 16)
                e = int(end.strip(), 16)
            else:
                s, e = 1, int(cleaned, 16)
        except ValueError:
            raise ValueError(
                f"keyspace must be 'start:end' or a hex end point, got {keyspace!r}")
        s, e = max(s, 1), max(e, s)
    else:
        s, e = 1, (1 << int(bits or default_bits)) - 1
    return f"{s:X}:{e:X}"

# Gray-list of strings that reveal crypto / wallet material when carving
WALLET_SIGNATURES: List[Tuple[str, str]] = [
    (r"wallet\.dat", "bitcoin-core-wallet"),
    (r"\$bitcoin\$\d+", "bitcoin-core-hash"),
    (r"\$electrum\$", "electrum-hash"),
    (r"\$blockchain\$", "blockchain-com-hash"),
    (r"-----BEGIN (?:EC |RSA )?PRIVATE KEY-----", "private-key-pem"),
    (r"xprv[1-9A-HJ-NP-Za-km-z]{10,}", "xprv-bip32"),
    (r"xpub[1-9A-HJ-NP-Za-km-z]{10,}", "xpub-bip32"),
    (r"\b[1-3][1-9A-HJ-NP-Za-km-z]{25,34}\b", "legacy-address"),
    (r"\bbc1[02-9][1-9A-HJ-NP-Za-km-z]{38,58}\b", "bech32-address"),
    (r"\b0x[0-9a-fA-F]{64}\b", "ecdsa-scalar"),
    (r"\b[1-9A-HJ-NP-Za-km-z]{40,90}\b", "base58-blob"),
    (r"\b(?:abandon ability able about above absent absorb abstract)"
     r"(?:\s+\w+){11,}\b", "bip39-seed-words"),
]

SQLITE_MAGIC = b"SQLite format 3\x00"


# ---------------------------------------------------------------------------
# Output parsers (module-level so they can be unit-tested standalone)
# ---------------------------------------------------------------------------

def detect_hashcat_mode(hash_line: str) -> Optional[int]:
    """Pick a bitcoin-family hashcat mode from a hash prefix."""
    if not hash_line:
        return None
    for prefix, mode in HASHCAT_BTC_MODES.items():
        if hash_line.strip().startswith(prefix):
            return mode
    return None


def parse_hashcat_potfile(potfile_text: str) -> List[Dict[str, str]]:
    """Parse ``hash:plain`` potfile lines into structured candidates."""
    found: List[Dict[str, str]] = []
    for line in potfile_text.splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        # keep the LAST colon so hashes that contain ':' survive
        sep = line.rfind(":")
        h, plain = line[:sep], line[sep + 1:]
        found.append({"hash": h, "password": plain})
    return found


def parse_hashcat_stdout(stdout: str) -> List[Dict[str, str]]:
    """Scan hashcat run output for 'Cracked' lines / candidate lines."""
    found: List[Dict[str, str]] = []
    for line in stdout.splitlines():
        low = line.lower()
        if low.startswith("cracked"):
            continue
        if ": " not in line:
            continue
        left, right = line.split(": ", 1)
        if re.match(r"^[0-9a-fA-F$]{6,}", left.strip()):
            found.append({"hash": left.strip(), "password": right.strip()})
    return found


def parse_john_show(stdout: str) -> List[Dict[str, str]]:
    """Parse ``john --show`` output (hash:password:... rows)."""
    found: List[Dict[str, str]] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        if "password hashes cracked" in line or "password hashes left" in line:
            continue
        if ":" not in line:
            continue
        left, _, rest = line.partition(":")
        if not re.match(r"^[0-9A-Za-z$]{3,}", left):
            continue
        plain = rest.split(":")[0] if rest else ""
        found.append({"hash": left.strip(), "password": plain.strip()})
    return found


def parse_keyhunt_output(stdout: str) -> Dict[str, Optional[str]]:
    """Find a private key in keyhunt / bitcrack style output."""
    result: Dict[str, Optional[str]] = {"found": None, "address": None}
    for m in re.finditer(
            r"(?i)(?:secret|private|priv|prv)[ _-]?key\s*[:=]?\s*0x([0-9a-fA-F]{1,66})",
            stdout):
        result["found"] = m.group(0)
        return result
    for m in re.finditer(r"(?i)\bfound\s*(?:key|pubkey|match)[^0-9]*\b0x([0-9a-fA-F]{1,66})", stdout):
        result["found"] = m.group(0)
        return result
    return result


def parse_kangaroo_output(stdout: str) -> Dict[str, Optional[str]]:
    """Find private key in JeanLucPons Kangaroo style output."""
    for m in re.finditer(r"(?i)\bkey\s*(?:#|N\.)?\s*\d+\s+pub\b[^\n]*\bpriv\s*[:=]?\s*(0x[0-9a-fA-F]{1,66})", stdout):
        return {"found": m.group(1)}
    for m in re.finditer(r"(?i)\bpriv\s*[:=]\s*(0x[0-9a-fA-F]{1,66})", stdout):
        return {"found": m.group(1)}
    return {"found": None}


def parse_pslist(stdout: str) -> List[Dict[str, str]]:
    """Filter volatility pslist output for wallet/crypto process names."""
    crypto_procs = [
        "bitcoin", "electrum", "sparrow", "specter", "mycelium", "wasabi",
        "multibit", "btcd", "bitcoind", "blockstream", "mempool", "trezor",
        "ledger", "coinomi", "cryptocoin", "wallet", "trustwallet", "bread",
    ]
    hits: List[Dict[str, str]] = []
    for line in stdout.splitlines():
        low = line.lower()
        if any(name in low for name in crypto_procs):
            parts = line.split()
            if len(parts) >= 4:
                hits.append({"name": parts[-1], "line": line})
    return hits


# ---------------------------------------------------------------------------
# Environment detection (Kali / Debian family / WSL)
# ---------------------------------------------------------------------------

class KaliEnvironment:
    """Describe the host the framework is running on."""

    def __init__(self) -> None:
        self.system = platform.system() or "Unknown"
        self.is_windows = self.system.lower().startswith("win")
        self.wsl_available = self._probe_wsl()
        self.distro_id = ""
        self.pretty_name = ""
        self.is_kali = False
        self.has_apt = False
        self.arch = platform.machine() or "unknown"
        self._load_os_release()

    @staticmethod
    def _probe_wsl() -> bool:
        if not platform.system().lower().startswith("win"):
            return False
        if not shutil.which("wsl.exe"):
            return False
        system_root = os.environ.get("SystemRoot") or r"C:\Windows"
        wsl_api = os.path.join(system_root, "System32", "lxss", "wslapi.dll")
        return os.path.exists(wsl_api)

    def _load_os_release(self) -> None:
        candidates = [Path("/etc/os-release"), Path("/usr/lib/os-release")]
        for path in candidates:
            if not path.is_file():
                continue
            try:
                data: Dict[str, str] = {}
                for line in path.read_text(errors="replace").splitlines():
                    if "=" in line:
                        k, _, v = line.partition("=")
                        data[k.strip()] = v.strip().strip('"').strip("'")
            except OSError:
                continue
            self.distro_id = data.get("ID", "")
            self.pretty_name = data.get("PRETTY_NAME", self.pretty_name)
            break
        self.is_kali = "kali" in (self.distro_id + self.pretty_name).lower()
        self.has_apt = bool(shutil.which("apt-get")) or self.is_kali

    def snapshot(self) -> Dict[str, Any]:
        return {
            "system": self.system,
            "arch": self.arch,
            "distro_id": self.distro_id or None,
            "pretty_name": self.pretty_name or None,
            "is_kali_linux": self.is_kali,
            "is_debian_family": self.has_apt,
            "wsl_available": self.wsl_available,
            "python": sys.version.split()[0],
        }


def find_wordlists() -> List[str]:
    """Return existing candidate wordlists in common Kali locations."""
    existing: List[str] = []
    for wl in COMMON_WORDLISTS:
        p = Path(wl)
        if p.is_file() or p.is_dir():
            existing.append(str(p))
    local = Path.home() / "wordlists"
    if local.is_dir():
        for child in sorted(local.iterdir())[:20]:
            existing.append(str(child))
    return existing


# ---------------------------------------------------------------------------
# Individual tool wrapper
# ---------------------------------------------------------------------------

class KaliTool:
    """Wrapper around one catalogued binary (native or reachable inside WSL)."""

    def __init__(self, entry: Dict[str, Any], env: KaliEnvironment,
                 wsl_paths: Optional[Dict[str, str]] = None) -> None:
        self.entry = entry
        self.name = entry["name"]
        self.env = env
        self.path: Optional[str] = None
        self.kind: str = "unavailable"
        self._wsl_paths = wsl_paths or {}

    # -- resolution ------------------------------------------------------
    def resolve(self) -> str:
        """Return a runnable path for this tool, or '' if unavailable."""
        if self.path:
            return self.path
        found = self._resolve_native()
        if found:
            self.path, self.kind = found, "native"
            return self.path
        if self.env.wsl_available:
            wsl = self._wsl_paths.get(self.name)
            if wsl:
                self.path, self.kind = wsl, "wsl"
                return wsl
        return ""

    def _resolve_native(self) -> Optional[str]:
        for binary in self.entry["binaries"]:
            hit = shutil.which(binary)
            if hit:
                return os.path.abspath(hit)
            for directory in COMMON_TOOL_DIRS:
                candidate = Path(directory) / binary
                if candidate.is_file():
                    return str(candidate)
                if binary.endswith(".py") and (Path(directory) / binary).is_file():
                    return str(Path(directory) / binary)
        return None

    @property
    def available(self) -> bool:
        return bool(self.resolve())

    # -- invocation ------------------------------------------------------
    def command(self, args: Sequence[str], use_sudo: bool = False) -> List[str]:
        """Full argv for this tool, ready for subprocess.run."""
        if not self.resolve():
            raise FileNotFoundError(f"tool not available: {self.name}")
        if self.kind == "wsl":
            prefix = "sudo " if use_sudo else ""
            cmd = ["wsl.exe", "bash", "-lc",
                   "exec " + prefix + " ".join([self.path, *map(_shell_quote, args)])]
            return cmd
        argv = [self.path, *list(args)]
        if self.path.endswith(".py") and sys.platform != "win32":
            argv = ["python3", *argv]
        if use_sudo:
            argv = ["sudo", *argv]
        return argv

    def run(self, args: Sequence[str], timeout: float = 300.0,
            use_sudo: bool = False, cwd: Optional[str] = None,
            capture: bool = True) -> Dict[str, Any]:
        """Execute the tool; never returns exceptions for missing tools."""
        started = time.time()
        if not self.available:
            return {
                "tool": self.name, "available": False, "ok": False,
                "command": [], "returncode": -1,
                "stdout": "", "stderr": "tool not available",
                "elapsed": 0.0,
            }
        argv = self.command(list(args), use_sudo=use_sudo)
        try:
            proc = subprocess.run(
                argv, capture_output=True, text=True, errors="replace",
                timeout=float(timeout), cwd=cwd, shell=False, check=False,
            )
            return {
                "tool": self.name, "available": True,
                "kind": self.kind, "ok": proc.returncode == 0,
                "command": argv, "returncode": proc.returncode,
                "stdout": (proc.stdout or ""), "stderr": (proc.stderr or ""),
                "elapsed": round(time.time() - started, 3),
            }
        except subprocess.TimeoutExpired as exc:
            return {
                "tool": self.name, "available": True,
                "kind": self.kind, "ok": False,
                "command": argv, "returncode": -1,
                "stdout": (exc.stdout or b"") if isinstance(exc.stdout, str) else "",
                "stderr": f"timeout after {timeout}s",
                "elapsed": round(time.time() - started, 3),
            }
        except (OSError, ValueError) as exc:
            return {
                "tool": self.name, "available": True,
                "kind": self.kind, "ok": False,
                "command": argv, "returncode": -1,
                "stdout": "", "stderr": f"{type(exc).__name__}: {exc}",
                "elapsed": round(time.time() - started, 3),
            }

    def version(self) -> str:
        flags = self.entry.get("version_flags", [])
        if not flags or not self.available or self.kind == "wsl":
            return ""
        result = self.run(flags, timeout=10.0)
        if not result.get("ok"):
            return ""
        text = (result.get("stdout") or result.get("stderr") or "").strip()
        return text.splitlines()[0][:80] if text else ""


def _shell_quote(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'" if s else "''"


# ---------------------------------------------------------------------------
# Toolkit orchestrator
# ---------------------------------------------------------------------------

class KaliToolkit:
    """One facade over the full catalog: detection + high-level operations."""

    def __init__(self, env: Optional[KaliEnvironment] = None) -> None:
        self.env = env or KaliEnvironment()
        self.tools: Dict[str, KaliTool] = {}
        self.wordlists: List[str] = find_wordlists()
        self._potfile_native: Optional[str] = None
        self._potfile_wsl: Optional[str] = None

    # -- detection -------------------------------------------------------
    def _probe_wsl_paths(self) -> Dict[str, str]:
        if not self.env.wsl_available:
            return {}
        names = {binary for e in TOOL_CATALOG for binary in e["binaries"]}
        script = "for n in " + " ".join(_shell_quote(n) for n in sorted(names)) + \
                 "; do command -v \"$n\" 2>/dev/null && echo __SEP__; done"
        try:
            out = subprocess.run(
                ["wsl.exe", "bash", "-lc", script],
                capture_output=True, text=True, errors="replace",
                timeout=45, shell=False, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return {}
        text = (out.stdout or "")
        chunks = [c.strip() for c in text.split("__SEP__") if c.strip()]
        result: Dict[str, str] = {}
        for path in chunks:
            name = os.path.basename(path)
            tool_name = _binary_owner(name)
            if tool_name:
                result.setdefault(tool_name, path)
        return result

    def detect(self, probe_versions: bool = True) -> Dict[str, Any]:
        """Probe every catalog tool and return a JSON-friendly snapshot."""
        wsl_paths = self._probe_wsl_paths()
        tools: Dict[str, Any] = {}
        for entry in TOOL_CATALOG:
            tool = KaliTool(entry, self.env, wsl_paths=wsl_paths)
            self.tools[entry["name"]] = tool
            available = bool(tool.resolve())
            tools[entry["name"]] = {
                "category": entry["category"],
                "packages": entry["packages"],
                "purpose": entry["purpose"],
                "available": available,
                "path": tool.path or None,
                "kind": tool.kind if available else "unavailable",
                "version": tool.version() if (probe_versions and available) else None,
            }
        return {
            "environment": self.env.snapshot(),
            "wordlists": self.wordlists,
            "tools": tools,
        }

    def available_tools(self, category: Optional[str] = None) -> List[KaliTool]:
        self._ensure_tools()
        return [t for t in self.tools.values()
                if t.available and (category is None or t.entry["category"] == category)]

    def _ensure_tools(self) -> None:
        if not self.tools:
            self.detect(probe_versions=False)

    # -- human-readable summary ------------------------------------------
    @staticmethod
    def format_summary(snapshot: Dict[str, Any]) -> str:
        env = snapshot["environment"]
        lines: List[str] = []
        lines.append("=" * 62)
        lines.append("  KALI LINUX BITCOIN TOOLCHAIN")
        lines.append("=" * 62)
        lines.append(f"  System          : {env['system']} / {env['arch']}")
        lines.append(f"  Distro          : {env['pretty_name'] or env['distro_id'] or 'unknown'}")
        if env["is_kali_linux"]:
            lines.append("  Profile         : [KALI LINUX] native forensic host")
        elif env["is_debian_family"]:
            lines.append("  Profile         : Debian family (apt-get present)")
        elif env["wsl_available"]:
            lines.append("  Profile         : WSL bridge active (kali/wsl tools)")
        else:
            lines.append("  Profile         : pure-Python fallback (no system tools)")
        lines.append("")
        lines.append(f"  {'TOOL':<20}{'CATEGORY':<20}{'STATUS':<10}")
        lines.append("  " + "-" * 58)
        for name, tool in snapshot["tools"].items():
            status = "[OK]   " if tool["available"] else "[MISSING]"
            lines.append(f"  {name:<20}{tool['category']:<20}{status:<10}")
        lines.append(f"  Wordlists: {', '.join(snapshot['wordlists']) or 'none discovered'}")
        lines.append("=" * 62)
        return "\n".join(lines)

    # -- bitmap of what is usable ----------------------------------------
    def capabilities(self) -> Dict[str, Any]:
        self._ensure_tools()
        return {
            "wallet_cracking": any(t.name in ("btcrecover", "hashcat", "john")
                                   for t in self.available_tools()),
            "hash_identification": any(t.name in ("hashid", "hash-identifier")
                                       for t in self.available_tools()),
            "key_search": any(t.name in ("keyhunt", "bitcrack", "kangaroo",
                                         "vanitysearch")
                              for t in self.available_tools()),
            "kangaroo_ecdlp": any(t.name in KANGAROO_ENGINES
                                  for t in self.available_tools()),
            "carving": any(t.name in ("binwalk", "foremost", "bulk_extractor", "strings")
                           for t in self.available_tools()),
            "memory": any(t.name == "volatility3" for t in self.available_tools()),
            "seed_derivation": any(t.name in ("bx", "electrum") for t in self.available_tools()),
        }

    # ====================================================================
    # 1) HASH IDENTIFICATION
    # ====================================================================
    @staticmethod
    def _hashid_run(hashes: List[str]) -> Dict[str, Any]:
        return {
            "source-hashes": hashes,
            "note": "Run through hashid / hash-identifier when present.",
        }

    def identify_hash(self, hash_str: str, timeout: float = 60.0) -> Dict[str, Any]:
        """Identify the hash family using hashid / hash-identifier."""
        if not hash_str:
            return {"error": "empty hash"}
        self._ensure_tools()
        mode = detect_hashcat_mode(hash_str)
        steps: List[Dict[str, Any]] = [self._hashid_run([hash_str])]
        for tool_name in ("hashid", "hash-identifier"):
            tool = self.tools.get(tool_name)
            if not (tool and tool.available):
                continue
            if tool_name == "hashid":
                steps.append(tool.run(["-m", hash_str], timeout=timeout))
            else:
                steps.append(tool.run([hash_str], timeout=timeout))
        return {
            "input": hash_str,
            "detected_hashcat_mode": mode,
            "hashcat_mode_hint": (
                f"hashcat -m {mode}" if mode else
                "unknown prefix; run --kali-list or hashid for hints"),
            "steps": steps,
        }

    # ====================================================================
    # 2) WALLET PASSWORD RECOVERY (btcrecover + john + hashcat)
    # ====================================================================
    @staticmethod
    def sniff_wallet_type(path: str) -> str:
        """Rough classification of a wallet artifact by magic/markers."""
        try:
            head = Path(path).read_bytes()[:4096]
        except OSError:
            return "unknown"
        text = head.decode(errors="replace")
        if text.startswith("$electrum$") or "electrum" in text.lower()[:1024]:
            return "electrum"
        if "blockchain.info" in text.lower() or text.startswith("$blockchain$"):
            return "blockchain"
        if head.startswith(SQLITE_MAGIC):
            return "bitcoin-core-sqlite"
        if "bitcoin" in text.lower():
            return "bitcoin-core"
        if head[:1] in (b"{", b"["):
            return "json-wallet"
        return "unknown"

    def extract_wallet_hash(self, wallet_path: str, timeout: float = 120.0,
                            target: Optional[str] = None) -> Dict[str, Any]:
        """Run the best *2john extractor available and return a hash file path."""
        wtype = self.sniff_wallet_type(wallet_path)
        if target is None:
            target = {"electrum": "electrum2john",
                      "blockchain": "blockchain2john"}.get(wtype, "bitcoin2john")
        tool = self.tools.get(target or "bitcoin2john")
        if not (tool and tool.available):
            return {"error": f"no extractor available for {wtype} ({target})",
                    "wallet_type": wtype}
        result = tool.run([wallet_path], timeout=timeout)
        if not result.get("ok") and not (result.get("stdout") or "").strip():
            return {"error": "extractor failed", "wallet_type": wtype,
                    "step": result}
        return {"wallet_type": wtype, "extractor": target, "step": result,
                "hash_line": (result.get("stdout") or "").strip().splitlines()[0]
                if (result.get("stdout") or "").strip() else ""}

    def _write_hash(self, hash_line: str, workdir: str) -> str:
        path = os.path.join(workdir, "wallet_for_crack.txt")
        with open(path, "w", encoding="utf-8") as fp:
            fp.write(hash_line.strip() + "\n")
        return path

    def crack_hash(self, hash_line: str, wordlist: Optional[str] = None,
                   cracker: str = "auto", mode: Optional[int] = None,
                   mask: Optional[str] = None, timeout: float = 600.0,
                   workdir: Optional[str] = None) -> Dict[str, Any]:
        """Password-recovery for an already-extracted bitcoin-family hash."""
        self._ensure_tools()
        mode = mode or detect_hashcat_mode(hash_line)
        wordlist = wordlist or (self.wordlists[0] if self.wordlists else None)
        workdir = workdir or tempfile.mkdtemp(prefix="btc_kali_hash_")
        os.makedirs(workdir, exist_ok=True)
        hash_file = self._write_hash(hash_line, workdir)
        report: Dict[str, Any] = {
            "hash": hash_line.strip(),
            "wordlist": wordlist or "(none / mask only)",
            "cracker": cracker,
            "mode": mode,
            "hashcat_mode_hint": (f"hashcat -m {mode}" if mode else
                                  "unknown prefix; use --kali-hashid or hashid"),
            "workdir": workdir,
            "steps": [],
            "found": False,
            "password_candidates": [],
        }
        if cracker in ("auto", "john"):
            john = self.tools.get("john")
            if john and john.available:
                step = self._john_wordlist(john, hash_file, wordlist, timeout)
                report["steps"].append(step)
                if step.get("cracked"):
                    report["found"] = True
                    report["password_candidates"].extend(step.get("passwords", []))

        if cracker in ("auto", "hashcat") and not report.get("found"):
            hashcat = self.tools.get("hashcat")
            if hashcat and hashcat.available and mode:
                step = self._hashcat_wordlist(hashcat, mode, hash_file, wordlist,
                                              workdir, timeout)
                report["steps"].append(step)
                if step.get("cracked"):
                    report["found"] = True
                    report["password_candidates"].extend(step.get("passwords", []))

        if (cracker in ("auto", "hashcat") and not report.get("found") and mask):
            hashcat = self.tools.get("hashcat")
            if hashcat and hashcat.available and mode:
                step = self._hashcat_mask(hashcat, mode, hash_file, mask, workdir, timeout)
                report["steps"].append(step)
                if step.get("cracked"):
                    report["found"] = True
                    report["password_candidates"].extend(step.get("passwords", []))

        report["password_candidates"] = list(
            dict.fromkeys(report["password_candidates"]))
        report["found"] = bool(report["password_candidates"])
        return report

    def crack_wallet(self, wallet_path: str, wordlist: Optional[str] = None,
                     cracker: str = "auto", mode: Optional[int] = None,
                     mask: Optional[str] = None, timeout: float = 600.0,
                     workdir: Optional[str] = None,
                     keep_artifacts: bool = False) -> Dict[str, Any]:
        """Password-recovery pipeline: extract -> john -> hashcat -> btcrecover."""
        if not Path(wallet_path).is_file():
            raise FileNotFoundError(f"wallet not found: {wallet_path}")
        self._ensure_tools()

        workdir = workdir or tempfile.mkdtemp(prefix="btc_kali_")
        os.makedirs(workdir, exist_ok=True)
        wordlist = wordlist or (self.wordlists[0] if self.wordlists else None)
        report: Dict[str, Any] = {
            "wallet": wallet_path,
            "wallet_type": self.sniff_wallet_type(wallet_path),
            "wordlist": wordlist or "(none / mask only)",
            "cracker": cracker,
            "mode": mode,
            "workdir": workdir if keep_artifacts else None,
            "steps": [],
            "found": False,
            "password_candidates": [],
        }

        ext = self.extract_wallet_hash(wallet_path, timeout=timeout)
        report["extraction"] = ext
        if ext.get("error"):
            return report

        hash_report = self.crack_hash(
            ext["hash_line"], wordlist=wordlist, cracker=cracker,
            mode=mode or detect_hashcat_mode(ext["hash_line"]),
            mask=mask, timeout=timeout, workdir=workdir)
        report["mode"] = hash_report["mode"]
        report["steps"].extend(hash_report["steps"])
        report["password_candidates"].extend(hash_report["password_candidates"])

        # btcrecover stage (operates on the ORIGINAL wallet, not the hash)
        if cracker in ("auto", "btcrecover") and not report["password_candidates"]:
            btc = self.tools.get("btcrecover")
            if btc and btc.available:
                step = self._btcrecover(btc, wallet_path, wordlist, timeout)
                report["steps"].append(step)
                if step.get("found_password"):
                    report["password_candidates"].append(step["password"])

        report["password_candidates"] = list(
            dict.fromkeys(report["password_candidates"]))
        report["found"] = bool(report["password_candidates"])
        return report

    # -- internal cracker stages -----------------------------------------
    def _john_wordlist(self, john: KaliTool, hash_file: str, wordlist: Optional[str],
                       timeout: float) -> Dict[str, Any]:
        step = john.run(["--wordlist", wordlist or "/dev/null", hash_file],
                        timeout=timeout)
        passwords: List[str] = []
        if step.get("ok"):
            show = john.run(["--show", hash_file], timeout=30)
            passwords = [p["password"] for p in parse_john_show(show.get("stdout") or "")]
        return {**step, "cracked": bool(passwords), "passwords": passwords}

    def _hashcat_wordlist(self, hashcat: KaliTool, mode: int, hash_file: str,
                          wordlist: Optional[str], workdir: str,
                          timeout: float) -> Dict[str, Any]:
        args = self._hashcat_base_args(hashcat, mode, hash_file, workdir)
        args += ["-a", "0"]
        if wordlist:
            args.append(wordlist)
        else:
            return {"cracked": False, "skip": "no wordlist"}
        step = hashcat.run(args, timeout=timeout)
        pot = self._read_potfile(hashcat, workdir)
        passwords = [p["password"] for p in pot]
        return {**step, "cracked": bool(passwords), "passwords": passwords,
                "potfile_hits": pot}

    def _hashcat_mask(self, hashcat: KaliTool, mode: Optional[int], hash_file: str,
                      mask: str, workdir: str, timeout: float) -> Dict[str, Any]:
        if not mode:
            return {"cracked": False, "skip": "unknown mode"}
        args = self._hashcat_base_args(hashcat, mode, hash_file, workdir)
        args += ["-a", "3", mask]
        step = hashcat.run(args, timeout=timeout)
        pot = self._read_potfile(hashcat, workdir)
        passwords = [p["password"] for p in pot]
        return {**step, "cracked": bool(passwords), "passwords": passwords,
                "potfile_hits": pot}

    def _hashcat_base_args(self, hashcat: KaliTool, mode: int, hash_file: str,
                           workdir: str) -> List[str]:
        """Bitcoin-mode hashcat args with an explicit potfile."""
        if hashcat.kind == "wsl":
            self._potfile_wsl = "/tmp/btc_kali_potfile.txt"
            return ["-m", str(mode), "--potfile-path", self._potfile_wsl, hash_file]
        self._potfile_native = os.path.join(workdir, "hashcat.potfile")
        return ["-m", str(mode), "--potfile-path", self._potfile_native, hash_file]

    @staticmethod
    def _read_potfile(hashcat: KaliTool, workdir: str) -> List[Dict[str, str]]:
        candidates: List[Dict[str, str]] = []
        if hashcat.kind == "wsl":
            targets = ["/tmp/btc_kali_potfile.txt",
                       "/root/.hashcat/hashcat.potfile",
                       "/home/kali/.hashcat/hashcat.potfile"]
            for path in targets:
                try:
                    out = subprocess.run(
                        ["wsl.exe", "bash", "-lc",
                         "cat " + _shell_quote(path) + " 2>/dev/null"],
                        capture_output=True, text=True, errors="replace",
                        timeout=20, shell=False, check=False)
                except (OSError, subprocess.TimeoutExpired):
                    continue
                candidates.extend(parse_hashcat_potfile(out.stdout or ""))
            return candidates
        pot_dirs = [os.path.join(workdir, "hashcat.potfile"),
                    os.path.join(os.path.expanduser("~"), ".hashcat",
                                 "hashcat.potfile")]
        for pot in pot_dirs:
            if not os.path.exists(pot):
                continue
            try:
                with open(pot, "r", encoding="utf-8", errors="replace") as fp:
                    candidates.extend(parse_hashcat_potfile(fp.read()))
            except OSError:
                continue
        return candidates

    def _btcrecover(self, btc: KaliTool, wallet_path: str, wordlist: Optional[str],
                    timeout: float) -> Dict[str, Any]:
        args = ["--wallet", wallet_path]
        if wordlist:
            args += ["--wordlist", wordlist]
        step = btc.run(args, timeout=timeout)
        text = "\n".join([step.get("stdout") or "", step.get("stderr") or ""])
        password = None
        for line in reversed(text.splitlines()):
            low = line.lower()
            if "password" in low and ("recovered" in low or "found" in low):
                m = re.search(r"([^:]+)$", line)
                if m:
                    password = m.group(1).strip()
                    break
        return {**step, "found_password": bool(password), "password": password}

    # ====================================================================
    # 3) KEY SEARCH (native BSGS / kangaroo boost)
    # ====================================================================
    def key_search(self, pubkey_hex: Optional[str] = None,
                   address: Optional[str] = None,
                   address_file: Optional[str] = None,
                   method: str = "auto", timeout: float = 3600.0,
                   extra_args: Sequence[str] = (),
                   run_all: bool = False) -> Dict[str, Any]:
        """Search a public key / address with every available engine.

        Iterates the whole keyhunt -> bitcrack -> kangaroo -> vanitysearch
        cascade; when ``run_all`` is False it short-circuits on the first hit
        (default), otherwise every installed engine is executed and the per
        engine results are stitched together.
        """
        if not any([pubkey_hex, address, address_file]):
            return {"error": "one of pubkey_hex / address / address_file is required"}
        self._ensure_tools()
        engines = ["keyhunt", "bitcrack", "kangaroo", "vanitysearch"]
        if method != "auto":
            engines = [method]
        attempted: List[str] = []
        per_engine: List[Dict[str, Any]] = []
        for name in engines:
            tool = self.tools.get(name)
            if not (tool and tool.available):
                continue
            args = self._key_search_args(name, pubkey_hex, address, address_file)
            if not args:
                continue
            attempted.append(name)
            step = tool.run([*args, *list(extra_args)], timeout=timeout)
            text = "\n".join([step.get("stdout") or "", step.get("stderr") or ""])
            parsed = parse_keyhunt_output(text) or parse_kangaroo_output(text)
            step["private_key"] = parsed.get("found")
            step["found"] = bool(step.get("private_key"))
            entry: Dict[str, Any] = {
                "engine": name, "invocation": args,
                "pubkey": pubkey_hex, "address": address,
                "step": step, "found": step["found"],
            }
            per_engine.append(entry)
            if not run_all and entry["found"]:
                return {**entry, "engines_attempted": attempted}
        if not attempted:
            return {
                "error": "no key-search engine available "
                         "(install keyhunt / bitcrack / kangaroo)",
            }
        last = per_engine[-1]
        return {**last, "found": any(e["found"] for e in per_engine),
                "engines_attempted": attempted,
                "engine_results": per_engine if run_all else None}

    @staticmethod
    def _key_search_args(name: str, pubkey_hex: Optional[str],
                         address: Optional[str],
                         address_file: Optional[str]) -> List[str]:
        if name == "keyhunt":
            args = ["-m", "bsgs"]
            if pubkey_hex:
                args += ["-p", pubkey_hex]
            if address:
                args += ["-a", address]
            if address_file:
                args += ["-f", address_file]
            args.append("-t")
            args.append("auto")
            return args
        if name == "bitcrack":
            args = []
            if address_file:
                args += ["-f", address_file]
            args += ["--keyspace", "1:400000000000000"]
            return args
        if name in ("kangaroo", "vanitysearch"):
            args = []
            if pubkey_hex:
                args += ["-pubkey", pubkey_hex]
            if address:
                args += ["-address", address]
            return args
        return []

    # ====================================================================
    # 3b) KANGAROO ECDLP — same Pollard's kangaroo algorithm on ALL engines
    # ====================================================================
    def kangaroo_search(self, pubkey_hex: Optional[str] = None,
                        address: Optional[str] = None,
                        address_file: Optional[str] = None,
                        keyspace: Optional[str] = None,
                        bits: Optional[int] = None,
                        timeout: float = 3600.0,
                        extra_args: Sequence[str] = (),
                        use_all_engines: bool = True) -> Dict[str, Any]:
        """Recover a private key inside a known range from EVERY available
        Kali crypto engine, each driven with the same Pollard's kangaroo
        strategy and the same normalized keyspace window."""
        if not any([pubkey_hex, address, address_file]):
            return {"error": "one of pubkey_hex / address / address_file is required"}
        self._ensure_tools()
        ks = build_keyspace(keyspace, bits)
        pubkey_file: Optional[str] = None
        tmpdir: Optional[str] = None
        if pubkey_hex:
            tmpdir = tempfile.mkdtemp(prefix="btc_kangaroo_")
            pubkey_file = os.path.join(tmpdir, "pubkey.txt")
            with open(pubkey_file, "w", encoding="utf-8") as fp:
                fp.write(pubkey_hex.strip() + "\n")
        engines_report: List[Dict[str, Any]] = []
        attempted: List[str] = []
        for name in KANGAROO_ENGINES:
            tool = self.tools.get(name)
            if not (tool and tool.available):
                continue
            args = self._kangaroo_args(
                name, pubkey_hex, address, address_file, pubkey_file, ks, bits)
            if not args:
                continue
            attempted.append(name)
            out_log = os.path.join(tmpdir or ".", f"kangaroo_{name}.log")
            if name == "kangaroo":
                args = [*args, "-o", out_log]
            step = tool.run([*args, *list(extra_args)], timeout=timeout)
            text = "\n".join([step.get("stdout") or "", step.get("stderr") or ""])
            priv = (parse_kangaroo_output(text).get("found")
                    or parse_keyhunt_output(text).get("found"))
            if not priv and name == "kangaroo" and os.path.exists(out_log):
                try:
                    with open(out_log, "r", encoding="utf-8",
                              errors="replace") as fp:
                        priv = parse_kangaroo_output(fp.read()).get("found")
                except OSError:
                    pass
            step["private_key"] = priv
            engines_report.append({
                "engine": name, "invocation": args, "keyspace": ks,
                "step": step, "found": bool(priv), "private_key": priv,
            })
            if not use_all_engines and priv:
                break
        if not attempted:
            return {
                "error": "no kangaroo-capable engine available "
                         "(install kangaroo / keyhunt / bitcrack)",
            }
        found = any(e["found"] for e in engines_report)
        private_key = next((e["private_key"] for e in engines_report
                            if e["found"]), None)
        return {
            "algorithm": "pollard-kangaroo",
            "keyspace": ks,
            "pubkey": pubkey_hex, "address": address,
            "engines_attempted": attempted,
            "engines": engines_report,
            "found": found,
            "private_key": private_key,
        }

    @staticmethod
    def _kangaroo_args(name: str, pubkey_hex: Optional[str],
                       address: Optional[str], address_file: Optional[str],
                       pubkey_file: Optional[str], keyspace: str,
                       bits: Optional[int]) -> List[str]:
        """Per-engine argv for the same kangaroo-style range recovery."""
        if name == "kangaroo":
            # JeanLucPons Kangaroo needs the pubkey in a file + explicit range
            if not pubkey_file:
                return []
            args = ["-i", pubkey_file, "-r", keyspace]
            if bits:
                args += ["-n", str(bits)]
            return args
        if name == "keyhunt":
            args = ["-m", "kangaroo"]
            if bits:
                args += ["-b", str(bits)]
            if pubkey_file:
                args += ["-f", pubkey_file]
            elif pubkey_hex:
                args += ["-p", pubkey_hex]
            if address:
                args += ["-a", address]
            if address_file:
                args += ["-f", address_file]
            args += ["-r", keyspace]
            return args
        if name == "bitcrack":
            args = ["--keyspace", keyspace]
            if address_file:
                args += ["-f", address_file]
            if pubkey_hex:
                args.append(pubkey_hex)
            if address:
                args.append(address)
            return args
        return []

    # ====================================================================
    # 4) CARVING (binwalk / foremost / bulk_extractor / strings)
    # ====================================================================
    def carve_wallet(self, image_path: str, outdir: Optional[str] = None,
                     timeout: float = 900.0) -> Dict[str, Any]:
        if not Path(image_path).is_file():
            raise FileNotFoundError(f"image not found: {image_path}")
        self._ensure_tools()
        outdir = outdir or tempfile.mkdtemp(prefix="btc_carve_")
        os.makedirs(outdir, exist_ok=True)
        steps: List[Dict[str, Any]] = []

        for name, args_factory in (
                ("binwalk", lambda o: ["-e", "-C", o, image_path]),
                ("foremost", lambda o: ["-i", image_path, "-o", o]),
                ("bulk_extractor", lambda o: ["-o", o, image_path]),
                ("strings", lambda o: [image_path]),
        ):
            tool = self.tools.get(name)
            if not (tool and tool.available):
                steps.append({"tool": name, "available": False})
                continue
            target = os.path.join(outdir, name)
            os.makedirs(target, exist_ok=True)
            step = tool.run(args_factory(target), timeout=timeout)
            steps.append(step)

        artifacts = self._find_artifacts(outdir)
        signature_hits = self._scan_strings(outdir)
        return {
            "image": image_path,
            "outdir": outdir,
            "steps": steps,
            "artifacts": artifacts,
            "signature_hits": signature_hits,
        }

    @staticmethod
    def _find_artifacts(directory: str, max_items: int = 200) -> List[Dict[str, str]]:
        out: List[Dict[str, str]] = []
        for path in sorted(Path(directory).rglob("*")):
            if not path.is_file():
                continue
            name = path.name.lower()
            size = path.stat().st_size
            out.append({"path": str(path)[:400], "name": name, "size": size})
            if len(out) >= max_items:
                break
        return out

    @staticmethod
    def _scan_strings(directory: str, max_hits: int = 60) -> List[Dict[str, Any]]:
        hits: List[Dict[str, Any]] = []
        for path in list(Path(directory).rglob("*"))[:40]:
            if not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
                continue
            try:
                text = path.read_text(errors="replace")[:200_000]
            except OSError:
                continue
            for pattern, label in WALLET_SIGNATURES:
                for match in re.finditer(pattern, text, re.DOTALL | re.IGNORECASE):
                    hits.append({"file": path.name, "label": label,
                                 "value": match.group(0)[:120]})
                    if len(hits) >= max_hits:
                        return hits
        return hits

    # ====================================================================
    # 5) MEMORY FORENSICS (volatility3)
    # ====================================================================
    def scan_memory(self, image_path: str, timeout: float = 1200.0) -> Dict[str, Any]:
        if not Path(image_path).is_file():
            raise FileNotFoundError(f"image not found: {image_path}")
        self._ensure_tools()
        vol = self.tools.get("volatility3")
        if not (vol and vol.available):
            return {"error": "volatility3 not available", "processes": []}
        step = vol.run(["-f", image_path, "windows.pslist"], timeout=timeout)
        procs = parse_pslist(step.get("stdout") or "")
        return {"image": image_path, "step": step, "processes": procs}

    # ====================================================================
    # 6) SEED DERIVATION with bx / electrum
    # ====================================================================
    def derive_bip32(self, xprv_or_mnemonic: str, path: str = "m/0/0",
                     timeout: float = 60.0) -> Dict[str, Any]:
        self._ensure_tools()
        tool = self.tools.get("bx")
        if not (tool and tool.available):
            return {"error": "xprv derivation requires bx (libbitcoin-explorer)"}
        step = tool.run(["-version", "46", "xprv", xprv_or_mnemonic], timeout=timeout)
        return {"seed": xprv_or_mnemonic[:32] + "…", "path": path, "step": step}

    # ====================================================================
    # Convenience: run everything that the standard analysis can enrich with
    # ====================================================================
    def enrichment_snapshot(self) -> Dict[str, Any]:
        snapshot = self.detect(probe_versions=False)
        return {
            "environment": snapshot["environment"],
            "capabilities": self.capabilities(),
            "tools": {name: {"available": t["available"], "path": t["path"],
                             "category": t["category"]}
                      for name, t in snapshot["tools"].items()},
            "wordlists": self.wordlists,
            "recommendations": self._recommendations(snapshot),
        }

    @staticmethod
    def _recommendations(snapshot: Dict[str, Any]) -> List[str]:
        recs: List[str] = []
        tools = snapshot["tools"]
        if not any(t["available"] for t in tools.values()):
            recs.append("Install Kali Linux bitcoin forensics tools, e.g. "
                        "apt install btcrecover hashcat john hashid "
                        "keyhunt bitcrack-toolkit kangaroo binwalk "
                        "foremost bulk-extractor volatility3")
        if not tools.get("hashcat", {}).get("available"):
            recs.append("hashcat adds GPU bitcoin wallet cracking "
                        "(modes 11300/12700/15200/13800/16200).")
        if not tools.get("keyhunt", {}).get("available"):
            recs.append("keyhunt adds native BSGS/kangaroo public-key search.")
        if not tools.get("bitcoin2john", {}).get("available"):
            recs.append("bitcoin2john (john package) unlocks wallet.dat hash cracking.")
        if snapshot["environment"].get("wsl_available") and \
                not any(t["available"] for t in tools.values()):
            recs.append("Tools may be installed inside WSL: "
                        "wsl -d kali-linux -- apt install btcrecover hashcat john")
        return recs

    # ====================================================================
    # High-level dispatch (used by fingerprinter.py CLI)
    # ====================================================================
    def dispatch(self, action: str, **kwargs: Any) -> Dict[str, Any]:
        action = str(action).lstrip("-").replace("-", "_")
        if action == "detect":
            return self.detect(probe_versions=True)
        if action == "list":
            return {"catalog": TOOL_CATALOG}
        if action == "identify_hash":
            return self.identify_hash(kwargs.get("hash") or "")
        if action == "crack_wallet":
            return self.crack_wallet(
                kwargs.get("wallet") or "",
                wordlist=kwargs.get("wordlist"),
                cracker=kwargs.get("cracker", "auto"),
                mode=kwargs.get("mode"),
                mask=kwargs.get("mask"),
                timeout=float(kwargs.get("timeout", 600)),
                workdir=kwargs.get("workdir"),
                keep_artifacts=True if kwargs.get("workdir") else False)
        if action == "crack_hash":
            return self.crack_hash(
                kwargs.get("hash") or "",
                wordlist=kwargs.get("wordlist"),
                cracker=kwargs.get("cracker", "auto"),
                mode=kwargs.get("mode"),
                mask=kwargs.get("mask"),
                timeout=float(kwargs.get("timeout", 600)),
                workdir=kwargs.get("workdir"))
        if action == "key_search":
            return self.key_search(
                pubkey_hex=kwargs.get("pubkey"),
                address=kwargs.get("address"),
                address_file=kwargs.get("address_file"),
                timeout=float(kwargs.get("timeout", 3600)))
        if action == "kangaroo":
            return self.kangaroo_search(
                pubkey_hex=kwargs.get("pubkey"),
                address=kwargs.get("address"),
                address_file=kwargs.get("address_file"),
                keyspace=kwargs.get("keyspace"),
                bits=kwargs.get("bits"),
                timeout=float(kwargs.get("timeout", 3600)))
        if action == "carve":
            return self.carve_wallet(kwargs.get("image") or "",
                                     outdir=kwargs.get("outdir"),
                                     timeout=float(kwargs.get("timeout", 900)))
        if action == "memory":
            return self.scan_memory(kwargs.get("image") or "",
                                    timeout=float(kwargs.get("timeout", 1200)))
        raise ValueError(f"unknown kalitoolkit action: {action}")


def _binary_owner(binary: str) -> str:
    for entry in TOOL_CATALOG:
        if binary in entry["binaries"]:
            return entry["name"]
    if binary.startswith("bitcoin2john"):
        return "bitcoin2john"
    if binary.startswith("electrum2john"):
        return "electrum2john"
    if binary.startswith("blockchain2john"):
        return "blockchain2john"
    if binary.startswith("vol"):
        return "volatility3"
    if binary.startswith("KeySearch"):
        return "bitcrack"
    return ""


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: Optional[Sequence[str]] = None) -> int:
    """Minimal standalone CLI (also reachable via fingerprinter.py --kali)."""
    if argv is None:
        argv = sys.argv[1:]
    kit = KaliToolkit()
    raw_action = argv[0] if argv else "detect"
    action = raw_action.lstrip("-").replace("-", "_")
    rest = list(argv[1:])
    if action in ("detect", "list", "help", "h"):
        if action in ("help", "h"):
            print(__doc__)
            return 0
        if action == "list":
            snap = {"environment": kit.env.snapshot(), "tool_catalog": TOOL_CATALOG}
            print(json.dumps(snap, indent=2, default=str))
            return 0
        snap = kit.detect(probe_versions=True)
        print(kit.format_summary(snap))
        return 0
    # parse --key value pairs among rest
    kwargs: Dict[str, Any] = {}
    i = 0
    while i < len(rest):
        item = rest[i]
        if item.startswith("--") and i + 1 < len(rest):
            kwargs[item[2:].replace("-", "_")] = rest[i + 1]
            i += 2
        else:
            i += 1
    result = kit.dispatch(action, **kwargs)
    print(json.dumps(result, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())