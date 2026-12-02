"""Static program fingerprinting helpers.

The analyzer is intentionally offline and non-executing. It collects facts that
are useful when opening a binary or script in a reverse-engineering tool.
"""

from __future__ import annotations

import hashlib
from heapq import merge
from itertools import islice
import math
import re
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple


class ProgramAnalyzer:
    """Build a deterministic static report for one program file."""

    MAX_FILE_SIZE = 256 * 1024 * 1024
    _ASCII_RE = re.compile(rb"[ -~]{4,}")
    _UTF16_RE = re.compile(rb"(?:[ -~]\x00){4,}")

    def __init__(self, path: str, max_strings: int = 200,
                 use_external_tools: bool = True):
        self.path = Path(path)
        self.max_strings = max(1, min(int(max_strings), 10_000))
        self.use_external_tools = use_external_tools

    def analyze(self) -> Dict[str, Any]:
        if not self.path.is_file():
            raise FileNotFoundError(f"Program not found: {self.path}")
        size = self.path.stat().st_size
        if size > self.MAX_FILE_SIZE:
            raise ValueError(f"Program is too large (limit: {self.MAX_FILE_SIZE} bytes)")
        data = self.path.read_bytes()
        file_format, architecture = self._identify_format(data)
        strings = self._extract_strings(data)
        return {
            "metadata": {
                "path": str(self.path.resolve()),
                "name": self.path.name,
                "size": len(data),
                "format": file_format,
                "architecture": architecture,
                "sha256": hashlib.sha256(data).hexdigest(),
                "md5": hashlib.md5(data).hexdigest(),
                "entropy": round(self._entropy(data), 6),
            },
            "format_metadata": self._format_metadata(data, file_format),
            "strings": strings,
            "indicators": self._indicators(data, file_format, strings),
            "external_tools": self._external_analysis(file_format),
            "reverse_engineering": self._workflow(file_format),
        }

    def _external_analysis(self, file_format: str) -> Dict[str, Any]:
        """Run installed static analyzers only; never execute the target file."""
        tools: Dict[str, Any] = {}
        if not self.use_external_tools:
            return {"enabled": False, "tools": tools}

        strings_tool = shutil.which("strings") or shutil.which("llvm-strings")
        if strings_tool:
            output = self._run_tool(strings_tool, ["-a", "-n", "4", str(self.path)])
            tools[Path(strings_tool).name] = {
                "available": True, "command": ["-a", "-n", "4"],
                "output": output,
            }
        else:
            tools["strings"] = {"available": False}

        if file_format == "ELF":
            readelf = shutil.which("readelf")
            tools["readelf"] = self._tool_report(readelf, ["-h", "-S", "-s"])
        if file_format in ("PE", "ELF", "Mach-O"):
            objdump = shutil.which("objdump") or shutil.which("llvm-objdump")
            tools[Path(objdump).name if objdump else "objdump"] = self._tool_report(
                objdump, ["-x"])

        rabin2 = shutil.which("rabin2")
        tools["rabin2"] = self._tool_report(rabin2, ["-I", "-H", "-i", "-E"])
        return {"enabled": True, "tools": tools,
                "note": "Static inspection only; target file was never executed."}

    def _tool_report(self, executable: str, arguments: List[str]) -> Dict[str, Any]:
        if not executable:
            return {"available": False}
        return {"available": True, "command": arguments,
                "output": self._run_tool(executable, arguments)}

    def _run_tool(self, executable: str, arguments: List[str]) -> Dict[str, Any]:
        try:
            completed = subprocess.run(
                [executable, *arguments, str(self.path)],
                capture_output=True, text=True, errors="replace",
                timeout=20, check=False, shell=False)
            output = (completed.stdout or completed.stderr)[:100_000]
            return {"returncode": completed.returncode, "text": output}
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"error": type(exc).__name__, "text": str(exc)}

    @staticmethod
    def _entropy(data: bytes) -> float:
        if not data:
            return 0.0
        counts = [0] * 256
        for byte in data:
            counts[byte] += 1
        length = len(data)
        return -sum((count / length) * math.log2(count / length)
                    for count in counts if count)

    @classmethod
    def _identify_format(cls, data: bytes) -> Tuple[str, str]:
        if data.startswith(b"MZ"):
            return "PE", cls._pe_architecture(data)
        if data.startswith(b"\x7fELF"):
            return "ELF", cls._elf_architecture(data)
        if data[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                        b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
            return "Mach-O", cls._macho_architecture(data)
        if data.startswith(b"#!"):
            return "Script", "interpreted"
        if data.startswith(b"PK\x03\x04"):
            return "ZIP", "archive"
        return "Raw/Unknown", "unknown"

    @staticmethod
    def _pe_architecture(data: bytes) -> str:
        if len(data) >= 0x40:
            offset = struct.unpack_from("<I", data, 0x3C)[0]
            if offset + 6 <= len(data) and data[offset:offset + 4] == b"PE\0\0":
                machine = struct.unpack_from("<H", data, offset + 4)[0]
                return {0x014C: "x86", 0x8664: "x86-64", 0xAA64: "ARM64"}.get(machine, "unknown")
        return "unknown"

    @staticmethod
    def _elf_architecture(data: bytes) -> str:
        if len(data) < 20:
            return "unknown"
        machine = struct.unpack_from(">H" if data[5] == 2 else "<H", data, 18)[0]
        return {3: "x86", 62: "x86-64", 40: "ARM", 183: "AArch64", 243: "RISC-V"}.get(
            machine, f"machine-{machine}")

    @staticmethod
    def _macho_architecture(data: bytes) -> str:
        magic = data[:4]
        endian = ">" if magic in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf") else "<"
        if len(data) >= 8:
            cpu = struct.unpack_from(endian + "I", data, 4)[0]
            return {7: "x86", 0x01000007: "x86-64", 12: "ARM", 0x0100000C: "ARM64"}.get(cpu, f"cpu-{cpu}")
        return "unknown"

    def _extract_strings(self, data: bytes) -> List[Dict[str, Any]]:
        def matches(pattern: Any, encoding: str):
            for match in pattern.finditer(data):
                yield (match.start(), encoding,
                       match.group().decode(encoding, "replace"))

        ordered = merge(matches(self._ASCII_RE, "ascii"),
                        matches(self._UTF16_RE, "utf-16le"),
                        key=lambda item: item[0])
        return [
            {"offset": offset, "encoding": encoding, "value": value}
            for offset, encoding, value in islice(ordered, self.max_strings)
        ]

    @staticmethod
    def _format_metadata(data: bytes, file_format: str) -> Dict[str, Any]:
        result: Dict[str, Any] = {}
        if file_format == "Script":
            result["shebang"] = data.splitlines()[0].decode("utf-8", "replace")
        elif file_format == "PE" and len(data) >= 0x40:
            offset = struct.unpack_from("<I", data, 0x3C)[0]
            if offset + 24 <= len(data) and data[offset:offset + 4] == b"PE\0\0":
                result["timestamp"] = struct.unpack_from("<I", data, offset + 8)[0]
                result["sections"] = struct.unpack_from("<H", data, offset + 6)[0]
        elif file_format == "ELF" and len(data) >= 20:
            endian = ">" if data[5] == 2 else "<"
            result["type"] = struct.unpack_from(endian + "H", data, 16)[0]
            if data[4] == 2 and len(data) >= 32:
                result["entry_point"] = struct.unpack_from(endian + "Q", data, 24)[0]
            elif len(data) >= 28:
                result["entry_point"] = struct.unpack_from(endian + "I", data, 24)[0]
        return result

    @staticmethod
    def _indicators(data: bytes, file_format: str, strings: Iterable[Dict[str, Any]]) -> List[str]:
        blob = b"\n".join(item["value"].lower().encode("utf-8", "ignore") for item in strings)
        indicators = []
        if b".pdb" in blob or b"debug" in blob:
            indicators.append("debug-symbol-or-path-reference")
        if b"upx" in blob or b"upx0" in data.lower() or b"upx1" in data.lower():
            indicators.append("possible-upx-packing")
        if b"openssl" in blob or b"libcrypto" in blob or b"crypt32" in blob:
            indicators.append("cryptography-library-reference")
        if file_format == "Script":
            indicators.append("interpreted-entrypoint")
        if file_format == "Raw/Unknown":
            indicators.append("unrecognized-container-or-data-file")
        return indicators

    @staticmethod
    def _workflow(file_format: str) -> Dict[str, Any]:
        workflows = {
            "PE": ["Record imports, sections, and compiler metadata", "Load in Ghidra or Binary Ninja", "Validate entry points and call graph"],
            "ELF": ["Record ELF headers and symbols", "Load in Ghidra or radare2", "Inspect dynamic dependencies and entry points"],
            "Mach-O": ["Record load commands and symbols", "Load in Ghidra or Hopper", "Inspect entry points and Objective-C/Swift metadata"],
            "Script": ["Preserve a copy and hash it", "Map imports and call sites", "Review control flow without executing untrusted code"],
        }
        return {"recommended_tools": workflows.get(file_format, ["Identify the container format", "Load a copy in a static analysis tool", "Correlate strings with code references"]),
                "execution": "static-only"}