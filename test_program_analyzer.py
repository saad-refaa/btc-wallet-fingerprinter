import json

from program_analyzer import ProgramAnalyzer


def test_program_analyzer_is_static_and_reports_script(tmp_path):
    sample = tmp_path / "sample.py"
    sample.write_bytes(b"#!/usr/bin/env python3\nprint('openssl')\n" + b"A" * 20)

    report = ProgramAnalyzer(str(sample), max_strings=10).analyze()

    assert report["metadata"]["format"] == "Script"
    assert report["metadata"]["architecture"] == "interpreted"
    assert report["metadata"]["sha256"]
    assert "interpreted-entrypoint" in report["indicators"]
    assert "cryptography-library-reference" in report["indicators"]
    assert report["reverse_engineering"]["execution"] == "static-only"
    json.dumps(report)


def test_program_analyzer_identifies_pe_header(tmp_path):
    sample = tmp_path / "sample.exe"
    data = bytearray(0x90)
    data[:2] = b"MZ"
    data[0x3C:0x40] = (0x40).to_bytes(4, "little")
    data[0x40:0x44] = b"PE\0\0"
    data[0x44:0x46] = (0x8664).to_bytes(2, "little")
    data[0x46:0x48] = (3).to_bytes(2, "little")
    sample.write_bytes(data)

    report = ProgramAnalyzer(str(sample)).analyze()

    assert report["metadata"]["format"] == "PE"
    assert report["metadata"]["architecture"] == "x86-64"
    assert report["format_metadata"]["sections"] == 3


def test_external_tools_can_be_disabled(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"static sample")

    report = ProgramAnalyzer(str(sample), use_external_tools=False).analyze()

    assert report["external_tools"] == {"enabled": False, "tools": {}}


def test_string_extraction_preserves_order_and_limit(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(
        b"ASCII one\x00\x00" + "Wide two".encode("utf-16le") + b"\x00\x00ASCII three"
    )

    strings = ProgramAnalyzer(str(sample), max_strings=2)._extract_strings(
        sample.read_bytes()
    )

    assert [item["encoding"] for item in strings] == ["ascii", "utf-16le"]
    assert [item["value"] for item in strings] == ["ASCII one", "Wide two"]