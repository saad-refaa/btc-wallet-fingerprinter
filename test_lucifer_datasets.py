"""Tests for the LUCIFER v4.0 Enterprise dataset loader / validator."""

import json
from pathlib import Path

import lucifer_datasets as ld


def fake_padded_case():
    return {
        "funding_txid": "c904a33ac3fa6fd2f7be967bedea371c",  # truncated 32 hex
        "spend1_txid": "56809a7908a051ad9112de2ac50870195eee1b97c330c2784e562738d17d5442",
        "spend2_txid": "7e42304ed68e814d6db46697d06b0d15658491af621a8f5693732f2ecd5c6975",
        "r1": "00000000000000007579d9058824f98b5eb87e4fcb0b34438748c6a4f99aac000",  # 65 hex
        "s1": "8b2f4c1d93a6e51082bc74f1092a4e58b1092487abfde10293481029384710290",  # 65 hex
        "r2": "000000000000000046bc90034fb9e88c374b53cd5f982dc27a48e2a8d33df8000",  # 65 hex
        "s2": "9f102938471029384719283741029384710293847102938471029384710293840",  # 65 hex
        "pubkey": "04dc2f6e910293847102938471029384710293847102938471029384710293"
                  "84710293847102938471029384710293847102938471029384710293847102938470"
                  "0000",  # 134 hex, not on curve
        "t_fund": "1300843049",
        "creation_date": "2011-03-23",
    }


def test_load_datasets_returns_verified_case():
    datasets = ld.load_datasets()
    assert isinstance(datasets, dict)
    assert "verified-spend-pair-17eSZiv" in datasets


def test_load_datasets_merges_json():
    tmp = Path(ld.DATASET_FILE).parent / "lucifer_datasets.json"
    if tmp.is_file():
        data = json.loads(tmp.read_text(encoding="utf-8"))
        assert data["verified-spend-pair-17eSZiv"]["r1"] == \
            "7579d9058824f98b5eb87e4fcb0b34438748c6a4f99aac034506b1afa7064bb0"


def test_verified_dataset_is_fully_valid():
    datasets = ld.load_datasets()
    ok, issues = ld.validate_dataset(datasets["verified-spend-pair-17eSZiv"])
    assert ok is True, issues
    assert all(i["ok"] for i in issues)


def test_default_fallback_matches_json():
    assert ld.DEFAULT_DATASETS["verified-spend-pair-17eSZiv"]["pubkey"] == \
        "04dc2f6ef3189205ccbe71848160ab99fe7d8c84e101b6162746bfbf3e07eca9f" \
        "337beac488621cd920c6fea2d2ff84070b5ba6e138fa6b12df5509673994276c9"


def test_fabricated_padded_data_is_rejected():
    ok, issues = ld.validate_dataset(fake_padded_case())
    assert ok is False
    by_field = {i["field"]: i for i in issues}
    assert by_field["R1"]["ok"] is False
    assert by_field["S1"]["ok"] is False
    assert by_field["R2"]["ok"] is False
    assert by_field["S2"]["ok"] is False
    assert by_field["TARGET PUBKEY"]["ok"] is False
    assert by_field["FUNDING_TXID"]["ok"] is False  # truncated 32-hex
    assert by_field["SPEND1_TXID"]["ok"] is True
    assert by_field["SPEND2_TXID"]["ok"] is True


def test_validate_flags_missing_pubkey():
    ds = dict(ld.DEFAULT_DATASETS["verified-spend-pair-17eSZiv"])
    ds["pubkey"] = ""
    ok, issues = ld.validate_dataset(ds)
    assert ok is False
    assert any(i["field"] == "TARGET PUBKEY" and not i["ok"] for i in issues)


def test_validate_input_format_reusable():
    assert ld.validate_dataset is not None
    from differential_solver import validate_input_format
    assert validate_input_format("abcd" * 16, "r", 64) is True
    assert validate_input_format("abcd" * 16 + "0", "r", 64) is False


def test_save_dataset_merges_and_roundtrips(tmp_path):
    target = tmp_path / "datasets.json"
    base = dict(ld.DEFAULT_DATASETS["verified-spend-pair-17eSZiv"])
    ld.save_dataset("alpha-case", base, path=str(target))
    second = dict(base)
    second["spend1_txid"] = "7e42304ed68e814d6db46697d06b0d15658491af621a8f5693732f2ecd5c6975"
    second["spend2_txid"] = "56809a7908a051ad9112de2ac50870195eee1b97c330c2784e562738d17d5442"
    ld.save_dataset("beta-case", second, path=str(target))
    datasets = ld.load_datasets(str(target))
    assert set(datasets) == {"alpha-case", "beta-case"}
    ok, issues = ld.validate_dataset(datasets["beta-case"])
    assert ok is True, issues


def test_save_dataset_rejects_invalid(tmp_path):
    target = tmp_path / "datasets.json"
    bad = dict(ld.DEFAULT_DATASETS["verified-spend-pair-17eSZiv"])
    bad["r1"] = "abcd" * 15 + "xyz"  # 63 chars, not hex
    import pytest
    with pytest.raises(ValueError):
        ld.save_dataset("broken-case", bad, path=str(target))


import os
import subprocess
import sys


_FP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fingerprinter.py")


def test_cli_lucifer_dataset_list():
    out = subprocess.run(
        [sys.executable, _FP, "--lucifer-dataset", "list"],
        capture_output=True, text=True)
    assert out.returncode == 0
    data = json.loads(out.stdout)
    assert "verified-spend-pair-17eSZiv" in data


def test_cli_lucifer_dataset_run_silent():
    out = subprocess.run(
        [sys.executable, _FP, "--lucifer-dataset",
         "verified-spend-pair-17eSZiv"],
        capture_output=True, text=True)
    assert out.returncode == 0
    assert not out.stderr.strip()
    report = json.loads(out.stdout)
    assert report["nonce_reuse"] is False
    assert report["dataset"] == "verified-spend-pair-17eSZiv"
    assert report["dataset_txids"]["funding"] == \
        "beb12c8e838b23d3b0fba0f180d68ec75b4c69b36526c93fc9c4f8ffd459c617"


def test_cli_lucifer_unknown_dataset_fails():
    out = subprocess.run(
        [sys.executable, _FP, "--lucifer-dataset", "nonexistent-case", "-q"],
        capture_output=True, text=True)
    assert out.returncode != 0
    assert "unknown dataset" in out.stderr.lower()


def test_cli_lucifer_mixed_with_r1_fails():
    out = subprocess.run(
        [sys.executable, _FP, "--lucifer-dataset", "verified-spend-pair-17eSZiv",
         "--r1", "a" * 64, "-q"],
        capture_output=True, text=True)
    assert out.returncode != 0