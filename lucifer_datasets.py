"""Loadable datasets for the LUCIFER v4.0 Enterprise differential audit.

Datasets live in ``lucifer_datasets.json`` (beside this module) so users can
add new cases without touching code.  Each dataset maps 1:1 to the reverse
(LUCIFER) tab fields:

    search_profile, t_fund, creation_date, funding_txid, spend1_txid,
    spend2_txid, raw1, raw2, r1, s1, r2, s2, pubkey

Library only uses the standard library (json, os, pathlib, typing).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from differential_solver import validate_input_format, validate_uncompressed_pubkey

DATASET_FILE = Path(__file__).with_name("lucifer_datasets.json")

# field -> (GUI attr suffix, expected hex length or None)
FIELD_TARGETS: Dict[str, Tuple[str, Optional[int]]] = {
    "t_fund": ("timestamp_var", None),
    "creation_date": ("creation_date_var", None),
    "funding_txid": ("funding_txid_var", 64),
    "spend1_txid": ("spend1_txid_var", 64),
    "spend2_txid": ("spend2_txid_var", 64),
    "raw1": ("raw1_var", None),
    "raw2": ("raw2_var", None),
    "r1": ("r1_var", 64),
    "s1": ("s1_var", 64),
    "r2": ("r2_var", 64),
    "s2": ("s2_var", 64),
    "pubkey": ("pubkey_var", 130),
}

# Embedded fallback so the GUI still ships a working case if the JSON is
# missing.  Values were verified against the public chain:
#   spends in block 119847 (block_time 1303605650, 2011-04-23)
#   funding fb03.../beb12c8e for #1 and 1ec6609b for #2
DEFAULT_DATASETS: Dict[str, Dict[str, Any]] = {
    "verified-spend-pair-17eSZiv": {
        "label": "Verified 2011 spend pair :: 17eSZivDJpuJp9TxezTXVxkgLbsr3XZM1i",
        "search_profile": "Deterministic differential audit",
        "t_fund": "1300843049",
        "creation_date": "2011-03-23",
        "funding_txid": "beb12c8e838b23d3b0fba0f180d68ec75b4c69b36526c93fc9c4f8ffd459c617",
        "spend1_txid": "56809a7908a051ad9112de2ac50870195eee1b97c330c2784e562738d17d5442",
        "spend2_txid": "7e42304ed68e814d6db46697d06b0d15658491af621a8f5693732f2ecd5c6975",
        "raw1": "",
        "raw2": "",
        "r1": "7579d9058824f98b5eb87e4fcb0b34438748c6a4f99aac034506b1afa7064bb0",
        "s1": "a4db5d2c6ac16e4cca2ac5f89b2dca60cac3f48828fc46cf72ed17f09986a233",
        "r2": "46bc90034fb9e88c374b53cd5f982dc27a48e2a8d33df85373dc2bc78a690b32",
        "s2": "b3776a235730626186fdd7d444c1b31a5d9c61d3a01bf0aa45d7d6593f8b8725",
        "pubkey": "04dc2f6ef3189205ccbe71848160ab99fe7d8c84e101b6162746bfbf3e07eca9f337beac488621cd920c6fea2d2ff84070b5ba6e138fa6b12df5509673994276c9",
    },
}


def load_datasets(path: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """Load ``{name: dataset}`` from the JSON or fall back to embedded data."""
    target = Path(path) if path else DATASET_FILE
    datasets: Dict[str, Dict[str, Any]] = {}
    if target.is_file():
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                datasets.update(data)
        except (json.JSONDecodeError, OSError):
            datasets = {}
    if not datasets:
        datasets = {k: dict(v) for k, v in DEFAULT_DATASETS.items()}
    return datasets


def _normalise(value: str) -> str:
    return str(value or "").strip().lower().replace("0x", "")


def validate_dataset(ds: Dict[str, Any]) -> Tuple[bool, List[Dict[str, Any]]]:
    """Per-field validation list for the LUCIFER input fields."""
    issues: List[Dict[str, Any]] = []
    raw = str(ds.get("raw1") or "").strip()
    if raw and not _is_hex(raw):
        issues.append({"field": "RAW HEX SPEND #1", "ok": False,
                       "detail": "not valid hex"})
    raw = str(ds.get("raw2") or "").strip()
    if raw and not _is_hex(raw):
        issues.append({"field": "RAW HEX SPEND #2", "ok": False,
                       "detail": "not valid hex"})
    for key in ("funding_txid", "spend1_txid", "spend2_txid", "r1", "s1", "r2", "s2"):
        value = _normalise(ds.get(key))
        label = key.upper()
        if not value:
            issues.append({"field": label, "ok": False, "detail": "empty"})
        elif len(value) != 64 or not _is_hex(value):
            issues.append({"field": label, "ok": False,
                           "detail": f"expected 64 hex, got {len(value)}"})
        else:
            issues.append({"field": label, "ok": True, "detail": f"{len(value)} hex"})
    pk = _normalise(ds.get("pubkey"))
    if not pk:
        issues.append({"field": "TARGET PUBKEY", "ok": False, "detail": "empty"})
    elif len(pk) != 130:
        issues.append({"field": "TARGET PUBKEY", "ok": False,
                       "detail": f"expected 130 hex, got {len(pk)}"})
    elif not validate_uncompressed_pubkey(pk):
        issues.append({"field": "TARGET PUBKEY", "ok": False,
                       "detail": "not a valid secp256k1 point"})
    else:
        issues.append({"field": "TARGET PUBKEY", "ok": True, "detail": "curve ok"})
    t_fund = str(ds.get("t_fund") or "").strip()
    if t_fund and not t_fund.isdigit():
        issues.append({"field": "T_FUND / TIMESTAMP", "ok": False,
                       "detail": "must be an integer epoch"})
    else:
        issues.append({"field": "T_FUND / TIMESTAMP", "ok": True,
                       "detail": t_fund or "empty (optional)"})
    if not str(ds.get("creation_date") or "").strip():
        issues.append({"field": "CREATION DATE", "ok": False, "detail": "empty"})
    else:
        issues.append({"field": "CREATION DATE", "ok": True,
                       "detail": str(ds.get("creation_date")).strip()})
    return all(i["ok"] for i in issues), issues


def _is_hex(value: str) -> bool:
    try:
        int(value, 16)
        return bool(value)
    except (TypeError, ValueError):
        return False


def save_dataset(name: str, ds: Dict[str, Any],
                 path: Optional[str] = None) -> str:
    """Merge a validated dataset into the JSON file (creates it if needed)."""
    name = str(name or "").strip()
    if not name:
        raise ValueError("dataset name is required")
    ok, issues = validate_dataset(ds)
    if not ok:
        bad = "; ".join(f"{i['field']}: {i['detail']}" for i in issues
                        if not i["ok"])
        raise ValueError(f"dataset is not valid: {bad}")
    target = Path(path) if path else DATASET_FILE
    datasets: Dict[str, Any] = {}
    if target.is_file():
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                datasets.update(data)
        except (json.JSONDecodeError, OSError):
            datasets = {}
    datasets.pop(name, None)  # keep insertion order stable when overwriting
    datasets[name] = dict(ds)
    if target.parent and not target.parent.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(datasets, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8")
    return name


if __name__ == "__main__":
    import sys
    args = sys.argv[1:]
    if args and args[0] == "add":
        # python lucifer_datasets.py add <name> --r1 x --s1 x --r2 x --s2 x
        #                        [--pubkey x] [--t_fund x] [--creation_date x]
        #                        [--funding_txid x] [--spend1_txid x]
        #                        [--spend2_txid x] [--raw1 x] [--raw2 x]
        name = args[1] if len(args) > 1 else ""
        ds: Dict[str, Any] = {}
        i = 2
        while i + 1 < len(args):
            key = args[i].lstrip("-").replace("-", "_")
            ds[key] = args[i + 1]
            i += 2
        if "search_profile" not in ds:
            ds["search_profile"] = "Deterministic differential audit"
        try:
            saved = save_dataset(name, ds)
            print(f"[OK] dataset saved: {saved}")
        except ValueError as exc:
            print(f"[FAIL] {exc}")
            raise SystemExit(1)
    else:
        for name, ds in load_datasets().items():
            ok, issues = validate_dataset(ds)
            print(f"[{'OK' if ok else 'FAIL'}] {name}: {ds.get('label', '')}")
            for issue in issues:
                mark = "+" if issue["ok"] else "-"
                print(f"    {mark} {issue['field']:<22} {issue['detail']}")