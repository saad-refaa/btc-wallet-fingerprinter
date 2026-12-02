import json

from bitcoin_core_vulns import build_catalog, core_cpes, load_cached_catalog, save_catalog


def _nvd_cve(cve_id, cpes):
    return {
        "id": cve_id,
        "descriptions": [{"lang": "en", "value": f"Security issue in {cve_id}."}],
        "published": "2025-01-01T00:00:00.000",
        "lastModified": "2025-01-02T00:00:00.000",
        "vulnStatus": "Analyzed",
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5,
                                                        "baseSeverity": "HIGH"}}]},
        "configurations": [{"nodes": [{"cpeMatch": [
            {"criteria": cpe, "vulnerable": True} for cpe in cpes
        ]}]}],
        "references": [],
    }


def test_core_cpes_exclude_other_bitcoin_products():
    cve = _nvd_cve("CVE-2025-0001", [
        "cpe:2.3:a:bitcoin:bitcoin_core:*:*:*:*:*:*:*:*",
        "cpe:2.3:a:bitcoin:bitcoin-qt:*:*:*:*:*:*:*:*",
        "cpe:2.3:a:bitcoin_sv:bitcoin_sv:*:*:*:*:*:*:*:*",
        "cpe:2.3:a:somevendor:bitcoin_wallet_plugin:*:*:*:*:*:*:*:*",
    ])

    assert core_cpes(cve) == [
        "cpe:2.3:a:bitcoin:bitcoin-qt:*:*:*:*:*:*:*:*",
        "cpe:2.3:a:bitcoin:bitcoin_core:*:*:*:*:*:*:*:*",
    ]


def test_official_advisories_merge_and_keep_no_cve_entries():
    nvd = {"vulnerabilities": [{"cve": _nvd_cve(
        "CVE-2025-0001", ["cpe:2.3:a:bitcoin:bitcoin_core:*:*:*:*:*:*:*:*"])}]}
    official = (
        '<a href="/en/2025/01/01/disclose-test/">Disclosure of CVE-2025-0001</a>'
        '<a href="/en/2025/01/02/disclose-no-cve/">Disclosure without CVE</a>'
        '<a href="https://outside.example/disclose/">external item</a>'
    )

    catalog = build_catalog(nvd, official, fetched_at="2026-10-05T00:00:00+00:00")

    assert len(catalog["records"]) == 2
    cve = next(item for item in catalog["records"] if item["id"] == "CVE-2025-0001")
    assert cve["official_advisory"].endswith("/disclose-test/")
    assert cve["severity"] == "HIGH"
    uncoded = next(item for item in catalog["records"] if item["source"] == "Bitcoin Core advisory")
    assert uncoded["url"].endswith("/disclose-no-cve/")
    assert all("outside.example" not in item["url"] for item in catalog["records"])


def test_catalog_cache_round_trip_and_invalid_schema(tmp_path):
    path = tmp_path / "catalog.json"
    catalog = build_catalog({"vulnerabilities": []}, "", fetched_at="2026-10-05T00:00:00+00:00")

    save_catalog(catalog, path)

    assert load_cached_catalog(path) == catalog
    path.write_text(json.dumps({"schema_version": 999, "records": []}), encoding="utf-8")
    assert load_cached_catalog(path) is None