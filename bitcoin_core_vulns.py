"""Bitcoin Core vulnerability catalog backed by NVD and official advisories."""

from __future__ import annotations

import html
import json
import re
import tempfile
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, Iterable, List
from urllib.parse import urljoin, urlparse

import requests


NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
ADVISORY_INDEX = "https://bitcoincore.org/en/security-advisories/"
CATALOG_FILE = Path(__file__).with_name("bitcoin_core_vulnerabilities.json")
CORE_PRODUCTS = {"bitcoin", "bitcoin_core", "bitcoin-qt", "bitcoind"}
SCHEMA_VERSION = 1


class _AdvisoryLinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: List[Dict[str, str]] = []
        self._href = ""
        self._text: List[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "a":
            self._href = dict(attrs).get("href") or ""
            self._text = []

    def handle_data(self, data: str) -> None:
        if self._href:
            self._text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "a" and self._href:
            self.links.append({"href": self._href, "title": " ".join(" ".join(self._text).split())})
            self._href = ""
            self._text = []


def _walk_cpe_matches(nodes: Iterable[Dict[str, Any]]) -> Iterable[Dict[str, Any]]:
    for node in nodes or []:
        yield from node.get("cpeMatch", [])
        yield from _walk_cpe_matches(node.get("nodes", []))


def core_cpes(cve: Dict[str, Any]) -> List[str]:
    products = set()
    for config in cve.get("configurations", []):
        for match in _walk_cpe_matches(config.get("nodes", [])):
            criteria = match.get("criteria", "")
            parts = criteria.split(":")
            if len(parts) > 4 and parts[0:3] == ["cpe", "2.3", "a"] and parts[3] == "bitcoin" and parts[4] in CORE_PRODUCTS:
                products.add(criteria)
    return sorted(products)


def _nvd_record(cve: Dict[str, Any], cpes: List[str]) -> Dict[str, Any]:
    descriptions = cve.get("descriptions", [])
    description = next((item.get("value", "") for item in descriptions
                        if item.get("lang") == "en"), "")
    metrics = cve.get("metrics", {})
    cvss_data = {}
    for metric_name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(metric_name, [])
        if entries:
            cvss_data = entries[0].get("cvssData", {})
            break
    references = [item.get("url", "") for item in cve.get("references", [])
                  if item.get("url")]
    return {
        "id": cve.get("id", ""),
        "title": description.split(".", 1)[0].strip() or cve.get("id", ""),
        "description": description,
        "published": cve.get("published", ""),
        "last_modified": cve.get("lastModified", ""),
        "status": cve.get("vulnStatus", "unknown"),
        "severity": cvss_data.get("baseSeverity", ""),
        "cvss": cvss_data.get("baseScore"),
        "affected_cpes": cpes,
        "source": "NVD",
        "url": f"https://nvd.nist.gov/vuln/detail/{cve.get('id', '')}",
        "references": references,
    }


def _official_advisories(page: str) -> List[Dict[str, str]]:
    parser = _AdvisoryLinkParser()
    parser.feed(page)
    advisories: Dict[str, Dict[str, str]] = {}
    for link in parser.links:
        url = urljoin(ADVISORY_INDEX, html.unescape(link["href"]))
        parsed = urlparse(url)
        path = parsed.path.lower()
        title = html.unescape(link["title"]).strip()
        if parsed.netloc != "bitcoincore.org" or not path.startswith("/en/"):
            continue
        if not ("/disclose" in path or "/cb-" in path or "cve-" in title.lower()):
            continue
        if not title:
            continue
        advisories[url] = {"title": title, "url": url}
    return list(advisories.values())


def build_catalog(nvd_payload: Dict[str, Any], advisory_html: str,
                  fetched_at: str | None = None) -> Dict[str, Any]:
    records: Dict[str, Dict[str, Any]] = {}
    nvd_entries = nvd_payload.get("vulnerabilities", [])
    for entry in nvd_entries:
        cve = entry.get("cve", {})
        cpes = core_cpes(cve)
        if cpes:
            records[cve["id"]] = _nvd_record(cve, cpes)

    advisories = _official_advisories(advisory_html)
    for advisory in advisories:
        match = re.search(r"CVE-\d{4}-\d{4,7}", advisory["title"], re.IGNORECASE)
        cve_id = match.group(0).upper() if match else ""
        if cve_id in records:
            records[cve_id]["references"] = sorted(set(
                records[cve_id]["references"] + [advisory["url"]]))
            records[cve_id]["official_advisory"] = advisory["url"]
        else:
            advisory_id = cve_id or "ADVISORY-" + re.sub(
                r"[^A-Z0-9]+", "-", advisory["url"].upper().split("/en/", 1)[-1]
            ).strip("-")
            records[advisory_id] = {
                "id": cve_id or advisory_id,
                "title": advisory["title"],
                "description": "Official Bitcoin Core security advisory; see source for details.",
                "published": "",
                "last_modified": "",
                "status": "advisory",
                "severity": "",
                "cvss": None,
                "affected_cpes": [],
                "source": "Bitcoin Core advisory",
                "url": advisory["url"],
                "references": [advisory["url"]],
            }

    now = fetched_at or datetime.now(timezone.utc).isoformat()
    nvd_total = int(nvd_payload.get("totalResults", len(nvd_entries)))
    return {
        "schema_version": SCHEMA_VERSION,
        "scope": "Bitcoin Core, Bitcoin-Qt, and bitcoind CPE records plus official Bitcoin Core security advisories.",
        "coverage_note": "Covers public NVD records returned by the Bitcoin Core query when affected CPEs match the listed products, plus links on the official advisory index. It cannot include undisclosed issues or records absent from those sources.",
        "fetched_at": now,
        "sources": [
            {"name": "NVD CVE API", "url": NVD_API,
             "query": "keywordSearch=Bitcoin Core; CPE vendor=bitcoin; Core-family products",
             "query_results": nvd_total, "records_loaded": len(nvd_entries),
             "records_matched": sum(item["source"] == "NVD" for item in records.values()),
             "complete": len(nvd_entries) >= nvd_total},
            {"name": "Bitcoin Core security advisories", "url": ADVISORY_INDEX,
             "records_loaded": len(advisories), "complete": True},
        ],
        "records": sorted(records.values(), key=lambda item: (item["published"] or "", item["id"]), reverse=True),
    }


def fetch_catalog(timeout: int = 20) -> Dict[str, Any]:
    """Fetch the NVD Core keyword set and the official advisory index."""
    session = requests.Session()
    headers = {"User-Agent": "BTC-Forensics-Engine/3.5 (Bitcoin Core vulnerability catalog)"}
    nvd_entries: List[Dict[str, Any]] = []
    start_index = 0
    total_results = None
    page_size = 2000
    while total_results is None or start_index < total_results:
        nvd_response = session.get(
            NVD_API,
            params={"keywordSearch": "Bitcoin Core", "resultsPerPage": page_size,
                    "startIndex": start_index},
            headers=headers,
            timeout=timeout,
        )
        nvd_response.raise_for_status()
        page = nvd_response.json()
        if total_results is None:
            total_results = int(page.get("totalResults", 0))
        entries = page.get("vulnerabilities", [])
        if not entries and start_index < total_results:
            raise RuntimeError("NVD returned an incomplete vulnerability page")
        nvd_entries.extend(entries)
        start_index += len(entries)
    nvd_data = {"totalResults": total_results or 0, "vulnerabilities": nvd_entries}

    advisory_response = session.get(ADVISORY_INDEX, headers=headers, timeout=timeout)
    advisory_response.raise_for_status()
    advisory_response.encoding = advisory_response.apparent_encoding or "utf-8"
    catalog = build_catalog(nvd_data, advisory_response.text)
    if not catalog["sources"][0]["complete"]:
        raise RuntimeError("NVD pagination ended before all query results were loaded")
    return catalog


def load_cached_catalog(path: Path = CATALOG_FILE) -> Dict[str, Any] | None:
    try:
        catalog = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if catalog.get("schema_version") != SCHEMA_VERSION or not isinstance(catalog.get("records"), list):
        return None
    return catalog


def save_catalog(catalog: Dict[str, Any], path: Path = CATALOG_FILE) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent,
                                     delete=False, suffix=".tmp") as handle:
        json.dump(catalog, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
        temporary = Path(handle.name)
    temporary.replace(path)