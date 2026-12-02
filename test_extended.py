"""Extended test suite - 20+ real Bitcoin transactions (static + dynamic)."""
import sys
import os
import time

sys.path.insert(0, os.path.dirname(__file__))

from fingerprinter import (
    MempoolAPI, FingerprintAnalyzer, OSProfiler, parse_date, MEMPOOL_API,
)

# Static famous transactions with known dates
STATIC_CASES = [
    {"name": "Genesis Block Coinbase", "txid": "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b", "date": "2009-01-03"},
    {"name": "Satoshi -> Hal Finney", "txid": "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16", "date": "2009-01-12"},
    {"name": "First P2PKH", "txid": "6f7cf9580f1c2dfb3c4d5d043cdbb128c640e3f20161245aa7372e9666168516", "date": "2009-01-16"},
    {"name": "Bitcoin Pizza", "txid": "a1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48d", "date": "2010-05-22"},
    {"name": "First Multisig", "txid": "60a20bd93aa49ab4b28d514ec10b06e1829ce6818ec06cd3aabd013ebcdc4bb1", "date": "2012-01-30"},
    {"name": "First P2SH", "txid": "9c08a4d78931342b37fd5f72900fb9983087e6f46c4a097d8a1f52c74e28eaf6", "date": "2012-03-07"},
    {"name": "First SegWit Spend", "txid": "8f907925d2ebe48765103e6845c06f1f2bb77c6adc1cc002865865eb5cfd5c1c", "date": "2017-08-24"},
    {"name": "Large 2017 Tx", "txid": "e3bf3d07d4b0375638d5f1db5255fe07ba2c4cb067cd81b84ee974b6585fb468", "date": "2017-12-15"},
    {"name": "Satoshi Era Block 10", "txid": "0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098", "date": "2009-01-09"},
]

# Famous addresses: (label, address, max_oldest_txs_to_test)
ADDRESS_SOURCES = [
    ("Genesis Address (Satoshi)", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", 3),
    ("Hal Finney", "1eHhWvaS6jjA28ihsHXnxGGnJ5fkBtzHh", 3),
    ("SatoshiDice", "1dice8EMZmqKvrGE4Qc9bUFf9PX3xaYDp", 3),
    ("Bitcoin Eater", "1BitcoinEaterAddressDontSendf59kuE", 2),
    ("Laszlo (Pizza)", "1XPTgDRhN8RFnzniMBPwTgUBqK8Zv1vC", 2),
    ("Bitfinex 2016 Hack", "1BoatSLRHtKNngkdXEeobR76b53LETtpyT", 2),
]

DYNAMIC_CASES = []


def get_json(api, url, retries=3):
    for a in range(retries):
        try:
            resp = api.session.get(url, timeout=15)
            if resp.status_code == 200:
                return resp.json()
            if resp.status_code == 429:
                time.sleep(2 * (a + 1))
        except Exception:
            if a < retries - 1:
                time.sleep(1)
    return None


def fetch_block_cases(api):
    """Pull real txids from historically significant blocks."""
    targets = [
        (300000, "2014-11-21", "Block 300000"),
        (481824, "2017-08-24", "SegWit Activation"),
        (700000, "2021-09-11", "Block 700000"),
        (709632, "2021-11-14", "Taproot Activation"),
        (840000, "2024-04-20", "Halving / Runes"),
    ]
    for height, date, label in targets:
        try:
            bh = api.session.get(f"{MEMPOOL_API}/block-height/{height}", timeout=15)
            if bh.status_code != 200:
                print(f"  [warn] block-height {height}: HTTP {bh.status_code}")
                continue
            block_hash = bh.text.strip()
            txids = get_json(api, f"{MEMPOOL_API}/block/{block_hash}/txids")
            if not txids:
                continue
            for txid in txids[1:3]:  # skip coinbase, take first 2 spends
                DYNAMIC_CASES.append({
                    "name": f"{label} (dyn)",
                    "txid": txid,
                    "date": date,
                })
                if len(DYNAMIC_CASES) >= 20:
                    return
            time.sleep(0.6)
        except Exception as e:
            print(f"  [warn] block {height}: {e}")


def fetch_dynamic_cases(api):
    """Fetch transactions from famous addresses across all eras (walking pages back in time)."""
    import datetime as _dt

    def ts(d):
        return _dt.datetime.fromtimestamp(d).strftime("%Y-%m-%d")

    def era_of(block_time):
        y = _dt.datetime.fromtimestamp(block_time).year
        if y <= 2012:
            return "e1"
        if y <= 2015:
            return "e2"
        if y <= 2020:
            return "e3"
        return "e4"

    for label, address, max_txs in ADDRESS_SOURCES:
        try:
            picked = {}
            last_seen = None
            for page in range(8):  # max 8 pages per address
                url = f"{MEMPOOL_API}/address/{address}/txs"
                if last_seen:
                    url = f"{MEMPOOL_API}/address/{address}/txs/chain/{last_seen}"
                resp = api.session.get(url, timeout=15)
                if resp.status_code != 200:
                    break
                txs = resp.json()
                if not isinstance(txs, list) or not txs:
                    break
                for tx in txs:
                    status = tx.get("status", {})
                    bt = status.get("block_time")
                    txid = tx.get("txid")
                    if not txid or not bt:
                        continue
                    era = era_of(bt)
                    if era not in picked:
                        picked[era] = (txid, bt)
                last_seen = txs[-1].get("txid")
                if len(picked) >= 4:
                    break
                time.sleep(0.4)
            for era, (txid, bt) in sorted(picked.items()):
                DYNAMIC_CASES.append({
                    "name": f"{label} [{era}]",
                    "txid": txid,
                    "date": ts(bt),
                })
                if len(DYNAMIC_CASES) >= 20:
                    return
        except Exception as e:
            print(f"  [warn] address {label}: {e}")


def test_transaction(api, tc):
    name = tc["name"]
    txid = tc["txid"]
    date = tc["date"]

    print(f"[TEST] {name} ({date})...", end=" ", flush=True)

    try:
        if not all(c in '0123456789abcdefABCDEF' for c in txid) or len(txid) != 64:
            print("SKIP (invalid TxID format)")
            return {"name": name, "txid": txid, "date": date, "status": "skip", "reason": "invalid txid"}

        cd = parse_date(date)
        tx_data = api.get_tx(txid)
        analyzer = FingerprintAnalyzer(tx_data, cd, api)
        results = analyzer.analyze()
        os_p = OSProfiler.estimate(results["wallet_scores"], results["era"]["era_id"])

        top = results["wallet_scores"][0]
        era = results["era"]["label"]

        print(f"OK {top['wallet']} ({top['confidence']}) | {era}")
        return {
            "name": name,
            "txid": txid,
            "date": date,
            "status": "pass",
            "top_wallet": top["wallet"],
            "confidence": top["confidence"],
            "era": era,
            "sig_type": results["sig_analysis"]["pubkey_type"],
            "low_s": results["sig_analysis"].get("is_low_s"),
            "era_id": results["era"]["era_id"]
        }
    except Exception as e:
        print(f"FAIL: {e}")
        return {"name": name, "txid": txid, "date": date, "status": "fail", "error": str(e)}


test_transaction.__test__ = False


def main():
    print("=" * 70)
    print("  BTC-Forensics-Engine v3.4 - Extended Real Transaction Tests (20+)")
    print("=" * 70)

    api = MempoolAPI()

    # Build dynamic cases from famous addresses and historical blocks
    print("Fetching dynamic test cases from famous addresses/blocks...")
    fetch_dynamic_cases(api)
    fetch_block_cases(api)

    all_cases = STATIC_CASES + DYNAMIC_CASES
    print(f"Total test cases: {len(all_cases)} (static={len(STATIC_CASES)}, dynamic={len(DYNAMIC_CASES)})\n")

    results = []
    passed = 0
    failed = 0
    skipped = 0

    for i, tc in enumerate(all_cases):
        result = test_transaction(api, tc)
        results.append(result)

        if result["status"] == "pass":
            passed += 1
        elif result["status"] == "fail":
            failed += 1
        else:
            skipped += 1

        if i < len(all_cases) - 1:
            time.sleep(0.8)

    print("\n" + "=" * 70)
    print("  EXTENDED TEST SUMMARY")
    print("=" * 70)
    print(f"  Total:   {len(all_cases)}")
    print(f"  Passed:  {passed}")
    print(f"  Failed:  {failed}")
    print(f"  Skipped: {skipped}")
    print()

    print(f"  {'Transaction':<32} {'Date':<12} {'Top Wallet':<35} {'Conf':<8} {'Era'}")
    print("  " + "-" * 100)
    for r in results:
        if r["status"] == "pass":
            print(f"  {r['name']:<32} {r['date']:<12} {r['top_wallet']:<35} {r['confidence']:<8} {r['era']}")
        elif r["status"] == "fail":
            print(f"  {r['name']:<32} {r['date']:<12} {'FAILED: ' + r['error'][:30]:<35} {'-':<8} -")
        else:
            print(f"  {r['name']:<32} {r['date']:<12} {'SKIPPED':<35} {'-':<8} -")

    era_counts = {}
    for r in results:
        if r["status"] == "pass":
            era_counts[r["era"]] = era_counts.get(r["era"], 0) + 1

    print()
    print("  Era Distribution:")
    for era, count in sorted(era_counts.items()):
        print(f"    {era}: {count}")

    wallet_counts = {}
    for r in results:
        if r["status"] == "pass":
            wallet_counts[r["top_wallet"]] = wallet_counts.get(r["top_wallet"], 0) + 1

    print()
    print("  Top Wallet Distribution:")
    for wallet, count in sorted(wallet_counts.items(), key=lambda x: -x[1]):
        print(f"    {wallet}: {count}")

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())