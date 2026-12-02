```markdown
# BTC Wallet Fingerprinter

An open-source Python tool for analyzing published Bitcoin blockchain transactions and extracting technical indicators that may help identify transaction characteristics, wallet behavior, and likely software patterns.

> **Disclaimer:** Results are based on probabilistic heuristics and are not proof of wallet ownership or the software used. Use this project only for authorized forensic, educational, and defensive research.

## Features

- Fetch and analyze Bitcoin transactions.
- Inspect transaction inputs, outputs, fees, locktime, block height, and timestamps.
- Parse ECDSA/DER signatures and public-key formats.
- Detect Low-S, BIP-69, RBF, SegWit, Taproot, and common transaction patterns.
- Reconstruct historical transaction and wallet context.
- Analyze spend chains and cross-transaction signatures.
- Export JSON, CSV, Excel, YARA, and Graphviz reports.
- Run through a desktop GUI or command-line interface.
- Provide optional Docker and REST API deployment.

## Requirements

- Python 3.8 or newer
- Internet access for blockchain API queries
- Tkinter for the desktop GUI

## Installation

```bash
git clone https://github.com/saad-refaa/btc-wallet-fingerprinter.git
cd btc-wallet-fingerprinter
python -m venv .venv
```

Activate the virtual environment:

```bash
# Linux / macOS
source .venv/bin/activate
```

```powershell
# Windows PowerShell
.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Alternatively, install the project:

```bash
python -m pip install .
```

## Command-Line Usage

Run the CLI with a context date and a 64-character hexadecimal transaction ID:

```bash
python fingerprinter.py 2010-05-22 <TXID>
```

Export the analysis as JSON:

```bash
python fingerprinter.py 2010-05-22 <TXID> --json report.json
```

Export multiple report formats:

```bash
python fingerprinter.py 2010-05-22 <TXID> \
  --json report.json \
  --excel report.xlsx \
  --yara wallet-rules.yar \
  --dot transaction-flow.dot
```

Display available options:

```bash
python fingerprinter.py --help
```

## Desktop GUI

Start the graphical interface:

```bash
python gui.py
```

On Windows, it can also be launched with:

```bash
run_gui.bat
```

Enter a valid Bitcoin transaction ID and an estimated context date, then select **Fetch & Reconstruct**.

## Docker Usage

Build and start the web API:

```bash
docker compose up --build
```

The API will be available at:

```text
http://localhost:8080
```

Check its health endpoint:

```bash
curl http://localhost:8080/health
```

## API Usage

Start the API directly:

```bash
python -m uvicorn fingerprinter:create_app --factory --host 0.0.0.0 --port 8080
```

Submit an analysis request:

```bash
curl -X POST http://localhost:8080/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "creation_date": "2010-05-22",
    "outgoing_txid": "<64_CHARACTER_TXID>"
  }'
```

## Testing

Run the test suite:

```bash
python -m unittest discover
```

Or run an individual test module:

```bash
python -m pytest test_comprehensive.py
```

## Important Notes

- Network access and public blockchain API availability are required for live analysis.
- Attribution results are probabilistic and can be affected by imported keys, custom transaction construction, address reuse, or multisignature and privacy protocols.
- Blockchain data is public, but analysis reports should be handled carefully to avoid exposing sensitive connections or personal activity.
- Never place seed phrases, private keys, wallet passwords, or protected wallet files in issue reports or public repositories.
- The project is intended for legitimate blockchain forensics, defensive research, and authorized investigations.

## License

This project is licensed under the MIT License.
```
