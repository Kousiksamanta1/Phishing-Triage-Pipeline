<p align="center">
  <img src="docs/social-preview.png" alt="Phishing Triage Pipeline social preview" width="100%" />
</p>

# Phishing Triage Pipeline

[![CI](https://github.com/Kousiksamanta1/Phishing-Triage-Pipeline/actions/workflows/ci.yml/badge.svg)](https://github.com/Kousiksamanta1/Phishing-Triage-Pipeline/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-2cff88.svg)](LICENSE)
[![Portfolio](https://img.shields.io/badge/Portfolio-Operator_Archive-66e3ff)](https://kousiksamanta1.github.io/PORTFOLIO/)

Phishing Triage Pipeline is a Python tool for reviewing suspicious `.eml` files. It extracts sender details, URLs, and attachments, enriches those artifacts with VirusTotal and Urlscan, defangs links for safer handling, and renders the results in either a Tkinter GUI or a CLI report.

## Overview

Given a raw email file, the pipeline:

1. Parses the message headers and body.
2. Extracts the `From` address, `Return-Path`, URLs, and attachments.
3. Calculates SHA256 hashes for attachments.
4. Looks up URLs and hashes with VirusTotal.
5. Submits URLs to Urlscan and collects the result when available.
6. Defangs URLs before displaying them in the report.

## Interfaces

- `phishing_triage_gui.py` provides a desktop interface built with Tkinter.
- `phishing_triage_pipeline.py` provides a CLI for terminal use and scripting.

Both entrypoints use the same parsing and enrichment logic.

## Features

- `.eml` parsing with Python's standard `email` library
- sender and `Return-Path` extraction
- URL extraction from plain text and HTML content
- attachment hashing with SHA256
- VirusTotal URL and file hash enrichment
- Urlscan URL enrichment
- defanged URLs in the final report
- report copy and text export from the GUI

## Project Structure

```text
Phishing Triage Pipeline/
├── .github/workflows/ci.yml
├── docs/social-preview.png
├── phishing_triage_gui.py
├── phishing_triage_pipeline.py
├── pyproject.toml
├── requirements.txt
├── sample_phishing.eml
├── tests/
└── README.md
```

## Requirements

- Python 3.10 or newer
- `requests`
- Tkinter for the GUI
- Internet access for live enrichment

Create an environment and install the project:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
```

To confirm Tkinter is available:

```bash
python3 -m tkinter
```

## API Keys

Optional enrichment keys:

- `VT_API_KEY` for VirusTotal
- `URLSCAN_API_KEY` for Urlscan

Set them as environment variables:

### macOS / Linux

```bash
export VT_API_KEY="your_virustotal_api_key"
export URLSCAN_API_KEY="your_urlscan_api_key"
```

### Windows PowerShell

```powershell
$env:VT_API_KEY="your_virustotal_api_key"
$env:URLSCAN_API_KEY="your_urlscan_api_key"
```

You can also paste the keys directly into the GUI. If no keys are provided, the parser still runs and the report shows missing-key messages for enrichment steps.

## Running The Project

From the project directory:

```bash
cd "/path/to/Phishing Triage Pipeline"
source .venv/bin/activate
```

Run the GUI:

```bash
phishing-triage-gui
```

Run the CLI:

```bash
phishing-triage /path/to/email.eml
```

Run the sample file with the CLI:

```bash
python3 phishing_triage_pipeline.py sample_phishing.eml
```

## GUI Workflow

1. Open the GUI.
2. Click `Browse` or `Use Sample`.
3. Optionally enter API keys.
4. Click `Analyze Email`.
5. Review, copy, or export the report.

## Sample Output

```text
========================================================================
SOC TRIAGE REPORT
========================================================================
Source File    : /path/to/suspicious_message.eml
Sender         : alerts@example.com
Return-Path    : bounce@example.net
URLs Found     : 2
Attachments    : 1
Malicious Hits : 1
------------------------------------------------------------------------
URLs
  [1] hxxps[://]example[.]com/reset
      VirusTotal : malicious=1 suspicious=2 harmless=68 undetected=10
      Urlscan    : visibility=public malicious=True score=85
  [2] hxxp[://]example[.]net/session
      VirusTotal : malicious=0 suspicious=0 harmless=70 undetected=12
      Urlscan    : visibility=public malicious=False score=0
------------------------------------------------------------------------
Attachments
  [1] Name   : invoice.txt
      Size   : 26 bytes
      SHA256 : d887d766a7ebc2513cd0961ae28502023d8be6aa6e8302d444587540f84b1ecb
      VT     : malicious=3 suspicious=1 harmless=0 undetected=40
========================================================================
```

## Detection Logic

`Malicious Hits` increases when:

- VirusTotal marks a URL as malicious
- Urlscan marks a URL as malicious
- Urlscan returns a positive score
- VirusTotal marks an attachment hash as malicious

The value is intended as a quick triage signal, not a final verdict.

## Error Handling

The report still renders when common issues occur, including:

- missing files
- invalid paths
- missing API keys
- request failures or timeouts
- missing VirusTotal results
- pending Urlscan results

## Limitations

- URL extraction is regex-based and limited to `http` and `https`
- SPF, DKIM, and DMARC are not parsed
- JSON and CSV export are not implemented
- Urlscan may not return a completed verdict immediately
- the project runs locally and is not a multi-user web application

## Future Improvements

- JSON export
- CSV export
- SPF, DKIM, and DMARC parsing
- domain and IP extraction
- batch processing
- attachment extraction to disk
- sandbox or YARA integration
- HTML or PDF reporting
- Docker packaging

## Testing

The unit suite covers core parsing, URL handling, attachment hashing, and
enrichment-result normalization without making live API requests.

```bash
python -m unittest discover -s tests -v
```

## Contributing

Use sanitized sample emails and never commit real credentials or sensitive
message content. See [CONTRIBUTING.md](CONTRIBUTING.md) for the development
workflow.

## Security

Report security-sensitive findings according to [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
