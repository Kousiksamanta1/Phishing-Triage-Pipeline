#!/usr/bin/env python3
"""Phishing triage pipeline for .eml files."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time
from dataclasses import dataclass
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
from typing import Any

import requests


URL_REGEX = re.compile(r"https?://[^\s<>'\"()]+", re.IGNORECASE)
REQUEST_TIMEOUT = 15
URLSCAN_POLL_INTERVAL = 2
URLSCAN_MAX_POLLS = 5


@dataclass
class AttachmentInfo:
    filename: str
    sha256: str
    size: int
    vt_result: dict[str, Any] | None = None
    error: str | None = None


@dataclass
class URLAnalysisResult:
    url: str
    virustotal: dict[str, Any]
    urlscan: dict[str, Any]


@dataclass
class TriageReport:
    eml_path: Path
    from_address: str
    return_path: str
    urls: list[str]
    attachments: list[AttachmentInfo]
    url_results: list[URLAnalysisResult]
    malicious_count: int


def defang_url(url: str) -> str:
    """Return a SOC-safe representation of a URL."""
    defanged = re.sub(r"^http://", "hxxp[://]", url, flags=re.IGNORECASE)
    defanged = re.sub(r"^https://", "hxxps[://]", defanged, flags=re.IGNORECASE)
    return defanged.replace(".", "[.]")


def safe_get(obj: dict[str, Any], *keys: str, default: Any = None) -> Any:
    """Safely walk a nested dictionary."""
    current: Any = obj
    for key in keys:
        if not isinstance(current, dict):
            return default
        current = current.get(key)
        if current is None:
            return default
    return current


def extract_urls_from_text(text: str) -> list[str]:
    """Extract unique HTTP and HTTPS URLs from text."""
    urls = {
        match.rstrip(".,;:!?")
        for match in URL_REGEX.findall(text or "")
    }
    return sorted(url for url in urls if url)


def parse_email(eml_path: Path) -> tuple[str, str, list[str], list[AttachmentInfo]]:
    """Parse the .eml file and extract sender, return-path, URLs, and attachments."""
    with eml_path.open("rb") as handle:
        message = BytesParser(policy=policy.default).parse(handle)

    from_address = parseaddr(message.get("From", ""))[1] or "N/A"
    return_path = (message.get("Return-Path", "") or "").strip("<>") or "N/A"

    body_chunks: list[str] = []
    attachments: list[AttachmentInfo] = []

    if message.is_multipart():
        for part in message.walk():
            content_disposition = part.get_content_disposition()
            content_type = part.get_content_type()
            filename = part.get_filename()
            is_attachment = content_disposition == "attachment" or bool(filename)

            if is_attachment and not part.is_multipart():
                payload = part.get_payload(decode=True) or b""
                sha256 = hashlib.sha256(payload).hexdigest()
                attachments.append(
                    AttachmentInfo(
                        filename=filename or "unnamed_attachment",
                        sha256=sha256,
                        size=len(payload),
                    )
                )
                continue

            if content_type in {"text/plain", "text/html"}:
                try:
                    body_chunks.append(part.get_content())
                except (LookupError, UnicodeDecodeError):
                    payload = part.get_payload(decode=True) or b""
                    charset = part.get_content_charset() or "utf-8"
                    body_chunks.append(payload.decode(charset, errors="replace"))
    else:
        try:
            body_chunks.append(message.get_content())
        except (LookupError, UnicodeDecodeError):
            payload = message.get_payload(decode=True) or b""
            charset = message.get_content_charset() or "utf-8"
            body_chunks.append(payload.decode(charset, errors="replace"))

    urls = extract_urls_from_text("\n".join(body_chunks))
    return from_address, return_path, urls, attachments


def build_vt_url_id(url: str) -> str:
    """Encode a URL into VirusTotal's URL ID format."""
    encoded = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii")
    return encoded.rstrip("=")


def summarize_vt_stats(data: dict[str, Any]) -> dict[str, Any]:
    """Normalize VirusTotal last_analysis_stats into a simple dictionary."""
    stats = safe_get(data, "data", "attributes", "last_analysis_stats", default={}) or {}
    harmless = int(stats.get("harmless", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    malicious = int(stats.get("malicious", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)
    return {
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
    }


def check_url_virustotal(url: str, api_key: str | None) -> dict[str, Any]:
    """Query VirusTotal for a URL report."""
    if not api_key:
        return {"error": "VT_API_KEY not set"}

    headers = {"x-apikey": api_key}
    vt_url_id = build_vt_url_id(url)
    endpoint = f"https://www.virustotal.com/api/v3/urls/{vt_url_id}"

    try:
        response = requests.get(endpoint, headers=headers, timeout=REQUEST_TIMEOUT)
        if response.status_code == 404:
            submit_response = requests.post(
                "https://www.virustotal.com/api/v3/urls",
                headers=headers,
                data={"url": url},
                timeout=REQUEST_TIMEOUT,
            )
            submit_response.raise_for_status()
            return {
                "submitted": True,
                "message": "URL submitted to VirusTotal; report not yet available.",
            }

        response.raise_for_status()
        result = summarize_vt_stats(response.json())
        result["submitted"] = False
        return result
    except requests.exceptions.RequestException as exc:
        return {"error": f"VirusTotal URL lookup failed: {exc}"}


def check_hash_virustotal(sha256_hash: str, api_key: str | None) -> dict[str, Any]:
    """Query VirusTotal for a file hash report."""
    if not api_key:
        return {"error": "VT_API_KEY not set"}

    headers = {"x-apikey": api_key}
    endpoint = f"https://www.virustotal.com/api/v3/files/{sha256_hash}"

    try:
        response = requests.get(endpoint, headers=headers, timeout=REQUEST_TIMEOUT)
        if response.status_code == 404:
            return {"message": "Hash not found in VirusTotal."}

        response.raise_for_status()
        return summarize_vt_stats(response.json())
    except requests.exceptions.RequestException as exc:
        return {"error": f"VirusTotal hash lookup failed: {exc}"}


def fetch_urlscan_result(uuid: str, api_key: str) -> dict[str, Any]:
    """Poll Urlscan for a completed scan result."""
    headers = {"API-Key": api_key}
    result_url = f"https://urlscan.io/api/v1/result/{uuid}/"

    for _ in range(URLSCAN_MAX_POLLS):
        try:
            response = requests.get(result_url, headers=headers, timeout=REQUEST_TIMEOUT)
            if response.status_code == 404:
                time.sleep(URLSCAN_POLL_INTERVAL)
                continue

            response.raise_for_status()
            payload = response.json()
            verdicts = payload.get("verdicts", {})
            overall = verdicts.get("overall", {})
            return {
                "malicious": bool(overall.get("malicious", False)),
                "score": overall.get("score"),
                "categories": overall.get("categories", []),
            }
        except requests.exceptions.RequestException as exc:
            return {"error": f"Urlscan result retrieval failed: {exc}"}

    return {"message": "Urlscan result pending; visibility returned instead."}


def submit_urlscan(url: str, api_key: str | None) -> dict[str, Any]:
    """Submit a URL to Urlscan and return visibility or verdict details."""
    if not api_key:
        return {"error": "URLSCAN_API_KEY not set"}

    headers = {"API-Key": api_key, "Content-Type": "application/json"}
    payload = {"url": url, "visibility": "public"}

    try:
        response = requests.post(
            "https://urlscan.io/api/v1/scan/",
            headers=headers,
            json=payload,
            timeout=REQUEST_TIMEOUT,
        )
        response.raise_for_status()
        scan_data = response.json()

        result = {
            "visibility": scan_data.get("visibility", "unknown"),
            "uuid": scan_data.get("uuid"),
            "result_url": scan_data.get("result"),
        }

        uuid = scan_data.get("uuid")
        if uuid:
            result.update(fetch_urlscan_result(uuid, api_key))

        return result
    except requests.exceptions.HTTPError as exc:
        response = exc.response
        details = ""
        if response is not None:
            try:
                body = response.json()
                details = f" Response: {json.dumps(body)}"
            except ValueError:
                if response.text:
                    details = f" Response: {response.text.strip()}"
        return {"error": f"Urlscan submission failed: {exc}.{details}".strip()}
    except requests.exceptions.RequestException as exc:
        return {"error": f"Urlscan submission failed: {exc}"}


def count_malicious(
    url_results: list[URLAnalysisResult], attachments: list[AttachmentInfo]
) -> int:
    """Count artifacts flagged as malicious by the enrichment sources."""
    malicious_count = 0

    for result in url_results:
        vt_result = result.virustotal
        urlscan_result = result.urlscan

        vt_malicious = int(vt_result.get("malicious", 0) or 0) > 0
        urlscan_malicious = bool(urlscan_result.get("malicious", False))
        urlscan_score = urlscan_result.get("score")
        urlscan_flagged = isinstance(urlscan_score, (int, float)) and urlscan_score > 0

        if vt_malicious or urlscan_malicious or urlscan_flagged:
            malicious_count += 1

    for attachment in attachments:
        vt_result = attachment.vt_result or {}
        vt_malicious = int(vt_result.get("malicious", 0) or 0) > 0
        if vt_malicious:
            malicious_count += 1

    return malicious_count


def format_vt_result(result: dict[str, Any]) -> str:
    """Convert a VirusTotal result dictionary into a readable string."""
    if not result:
        return "No result"
    if result.get("error"):
        return f"Error: {result['error']}"
    if result.get("message"):
        return result["message"]
    return (
        f"malicious={result.get('malicious', 0)} "
        f"suspicious={result.get('suspicious', 0)} "
        f"harmless={result.get('harmless', 0)} "
        f"undetected={result.get('undetected', 0)}"
    )


def format_urlscan_result(result: dict[str, Any]) -> str:
    """Convert a Urlscan result dictionary into a readable string."""
    if not result:
        return "No result"
    if result.get("error"):
        return f"Error: {result['error']}"
    if result.get("malicious") is not None or result.get("score") is not None:
        return (
            f"visibility={result.get('visibility', 'unknown')} "
            f"malicious={result.get('malicious', False)} "
            f"score={result.get('score', 'N/A')}"
        )
    if result.get("message"):
        return (
            f"visibility={result.get('visibility', 'unknown')} "
            f"status={result['message']}"
        )
    return f"visibility={result.get('visibility', 'unknown')}"


def render_report(report: TriageReport) -> str:
    """Render a triage report as console-friendly text."""
    lines = [
        "=" * 72,
        "SOC TRIAGE REPORT",
        "=" * 72,
        f"Source File    : {report.eml_path}",
        f"Sender         : {report.from_address}",
        f"Return-Path    : {report.return_path}",
        f"URLs Found     : {len(report.urls)}",
        f"Attachments    : {len(report.attachments)}",
        f"Malicious Hits : {report.malicious_count}",
        "-" * 72,
        "URLs",
    ]

    if not report.url_results:
        lines.append("  None found")
    else:
        for index, result in enumerate(report.url_results, start=1):
            lines.append(f"  [{index}] {defang_url(result.url)}")
            lines.append(f"      VirusTotal : {format_vt_result(result.virustotal)}")
            lines.append(f"      Urlscan    : {format_urlscan_result(result.urlscan)}")

    lines.extend(["-" * 72, "Attachments"])

    if not report.attachments:
        lines.append("  None found")
    else:
        for index, attachment in enumerate(report.attachments, start=1):
            lines.append(f"  [{index}] Name   : {attachment.filename}")
            lines.append(f"      Size   : {attachment.size} bytes")
            lines.append(f"      SHA256 : {attachment.sha256}")
            lines.append(f"      VT     : {format_vt_result(attachment.vt_result or {})}")

    lines.append("=" * 72)
    return "\n".join(lines)


def generate_triage_report(
    eml_path: Path,
    vt_api_key: str | None = None,
    urlscan_api_key: str | None = None,
) -> TriageReport:
    """Build a structured triage report for a .eml file."""
    vt_api_key = vt_api_key if vt_api_key is not None else os.getenv("VT_API_KEY")
    urlscan_api_key = (
        urlscan_api_key if urlscan_api_key is not None else os.getenv("URLSCAN_API_KEY")
    )

    from_address, return_path, urls, attachments = parse_email(eml_path)

    url_results: list[URLAnalysisResult] = []
    for url in urls:
        url_results.append(
            URLAnalysisResult(
                url=url,
                virustotal=check_url_virustotal(url, vt_api_key),
                urlscan=submit_urlscan(url, urlscan_api_key),
            )
        )

    for attachment in attachments:
        attachment.vt_result = check_hash_virustotal(attachment.sha256, vt_api_key)

    malicious_count = count_malicious(url_results, attachments)
    return TriageReport(
        eml_path=eml_path,
        from_address=from_address,
        return_path=return_path,
        urls=urls,
        attachments=attachments,
        url_results=url_results,
        malicious_count=malicious_count,
    )


def run_triage(eml_path: Path) -> int:
    """Execute the CLI workflow and print the resulting report."""
    try:
        report = generate_triage_report(eml_path)
    except FileNotFoundError:
        print(f"Error: file not found: {eml_path}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Error reading {eml_path}: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"Error parsing {eml_path}: {exc}", file=sys.stderr)
        return 1

    print(render_report(report))
    return 0


def parse_args() -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description="Parse a phishing email (.eml), extract indicators, and enrich them."
    )
    parser.add_argument("eml_path", help="Path to the .eml file to analyze.")
    return parser.parse_args()


def main() -> int:
    """CLI entry point."""
    args = parse_args()
    eml_path = Path(args.eml_path).expanduser().resolve()

    if eml_path.suffix.lower() != ".eml":
        print("Warning: input file does not use a .eml extension.", file=sys.stderr)

    return run_triage(eml_path)


if __name__ == "__main__":
    sys.exit(main())
