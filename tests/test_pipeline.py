import hashlib
import unittest
from pathlib import Path

from phishing_triage_pipeline import (
    AttachmentInfo,
    URLAnalysisResult,
    build_vt_url_id,
    count_malicious,
    defang_url,
    extract_urls_from_text,
    generate_triage_report,
    parse_email,
    summarize_vt_stats,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_EMAIL = PROJECT_ROOT / "sample_phishing.eml"


class PipelineTests(unittest.TestCase):
    def test_defang_url_preserves_readability(self):
        self.assertEqual(
            defang_url("https://login.example.com/reset"),
            "hxxps[://]login[.]example[.]com/reset",
        )

    def test_extract_urls_returns_sorted_unique_values(self):
        text = (
            "Visit https://z.example/path and http://a.example. "
            "Repeat https://z.example/path."
        )
        self.assertEqual(
            extract_urls_from_text(text),
            ["http://a.example", "https://z.example/path"],
        )

    def test_parse_sample_email_extracts_indicators_and_attachment(self):
        sender, return_path, urls, attachments = parse_email(SAMPLE_EMAIL)

        self.assertEqual(sender, "alerts@example.com")
        self.assertEqual(return_path, "bounce@example.net")
        self.assertEqual(
            urls,
            ["http://example.net/session", "https://example.com/reset"],
        )
        self.assertEqual(len(attachments), 1)
        self.assertEqual(attachments[0].filename, "invoice.txt")
        self.assertEqual(
            attachments[0].sha256,
            hashlib.sha256(b"Sample attachment content\n").hexdigest(),
        )

    def test_generate_report_without_keys_does_not_call_live_services(self):
        report = generate_triage_report(
            SAMPLE_EMAIL,
            vt_api_key="",
            urlscan_api_key="",
        )

        self.assertEqual(len(report.url_results), 2)
        self.assertEqual(report.malicious_count, 0)
        self.assertEqual(
            report.url_results[0].virustotal["error"],
            "VT_API_KEY not set",
        )

    def test_count_malicious_counts_each_flagged_artifact_once(self):
        results = [
            URLAnalysisResult(
                url="https://example.test",
                virustotal={"malicious": 3},
                urlscan={"malicious": True, "score": 100},
            )
        ]
        attachments = [
            AttachmentInfo(
                filename="sample.bin",
                sha256="0" * 64,
                size=1,
                vt_result={"malicious": 1},
            )
        ]

        self.assertEqual(count_malicious(results, attachments), 2)

    def test_virustotal_helpers_normalize_identifiers_and_stats(self):
        self.assertNotIn("=", build_vt_url_id("https://example.com/path"))
        payload = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 2,
                        "suspicious": 1,
                        "harmless": 4,
                        "undetected": 7,
                    }
                }
            }
        }
        self.assertEqual(
            summarize_vt_stats(payload),
            {
                "malicious": 2,
                "suspicious": 1,
                "harmless": 4,
                "undetected": 7,
            },
        )


if __name__ == "__main__":
    unittest.main()
