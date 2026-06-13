# Security Policy

## Reporting

Do not open a public issue for a vulnerability that could expose email content,
API credentials, attachment data, or analyst systems. Use a
[private GitHub security advisory](https://github.com/Kousiksamanta1/Phishing-Triage-Pipeline/security/advisories/new)
and include:

- affected version or commit
- reproduction steps using synthetic data
- expected impact
- suggested remediation, when available

## Operational Guidance

- Store VirusTotal and Urlscan keys in environment variables.
- Treat source emails and attachments as untrusted input.
- Use sanitized samples in screenshots, logs, tests, and issue reports.
- Review third-party service privacy settings before submitting URLs.

