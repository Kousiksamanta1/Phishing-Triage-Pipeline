# Contributing

Thanks for helping improve Phishing Triage Pipeline.

## Data Safety

- Use synthetic or fully sanitized `.eml` fixtures.
- Never commit real email content, API keys, credentials, personal data, or
  attachment samples that cannot be shared publicly.
- Mock external enrichment APIs in automated tests.

## Development Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Run the test suite:

```bash
python -m unittest discover -s tests -v
```

## Pull Requests

- Keep each change focused and include reproducible examples.
- Add tests for parsing, normalization, rendering, or API error handling.
- Preserve URL defanging in analyst-facing output.
- Document any new API permissions, environment variables, or data retention.

By contributing, you agree that your contribution is licensed under the MIT
License.

