# leakguard

Minimal, dependency-free secret scanner for CI pipelines and pre-commit
hooks. Scans a directory for hardcoded secrets and exits non-zero when any
are found — one job, one file, standard library only.

## Why

Secret scanners such as gitleaks and truffleHog are excellent but heavy,
multi-language tools. leakguard is the opposite: a single ~150-line Python
module with no third-party dependencies, meant as a lightweight gate in CI
or a pre-commit check for teams that want fast, auditable secret detection
without adding another dependency to audit.

## What it detects

| Secret type | Example pattern |
|-------------|-----------------|
| AWS access key ID | `AKIAIOSFODNN7EXAMPLE` |
| GitHub personal access token | `ghp_...` (36 chars) |
| GitHub fine-grained token | `github_pat_...` |
| Private key block | `-----BEGIN RSA PRIVATE KEY-----` |
| Generic secret assignment | `api_key = "..."`, `password = "..."`, etc. |

## Install

```bash
pip install leakguard
```

or from source:

```bash
git clone https://github.com/danishkumar26/leakguard.git
cd leakguard
pip install -e .
```

## Usage

Scan the current directory:

```bash
leakguard
```

Scan another directory:

```bash
leakguard /path/to/project
```

Ignore known-good values (regex matched against the matched secret):

```bash
leakguard --allow 'example-' .
```

JSON output (for CI log parsing):

```bash
leakguard --json .
```

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | No secrets found |
| 1 | One or more secrets found |
| 2 | Error (bad regex, unreadable root) |

Use exit code 1 to fail your CI build:

```yaml
- run: leakguard .
```

## Example output

```
config/secrets.toml:12: Generic secret assignment: api_key = "REDACTED"
[rsa private key block]: Private key block

2 secret(s) found
```

## CI example

`.github/workflows/leakguard.yml`:

```yaml
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: {python-version: "3.12"}
      - run: pip install leakguard
      - run: leakguard .
```

## Docker

```bash
docker build -t leakguard .
docker run --rm -v "$(pwd):/app" leakguard /app
```

## Tests

```bash
pip install pytest
pytest tests/ -v
```

No network access is required.

## Limitations

- Regex-based: obfuscated, base64-encoded, or multi-line secrets are missed.
- `--allow` suppresses any finding whose match contains the pattern; keep
  allow patterns narrow.
- Binary files and `.git` directories are skipped.
- Python ecosystem only (the scanner itself runs on any Python 3.9+).

See [SECURITY.md](SECURITY.md) for data-handling notes and the reporting
process.

## License

MIT
