# leakguard security policy

## What leakguard does and does not send over the network

leakguard scans the local filesystem only. It never contacts external
services, never uploads source code, and never sends secrets anywhere.

## What this tool catches

Hardcoded secrets in plain-text files: AWS access key IDs, GitHub personal
access and fine-grained tokens, private key blocks, and generic
`api_key = "..."` / `password = "..."` assignments.

## Limitations (by design)

- Regex-based detection: obfuscated, base64-encoded, or multi-line secrets
  are not caught. Consider this a first line of defense, not a replacement
  for history-aware scanners such as gitleaks or truffleHog.
- `--allow` suppresses any finding whose matched text contains the pattern;
  broad allow patterns can hide real findings.
- Only plain-text files are scanned; binary files and `.git` directories
  are skipped.

## Reporting

If you find a bug or a bypass in leakguard, open an issue in this
repository. Do not post real secrets in issues or comments.

## Sane defaults

- `.git` directories and hidden directories (`.venv`, `.github` internals
  aside) are skipped by default.
- Binary files (NUL byte in the first 8 KiB) are skipped.
- Unknown or unreadable files are skipped, not fatal.
- Exit code 1 fails CI pipelines when secrets are found.
