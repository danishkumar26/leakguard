"""leakguard — scan a directory for hardcoded secrets.

Stdlib-only secret scanner for CI pipelines and pre-commit use.
Exits 0 when clean, 1 when secrets are found, 2 on error.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass

# shortcut: regex patterns miss base64-encoded or split secrets and can
# false-positive on example values; upgrade when users ask for an
# allowlist file, entropy-based detection, or multiple rule files.
SECRET_PATTERNS = [
    ("AWS access key ID", r"AKIA[0-9A-Z]{16}"),
    ("GitHub personal access token", r"ghp_[0-9a-zA-Z]{36}"),
    ("GitHub fine-grained token", r"github_pat_[0-9a-zA-Z_]{32,}"),
    ("Private key block", r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    (
        "Generic secret assignment",
        r"""(?i)(api[_-]?key|secret|token|password|passwd)["']?\s*[:=]\s*["'][^"']{8,}["']""",
    ),
]

GIT_DIR = ".git"


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    secret_type: str
    match: str


def iter_files(root: str):
    """Yield text files under root, skipping .git and hidden directories and binary files."""
    if os.path.isfile(root):
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != GIT_DIR and not d.startswith(".")]
        for name in filenames:
            path = os.path.join(dirpath, name)
            try:
                with open(path, "rb") as handle:
                    chunk = handle.read(8192)
            except OSError:
                continue
            if b"\x00" in chunk:
                continue
            yield path


def scan_file(path: str, allow: re.Pattern[str] | None) -> list[Finding]:
    findings: list[Finding] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            lines = handle.readlines()
    except OSError:
        return findings
    for lineno, line in enumerate(lines, 1):
        for secret_type, pattern in SECRET_PATTERNS:
            for match in re.finditer(pattern, line):
                value = match.group(0)
                if allow and allow.search(value):
                    continue
                findings.append(
                    Finding(
                        file=path,
                        line=lineno,
                        secret_type=secret_type,
                        match=value,
                    )
                )
    return findings


def scan(root: str, allow: re.Pattern[str] | None) -> list[Finding]:
    findings: list[Finding] = []
    for path in iter_files(root):
        findings.extend(scan_file(path, allow))
    findings.sort(key=lambda f: (f.file, f.line, f.secret_type))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="leakguard",
        description="Scan a directory for hardcoded secrets.",
    )
    parser.add_argument(
        "root",
        nargs="*",
        default=["."],
        help="Directory or file to scan (default: current directory)",
    )
    parser.add_argument("--allow", help="Regex of secret values to ignore")
    parser.add_argument("--json", action="store_true", help="Emit findings as JSON")
    args = parser.parse_args(argv)

    if args.allow:
        try:
            allow = re.compile(args.allow)
        except re.error as exc:
            print(f"leakguard: error: bad --allow regex: {exc}", file=sys.stderr)
            return 2
    else:
        allow = None
    findings: list[Finding] = []
    for root in args.root:
        if not os.path.exists(root):
            print(f"leakguard: error: no such file or directory: {root}", file=sys.stderr)
            return 2
        findings.extend(scan(root, allow))

    if args.json:
        print(
            json.dumps(
                [
                    {
                        "file": f.file,
                        "line": f.line,
                        "secret_type": f.secret_type,
                        "match": f.match,
                    }
                    for f in findings
                ],
                indent=2,
            )
        )
    else:
        for f in findings:
            print(f"{f.file}:{f.line}: {f.secret_type}: {f.match}")
        if findings:
            print(f"\n{len(findings)} secret(s) found", file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
