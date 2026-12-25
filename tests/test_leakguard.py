import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import leakguard  # noqa: E402


def _write(tmp_path: Path, name: str, content: str) -> Path:
    path = tmp_path / name
    path.write_text(content)
    return path


def test_finds_aws_access_key(tmp_path):
    _write(tmp_path, "config", 'aws_key = "AKIAIOSFODNN7EXAMPLE"\n')
    findings = leakguard.scan(str(tmp_path), None)
    assert len(findings) == 1
    assert findings[0].secret_type == "AWS access key ID"
    assert findings[0].line == 1


def test_finds_github_token(tmp_path):
    _write(tmp_path, "env", "export GH_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789\n")
    findings = leakguard.scan(str(tmp_path), None)
    assert len(findings) == 1
    assert findings[0].secret_type == "GitHub personal access token"


def test_finds_fine_grained_github_token(tmp_path):
    _write(tmp_path, "env", "token=github_pat_01ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnop\n")
    findings = leakguard.scan(str(tmp_path), None)
    assert any(f.secret_type == "GitHub fine-grained token" for f in findings)


def test_finds_private_key(tmp_path):
    _write(tmp_path, "id_rsa", "-----BEGIN RSA PRIVATE KEY-----\nxxxx\n")
    findings = leakguard.scan(str(tmp_path), None)
    assert any(f.secret_type == "Private key block" for f in findings)


def test_finds_generic_secret_assignment(tmp_path):
    _write(tmp_path, "settings", 'api_key = "super-secret-value-12345"\n')
    findings = leakguard.scan(str(tmp_path), None)
    assert any(f.secret_type == "Generic secret assignment" for f in findings)


def test_clean_directory_returns_empty(tmp_path):
    _write(tmp_path, "readme", "nothing secret here\n")
    assert leakguard.scan(str(tmp_path), None) == []


def test_allow_regex_skips_findings(tmp_path):
    path = _write(tmp_path, "config", 'api_key = "example-secret-12345"\n')
    findings = leakguard.scan(str(tmp_path), re.compile(r"example-"))
    assert findings == []


def test_skips_git_directory(tmp_path):
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    (git_dir / "config").write_text('token = "ghp_abcdefghijklmnopqrstuvwxyz012345678"\n')
    _write(tmp_path, "clean", "nothing\n")
    assert leakguard.scan(str(tmp_path), None) == []


def test_skips_hidden_directories(tmp_path):
    hidden = tmp_path / ".venv"
    hidden.mkdir()
    (hidden / "secrets").write_text('key = "AKIAIOSFODNN7EXAMPLE"\n')
    assert leakguard.scan(str(tmp_path), None) == []


def test_skips_binary_file(tmp_path):
    path = tmp_path / "archive.bin"
    path.write_bytes(b"\x00\x01\x02AKIAIOSFODNN7EXAMPLEbinary")
    assert leakguard.scan(str(tmp_path), None) == []


def test_finds_secret_in_single_file(tmp_path):
    path = _write(tmp_path, "config.py", 'api_key = "super-secret-value-12345"\n')
    findings = leakguard.scan(str(path), None)
    assert len(findings) == 1
    assert findings[0].secret_type == "Generic secret assignment"


def test_json_output_shape(tmp_path, capsys):
    _write(tmp_path, "config", 'token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"\n')
    code = leakguard.main([str(tmp_path), "--json"])
    output = json.loads(capsys.readouterr().out)
    assert code == 1
    assert len(output) >= 1
    types = {f["secret_type"] for f in output}
    assert "GitHub personal access token" in types
    assert set(output[0]) == {"file", "line", "secret_type", "match"}


def test_exit_code_clean_is_zero(tmp_path):
    _write(tmp_path, "readme", "nothing secret here\n")
    assert leakguard.main([str(tmp_path)]) == 0


def test_exit_code_findings_is_one(tmp_path):
    _write(tmp_path, "config", 'token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"\n')
    assert leakguard.main([str(tmp_path)]) == 1


def test_bad_allow_regex_exits_with_code_2(tmp_path):
    _write(tmp_path, "readme", "nothing secret here\n")
    assert leakguard.main([str(tmp_path), "--allow", "["]) == 2
