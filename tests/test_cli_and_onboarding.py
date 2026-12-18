"""Tests for DiffGuard CLI commands and onboarding helpers."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from diffguard.cli import main as cli_main


def test_cli_init_check_and_verify_log(tmp_path: Path, capsys) -> None:
    pol_path = tmp_path / "diffguard.json"
    mcp_path = tmp_path / "mcp.json"
    assert cli_main(["init", "--out", str(pol_path), "--preset", "strict", "--writable", "src/**", "--mcp-config-out", str(mcp_path)]) == 0
    capsys.readouterr()
    assert pol_path.is_file()
    mcp_data = json.loads(mcp_path.read_text(encoding="utf-8"))
    assert "mcpServers" in mcp_data and "diffguard" in mcp_data["mcpServers"]

    before = tmp_path / "before.py"
    after_ok = tmp_path / "after_ok.py"
    after_bad = tmp_path / "after_bad.py"
    before.write_text("def f(x):\n    if x < 0:\n        raise ValueError('neg')\n    return x\n", encoding="utf-8")
    after_ok.write_text("def f(x):\n    if x <= 0:\n        raise ValueError('non-pos')\n    return x\n", encoding="utf-8")
    after_bad.write_text("def f(x):\n    return x\n", encoding="utf-8")

    audit_path = tmp_path / "audit.jsonl"
    rc_ok = cli_main([
        "check",
        "--policy",
        str(pol_path),
        "--before",
        str(before),
        "--after",
        str(after_ok),
        "--path",
        "src/f.py",
        "--audit-log",
        str(audit_path),
        "--format",
        "json",
    ])
    assert rc_ok == 0
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["verdict"] == "ALLOW"

    rc_bad = cli_main([
        "check",
        "--policy",
        str(pol_path),
        "--before",
        str(before),
        "--after",
        str(after_bad),
        "--path",
        "src/f.py",
        "--audit-log",
        str(audit_path),
        "--format",
        "text",
    ])
    assert rc_bad == 2
    out_bad = capsys.readouterr().out
    assert "GUARD_REMOVED" in out_bad

    assert cli_main(["verify-log", "--audit-log", str(audit_path)]) == 0
    vlog = json.loads(capsys.readouterr().out)
    assert vlog["valid"] is True and vlog["total_entries"] == 2


def test_cli_check_live_git_repo(tmp_path: Path, capsys) -> None:
    def git(*args: str) -> None:
        subprocess.run(["git", "-C", str(tmp_path), *args], check=True, capture_output=True, text=True)

    git("init")
    git("config", "user.name", "Test")
    git("config", "user.email", "test@example.com")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "auth.py").write_text("@login_required\ndef view():\n    return 'ok'\n", encoding="utf-8")
    git("add", ".")
    git("commit", "-m", "init")

    (tmp_path / "src" / "auth.py").write_text("def view():\n    return 'ok'\n", encoding="utf-8")
    rc = cli_main(["check", "--repo", str(tmp_path), "--format", "json"])
    assert rc == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "DENY"
    assert payload["violations"][0]["code"] == "GUARD_REMOVED"
