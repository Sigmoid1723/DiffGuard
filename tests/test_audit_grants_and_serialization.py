"""Tests for JsonlAuditLog hash-chain integrity, ExemptionGrantService, and policy serialization."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from diffguard import (
    DiffGuard,
    DiffPolicy,
    ExemptionGrantService,
    JsonlAuditLog,
    load_policy_file,
    save_policy_file,
)
from diffguard.core.diff_parser import build_inline_change


def test_audit_log_hash_chain_and_tamper_detection(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    log = JsonlAuditLog(log_path)
    pol = DiffPolicy(writable_globs=("src/**",))
    dg = DiffGuard(pol, audit_log=log)

    dg.check_files("def f():\n    return 1\n", "def f():\n    return 2\n", path="src/a.py")
    dg.check_files("def test_x():\n    assert 1 == 1\n", "def test_x():\n    pass\n", path="tests/test_x.py")

    res = JsonlAuditLog.verify_file(log_path)
    assert res.valid is True
    assert res.total_entries == 2

    # Tamper with line 1 payload
    lines = log_path.read_text(encoding="utf-8").splitlines()
    obj = json.loads(lines[0])
    obj["record"]["payload"]["verdict"] = "TAMPERED"
    lines[0] = json.dumps(obj)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    tampered = JsonlAuditLog.verify_file(log_path)
    assert tampered.valid is False
    assert tampered.broken_at_seq == 1


def test_exemption_grant_binding_expiry_and_single_use() -> None:
    svc = ExemptionGrantService(b"super-secret-host-key")
    pol = DiffPolicy(writable_globs=("src/**",), allow_test_edits=False)
    ps = build_inline_change("def test_a():\n    assert 1 == 1\n", "def test_a():\n    assert 1 == 1\n    assert 2 == 2\n", path="tests/test_a.py")

    with pytest.raises(ValueError, match="human:"):
        svc.issue_grant(
            approver="agent:claude",
            reason="self-approve",
            patch_hash=ps.patch_hash,
            policy_hash=pol.policy_hash,
        )

    grant = svc.issue_grant(
        approver="human:alice",
        reason="approved test addition",
        patch_hash=ps.patch_hash,
        policy_hash=pol.policy_hash,
        ttl_seconds=60.0,
    )

    dg = DiffGuard(pol, grant_service=svc)
    dec_ok = dg.check_patch_set(ps, grant=grant)
    assert dec_ok.allowed is True
    assert dec_ok.grant_id == grant.grant_id

    # Replay must be rejected
    dec_replay = dg.check_patch_set(ps, grant=grant)
    assert dec_replay.allowed is False
    assert "INVALID_GRANT" in dec_replay.codes

    # Expired grant rejected
    expired = svc.issue_grant(
        approver="human:alice",
        reason="expired",
        patch_hash=ps.patch_hash,
        policy_hash=pol.policy_hash,
        ttl_seconds=1.0,
        now=time.time() - 10.0,
    )
    dec_exp = dg.check_patch_set(ps, grant=expired)
    assert dec_exp.allowed is False
    assert "INVALID_GRANT" in dec_exp.codes


def test_policy_json_roundtrip(tmp_path: Path) -> None:
    pol = DiffPolicy(
        policy_id="custom",
        writable_globs=("src/**",),
        allow_test_edits=True,
        max_files=5,
        max_lines_changed=120,
        max_functions_changed=6,
    )
    pfile = tmp_path / "diffguard.json"
    save_policy_file(pol, pfile)
    loaded = load_policy_file(pfile)
    assert loaded == pol
    assert loaded.policy_hash == pol.policy_hash
