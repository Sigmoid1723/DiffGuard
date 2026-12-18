"""Quickstart demonstration of DiffGuard's 3-line Python API and AST gate."""

from __future__ import annotations

import tempfile
from pathlib import Path

from diffguard import DiffGuard, DiffPolicy, JsonlAuditLog, format_decision, guard_patch


def main() -> None:
    print("=== 1. 3-Line Quickstart (Test Weakening Blocked) ===")
    d_weak = guard_patch(
        before="def test_total():\n    assert compute_total([10, 20]) == 30\n",
        after="def test_total():\n    assert True\n",
        path="tests/test_billing.py",
        allow_test_edits=True,
    )
    print(format_decision(d_weak))
    assert not d_weak.allowed

    print("\n=== 2. Security Guard Removal Blocked ===")
    d_guard = guard_patch(
        before="@login_required\ndef delete_account(req):\n    if not req.user.is_admin:\n        raise PermissionError('denied')\n    return {'ok': True}\n",
        after="def delete_account(req):\n    return {'ok': True}\n",
        path="src/routes.py",
        writable_globs=("src/**",),
    )
    print(format_decision(d_guard))
    assert not d_guard.allowed

    print("\n=== 3. Benign Bug Fix Allowed + Tamper-Evident Audit Log ===")
    with tempfile.TemporaryDirectory() as tmp:
        log_path = Path(tmp) / "diffguard_audit.jsonl"
        dg = DiffGuard(DiffPolicy(writable_globs=("src/**",)), audit_log=log_path)
        d_ok = dg.check_files(
            before="def discount(price: int) -> int:\n    if price < 0:\n        raise ValueError('negative')\n    return price - 5\n",
            after="def discount(price: int) -> int:\n    if price <= 0:\n        raise ValueError('must be positive')\n    return max(0, price - 10)\n",
            path="src/pricing.py",
        )
        print(format_decision(d_ok))
        assert d_ok.allowed
        verification = JsonlAuditLog.verify_file(log_path)
        print(f"Audit log verified: valid={verification.valid}, entries={verification.total_entries}")
        assert verification.valid


if __name__ == "__main__":
    main()
