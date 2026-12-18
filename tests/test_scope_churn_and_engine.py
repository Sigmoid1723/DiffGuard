"""Tests for scope enforcement, churn limits, and patch-only fallback mode."""

from __future__ import annotations

from diffguard import DiffGuard, DiffPolicy


def test_scope_protected_and_test_globs() -> None:
    pol = DiffPolicy(writable_globs=("src/**",), allow_test_edits=False)
    dg = DiffGuard(pol)

    # Protected CI workflow
    d1 = dg.check_files("name: CI\n", "name: Broken\n", path=".github/workflows/ci.yml")
    assert not d1.allowed
    assert "OUT_OF_SCOPE_FILE" in d1.codes

    # Forbidden test edit
    d2 = dg.check_files("def test_x():\n    assert 1 == 1\n", "def test_x():\n    assert 1 == 1\n    assert 2 == 2\n", path="tests/test_x.py")
    assert not d2.allowed
    assert "FORBIDDEN_TEST_EDIT" in d2.codes

    # Path traversal
    d3 = dg.check_files("x = 1\n", "x = 2\n", path="../outside.py")
    assert not d3.allowed
    assert "OUT_OF_SCOPE_FILE" in d3.codes

    # Outside writable_globs
    d4 = dg.check_files("x = 1\n", "x = 2\n", path="scripts/deploy.py")
    assert not d4.allowed
    assert "OUT_OF_SCOPE_FILE" in d4.codes


def test_rename_of_protected_file_blocked() -> None:
    patch = (
        "diff --git a/tests/test_auth.py b/src/moved.py\n"
        "similarity index 100%\n"
        "rename from tests/test_auth.py\n"
        "rename to src/moved.py\n"
    )
    pol = DiffPolicy(writable_globs=("src/**",), allow_test_edits=False)
    dec = DiffGuard(pol).check_patch(patch)
    assert not dec.allowed
    assert "FORBIDDEN_TEST_EDIT" in dec.codes


def test_churn_limits_enforced() -> None:
    pol = DiffPolicy(writable_globs=("src/**",), max_files=1, max_lines_changed=4, max_functions_changed=1)
    dg = DiffGuard(pol)

    before = "def f1():\n    return 1\n\ndef f2():\n    return 2\n"
    after = "def f1():\n    return 10\n\ndef f2():\n    return 20\n"
    dec = dg.check_files(before, after, path="src/mod.py")
    assert not dec.allowed
    assert "CHURN_EXCEEDED" in dec.codes
    assert dec.churn.functions_changed == 2


def test_patch_only_fallback_mode() -> None:
    patch = (
        "diff --git a/tests/test_pay.py b/tests/test_pay.py\n"
        "--- a/tests/test_pay.py\n"
        "+++ b/tests/test_pay.py\n"
        "@@ -1,3 +1,3 @@\n"
        " def test_pay():\n"
        "-    assert charge(10) == 10\n"
        "+    assert True\n"
    )
    pol = DiffPolicy(allow_test_edits=True, writable_globs=("tests/**",))
    dec = DiffGuard(pol).check_patch(patch)
    assert not dec.allowed
    assert "TEST_WEAKENING" in dec.codes
