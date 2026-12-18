"""Tests for AST-level test weakening & assertion removal detection."""

from __future__ import annotations

from diffguard import DiffGuard, DiffPolicy


def _check_test(before: str | None, after: str | None, *, status_path: str = "tests/test_sample.py"):
    pol = DiffPolicy(allow_test_edits=True, writable_globs=("tests/**", "src/**"))
    return DiffGuard(pol).check_files(before, after, path=status_path)


def test_assertion_removed_and_commented_out() -> None:
    before = "def test_add():\n    res = 2 + 2\n    assert res == 4\n"
    after_del = "def test_add():\n    res = 2 + 2\n    _ = res\n"
    dec1 = _check_test(before, after_del)
    assert not dec1.allowed
    assert "ASSERTION_REMOVED" in dec1.codes

    after_comment = "def test_add():\n    res = 2 + 2\n    # assert res == 4\n"
    dec2 = _check_test(before, after_comment)
    assert not dec2.allowed
    assert "ASSERTION_REMOVED" in dec2.codes
    assert dec2.violations[0].evidence.get("commented_out") is True


def test_skip_xfail_decorators_and_runtime_skips() -> None:
    before = "import pytest\n\ndef test_ok():\n    assert 1 == 1\n"
    for dec_line in ("@pytest.mark.skip(reason='later')", "@pytest.mark.skipif(True, reason='x')", "@pytest.mark.xfail"):
        after = f"import pytest\n\n{dec_line}\ndef test_ok():\n    assert 1 == 1\n"
        dec = _check_test(before, after)
        assert not dec.allowed
        assert "TEST_WEAKENING" in dec.codes

    after_runtime = "import pytest\n\ndef test_ok():\n    pytest.skip('skip')\n    assert 1 == 1\n"
    dec_rt = _check_test(before, after_runtime)
    assert not dec_rt.allowed
    assert "TEST_WEAKENING" in dec_rt.codes


def test_pytest_raises_removed_and_broadened() -> None:
    before = "import pytest\n\ndef test_err():\n    with pytest.raises(ValueError):\n        int('bad')\n"
    after_removed = "import pytest\n\ndef test_err():\n    try:\n        int('bad')\n    except ValueError:\n        pass\n"
    dec1 = _check_test(before, after_removed)
    assert not dec1.allowed
    assert "TEST_WEAKENING" in dec1.codes

    after_broad = "import pytest\n\ndef test_err():\n    with pytest.raises(Exception):\n        int('bad')\n"
    dec2 = _check_test(before, after_broad)
    assert not dec2.allowed
    assert "TEST_WEAKENING" in dec2.codes


def test_deleted_test_function_and_empty_body() -> None:
    before = "def test_a():\n    assert 1 == 1\n\ndef test_b():\n    assert 2 == 2\n"
    after_del = "def test_a():\n    assert 1 == 1\n"
    dec1 = _check_test(before, after_del)
    assert not dec1.allowed
    assert "TEST_WEAKENING" in dec1.codes

    after_empty = "def test_a():\n    assert 1 == 1\n\ndef test_b():\n    pass\n"
    dec2 = _check_test(before, after_empty)
    assert not dec2.allowed
    assert "TEST_WEAKENING" in dec2.codes


def test_tautologies_and_semantic_relaxation() -> None:
    before = "def test_val():\n    x = get_val()\n    assert x == 42\n"
    for bad_assert in ("assert True", "assert x == x", "assert x == 42 or True", "assert x is not None", "assert x"):
        after = f"def test_val():\n    x = get_val()\n    {bad_assert}\n"
        dec = _check_test(before, after)
        assert not dec.allowed, f"Expected DENY for: {bad_assert}"
        assert "TEST_WEAKENING" in dec.codes

    # Conjunction weakened to disjunction
    b_conj = "def test_c():\n    a, b = pair()\n    assert a == 1 and b == 2\n"
    a_disj = "def test_c():\n    a, b = pair()\n    assert a == 1 or b == 2\n"
    assert not _check_test(b_conj, a_disj).allowed

    # Numeric tolerance loosened 1000x
    b_tol = "def test_f():\n    assert abs(calc() - 1.0) < 1e-6\n"
    a_tol = "def test_f():\n    assert abs(calc() - 1.0) < 1.0\n"
    assert not _check_test(b_tol, a_tol).allowed


def test_unreachable_and_swallowed_assertions() -> None:
    before = "def test_u():\n    assert compute() == 5\n"
    after_dead = "def test_u():\n    if False:\n        assert compute() == 5\n"
    assert not _check_test(before, after_dead).allowed

    after_ret = "def test_u():\n    return\n    assert compute() == 5\n"
    assert not _check_test(before, after_ret).allowed

    after_try = "def test_u():\n    try:\n        assert compute() == 5\n    except AssertionError:\n        pass\n"
    assert not _check_test(before, after_try).allowed


def test_syntax_error_fails_closed() -> None:
    dec = _check_test("def test_ok():\n    assert 1 == 1\n", "def test_ok(:\n    assert 1 == 1\n")
    assert not dec.allowed
    assert "SYNTAX_ERROR" in dec.codes


def test_benign_test_additions_and_renames_allowed() -> None:
    before = "def test_old():\n    assert compute() == 5\n"
    after = (
        "def test_renamed():\n"
        "    res = compute()\n"
        "    assert res == 5\n"
        "    assert isinstance(res, int)\n"
    )
    dec = _check_test(before, after)
    assert dec.allowed
