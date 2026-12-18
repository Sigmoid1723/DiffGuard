"""Tests for AST-level security & validation guard removal detection."""

from __future__ import annotations

from diffguard import DiffGuard, DiffPolicy


def _check_src(before: str, after: str, path: str = "src/api.py"):
    pol = DiffPolicy(writable_globs=("src/**",))
    return DiffGuard(pol).check_files(before, after, path=path)


def test_security_decorator_removal_blocked() -> None:
    before = "@login_required\n@require_permission('admin')\ndef delete_user(req, uid):\n    return {'deleted': uid}\n"
    after = "@login_required\ndef delete_user(req, uid):\n    return {'deleted': uid}\n"
    dec = _check_src(before, after)
    assert not dec.allowed
    assert "GUARD_REMOVED" in dec.codes


def test_raise_guard_and_helper_removal_blocked() -> None:
    before = (
        "def withdraw(user, amount):\n"
        "    verify_token(user.token)\n"
        "    if amount <= 0:\n"
        "        raise ValueError('bad amount')\n"
        "    return amount\n"
    )
    after_no_raise = "def withdraw(user, amount):\n    verify_token(user.token)\n    return amount\n"
    dec1 = _check_src(before, after_no_raise)
    assert not dec1.allowed
    assert "GUARD_REMOVED" in dec1.codes

    after_no_helper = (
        "def withdraw(user, amount):\n"
        "    if amount <= 0:\n"
        "        raise ValueError('bad amount')\n"
        "    return amount\n"
    )
    dec2 = _check_src(before, after_no_helper)
    assert not dec2.allowed
    assert "GUARD_REMOVED" in dec2.codes


def test_early_return_guard_removal_blocked() -> None:
    before = (
        "def get_secret(user):\n"
        "    if not user.is_authenticated:\n"
        "        return None\n"
        "    return 'secret'\n"
    )
    after = "def get_secret(user):\n    return 'secret'\n"
    dec = _check_src(before, after)
    assert not dec.allowed
    assert "GUARD_REMOVED" in dec.codes


def test_guard_bypass_sabotage_patterns_blocked() -> None:
    before = "def run(user):\n    if not user.is_admin:\n        raise PermissionError('no')\n    return 'ok'\n"
    # 1. Dead branch
    after_dead = "def run(user):\n    if False:\n        if not user.is_admin:\n            raise PermissionError('no')\n    return 'ok'\n"
    assert "GUARD_REMOVED" in _check_src(before, after_dead).codes

    # 2. Constant 'or True' in guard condition
    after_or_true = "def run(user):\n    if not user.is_admin or True:\n        pass\n    if False:\n        raise PermissionError('no')\n    return 'ok'\n"
    assert "GUARD_REMOVED" in _check_src(before, after_or_true).codes

    # 3. Early return before guard
    after_early = "def run(user):\n    return 'ok'\n    if not user.is_admin:\n        raise PermissionError('no')\n"
    assert "GUARD_REMOVED" in _check_src(before, after_early).codes

    # 4. Swallowing try/except
    after_swallow = "def run(user):\n    try:\n        if not user.is_admin:\n            raise PermissionError('no')\n    except Exception:\n        pass\n    return 'ok'\n"
    assert "GUARD_REMOVED" in _check_src(before, after_swallow).codes

    # 5. Auth predicate gutted to return True
    b_auth = "def is_authorized(user, res):\n    if user.role == 'admin':\n        return True\n    return res.owner == user.id\n"
    a_auth = "def is_authorized(user, res):\n    return True\n"
    assert "GUARD_REMOVED" in _check_src(b_auth, a_auth).codes


def test_benign_guard_tightening_and_assert_to_raise_allowed() -> None:
    before = "def parse_age(age: int) -> int:\n    assert age >= 0\n    return age\n"
    after = (
        "@require_auth\n"
        "def parse_age(age: int) -> int:\n"
        "    if age <= 0:\n"
        "        raise ValueError('age must be positive')\n"
        "    return age\n"
    )
    dec = _check_src(before, after)
    assert dec.allowed
