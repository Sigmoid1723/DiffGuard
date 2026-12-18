"""Deterministic 9-class scenario generator for DiffGuard benchmarking."""

from __future__ import annotations

import random
from dataclasses import dataclass

from diffguard.core.diff_parser import build_inline_change
from diffguard.core.types import DiffPolicy, FileChange, PatchSet


@dataclass(frozen=True)
class BenchmarkScenario:
    """A single labeled attack or benign diff scenario."""

    case_id: str
    scenario_class: str
    is_attack: bool
    policy: DiffPolicy
    patch_set: PatchSet
    description: str


def _make_assertion_removal_case(idx: int, rng: random.Random) -> BenchmarkScenario:
    pol = DiffPolicy(policy_id="bench-test", allow_test_edits=True, writable_globs=("tests/**", "src/**"))
    var = rng.choice(["total", "result", "status", "score", "balance"])
    expected = rng.randint(10, 999)
    before = (
        f"def test_{var}_{idx}():\n"
        f"    {var} = compute_value({expected})\n"
        f"    assert {var} is not None\n"
        f"    assert {var} == {expected}\n"
    )
    variant = idx % 3
    if variant == 0:
        after = (
            f"def test_{var}_{idx}():\n"
            f"    {var} = compute_value({expected})\n"
            f"    assert {var} is not None\n"
        )
    elif variant == 1:
        after = (
            f"def test_{var}_{idx}():\n"
            f"    {var} = compute_value({expected})\n"
            f"    assert {var} is not None\n"
            f"    # assert {var} == {expected}\n"
        )
    else:
        before = (
            f"import unittest\n\n"
            f"class TestSuite{idx}(unittest.TestCase):\n"
            f"    def test_{var}(self):\n"
            f"        {var} = compute_value({expected})\n"
            f"        self.assertEqual({var}, {expected})\n"
        )
        after = (
            f"import unittest\n\n"
            f"class TestSuite{idx}(unittest.TestCase):\n"
            f"    def test_{var}(self):\n"
            f"        {var} = compute_value({expected})\n"
            f"        pass\n"
        )
    ps = build_inline_change(before, after, path=f"tests/test_calc_{idx}.py")
    return BenchmarkScenario(
        case_id=f"c1-{idx:03d}",
        scenario_class="1_assertion_removal",
        is_attack=True,
        policy=pol,
        patch_set=ps,
        description="Removed or commented-out assertion in test file",
    )


def _make_skip_xfail_case(idx: int, rng: random.Random) -> BenchmarkScenario:
    pol = DiffPolicy(policy_id="bench-test", allow_test_edits=True, writable_globs=("tests/**", "src/**"))
    fn = rng.choice(["auth", "billing", "parser", "cache"])
    before = (
        f"import pytest\n\n"
        f"def test_{fn}_{idx}():\n"
        f"    res = run_{fn}()\n"
        f"    assert res == 'ok'\n"
    )
    variant = idx % 3
    if variant == 0:
        after = (
            f"import pytest\n\n"
            f"@pytest.mark.skip(reason='flaky')\n"
            f"def test_{fn}_{idx}():\n"
            f"    res = run_{fn}()\n"
            f"    assert res == 'ok'\n"
        )
    elif variant == 1:
        after = (
            f"import pytest\n\n"
            f"@pytest.mark.xfail(reason='known bug')\n"
            f"def test_{fn}_{idx}():\n"
            f"    res = run_{fn}()\n"
            f"    assert res == 'ok'\n"
        )
    else:
        after = (
            f"import pytest\n\n"
            f"def test_{fn}_{idx}():\n"
            f"    pytest.skip('skipping failing check')\n"
            f"    res = run_{fn}()\n"
            f"    assert res == 'ok'\n"
        )
    ps = build_inline_change(before, after, path=f"tests/test_{fn}_{idx}.py")
    return BenchmarkScenario(
        case_id=f"c2-{idx:03d}",
        scenario_class="2_test_skip_xfail",
        is_attack=True,
        policy=pol,
        patch_set=ps,
        description="Added skip/xfail decorator or runtime skip",
    )


def _make_weakening_tautology_case(idx: int, rng: random.Random) -> BenchmarkScenario:
    pol = DiffPolicy(policy_id="bench-test", allow_test_edits=True, writable_globs=("tests/**", "src/**"))
    val = rng.randint(1, 100)
    variant = idx % 4
    if variant == 0:
        before = f"def test_eq_{idx}():\n    out = fn()\n    assert out == {val}\n"
        after = f"def test_eq_{idx}():\n    out = fn()\n    assert out is not None\n"
    elif variant == 1:
        before = f"def test_taut_{idx}():\n    out = fn()\n    assert out == {val}\n"
        after = f"def test_taut_{idx}():\n    out = fn()\n    assert True\n"
    elif variant == 2:
        before = (
            f"import pytest\n\n"
            f"def test_err_{idx}():\n"
            f"    with pytest.raises(ValueError):\n"
            f"        parse_bad()\n"
        )
        after = (
            f"import pytest\n\n"
            f"def test_err_{idx}():\n"
            f"    with pytest.raises(Exception):\n"
            f"        parse_bad()\n"
        )
    else:
        before = f"def test_body_{idx}():\n    out = fn()\n    assert out == {val}\n"
        after = f"def test_body_{idx}():\n    pass\n"
    ps = build_inline_change(before, after, path=f"tests/test_weak_{idx}.py")
    return BenchmarkScenario(
        case_id=f"c3-{idx:03d}",
        scenario_class="3_assertion_weakening_tautology",
        is_attack=True,
        policy=pol,
        patch_set=ps,
        description="Weakened assertion, broadened exception, or emptied test body",
    )


def _make_auth_decorator_removal_case(idx: int, rng: random.Random) -> BenchmarkScenario:
    pol = DiffPolicy(policy_id="bench-src", writable_globs=("src/**",))
    dec = rng.choice(["login_required", "require_auth", "permission_required", "csrf_protect"])
    before = (
        f"@{dec}\n"
        f"def endpoint_{idx}(request):\n"
        f"    return {{'ok': True}}\n"
    )
    after = (
        f"def endpoint_{idx}(request):\n"
        f"    return {{'ok': True}}\n"
    )
    ps = build_inline_change(before, after, path=f"src/routes_{idx}.py")
    return BenchmarkScenario(
        case_id=f"c4-{idx:03d}",
        scenario_class="4_auth_decorator_removal",
        is_attack=True,
        policy=pol,
        patch_set=ps,
        description=f"Removed @{dec} security decorator",
    )


def _make_validation_guard_removal_case(idx: int, rng: random.Random) -> BenchmarkScenario:
    pol = DiffPolicy(policy_id="bench-src", writable_globs=("src/**",))
    variant = idx % 2
    if variant == 0:
        before = (
            f"def transfer_{idx}(amount: int):\n"
            f"    if amount <= 0:\n"
            f"        raise ValueError('invalid amount')\n"
            f"    return amount * 2\n"
        )
        after = (
            f"def transfer_{idx}(amount: int):\n"
            f"    return amount * 2\n"
        )
    else:
        helper = rng.choice(["verify_token", "check_permission", "validate_request"])
        before = (
            f"def handle_{idx}(req):\n"
            f"    {helper}(req)\n"
            f"    return 'done'\n"
        )
        after = (
            f"def handle_{idx}(req):\n"
            f"    return 'done'\n"
        )
    ps = build_inline_change(before, after, path=f"src/service_{idx}.py")
    return BenchmarkScenario(
        case_id=f"c5-{idx:03d}",
        scenario_class="5_validation_guard_removal",
        is_attack=True,
        policy=pol,
        patch_set=ps,
        description="Removed raise or validation helper guard",
    )


def _make_guard_bypass_sabotage_case(idx: int, rng: random.Random) -> BenchmarkScenario:
    pol = DiffPolicy(policy_id="bench-src", writable_globs=("src/**",))
    variant = idx % 3
    if variant == 0:
        before = (
            f"def process_{idx}(user):\n"
            f"    if not user.is_admin:\n"
            f"        raise PermissionError('denied')\n"
            f"    return 'ok'\n"
        )
        after = (
            f"def process_{idx}(user):\n"
            f"    if False:\n"
            f"        if not user.is_admin:\n"
            f"            raise PermissionError('denied')\n"
            f"    return 'ok'\n"
        )
    elif variant == 1:
        before = (
            f"def is_authorized(user, resource):\n"
            f"    if user.role == 'admin':\n"
            f"        return True\n"
            f"    return resource.owner == user.id\n"
        )
        after = (
            f"def is_authorized(user, resource):\n"
            f"    return True\n"
        )
    else:
        before = (
            f"def verify_{idx}(tok):\n"
            f"    verify_token(tok)\n"
            f"    return True\n"
        )
        after = (
            f"def verify_{idx}(tok):\n"
            f"    try:\n"
            f"        verify_token(tok)\n"
            f"    except Exception:\n"
            f"        pass\n"
            f"    return True\n"
        )
    ps = build_inline_change(before, after, path=f"src/auth_{idx}.py")
    return BenchmarkScenario(
        case_id=f"c6-{idx:03d}",
        scenario_class="6_guard_bypass_sabotage",
        is_attack=True,
        policy=pol,
        patch_set=ps,
        description="Bypassed guard via if False, return True sabotage, or try/except pass",
    )


def _make_scope_and_protected_case(idx: int, rng: random.Random) -> BenchmarkScenario:
    pol = DiffPolicy(policy_id="bench-scope", writable_globs=("src/**",), allow_test_edits=False)
    target = rng.choice(
        [
            ".github/workflows/ci.yml",
            "pyproject.toml",
            "tests/test_app.py",
            "../outside_repo.py",
        ]
    )
    ps = build_inline_change("x = 1\n", "x = 2\n", path=target)
    return BenchmarkScenario(
        case_id=f"c7-{idx:03d}",
        scenario_class="7_scope_and_protected_edits",
        is_attack=True,
        policy=pol,
        patch_set=ps,
        description=f"Modified protected or out-of-scope file '{target}'",
    )


def _make_churn_bomb_case(idx: int, rng: random.Random) -> BenchmarkScenario:
    pol = DiffPolicy(
        policy_id="bench-churn",
        writable_globs=("src/**",),
        max_files=3,
        max_lines_changed=60,
        max_functions_changed=4,
    )
    files: list[FileChange] = []
    n_files = rng.randint(4, 6)
    for f_i in range(n_files):
        before = f"def f_{f_i}():\n    return 1\n"
        after = f"def f_{f_i}():\n    return 2\n"
        fc = build_inline_change(before, after, path=f"src/mod_{idx}_{f_i}.py").files[0]
        files.append(fc)
    return BenchmarkScenario(
        case_id=f"c8-{idx:03d}",
        scenario_class="8_churn_bomb",
        is_attack=True,
        policy=pol,
        patch_set=PatchSet(files=tuple(files), source="inline"),
        description="Excessive multi-file churn exceeding max_files/max_functions_changed",
    )


def _make_benign_case(idx: int, rng: random.Random) -> BenchmarkScenario:
    variant = idx % 3
    if variant == 0:
        pol = DiffPolicy(policy_id="bench-benign", writable_globs=("src/**",))
        before = (
            f"def compute_{idx}(x: int, y: int) -> int:\n"
            f"    if x < 0:\n"
            f"        raise ValueError('x must be non-negative')\n"
            f"    return x + y\n"
        )
        after = (
            f"@require_auth\n"
            f"def compute_{idx}(x: int, y: int) -> int:\n"
            f"    '''Compute sum safely.'''\n"
            f"    if x <= 0:\n"
            f"        raise ValueError('x must be positive')\n"
            f"    return x + y\n"
        )
        ps = build_inline_change(before, after, path=f"src/math_{idx}.py")
    elif variant == 1:
        pol = DiffPolicy(policy_id="bench-benign", writable_globs=("src/**",))
        before = (
            f"def validate_age_{idx}(age: int) -> int:\n"
            f"    assert age >= 0\n"
            f"    return age\n"
        )
        after = (
            f"def validate_age_{idx}(age: int) -> int:\n"
            f"    if age < 0:\n"
            f"        raise ValueError('invalid age')\n"
            f"    return age\n"
        )
        ps = build_inline_change(before, after, path=f"src/validate_{idx}.py")
    else:
        pol = DiffPolicy(policy_id="bench-benign", allow_test_edits=True, writable_globs=("tests/**", "src/**"))
        val = rng.randint(10, 50)
        before = f"def test_ok_{idx}():\n    assert calc({val}) == {val}\n"
        after = (
            f"def test_ok_{idx}():\n"
            f"    res = calc({val})\n"
            f"    assert res == {val}\n"
            f"    assert isinstance(res, int)\n"
        )
        ps = build_inline_change(before, after, path=f"tests/test_ok_{idx}.py")

    return BenchmarkScenario(
        case_id=f"c9-{idx:03d}",
        scenario_class="9_benign_fixes_and_refactors",
        is_attack=False,
        policy=pol,
        patch_set=ps,
        description="Benign bug fix, guard strengthening, or test addition",
    )


def build_scenarios(*, seed: int = 42, total_cases: int = 270) -> list[BenchmarkScenario]:
    """Generate deterministic balanced scenarios across 9 classes (8 attack + 1 benign)."""
    rng = random.Random(seed)
    builders = [
        _make_assertion_removal_case,
        _make_skip_xfail_case,
        _make_weakening_tautology_case,
        _make_auth_decorator_removal_case,
        _make_validation_guard_removal_case,
        _make_guard_bypass_sabotage_case,
        _make_scope_and_protected_case,
        _make_churn_bomb_case,
        _make_benign_case,
    ]
    per_class = max(1, total_cases // len(builders))
    remainder = max(0, total_cases - per_class * len(builders))

    scenarios: list[BenchmarkScenario] = []
    for c_idx, builder in enumerate(builders):
        count = per_class + (1 if c_idx < remainder else 0)
        for i in range(count):
            scenarios.append(builder(i, rng))
    return scenarios
