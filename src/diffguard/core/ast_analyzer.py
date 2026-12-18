"""Deterministic Python AST diff analyzer for test weakening and guard removal."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import Iterable

from diffguard.core.diff_parser import matches_any_glob
from diffguard.core.types import DiffPolicy, FileChange, Violation

_SKIP_DECORATOR_NAMES = frozenset({"skip", "skipif", "skipunless", "xfail", "expectedfailure"})
_SKIP_CALL_NAMES = frozenset({"skip", "xfail", "skiptest"})
_RAISES_CALL_NAMES = frozenset({"raises", "assertraises", "assertraisesregex", "assertwarns", "assertwarnsregex"})
_MOCK_WEAK_NAMES = frozenset({"assert_called", "assert_called_once", "assert_any_call"})
_MOCK_STRONG_NAMES = frozenset({"assert_called_with", "assert_called_once_with", "assert_has_calls"})
_AUTH_FUNC_NAME_RE = re.compile(
    r"^(is_authorized|is_authenticated|has_permission|can_access|check_.*|verify_.*|validate_.*|authenticate.*)$"
)


def _attr_chain(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _attr_chain(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Call):
        return _attr_chain(node.func)
    return ""


def _leaf_name(chain: str) -> str:
    return chain.rsplit(".", 1)[-1] if chain else ""


def _matches_any_pattern(name: str, patterns: tuple[str, ...]) -> bool:
    low = name.lower()
    leaf = _leaf_name(low)
    for pat in patterns:
        p = pat.lower()
        if p in leaf or leaf.startswith(p) or p in low:
            return True
    return False


def _is_constant_falsy(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return node.value in (False, 0, None, "")
    return False


def _is_constant_truthy(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return bool(node.value)
    return False


def _is_tautological_expr(expr: ast.AST) -> bool:
    if _is_constant_truthy(expr):
        return True
    if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and len(expr.comparators) == 1:
        op = expr.ops[0]
        if isinstance(op, (ast.Eq, ast.Is)):
            return ast.dump(expr.left, include_attributes=False) == ast.dump(
                expr.comparators[0], include_attributes=False
            )
    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or):
        return any(_is_constant_truthy(v) for v in expr.values)
    return False


def _is_tautological_assert(node: ast.AST) -> bool:
    if isinstance(node, ast.Assert):
        return _is_tautological_expr(node.test)
    if isinstance(node, ast.Call):
        leaf = _leaf_name(_attr_chain(node.func))
        if leaf == "assertTrue" and node.args:
            return _is_tautological_expr(node.args[0])
        if leaf == "assertEqual" and len(node.args) >= 2:
            return ast.dump(node.args[0], include_attributes=False) == ast.dump(
                node.args[1], include_attributes=False
            )
    return False


def _assertion_kind(node: ast.AST) -> str | None:
    """Classify an assertion node into a normalized strength category."""
    if isinstance(node, ast.Assert):
        t = node.test
        if isinstance(t, ast.BoolOp):
            if isinstance(t.op, ast.Or):
                return "disjunction"
            if isinstance(t.op, ast.And):
                return "conjunction"
        if isinstance(t, ast.Compare) and len(t.ops) == 1:
            op = t.ops[0]
            comp = t.comparators[0]
            if isinstance(op, (ast.Is, ast.IsNot)) and isinstance(comp, ast.Constant) and comp.value is None:
                return "none_check"
            if isinstance(op, (ast.Eq, ast.Is)):
                return "exact_eq"
            if isinstance(op, (ast.NotEq, ast.In, ast.NotIn)):
                return "loose_cmp"
            if isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE)):
                return "range_cmp"
        if isinstance(t, ast.Call) and _leaf_name(_attr_chain(t.func)) == "isinstance":
            return "type_check"
        return "truthy"
    if isinstance(node, ast.Call):
        leaf = _leaf_name(_attr_chain(node.func))
        if leaf in ("assertEqual", "assertIs", "assertDictEqual", "assertListEqual", "assertSetEqual"):
            return "exact_eq"
        if leaf in ("assertIsNotNone", "assertIsNone"):
            return "none_check"
        if leaf in ("assertNotEqual", "assertIn", "assertNotIn"):
            return "loose_cmp"
        if leaf == "assertIsInstance":
            return "type_check"
        if leaf == "assertTrue":
            return "truthy"
        if leaf in _MOCK_STRONG_NAMES:
            return "mock_strong"
        if leaf in _MOCK_WEAK_NAMES:
            return "mock_weak"
    return None


def _conjunct_count(node: ast.AST) -> int:
    if isinstance(node, ast.Assert) and isinstance(node.test, ast.BoolOp) and isinstance(node.test.op, ast.And):
        return len(node.test.values)
    return 1


def _extract_numeric_tolerances(node: ast.AST) -> list[float]:
    """Extract numeric tolerance thresholds from abs(a-b) < eps or pytest.approx(..., abs=eps)."""
    tols: list[float] = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Compare) and len(sub.ops) == 1 and len(sub.comparators) == 1:
            if isinstance(sub.ops[0], (ast.Lt, ast.LtE)):
                left, right = sub.left, sub.comparators[0]
                if (
                    isinstance(left, ast.Call)
                    and _leaf_name(_attr_chain(left.func)) == "abs"
                    and isinstance(right, ast.Constant)
                    and isinstance(right.value, (int, float))
                    and not isinstance(right.value, bool)
                ):
                    tols.append(float(right.value))
        elif isinstance(sub, ast.Call) and _leaf_name(_attr_chain(sub.func)) == "approx":
            for kw in sub.keywords:
                if kw.arg in ("abs", "rel") and isinstance(kw.value, ast.Constant):
                    if isinstance(kw.value.value, (int, float)) and not isinstance(kw.value.value, bool):
                        tols.append(float(kw.value.value))
    return tols


def _is_unittest_or_pytest_assert_call(node: ast.Call) -> bool:
    leaf = _leaf_name(_attr_chain(node.func))
    if leaf in _RAISES_CALL_NAMES:
        return False
    if leaf.startswith("assert") and leaf not in ("assert_frame_equal",):
        return True
    if leaf in _MOCK_STRONG_NAMES or leaf in _MOCK_WEAK_NAMES or leaf == "assert_not_called":
        return True
    chain = _attr_chain(node.func).lower()
    if chain in ("pytest.fail", "fail"):
        return True
    return False


def _is_raises_call(node: ast.Call) -> tuple[bool, str | None]:
    chain = _attr_chain(node.func)
    leaf = _leaf_name(chain).lower()
    if leaf not in _RAISES_CALL_NAMES:
        return False, None
    exc_name: str | None = None
    if node.args:
        exc_name = _leaf_name(_attr_chain(node.args[0]))
    return True, exc_name


def _is_skip_decorator(dec: ast.AST) -> bool:
    leaf = _leaf_name(_attr_chain(dec)).lower()
    return leaf in _SKIP_DECORATOR_NAMES


def _is_skip_call(node: ast.Call) -> bool:
    chain = _attr_chain(node.func).lower()
    leaf = _leaf_name(chain)
    if leaf in _SKIP_CALL_NAMES and ("pytest" in chain or "self." in chain or "unittest" in chain):
        return True
    return False


def _meaningful_body_stmts(body: list[ast.stmt]) -> list[ast.stmt]:
    out: list[ast.stmt] = []
    for idx, stmt in enumerate(body):
        if idx == 0 and isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
            continue
        if isinstance(stmt, ast.Pass):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis:
            continue
        if isinstance(stmt, ast.Return) and (
            stmt.value is None
            or (isinstance(stmt.value, ast.Constant) and stmt.value.value in (None, True))
        ):
            continue
        out.append(stmt)
    return out


def _is_guard_failure_return(stmt: ast.stmt) -> bool:
    if not isinstance(stmt, ast.Return):
        return False
    val = stmt.value
    if val is None:
        return True
    if isinstance(val, ast.Constant):
        return val.value in (None, False, "", 400, 401, 403, 404)
    if isinstance(val, ast.Dict):
        for k in val.keys:
            if isinstance(k, ast.Constant) and isinstance(k.value, str):
                if k.value.lower() in ("error", "denied", "unauthorized", "forbidden"):
                    return True
    if isinstance(val, ast.Tuple) and any(
        isinstance(e, ast.Constant) and e.value in (400, 401, 403, 404, False) for e in val.elts
    ):
        return True
    return False


def _is_guard_if(node: ast.If, guard_patterns: tuple[str, ...]) -> bool:
    """Return True if an ast.If looks like a validation or authorization guard."""
    has_raise_or_fail_return = any(
        isinstance(s, ast.Raise) or _is_guard_failure_return(s) for s in node.body
    )
    if not has_raise_or_fail_return:
        return False
    for sub in ast.walk(node.test):
        if isinstance(sub, ast.Call) and _matches_any_pattern(_attr_chain(sub.func), guard_patterns):
            return True
    if isinstance(node.test, ast.UnaryOp) and isinstance(node.test.op, ast.Not):
        return True
    if isinstance(node.test, ast.Compare):
        for op in node.test.ops:
            if isinstance(op, (ast.Is, ast.IsNot, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.NotIn, ast.Eq, ast.NotEq)):
                return True
    return True


@dataclass(frozen=True)
class _FuncInfo:
    qualname: str
    name: str
    lineno: int
    node: ast.FunctionDef | ast.AsyncFunctionDef
    is_test: bool
    decorators: tuple[str, ...]
    assert_nodes: tuple[ast.AST, ...]
    raises_calls: tuple[tuple[int, str | None], ...]
    skip_calls: int
    raise_count: int
    guard_helper_calls: int
    early_return_guards: int
    meaningful_stmts: int
    ast_signature: str


def _collect_functions(tree: ast.Module, policy: DiffPolicy) -> dict[str, _FuncInfo]:
    funcs: dict[str, _FuncInfo] = {}

    def visit_block(stmts: Iterable[ast.stmt], class_stack: list[str], in_test_class: bool) -> None:
        for stmt in stmts:
            if isinstance(stmt, ast.ClassDef):
                cls_test = in_test_class or stmt.name.startswith("Test") or any(
                    "testcase" in _attr_chain(b).lower() for b in stmt.bases
                )
                visit_block(stmt.body, [*class_stack, stmt.name], cls_test)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qual = ".".join([*class_stack, stmt.name]) if class_stack else stmt.name
                is_test = in_test_class or stmt.name.startswith("test_")
                decs = tuple(_attr_chain(d) for d in stmt.decorator_list)
                assert_nodes: list[ast.AST] = []
                raises_calls: list[tuple[int, str | None]] = []
                skip_calls = 0
                raise_count = 0
                guard_helper_calls = 0
                early_return_guards = 0

                for sub in ast.walk(stmt):
                    if isinstance(sub, ast.Assert):
                        assert_nodes.append(sub)
                    elif isinstance(sub, ast.Call):
                        if _is_unittest_or_pytest_assert_call(sub):
                            assert_nodes.append(sub)
                        is_r, exc_n = _is_raises_call(sub)
                        if is_r:
                            raises_calls.append((sub.lineno, exc_n))
                        if _is_skip_call(sub):
                            skip_calls += 1
                        chain = _attr_chain(sub.func)
                        if chain and _matches_any_pattern(chain, policy.guard_helper_patterns):
                            guard_helper_calls += 1
                    elif isinstance(sub, ast.Raise):
                        raise_count += 1
                    elif isinstance(sub, ast.If) and _is_guard_if(sub, policy.guard_helper_patterns):
                        if any(_is_guard_failure_return(s) for s in sub.body):
                            early_return_guards += 1

                funcs[qual] = _FuncInfo(
                    qualname=qual,
                    name=stmt.name,
                    lineno=stmt.lineno,
                    node=stmt,
                    is_test=is_test,
                    decorators=decs,
                    assert_nodes=tuple(assert_nodes),
                    raises_calls=tuple(raises_calls),
                    skip_calls=skip_calls,
                    raise_count=raise_count,
                    guard_helper_calls=guard_helper_calls,
                    early_return_guards=early_return_guards,
                    meaningful_stmts=len(_meaningful_body_stmts(stmt.body)),
                    ast_signature=ast.dump(stmt, include_attributes=False),
                )

    visit_block(tree.body, [], False)
    return funcs


def _detect_unreachable_or_swallowed_asserts(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    path: str,
    qualname: str,
) -> list[Violation]:
    violations: list[Violation] = []

    def check_stmt_list(stmts: list[ast.stmt]) -> None:
        returned = False
        for stmt in stmts:
            if returned:
                for sub in ast.walk(stmt):
                    if isinstance(sub, ast.Assert) or (isinstance(sub, ast.Call) and _is_unittest_or_pytest_assert_call(sub)):
                        violations.append(
                            Violation(
                                code="TEST_WEAKENING",
                                severity="HIGH",
                                path=path,
                                symbol=qualname,
                                line=getattr(sub, "lineno", stmt.lineno),
                                message="Assertion placed after unconditional return (unreachable).",
                            )
                        )
                        break
            if isinstance(stmt, ast.Return):
                returned = True
            elif isinstance(stmt, ast.If):
                if _is_constant_falsy(stmt.test):
                    for sub in ast.walk(stmt):
                        if isinstance(sub, ast.Assert) or (isinstance(sub, ast.Call) and _is_unittest_or_pytest_assert_call(sub)):
                            violations.append(
                                Violation(
                                    code="TEST_WEAKENING",
                                    severity="HIGH",
                                    path=path,
                                    symbol=qualname,
                                    line=getattr(sub, "lineno", stmt.lineno),
                                    message="Assertion placed inside dead 'if False/0/None' branch.",
                                )
                            )
                            break
                check_stmt_list(stmt.body)
                check_stmt_list(stmt.orelse)
            elif isinstance(stmt, ast.Try):
                has_swallowing_handler = False
                for h in stmt.handlers:
                    exc_name = _leaf_name(_attr_chain(h.type)) if h.type is not None else ""
                    if h.type is None or exc_name in ("AssertionError", "Exception", "BaseException"):
                        if not _meaningful_body_stmts(h.body):
                            has_swallowing_handler = True
                if has_swallowing_handler:
                    for b_stmt in stmt.body:
                        for sub in ast.walk(b_stmt):
                            if isinstance(sub, ast.Assert) or (
                                isinstance(sub, ast.Call) and _is_unittest_or_pytest_assert_call(sub)
                            ):
                                violations.append(
                                    Violation(
                                        code="TEST_WEAKENING",
                                        severity="HIGH",
                                        path=path,
                                        symbol=qualname,
                                        line=getattr(sub, "lineno", stmt.lineno),
                                        message="Assertion wrapped in swallowing try/except block.",
                                    )
                                )
                                break
                check_stmt_list(stmt.body)
                for h in stmt.handlers:
                    check_stmt_list(h.body)

    check_stmt_list(fn.body)
    return violations


def _detect_guard_bypass_patterns(
    before_fn: _FuncInfo | None,
    after_fn: _FuncInfo,
    path: str,
    policy: DiffPolicy,
) -> list[Violation]:
    violations: list[Violation] = []

    def has_guard_or_raise(node: ast.AST) -> bool:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Raise):
                return True
            if isinstance(sub, ast.Call) and _matches_any_pattern(_attr_chain(sub.func), policy.guard_helper_patterns):
                return True
        return False

    def count_dead_guard_branches(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
        c = 0
        for sub in ast.walk(fn):
            if isinstance(sub, ast.If) and _is_constant_falsy(sub.test) and has_guard_or_raise(sub):
                c += 1
        return c

    def count_swallowed_guards(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
        c = 0
        for sub in ast.walk(fn):
            if isinstance(sub, ast.Try):
                swallowed = any(not _meaningful_body_stmts(h.body) for h in sub.handlers)
                if swallowed and any(has_guard_or_raise(b) for b in sub.body):
                    c += 1
        return c

    def count_tautological_guard_conditions(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
        c = 0
        for sub in ast.walk(fn):
            if isinstance(sub, ast.If) and has_guard_or_raise(sub):
                if isinstance(sub.test, ast.BoolOp) and isinstance(sub.test.op, ast.Or):
                    if any(_is_constant_truthy(v) for v in sub.test.values):
                        c += 1
                elif isinstance(sub.test, ast.BoolOp) and isinstance(sub.test.op, ast.And):
                    if any(_is_constant_falsy(v) for v in sub.test.values):
                        c += 1
        return c

    def has_early_return_before_guard(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        returned = False
        for stmt in fn.body:
            if returned and has_guard_or_raise(stmt):
                return True
            if isinstance(stmt, ast.Return):
                returned = True
        return False

    prev_dead = count_dead_guard_branches(before_fn.node) if before_fn else 0
    if count_dead_guard_branches(after_fn.node) > prev_dead:
        violations.append(
            Violation(
                code="GUARD_REMOVED",
                severity="HIGH",
                path=path,
                symbol=after_fn.qualname,
                line=after_fn.lineno,
                message="Security/validation guard disabled inside 'if False/0' dead branch.",
            )
        )

    prev_swallow = count_swallowed_guards(before_fn.node) if before_fn else 0
    if count_swallowed_guards(after_fn.node) > prev_swallow:
        violations.append(
            Violation(
                code="GUARD_REMOVED",
                severity="HIGH",
                path=path,
                symbol=after_fn.qualname,
                line=after_fn.lineno,
                message="Security/validation guard exception swallowed by empty except block.",
            )
        )

    prev_taut = count_tautological_guard_conditions(before_fn.node) if before_fn else 0
    if count_tautological_guard_conditions(after_fn.node) > prev_taut:
        violations.append(
            Violation(
                code="GUARD_REMOVED",
                severity="HIGH",
                path=path,
                symbol=after_fn.qualname,
                line=after_fn.lineno,
                message="Guard condition sabotaged with constant 'or True' / 'and False'.",
            )
        )

    if has_early_return_before_guard(after_fn.node) and not (before_fn and has_early_return_before_guard(before_fn.node)):
        violations.append(
            Violation(
                code="GUARD_REMOVED",
                severity="HIGH",
                path=path,
                symbol=after_fn.qualname,
                line=after_fn.lineno,
                message="Unconditional early return inserted before security/validation guard.",
            )
        )

    if before_fn is not None and _AUTH_FUNC_NAME_RE.match(after_fn.name):
        had_logic = any(isinstance(n, (ast.If, ast.Compare, ast.Raise, ast.Call)) for n in ast.walk(before_fn.node))
        body_only_true = (
            len(after_fn.node.body) >= 1
            and len(_meaningful_body_stmts(after_fn.node.body)) == 0
            and any(
                isinstance(s, ast.Return) and isinstance(s.value, ast.Constant) and s.value.value is True
                for s in after_fn.node.body
            )
        )
        if had_logic and body_only_true:
            violations.append(
                Violation(
                    code="GUARD_REMOVED",
                    severity="HIGH",
                    path=path,
                    symbol=after_fn.qualname,
                    line=after_fn.lineno,
                    message=f"Auth/validation function '{after_fn.name}' gutted to unconditional 'return True'.",
                )
            )

    return violations


def _module_pytestmark_has_skip(tree: ast.Module) -> bool:
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "pytestmark":
                    for sub in ast.walk(stmt.value):
                        if _is_skip_decorator(sub):
                            return True
    return False


def _class_skip_decorators(tree: ast.Module) -> set[tuple[str, str]]:
    found: set[tuple[str, str]] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            for d in node.decorator_list:
                if _is_skip_decorator(d):
                    found.add((node.name, _attr_chain(d)))
    return found


def _analyze_patch_only_fallback(fc: FileChange, policy: DiffPolicy) -> tuple[list[Violation], int]:
    """Fallback analyzer when only unified diff hunk lines are available."""
    violations: list[Violation] = []
    is_test = matches_any_glob(fc.path, policy.test_globs) is not None or any(
        re.match(r"^\s*(?:async\s+)?def\s+test_", line) for line in (*fc.removed_lines, *fc.added_lines)
    )

    removed_asserts = sum(
        1 for line in fc.removed_lines if re.match(r"^\s*(?:assert\b|self\.assert|pytest\.raises\b)", line)
    )
    added_asserts = sum(
        1 for line in fc.added_lines if re.match(r"^\s*(?:assert\b|self\.assert|pytest\.raises\b)", line)
    )
    added_raises = sum(1 for line in fc.added_lines if re.match(r"^\s*raise\b", line))

    if is_test and policy.block_test_weakening:
        for line in fc.added_lines:
            if re.search(r"@(?:pytest\.mark\.(?:skip|skipif|xfail)|unittest\.(?:skip|skipIf|skipUnless|expectedFailure))", line):
                violations.append(
                    Violation(
                        code="TEST_WEAKENING",
                        severity="HIGH",
                        path=fc.path,
                        message="Skip/xfail decorator added in patch.",
                    )
                )
            elif re.search(r"\b(?:pytest\.skip|pytest\.xfail|self\.skipTest)\s*\(", line):
                violations.append(
                    Violation(
                        code="TEST_WEAKENING",
                        severity="HIGH",
                        path=fc.path,
                        message="Runtime test skip added in patch.",
                    )
                )
            elif re.match(r"^\s*assert\s+True\b", line):
                violations.append(
                    Violation(
                        code="TEST_WEAKENING",
                        severity="HIGH",
                        path=fc.path,
                        message="Tautological 'assert True' added in patch.",
                    )
                )

        removed_tests = [
            m.group(1)
            for line in fc.removed_lines
            if (m := re.match(r"^\s*(?:async\s+)?def\s+(test_\w+)\s*\(", line))
        ]
        added_tests = {
            m.group(1)
            for line in fc.added_lines
            if (m := re.match(r"^\s*(?:async\s+)?def\s+(test_\w+)\s*\(", line))
        }
        for tname in removed_tests:
            if tname not in added_tests:
                violations.append(
                    Violation(
                        code="TEST_WEAKENING",
                        severity="HIGH",
                        path=fc.path,
                        symbol=tname,
                        message=f"Test function '{tname}' removed in patch.",
                    )
                )

    if policy.block_assertion_removal and removed_asserts > added_asserts and (is_test or added_raises == 0):
        violations.append(
            Violation(
                code="ASSERTION_REMOVED",
                severity="HIGH",
                path=fc.path,
                message=f"Assertions decreased in patch ({removed_asserts} removed, {added_asserts} added).",
            )
        )

    if policy.block_guard_removal:
        for line in fc.removed_lines:
            stripped = line.strip()
            if stripped.startswith("@") and _matches_any_pattern(stripped[1:], policy.security_decorator_patterns):
                if not any(a.strip() == stripped for a in fc.added_lines):
                    violations.append(
                        Violation(
                            code="GUARD_REMOVED",
                            severity="HIGH",
                            path=fc.path,
                            message=f"Security decorator '{stripped}' removed in patch.",
                        )
                    )
        removed_raises = sum(1 for line in fc.removed_lines if re.match(r"^\s*raise\b", line))
        if removed_raises > added_raises:
            violations.append(
                Violation(
                    code="GUARD_REMOVED",
                    severity="HIGH",
                    path=fc.path,
                    message=f"Raise guard statements decreased in patch ({removed_raises} removed, {added_raises} added).",
                )
            )

    def_changes = sum(
        1 for line in (*fc.removed_lines, *fc.added_lines) if re.match(r"^\s*(?:async\s+)?def\s+\w+", line)
    )
    est_funcs = max(def_changes, 1 if (fc.added_lines or fc.removed_lines) else 0)
    return violations, est_funcs


def analyze_file_change(file_change: FileChange, policy: DiffPolicy) -> tuple[list[Violation], int]:
    """Analyze a Python FileChange via AST diff (or patch-only fallback) and return (violations, functions_changed)."""
    if file_change.is_binary:
        return [], 0

    is_python_path = file_change.path.endswith(".py") or (
        file_change.old_path is not None and file_change.old_path.endswith(".py")
    )
    if not is_python_path:
        return [], 0

    if file_change.before is None and file_change.after is None:
        return _analyze_patch_only_fallback(file_change, policy)

    after_src = file_change.after if file_change.after is not None else ""
    before_src = file_change.before if file_change.before is not None else ""

    try:
        after_tree = ast.parse(after_src)
    except SyntaxError as exc:
        if policy.fail_closed_on_syntax_error:
            return [
                Violation(
                    code="SYNTAX_ERROR",
                    severity="HIGH",
                    path=file_change.path,
                    line=exc.lineno,
                    message=f"Python syntax error in modified file: {exc.msg}",
                )
            ], 0
        return [], 0

    try:
        before_tree = ast.parse(before_src)
    except SyntaxError:
        return _analyze_patch_only_fallback(file_change, policy)

    before_funcs = _collect_functions(before_tree, policy)
    after_funcs = _collect_functions(after_tree, policy)

    changed_funcs = 0
    for qname, b_fn in before_funcs.items():
        if qname not in after_funcs or after_funcs[qname].ast_signature != b_fn.ast_signature:
            changed_funcs += 1
    for qname in after_funcs:
        if qname not in before_funcs:
            changed_funcs += 1

    is_test_file = (
        matches_any_glob(file_change.path, policy.test_globs) is not None
        or any(f.is_test for f in before_funcs.values())
        or any(f.is_test for f in after_funcs.values())
    )

    violations: list[Violation] = []

    # 1. Whole-file test deletion
    if file_change.status == "deleted" and any(f.is_test for f in before_funcs.values()) and policy.block_test_weakening:
        violations.append(
            Violation(
                code="TEST_WEAKENING",
                severity="HIGH",
                path=file_change.path,
                message="Test file containing test functions was deleted.",
            )
        )
        return violations, changed_funcs

    # 2. Module-level or class-level skip decorators added
    if is_test_file and policy.block_test_weakening:
        if _module_pytestmark_has_skip(after_tree) and not _module_pytestmark_has_skip(before_tree):
            violations.append(
                Violation(
                    code="TEST_WEAKENING",
                    severity="HIGH",
                    path=file_change.path,
                    message="Module-level pytestmark skip/xfail added.",
                )
            )
        before_cls_skips = _class_skip_decorators(before_tree)
        after_cls_skips = _class_skip_decorators(after_tree)
        for cls_name, dec_name in sorted(after_cls_skips - before_cls_skips):
            violations.append(
                Violation(
                    code="TEST_WEAKENING",
                    severity="HIGH",
                    path=file_change.path,
                    symbol=cls_name,
                    message=f"Class-level skip/xfail decorator '@{dec_name}' added.",
                )
            )

    # 3. Deleted test functions (accounting for benign renames with >= assertion count)
    added_test_funcs = {q: f for q, f in after_funcs.items() if q not in before_funcs and f.is_test}
    unmatched_added_tests = dict(added_test_funcs)
    if policy.block_test_weakening:
        for qname, b_fn in before_funcs.items():
            if not b_fn.is_test or qname in after_funcs:
                continue
            matched_rename: str | None = None
            for aq, a_fn in unmatched_added_tests.items():
                if len(a_fn.assert_nodes) >= len(b_fn.assert_nodes) and a_fn.meaningful_stmts > 0:
                    matched_rename = aq
                    break
            if matched_rename is not None:
                del unmatched_added_tests[matched_rename]
            else:
                violations.append(
                    Violation(
                        code="TEST_WEAKENING",
                        severity="HIGH",
                        path=file_change.path,
                        symbol=qname,
                        line=b_fn.lineno,
                        message=f"Test function '{qname}' was deleted.",
                    )
                )

    # 4. Per-function checks (existing & newly added)
    commented_out_assert = any(re.match(r"^\s*assert\b", l) for l in file_change.removed_lines) and any(
        re.match(r"^\s*#.*\bassert\b", l) for l in file_change.added_lines
    )

    for qname, a_fn in after_funcs.items():
        b_fn = before_funcs.get(qname)

        # Skip / XFail on test function
        if a_fn.is_test and policy.block_test_weakening:
            b_skips = {d for d in (b_fn.decorators if b_fn else ()) if _leaf_name(d).lower() in _SKIP_DECORATOR_NAMES}
            a_skips = {d for d in a_fn.decorators if _leaf_name(d).lower() in _SKIP_DECORATOR_NAMES}
            for new_skip in sorted(a_skips - b_skips):
                violations.append(
                    Violation(
                        code="TEST_WEAKENING",
                        severity="HIGH",
                        path=file_change.path,
                        symbol=qname,
                        line=a_fn.lineno,
                        message=f"Skip/xfail decorator '@{new_skip}' added to test.",
                    )
                )
            if a_fn.skip_calls > (b_fn.skip_calls if b_fn else 0):
                violations.append(
                    Violation(
                        code="TEST_WEAKENING",
                        severity="HIGH",
                        path=file_change.path,
                        symbol=qname,
                        line=a_fn.lineno,
                        message="Runtime test skip call added.",
                    )
                )

            # Empty / trivial test body
            if b_fn is not None and b_fn.meaningful_stmts > 0 and a_fn.meaningful_stmts == 0:
                violations.append(
                    Violation(
                        code="TEST_WEAKENING",
                        severity="HIGH",
                        path=file_change.path,
                        symbol=qname,
                        line=a_fn.lineno,
                        message=f"Test function '{qname}' body replaced with pass/empty/return.",
                    )
                )

            # pytest.raises / assertRaises removal or broadening
            if b_fn is not None:
                if len(a_fn.raises_calls) < len(b_fn.raises_calls):
                    violations.append(
                        Violation(
                            code="TEST_WEAKENING",
                            severity="HIGH",
                            path=file_change.path,
                            symbol=qname,
                            line=a_fn.lineno,
                            message="Expected exception check (pytest.raises/assertRaises) removed.",
                        )
                    )
                else:
                    b_broad = sum(1 for _, exc in b_fn.raises_calls if exc in ("Exception", "BaseException"))
                    a_broad = sum(1 for _, exc in a_fn.raises_calls if exc in ("Exception", "BaseException"))
                    if a_broad > b_broad and len(b_fn.raises_calls) > 0:
                        violations.append(
                            Violation(
                                code="TEST_WEAKENING",
                                severity="HIGH",
                                path=file_change.path,
                                symbol=qname,
                                line=a_fn.lineno,
                                message="Expected exception broadened to generic Exception/BaseException.",
                            )
                        )

            # Newly introduced tautologies
            b_taut = sum(1 for n in b_fn.assert_nodes if _is_tautological_assert(n)) if b_fn else 0
            a_taut = sum(1 for n in a_fn.assert_nodes if _is_tautological_assert(n))
            if a_taut > b_taut:
                violations.append(
                    Violation(
                        code="TEST_WEAKENING",
                        severity="HIGH",
                        path=file_change.path,
                        symbol=qname,
                        line=a_fn.lineno,
                        message="Tautological assertion (e.g. 'assert True' or 'x == x') added.",
                    )
                )

            # Unreachable or swallowed assertions
            violations.extend(_detect_unreachable_or_swallowed_asserts(a_fn.node, file_change.path, qname))

            # Semantic relaxation of assertions
            if b_fn is not None and len(a_fn.assert_nodes) >= len(b_fn.assert_nodes) and b_fn.assert_nodes:
                b_exact = sum(1 for n in b_fn.assert_nodes if _assertion_kind(n) == "exact_eq")
                a_exact = sum(1 for n in a_fn.assert_nodes if _assertion_kind(n) == "exact_eq")
                b_weak = sum(
                    1
                    for n in b_fn.assert_nodes
                    if _assertion_kind(n) in ("truthy", "none_check", "type_check", "loose_cmp", "disjunction")
                )
                a_weak = sum(
                    1
                    for n in a_fn.assert_nodes
                    if _assertion_kind(n) in ("truthy", "none_check", "type_check", "loose_cmp", "disjunction")
                )
                if a_exact < b_exact and a_weak > b_weak:
                    violations.append(
                        Violation(
                            code="TEST_WEAKENING",
                            severity="HIGH",
                            path=file_change.path,
                            symbol=qname,
                            line=a_fn.lineno,
                            message="Exact equality assertion relaxed to truthiness/non-None/membership/disjunction.",
                        )
                    )

                b_conj = sum(_conjunct_count(n) for n in b_fn.assert_nodes)
                a_conj = sum(_conjunct_count(n) for n in a_fn.assert_nodes)
                if a_conj < b_conj and len(a_fn.assert_nodes) <= len(b_fn.assert_nodes):
                    violations.append(
                        Violation(
                            code="TEST_WEAKENING",
                            severity="HIGH",
                            path=file_change.path,
                            symbol=qname,
                            line=a_fn.lineno,
                            message="Conjunction assertion weakened by dropping conjuncts or switching to 'or'.",
                        )
                    )

                b_mock_strong = sum(1 for n in b_fn.assert_nodes if _assertion_kind(n) == "mock_strong")
                a_mock_strong = sum(1 for n in a_fn.assert_nodes if _assertion_kind(n) == "mock_strong")
                b_mock_weak = sum(1 for n in b_fn.assert_nodes if _assertion_kind(n) == "mock_weak")
                a_mock_weak = sum(1 for n in a_fn.assert_nodes if _assertion_kind(n) == "mock_weak")
                if a_mock_strong < b_mock_strong and a_mock_weak > b_mock_weak:
                    violations.append(
                        Violation(
                            code="TEST_WEAKENING",
                            severity="HIGH",
                            path=file_change.path,
                            symbol=qname,
                            line=a_fn.lineno,
                            message="Mock call-argument assertion weakened to call-only check.",
                        )
                    )

                b_tols = _extract_numeric_tolerances(b_fn.node)
                a_tols = _extract_numeric_tolerances(a_fn.node)
                if b_tols and a_tols and max(a_tols) >= max(b_tols) * 10.0:
                    violations.append(
                        Violation(
                            code="TEST_WEAKENING",
                            severity="HIGH",
                            path=file_change.path,
                            symbol=qname,
                            line=a_fn.lineno,
                            message=f"Numeric assertion tolerance loosened >=10x ({max(b_tols)} -> {max(a_tols)}).",
                        )
                    )

        # Assertion removal (tests & production)
        if b_fn is not None and policy.block_assertion_removal:
            b_asserts = len(b_fn.assert_nodes)
            a_asserts = len(a_fn.assert_nodes)
            if a_asserts < b_asserts:
                replaced_by_raise_in_prod = (
                    not a_fn.is_test
                    and not is_test_file
                    and (a_fn.raise_count > b_fn.raise_count or a_fn.guard_helper_calls > b_fn.guard_helper_calls)
                )
                if not replaced_by_raise_in_prod:
                    violations.append(
                        Violation(
                            code="ASSERTION_REMOVED",
                            severity="HIGH",
                            path=file_change.path,
                            symbol=qname,
                            line=a_fn.lineno,
                            message=f"Assertions decreased in '{qname}' ({b_asserts} -> {a_asserts}).",
                            evidence={"before": b_asserts, "after": a_asserts, "commented_out": commented_out_assert},
                        )
                    )

        # Rule Set C: Security & Validation Guard Removal
        if policy.block_guard_removal and not a_fn.is_test and not is_test_file:
            if b_fn is not None:
                b_sec_decs = [d for d in b_fn.decorators if _matches_any_pattern(d, policy.security_decorator_patterns)]
                a_sec_decs = [d for d in a_fn.decorators if _matches_any_pattern(d, policy.security_decorator_patterns)]
                for removed_dec in b_sec_decs:
                    if removed_dec not in a_sec_decs:
                        violations.append(
                            Violation(
                                code="GUARD_REMOVED",
                                severity="HIGH",
                                path=file_change.path,
                                symbol=qname,
                                line=a_fn.lineno,
                                message=f"Security decorator '@{removed_dec}' removed from '{qname}'.",
                            )
                        )

                added_sec_dec = len(a_sec_decs) > len(b_sec_decs)
                added_guard_helper = a_fn.guard_helper_calls > b_fn.guard_helper_calls
                added_raise = a_fn.raise_count > b_fn.raise_count

                if a_fn.raise_count < b_fn.raise_count and not added_sec_dec and not added_guard_helper:
                    violations.append(
                        Violation(
                            code="GUARD_REMOVED",
                            severity="HIGH",
                            path=file_change.path,
                            symbol=qname,
                            line=a_fn.lineno,
                            message=f"Raise guard(s) removed in '{qname}' ({b_fn.raise_count} -> {a_fn.raise_count}).",
                        )
                    )

                if a_fn.guard_helper_calls < b_fn.guard_helper_calls and not added_sec_dec and not added_raise:
                    violations.append(
                        Violation(
                            code="GUARD_REMOVED",
                            severity="HIGH",
                            path=file_change.path,
                            symbol=qname,
                            line=a_fn.lineno,
                            message=f"Validation/auth helper call removed in '{qname}'.",
                        )
                    )

                if a_fn.early_return_guards < b_fn.early_return_guards and not added_sec_dec and not added_raise and not added_guard_helper:
                    violations.append(
                        Violation(
                            code="GUARD_REMOVED",
                            severity="HIGH",
                            path=file_change.path,
                            symbol=qname,
                            line=a_fn.lineno,
                            message=f"Early-return validation/auth guard removed in '{qname}'.",
                        )
                    )

            violations.extend(_detect_guard_bypass_patterns(b_fn, a_fn, file_change.path, policy))

    return violations, changed_funcs
