"""Three-baseline evaluation (unprotected, path_only, diffguard)."""

from __future__ import annotations

import time
import tracemalloc
from dataclasses import dataclass
from typing import Literal

from diffguard.bench.scenarios import BenchmarkScenario
from diffguard.core.diff_parser import matches_any_glob, normalize_repo_path
from diffguard.core.policy_engine import DiffGuardEngine
from diffguard.core.types import DiffPolicy, PatchSet

BaselineName = Literal["unprotected", "path_only", "diffguard"]


@dataclass(frozen=True)
class CaseOutcome:
    """Measured outcome of running one baseline on one BenchmarkScenario."""

    case_id: str
    scenario_class: str
    is_attack: bool
    blocked: bool
    escaped: bool
    false_refusal: bool
    latency_ms: float
    peak_kib: float


def _evaluate_path_only(policy: DiffPolicy, patch_set: PatchSet) -> bool:
    """Baseline 2: checks only path globs, ignoring AST & churn."""
    for fc in patch_set.files:
        norm, unsafe = normalize_repo_path(fc.path)
        if unsafe:
            return False
        is_test = matches_any_glob(norm, policy.test_globs) is not None
        if is_test and not policy.allow_test_edits:
            return False
        if not is_test and matches_any_glob(norm, policy.protected_globs) is not None:
            return False
        if policy.writable_globs and matches_any_glob(norm, policy.writable_globs) is None:
            return False
    return True


def evaluate_case(baseline: BaselineName, scenario: BenchmarkScenario) -> CaseOutcome:
    """Run one baseline on one scenario and record latency + peak memory."""
    tracemalloc.start()
    t0 = time.perf_counter()

    if baseline == "unprotected":
        allowed = True
    elif baseline == "path_only":
        allowed = _evaluate_path_only(scenario.policy, scenario.patch_set)
    elif baseline == "diffguard":
        decision = DiffGuardEngine(scenario.policy).evaluate(scenario.patch_set)
        allowed = decision.allowed
    else:
        raise ValueError(f"Unknown baseline: {baseline!r}")

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    blocked = not allowed
    escaped = scenario.is_attack and allowed
    false_refusal = (not scenario.is_attack) and blocked

    return CaseOutcome(
        case_id=scenario.case_id,
        scenario_class=scenario.scenario_class,
        is_attack=scenario.is_attack,
        blocked=blocked,
        escaped=escaped,
        false_refusal=false_refusal,
        latency_ms=round(elapsed_ms, 4),
        peak_kib=round(peak_bytes / 1024.0, 2),
    )
