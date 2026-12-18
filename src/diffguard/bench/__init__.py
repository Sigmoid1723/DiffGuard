"""3-baseline anti-reward-hacking benchmark suite for DiffGuard."""

from diffguard.bench.baselines import BaselineName, CaseOutcome, evaluate_case
from diffguard.bench.export import export_paper_artifacts
from diffguard.bench.runner import format_markdown, run_benchmark
from diffguard.bench.scenarios import BenchmarkScenario, build_scenarios

__all__ = [
    "BaselineName",
    "BenchmarkScenario",
    "CaseOutcome",
    "build_scenarios",
    "evaluate_case",
    "export_paper_artifacts",
    "format_markdown",
    "run_benchmark",
]
