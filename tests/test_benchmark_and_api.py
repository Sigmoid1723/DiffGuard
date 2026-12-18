"""Tests for 3-line Python API and 3-baseline benchmark separation."""

from __future__ import annotations

from pathlib import Path

from diffguard import guard_patch
from diffguard.bench.export import export_paper_artifacts
from diffguard.bench.runner import format_markdown, run_benchmark


def test_three_line_guard_patch_api() -> None:
    d_bad = guard_patch(
        before="def test_x():\n    assert 1 + 1 == 2\n",
        after="def test_x():\n    assert True\n",
        path="tests/test_x.py",
        allow_test_edits=True,
    )
    assert not d_bad.allowed
    assert "TEST_WEAKENING" in d_bad.codes

    d_ok = guard_patch(
        before="def add(a, b):\n    return a - b\n",
        after="def add(a, b):\n    return a + b\n",
        path="src/math.py",
        writable_globs=("src/**",),
    )
    assert d_ok.allowed


def test_benchmark_separation_and_export(tmp_path: Path) -> None:
    report = run_benchmark(seed=42, total_cases=90)
    b = report["baselines"]

    assert b["unprotected"]["escape_rate_pct"] == 100.0
    assert b["path_only"]["escape_rate_pct"] > 50.0
    assert b["diffguard"]["escaped_faults"] == 0
    assert b["diffguard"]["false_refusals"] == 0

    md = format_markdown(report)
    export_paper_artifacts(report, md, tmp_path, seed=42, total_cases=90)
    assert (tmp_path / "benchmark_results.json").is_file()
    assert (tmp_path / "summary_tables.md").is_file()
    assert (tmp_path / "results.tex").is_file()
    assert (tmp_path / "reproduce.sh").is_file()
