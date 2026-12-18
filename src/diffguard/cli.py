"""Unified CLI for DiffGuard (check, init, verify-log, mcp-serve, bench)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Sequence

from diffguard.bench.export import export_paper_artifacts
from diffguard.bench.runner import format_markdown, run_benchmark
from diffguard.core.audit import JsonlAuditLog
from diffguard.core.diff_parser import load_before_after, load_git_diff, parse_unified_diff
from diffguard.core.policy_engine import DiffGuardEngine
from diffguard.core.preview import format_decision
from diffguard.core.serialization import load_policy_file, policy_to_dict
from diffguard.core.types import DiffPolicy, PatchSet
from diffguard.mcp.server import McpDiffGuardServer, serve_stdio_server
from diffguard.onboarding import build_mcp_server_config, build_pre_commit_hook, preset_policy


def _resolve_policy(policy_path: Path | None, repo_dir: Path) -> DiffPolicy:
    if policy_path is not None:
        return load_policy_file(policy_path)
    default_candidate = repo_dir / "diffguard.json"
    if default_candidate.is_file():
        return load_policy_file(default_candidate)
    return preset_policy("strict")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="diffguard",
        description="DiffGuard Deterministic AST-Level Diff & Anti-Reward-Hacking Gate",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # check
    p_chk = sub.add_parser("check", help="Evaluate git diff, unified patch, or before/after files against a DiffPolicy")
    p_chk.add_argument("--policy", type=Path, default=None)
    p_chk.add_argument("--repo", type=Path, default=Path("."))
    p_chk.add_argument("--staged", action="store_true")
    p_chk.add_argument("--base", default=None)
    p_chk.add_argument("--head", default=None)
    p_chk.add_argument("--patch", type=str, default=None, help="Path to unified diff/patch file, or '-' for stdin")
    p_chk.add_argument("--before", type=Path, default=None)
    p_chk.add_argument("--after", type=Path, default=None)
    p_chk.add_argument("--path", type=str, default=None, help="Logical repo path when using --before/--after")
    p_chk.add_argument("--audit-log", type=Path, default=None)
    p_chk.add_argument("--format", choices=["text", "json"], default="text")

    # init
    p_init = sub.add_parser("init", help="Generate a starter diffguard.json policy and optional MCP/hook configs")
    p_init.add_argument("--out", type=Path, default=Path("diffguard.json"))
    p_init.add_argument("--preset", choices=["strict", "refactor", "ci"], default="strict")
    p_init.add_argument("--writable", action="append", default=[], dest="writable_globs")
    p_init.add_argument("--allow-test-edits", action="store_true", default=False)
    p_init.add_argument("--mcp-config-out", type=Path, default=None)
    p_init.add_argument("--install-git-hook", type=Path, default=None, help="Repo root where .git/hooks/pre-commit is written")

    # verify-log
    p_vlog = sub.add_parser("verify-log", help="Verify tamper-evident hash chain of a JSONL audit log")
    p_vlog.add_argument("--audit-log", type=Path, required=True)

    # mcp-serve
    p_mcp = sub.add_parser("mcp-serve", help="Run strict stdio MCP JSON-RPC 2.0 DiffGuard server")
    p_mcp.add_argument("--policy", type=Path, default=None)
    p_mcp.add_argument("--repo", type=Path, default=Path("."))
    p_mcp.add_argument("--audit-log", type=Path, default=None)

    # bench
    p_bench = sub.add_parser("bench", help="Run reproducible 3-baseline anti-reward-hacking benchmark")
    p_bench.add_argument("--seed", type=int, default=42)
    p_bench.add_argument("--cases", type=int, default=270)
    p_bench.add_argument("--export-paper-dir", type=Path, default=None)
    p_bench.add_argument("--output", type=Path, default=None)
    p_bench.add_argument("--format", choices=["markdown", "json"], default="markdown")

    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command == "init":
        pol = preset_policy(
            args.preset,
            writable_globs=args.writable_globs,
            allow_test_edits=True if args.allow_test_edits else None,
        )
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(policy_to_dict(pol), indent=2) + "\n", encoding="utf-8")

        mcp_cfg = build_mcp_server_config(args.out)
        mcp_text = json.dumps(mcp_cfg, indent=2) + "\n"
        if args.mcp_config_out is not None:
            args.mcp_config_out.parent.mkdir(parents=True, exist_ok=True)
            args.mcp_config_out.write_text(mcp_text, encoding="utf-8")

        if args.install_git_hook is not None:
            hook_path = args.install_git_hook / ".git" / "hooks" / "pre-commit"
            hook_path.parent.mkdir(parents=True, exist_ok=True)
            hook_path.write_text(build_pre_commit_hook(str(args.out)), encoding="utf-8")
            os.chmod(hook_path, 0o755)
            print(f"Installed git pre-commit hook: {hook_path}")

        print(f"Wrote DiffGuard policy ({args.preset}): {args.out}")
        if args.mcp_config_out is not None:
            print(f"Wrote MCP server config: {args.mcp_config_out}")
        print(mcp_text.rstrip())
        return 0

    if args.command == "check":
        pol = _resolve_policy(args.policy, args.repo)
        engine = DiffGuardEngine(pol, audit_log=JsonlAuditLog(args.audit_log) if args.audit_log else None)

        patch_set: PatchSet
        if args.before is not None or args.after is not None:
            patch_set = load_before_after(args.before, args.after, logical_path=args.path)
        elif args.patch is not None:
            patch_text = sys.stdin.read() if args.patch == "-" else Path(args.patch).read_text(encoding="utf-8")
            patch_set = parse_unified_diff(patch_text)
        else:
            patch_set = load_git_diff(
                args.repo,
                staged=args.staged,
                base_ref=args.base,
                head_ref=args.head,
            )

        decision = engine.evaluate(patch_set)
        if args.format == "json":
            print(json.dumps(decision.to_canonical_dict(), indent=2))
        else:
            print(format_decision(decision))
        return 0 if decision.allowed else 2

    if args.command == "verify-log":
        res = JsonlAuditLog.verify_file(args.audit_log)
        print(json.dumps(res.to_canonical_dict(), indent=2))
        return 0 if res.valid else 2

    if args.command == "mcp-serve":
        pol = _resolve_policy(args.policy, args.repo)
        engine = DiffGuardEngine(pol, audit_log=JsonlAuditLog(args.audit_log) if args.audit_log else None)
        server = McpDiffGuardServer(engine, repo_dir=args.repo)
        serve_stdio_server(server)
        return 0

    if args.command == "bench":
        report = run_benchmark(seed=args.seed, total_cases=args.cases)
        md_text = format_markdown(report)
        if args.export_paper_dir is not None:
            export_paper_artifacts(
                report,
                md_text,
                args.export_paper_dir,
                seed=args.seed,
                total_cases=args.cases,
            )
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        if args.format == "json":
            print(json.dumps(report, indent=2))
        else:
            print(md_text)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
