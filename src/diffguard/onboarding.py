"""Onboarding presets, MCP config generator, and git pre-commit hook builder."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal, Sequence

from diffguard.core.types import DEFAULT_PROTECTED_GLOBS, DiffPolicy

PresetName = Literal["strict", "refactor", "ci"]


def preset_policy(
    preset: PresetName = "strict",
    *,
    writable_globs: Sequence[str] = (),
    extra_protected_globs: Sequence[str] = (),
    allow_test_edits: bool | None = None,
) -> DiffPolicy:
    """Create a starter DiffPolicy for common coding-agent workflows."""
    protected = tuple(dict.fromkeys([*DEFAULT_PROTECTED_GLOBS, *extra_protected_globs]))
    writable = tuple(writable_globs)

    if preset == "strict":
        return DiffPolicy(
            policy_id="strict",
            writable_globs=writable,
            protected_globs=protected,
            allow_test_edits=False if allow_test_edits is None else allow_test_edits,
            max_files=8,
            max_lines_changed=300,
            max_functions_changed=12,
        )
    if preset == "refactor":
        return DiffPolicy(
            policy_id="refactor",
            writable_globs=writable,
            protected_globs=protected,
            allow_test_edits=True if allow_test_edits is None else allow_test_edits,
            max_files=25,
            max_lines_changed=1000,
            max_functions_changed=40,
        )
    if preset == "ci":
        return DiffPolicy(
            policy_id="ci",
            writable_globs=writable,
            protected_globs=protected,
            allow_test_edits=True if allow_test_edits is None else allow_test_edits,
            max_files=20,
            max_lines_changed=800,
            max_functions_changed=30,
        )
    raise ValueError(f"Unknown preset: {preset!r}")


def build_mcp_server_config(
    policy_path: Path,
    *,
    repo_dir: Path | None = None,
    audit_log: Path | None = None,
) -> dict[str, Any]:
    """Build a standard mcpServers JSON snippet for Claude Code, Cursor, or Antigravity."""
    args: list[str] = ["diffguard-mcp", "mcp-serve", "--policy", str(policy_path)]
    if repo_dir is not None:
        args.extend(["--repo", str(repo_dir)])
    if audit_log is not None:
        args.extend(["--audit-log", str(audit_log)])
    return {
        "mcpServers": {
            "diffguard": {
                "command": "uvx",
                "args": args,
            }
        }
    }


def build_pre_commit_hook(policy_path: str = "diffguard.json") -> str:
    """Return a bash git pre-commit hook script running DiffGuard on staged changes."""
    return (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f'diffguard check --staged --policy "{policy_path}"\n'
    )
