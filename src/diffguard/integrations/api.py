"""3-line Python API (`DiffGuard` and `guard_patch`) for agent loops and CI."""

from __future__ import annotations

from pathlib import Path
from typing import Sequence

from diffguard.core.audit import JsonlAuditLog
from diffguard.core.diff_parser import build_inline_change, load_git_diff, parse_unified_diff
from diffguard.core.grants import ExemptionGrantService
from diffguard.core.policy_engine import DiffGuardEngine
from diffguard.core.types import (
    DEFAULT_PROTECTED_GLOBS,
    Decision,
    DiffPolicy,
    ExemptionGrant,
    PatchSet,
)


class DiffGuard:
    """Ergonomic facade around DiffGuardEngine for checking patches, files, and git repos."""

    def __init__(
        self,
        policy: DiffPolicy | None = None,
        *,
        audit_log: str | Path | JsonlAuditLog | None = None,
        grant_service: ExemptionGrantService | None = None,
    ) -> None:
        self._policy = policy or DiffPolicy()
        log = audit_log if isinstance(audit_log, JsonlAuditLog) else (JsonlAuditLog(audit_log) if audit_log else None)
        self._engine = DiffGuardEngine(self._policy, audit_log=log, grant_service=grant_service)

    @property
    def policy(self) -> DiffPolicy:
        return self._policy

    @property
    def engine(self) -> DiffGuardEngine:
        return self._engine

    def check_patch_set(self, patch_set: PatchSet, *, grant: ExemptionGrant | None = None) -> Decision:
        return self._engine.evaluate(patch_set, grant=grant)

    def check_patch(
        self,
        patch_text: str,
        *,
        before_files: dict[str, str] | None = None,
        after_files: dict[str, str] | None = None,
        grant: ExemptionGrant | None = None,
    ) -> Decision:
        ps = parse_unified_diff(patch_text, before_files=before_files, after_files=after_files)
        return self._engine.evaluate(ps, grant=grant)

    def check_files(
        self,
        before: str | None,
        after: str | None,
        *,
        path: str = "module.py",
        grant: ExemptionGrant | None = None,
    ) -> Decision:
        ps = build_inline_change(before, after, path=path)
        return self._engine.evaluate(ps, grant=grant)

    def check_git(
        self,
        repo_dir: str | Path = ".",
        *,
        staged: bool = False,
        base_ref: str | None = None,
        head_ref: str | None = None,
        grant: ExemptionGrant | None = None,
    ) -> Decision:
        ps = load_git_diff(repo_dir, staged=staged, base_ref=base_ref, head_ref=head_ref)
        return self._engine.evaluate(ps, grant=grant)


def guard_patch(
    *,
    patch: str | None = None,
    before: str | None = None,
    after: str | None = None,
    path: str = "module.py",
    repo_dir: str | Path | None = None,
    staged: bool = False,
    policy: DiffPolicy | None = None,
    writable_globs: Sequence[str] = (),
    protected_globs: Sequence[str] = DEFAULT_PROTECTED_GLOBS,
    allow_test_edits: bool = False,
    max_files: int | None = 10,
    max_lines_changed: int | None = 400,
    max_functions_changed: int | None = 15,
    audit_log: str | Path | None = None,
    grant: ExemptionGrant | None = None,
) -> Decision:
    """One-call DiffGuard check for unified patches, before/after code, or live git diffs."""
    active_policy = policy or DiffPolicy(
        writable_globs=tuple(writable_globs),
        protected_globs=tuple(protected_globs),
        allow_test_edits=allow_test_edits,
        max_files=max_files,
        max_lines_changed=max_lines_changed,
        max_functions_changed=max_functions_changed,
    )
    dg = DiffGuard(active_policy, audit_log=audit_log)
    if patch is not None:
        return dg.check_patch(patch, grant=grant)
    if before is not None or after is not None:
        return dg.check_files(before, after, path=path, grant=grant)
    if repo_dir is not None:
        return dg.check_git(repo_dir, staged=staged, grant=grant)
    raise ValueError("Provide one of 'patch', 'before'/'after', or 'repo_dir'.")
