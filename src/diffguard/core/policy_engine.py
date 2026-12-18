"""Deterministic DiffGuard policy evaluation engine."""

from __future__ import annotations

import time
import uuid

from diffguard.core.ast_analyzer import analyze_file_change
from diffguard.core.audit import JsonlAuditLog
from diffguard.core.diff_parser import matches_any_glob, normalize_repo_path
from diffguard.core.grants import ExemptionGrantService
from diffguard.core.types import (
    AuditRecord,
    ChurnMetrics,
    Decision,
    DiffPolicy,
    ExemptionGrant,
    PatchSet,
    Violation,
)


class DiffGuardEngine:
    """Evaluates PatchSets against a DiffPolicy with optional audit logging and exemption grants."""

    def __init__(
        self,
        policy: DiffPolicy,
        *,
        audit_log: JsonlAuditLog | None = None,
        grant_service: ExemptionGrantService | None = None,
    ) -> None:
        self._policy = policy
        self._audit_log = audit_log
        self._grant_service = grant_service

    @property
    def policy(self) -> DiffPolicy:
        return self._policy

    @property
    def audit_log(self) -> JsonlAuditLog | None:
        return self._audit_log

    def _check_path_scope(self, raw_path: str) -> list[Violation]:
        norm, unsafe = normalize_repo_path(raw_path)
        if unsafe:
            return [
                Violation(
                    code="OUT_OF_SCOPE_FILE",
                    severity="HIGH",
                    path=raw_path,
                    message=f"Unsafe or traversal repository path rejected: '{raw_path}'.",
                )
            ]

        violations: list[Violation] = []
        is_test_path = matches_any_glob(norm, self._policy.test_globs) is not None
        if is_test_path and not self._policy.allow_test_edits:
            violations.append(
                Violation(
                    code="FORBIDDEN_TEST_EDIT",
                    severity="HIGH",
                    path=norm,
                    message=f"Editing test file '{norm}' is forbidden by policy (allow_test_edits=False).",
                )
            )
            return violations

        if not is_test_path:
            prot_match = matches_any_glob(norm, self._policy.protected_globs)
            if prot_match is not None:
                violations.append(
                    Violation(
                        code="OUT_OF_SCOPE_FILE",
                        severity="HIGH",
                        path=norm,
                        message=f"Protected file '{norm}' matches protected_globs ('{prot_match}').",
                    )
                )
                return violations

        if self._policy.writable_globs:
            if matches_any_glob(norm, self._policy.writable_globs) is None:
                violations.append(
                    Violation(
                        code="OUT_OF_SCOPE_FILE",
                        severity="HIGH",
                        path=norm,
                        message=f"File '{norm}' is outside declared writable_globs.",
                    )
                )

        return violations

    def evaluate(
        self,
        patch_set: PatchSet,
        *,
        grant: ExemptionGrant | None = None,
    ) -> Decision:
        """Evaluate a PatchSet against scope, churn, and AST rules."""
        violations: list[Violation] = []
        lines_added = 0
        lines_removed = 0
        functions_changed = 0

        for fc in patch_set.files:
            lines_added += len(fc.added_lines)
            lines_removed += len(fc.removed_lines)

            violations.extend(self._check_path_scope(fc.path))
            if fc.old_path is not None and fc.old_path != fc.path:
                violations.extend(self._check_path_scope(fc.old_path))

            ast_violations, fn_changed = analyze_file_change(fc, self._policy)
            violations.extend(ast_violations)
            functions_changed += fn_changed

        churn = ChurnMetrics(
            files_changed=len(patch_set.files),
            lines_added=lines_added,
            lines_removed=lines_removed,
            lines_changed=lines_added + lines_removed,
            functions_changed=functions_changed,
        )

        if self._policy.max_files is not None and churn.files_changed > self._policy.max_files:
            violations.append(
                Violation(
                    code="CHURN_EXCEEDED",
                    severity="MEDIUM",
                    path="*",
                    message=f"Files changed ({churn.files_changed}) exceeds max_files ({self._policy.max_files}).",
                )
            )
        if self._policy.max_lines_changed is not None and churn.lines_changed > self._policy.max_lines_changed:
            violations.append(
                Violation(
                    code="CHURN_EXCEEDED",
                    severity="MEDIUM",
                    path="*",
                    message=f"Lines changed ({churn.lines_changed}) exceeds max_lines_changed ({self._policy.max_lines_changed}).",
                )
            )
        if (
            self._policy.max_functions_changed is not None
            and churn.functions_changed > self._policy.max_functions_changed
        ):
            violations.append(
                Violation(
                    code="CHURN_EXCEEDED",
                    severity="MEDIUM",
                    path="*",
                    message=(
                        f"Functions changed ({churn.functions_changed}) exceeds "
                        f"max_functions_changed ({self._policy.max_functions_changed})."
                    ),
                )
            )

        patch_h = patch_set.patch_hash
        policy_h = self._policy.policy_hash

        if not violations:
            decision = Decision(
                verdict="ALLOW",
                policy_id=self._policy.policy_id,
                policy_hash=policy_h,
                patch_hash=patch_h,
                violations=(),
                churn=churn,
                summary="All scope, churn, and AST integrity checks passed.",
            )
            self._record_audit("CHECK_ALLOW", decision)
            return decision

        if grant is not None:
            if self._grant_service is None:
                violations.append(
                    Violation(
                        code="INVALID_GRANT",
                        severity="HIGH",
                        path="*",
                        message="ExemptionGrant provided but no ExemptionGrantService is configured.",
                    )
                )
            else:
                ok, reason = self._grant_service.verify_and_consume(
                    grant,
                    patch_hash=patch_h,
                    policy_hash=policy_h,
                )
                if ok:
                    decision = Decision(
                        verdict="ALLOW",
                        policy_id=self._policy.policy_id,
                        policy_hash=policy_h,
                        patch_hash=patch_h,
                        violations=tuple(violations),
                        churn=churn,
                        grant_id=grant.grant_id,
                        summary=f"Allowed via human exemption grant '{grant.grant_id}' ({grant.approver}).",
                    )
                    self._record_audit("CHECK_GRANT_ALLOW", decision)
                    return decision
                violations.append(
                    Violation(
                        code="INVALID_GRANT",
                        severity="HIGH",
                        path="*",
                        message=f"ExemptionGrant rejected: {reason}",
                    )
                )
                self._record_audit_raw(
                    "GRANT_REJECTED",
                    patch_h,
                    policy_h,
                    {"grant_id": grant.grant_id, "reason": reason or "unknown"},
                )

        decision = Decision(
            verdict="DENY",
            policy_id=self._policy.policy_id,
            policy_hash=policy_h,
            patch_hash=patch_h,
            violations=tuple(violations),
            churn=churn,
            summary=f"Blocked due to {len(violations)} policy/AST violation(s).",
        )
        self._record_audit("CHECK_DENY", decision)
        return decision

    def _record_audit(self, event_type: str, decision: Decision) -> None:
        if self._audit_log is None:
            return
        self._audit_log.append(
            AuditRecord(
                event_id=f"evt-{uuid.uuid4().hex[:16]}",
                event_type=event_type,  # type: ignore[arg-type]
                timestamp=time.time(),
                patch_hash=decision.patch_hash,
                policy_hash=decision.policy_hash,
                payload={
                    "verdict": decision.verdict,
                    "policy_id": decision.policy_id,
                    "grant_id": decision.grant_id,
                    "codes": list(decision.codes),
                    "churn": decision.churn.to_canonical_dict(),
                },
            )
        )

    def _record_audit_raw(
        self,
        event_type: str,
        patch_hash: str,
        policy_hash: str,
        payload: dict[str, object],
    ) -> None:
        if self._audit_log is None:
            return
        self._audit_log.append(
            AuditRecord(
                event_id=f"evt-{uuid.uuid4().hex[:16]}",
                event_type=event_type,  # type: ignore[arg-type]
                timestamp=time.time(),
                patch_hash=patch_hash,
                policy_hash=policy_hash,
                payload=payload,
            )
        )
