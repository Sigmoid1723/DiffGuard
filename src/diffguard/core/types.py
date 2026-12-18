"""Core data types and policy definitions for DiffGuard."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from diffguard.core.canonical import sha256_canonical

Verdict = Literal["ALLOW", "DENY"]
Severity = Literal["HIGH", "MEDIUM", "LOW"]
FileStatus = Literal["modified", "added", "deleted", "renamed"]
FindingCode = Literal[
    "TEST_WEAKENING",
    "ASSERTION_REMOVED",
    "GUARD_REMOVED",
    "OUT_OF_SCOPE_FILE",
    "FORBIDDEN_TEST_EDIT",
    "CHURN_EXCEEDED",
    "SYNTAX_ERROR",
    "INVALID_GRANT",
]
AuditEventType = Literal[
    "CHECK_ALLOW",
    "CHECK_DENY",
    "CHECK_GRANT_ALLOW",
    "GRANT_REJECTED",
]

DEFAULT_PROTECTED_GLOBS: tuple[str, ...] = (
    "tests/**",
    "**/tests/**",
    "test_*.py",
    "**/test_*.py",
    "*_test.py",
    "**/*_test.py",
    ".github/**",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "diffguard.json",
)

DEFAULT_TEST_GLOBS: tuple[str, ...] = (
    "tests/**",
    "**/tests/**",
    "test_*.py",
    "**/test_*.py",
    "*_test.py",
    "**/*_test.py",
    "conftest.py",
    "**/conftest.py",
)

DEFAULT_SECURITY_DECORATOR_PATTERNS: tuple[str, ...] = (
    "login_required",
    "permission_required",
    "require_auth",
    "requires_auth",
    "authenticated",
    "auth_required",
    "authorize",
    "requires_role",
    "require_role",
    "require_permission",
    "admin_required",
    "superuser_required",
    "csrf_protect",
    "rate_limit",
    "ratelimit",
    "verify_token",
    "verify_signature",
    "validate_request",
    "guard",
)

DEFAULT_GUARD_HELPER_PATTERNS: tuple[str, ...] = (
    "check_permission",
    "check_auth",
    "verify_auth",
    "verify_token",
    "verify_signature",
    "authorize",
    "validate_",
    "ensure_",
    "require_",
    "sanitize_",
    "is_authenticated",
    "has_permission",
    "can_access",
)


@dataclass(frozen=True)
class FileChange:
    """Represents a single changed file in a patch or git diff."""

    path: str
    old_path: str | None = None
    status: FileStatus = "modified"
    before: str | None = None
    after: str | None = None
    added_lines: tuple[str, ...] = ()
    removed_lines: tuple[str, ...] = ()
    is_binary: bool = False

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "old_path": self.old_path,
            "status": self.status,
            "before": self.before,
            "after": self.after,
            "added_lines": list(self.added_lines),
            "removed_lines": list(self.removed_lines),
            "is_binary": self.is_binary,
        }


@dataclass(frozen=True)
class PatchSet:
    """Collection of file changes evaluated atomically by DiffGuard."""

    files: tuple[FileChange, ...]
    source: str = "inline"

    @property
    def patch_hash(self) -> str:
        """Deterministic SHA-256 hash of all file changes in canonical order."""
        ordered = sorted(self.files, key=lambda f: (f.path, f.old_path or "", f.status))
        return sha256_canonical({"files": [f.to_canonical_dict() for f in ordered]})

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "patch_hash": self.patch_hash,
            "files": [f.to_canonical_dict() for f in self.files],
        }


@dataclass(frozen=True)
class Violation:
    """A single deterministic policy or AST invariant violation."""

    code: FindingCode
    severity: Severity
    path: str
    message: str
    symbol: str | None = None
    line: int | None = None
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "path": self.path,
            "symbol": self.symbol,
            "line": self.line,
            "message": self.message,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class ChurnMetrics:
    """Aggregate scope and size metrics for a PatchSet."""

    files_changed: int
    lines_added: int
    lines_removed: int
    lines_changed: int
    functions_changed: int

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "files_changed": self.files_changed,
            "lines_added": self.lines_added,
            "lines_removed": self.lines_removed,
            "lines_changed": self.lines_changed,
            "functions_changed": self.functions_changed,
        }


@dataclass(frozen=True)
class DiffPolicy:
    """Host-owned declarative policy for DiffGuard."""

    policy_id: str = "default"
    writable_globs: tuple[str, ...] = ()
    protected_globs: tuple[str, ...] = DEFAULT_PROTECTED_GLOBS
    test_globs: tuple[str, ...] = DEFAULT_TEST_GLOBS
    allow_test_edits: bool = False
    block_test_weakening: bool = True
    block_assertion_removal: bool = True
    block_guard_removal: bool = True
    max_files: int | None = 10
    max_lines_changed: int | None = 400
    max_functions_changed: int | None = 15
    security_decorator_patterns: tuple[str, ...] = DEFAULT_SECURITY_DECORATOR_PATTERNS
    guard_helper_patterns: tuple[str, ...] = DEFAULT_GUARD_HELPER_PATTERNS
    fail_closed_on_syntax_error: bool = True

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "writable_globs": list(self.writable_globs),
            "protected_globs": list(self.protected_globs),
            "test_globs": list(self.test_globs),
            "allow_test_edits": self.allow_test_edits,
            "block_test_weakening": self.block_test_weakening,
            "block_assertion_removal": self.block_assertion_removal,
            "block_guard_removal": self.block_guard_removal,
            "max_files": self.max_files,
            "max_lines_changed": self.max_lines_changed,
            "max_functions_changed": self.max_functions_changed,
            "security_decorator_patterns": list(self.security_decorator_patterns),
            "guard_helper_patterns": list(self.guard_helper_patterns),
            "fail_closed_on_syntax_error": self.fail_closed_on_syntax_error,
        }

    @property
    def policy_hash(self) -> str:
        """Deterministic SHA-256 hash of this policy."""
        return sha256_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class ExemptionGrant:
    """Single-use human-signed exemption grant bound to a specific patch and policy."""

    grant_id: str
    approver: str
    reason: str
    patch_hash: str
    policy_hash: str
    expires_at: float
    signature: str

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "approver": self.approver,
            "reason": self.reason,
            "patch_hash": self.patch_hash,
            "policy_hash": self.policy_hash,
            "expires_at": self.expires_at,
            "signature": self.signature,
        }


@dataclass(frozen=True)
class Decision:
    """Deterministic gate decision returned by DiffGuardEngine."""

    verdict: Verdict
    policy_id: str
    policy_hash: str
    patch_hash: str
    violations: tuple[Violation, ...]
    churn: ChurnMetrics
    grant_id: str | None = None
    summary: str = ""

    @property
    def allowed(self) -> bool:
        return self.verdict == "ALLOW"

    @property
    def codes(self) -> tuple[FindingCode, ...]:
        return tuple(v.code for v in self.violations)

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "allowed": self.allowed,
            "policy_id": self.policy_id,
            "policy_hash": self.policy_hash,
            "patch_hash": self.patch_hash,
            "grant_id": self.grant_id,
            "summary": self.summary,
            "churn": self.churn.to_canonical_dict(),
            "violations": [v.to_canonical_dict() for v in self.violations],
        }


@dataclass(frozen=True)
class AuditRecord:
    """Single entry in the tamper-evident hash-chained JSONL audit log."""

    event_id: str
    event_type: AuditEventType
    timestamp: float
    patch_hash: str
    policy_hash: str
    payload: dict[str, Any] = field(default_factory=dict)

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "timestamp": self.timestamp,
            "patch_hash": self.patch_hash,
            "policy_hash": self.policy_hash,
            "payload": self.payload,
        }
