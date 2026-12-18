"""Core primitives for DiffGuard."""

from diffguard.core.audit import GENESIS_HASH, AuditChainVerificationResult, JsonlAuditLog
from diffguard.core.canonical import (
    canonical_bytes,
    canonical_dumps,
    constant_time_equals,
    hmac_sha256_canonical,
    normalize_for_json,
    sha256_canonical,
)
from diffguard.core.grants import ExemptionGrantService
from diffguard.core.preview import format_decision
from diffguard.core.serialization import (
    grant_from_dict,
    grant_to_dict,
    load_policy_file,
    policy_from_dict,
    policy_to_dict,
    save_policy_file,
)
from diffguard.core.types import (
    AuditEventType,
    AuditRecord,
    ChurnMetrics,
    Decision,
    DiffPolicy,
    ExemptionGrant,
    FileChange,
    FileStatus,
    FindingCode,
    PatchSet,
    Severity,
    Verdict,
    Violation,
)

__all__ = [
    "AuditChainVerificationResult",
    "AuditEventType",
    "AuditRecord",
    "ChurnMetrics",
    "Decision",
    "DiffPolicy",
    "ExemptionGrant",
    "ExemptionGrantService",
    "FileChange",
    "FileStatus",
    "FindingCode",
    "GENESIS_HASH",
    "JsonlAuditLog",
    "PatchSet",
    "Severity",
    "Verdict",
    "Violation",
    "canonical_bytes",
    "canonical_dumps",
    "constant_time_equals",
    "format_decision",
    "grant_from_dict",
    "grant_to_dict",
    "hmac_sha256_canonical",
    "load_policy_file",
    "normalize_for_json",
    "policy_from_dict",
    "policy_to_dict",
    "save_policy_file",
    "sha256_canonical",
]
