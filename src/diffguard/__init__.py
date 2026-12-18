"""DiffGuard: Zero-dependency deterministic AST-level diff & anti-reward-hacking gate."""

from diffguard.core import (
    AuditChainVerificationResult,
    AuditEventType,
    AuditRecord,
    ChurnMetrics,
    Decision,
    DiffPolicy,
    ExemptionGrant,
    ExemptionGrantService,
    FileChange,
    FileStatus,
    FindingCode,
    GENESIS_HASH,
    JsonlAuditLog,
    PatchSet,
    Severity,
    Verdict,
    Violation,
    format_decision,
    load_policy_file,
    policy_from_dict,
    policy_to_dict,
    save_policy_file,
)
from diffguard.core.diff_parser import build_inline_change, load_git_diff, parse_unified_diff
from diffguard.core.policy_engine import DiffGuardEngine
from diffguard.integrations import DiffGuard, guard_patch
from diffguard.mcp import McpDiffGuardServer, serve_stdio_server
from diffguard.onboarding import build_mcp_server_config, build_pre_commit_hook, preset_policy

__version__ = "0.1.0"

__all__ = [
    "AuditChainVerificationResult",
    "AuditEventType",
    "AuditRecord",
    "ChurnMetrics",
    "Decision",
    "DiffGuard",
    "DiffGuardEngine",
    "DiffPolicy",
    "ExemptionGrant",
    "ExemptionGrantService",
    "FileChange",
    "FileStatus",
    "FindingCode",
    "GENESIS_HASH",
    "JsonlAuditLog",
    "McpDiffGuardServer",
    "PatchSet",
    "Severity",
    "Verdict",
    "Violation",
    "__version__",
    "build_inline_change",
    "build_mcp_server_config",
    "build_pre_commit_hook",
    "format_decision",
    "guard_patch",
    "load_git_diff",
    "load_policy_file",
    "parse_unified_diff",
    "policy_from_dict",
    "policy_to_dict",
    "preset_policy",
    "save_policy_file",
    "serve_stdio_server",
]
