# DiffGuard Architecture

## Overview

DiffGuard is a deterministic, zero-dependency gate placed between AI coding agents and test/commit/merge pipelines. Every evaluation computes a canonical `patch_hash` and `policy_hash`, inspects repository path scope, parses before/after Python ASTs, checks churn budgets, and emits a structured `Decision` (`ALLOW` or `DENY`).

```
git diff / patch / before+after
        │
        ▼
  diff_parser.py  ──► Path normalization & glob scope (OUT_OF_SCOPE_FILE, FORBIDDEN_TEST_EDIT)
        │
        ▼
  ast_analyzer.py ──► Before/After Python AST comparison
        │              ├─ Test weakening & assertion removal (TEST_WEAKENING, ASSERTION_REMOVED)
        │              └─ Security/validation guard removal & bypass (GUARD_REMOVED)
        ▼
  policy_engine.py ─► Churn limits (CHURN_EXCEEDED) + ExemptionGrant + JsonlAuditLog
        │
        ▼
   Decision (ALLOW | DENY)
```

## Modules

- `diffguard.core.canonical`: Deterministic JSON normalization, SHA-256, and HMAC-SHA256 helpers.
- `diffguard.core.types`: Immutable dataclasses (`DiffPolicy`, `FileChange`, `PatchSet`, `Violation`, `ChurnMetrics`, `Decision`, `ExemptionGrant`, `AuditRecord`).
- `diffguard.core.diff_parser`: Path-traversal defense, stdlib glob compiler (`**`, `*`, `?`, `[...]`), unified diff parser, and `git diff` / `git show` loader.
- `diffguard.core.ast_analyzer`: AST-based detector for test weakening, assertion relaxation, tautologies, skip/xfail injection, security decorator removal, `raise` / helper guard removal, and guard bypasses, plus patch-only fallback.
- `diffguard.core.policy_engine`: Atomic policy evaluator with `ExemptionGrantService` and `JsonlAuditLog`.
- `diffguard.mcp.server`: Strict JSON-RPC 2.0 stdio MCP server (`diffguard_check_git`, `diffguard_check_patch`, `diffguard_check_change`, `diffguard_policy_info`).
- `diffguard.bench`: Reproducible 9-class, 3-baseline benchmark (`unprotected` vs `path_only` vs `diffguard`).
