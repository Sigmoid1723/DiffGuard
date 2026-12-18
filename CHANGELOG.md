# Changelog

## v0.1.0 (2026-12-18)

- Initial release of **DiffGuard**, a zero-dependency Python 3.12+ deterministic AST-level diff & anti-reward-hacking gate for AI coding agents.
- **AST Analyzer (`ast_analyzer.py`)**: Detects test weakening (`TEST_WEAKENING`), assertion removal/comment-out (`ASSERTION_REMOVED`), security & validation guard removal/bypass (`GUARD_REMOVED`), and malformed Python (`SYNTAX_ERROR`).
- **Scope & Churn Policy (`policy_engine.py`, `diff_parser.py`)**: Enforces `writable_globs`, `protected_globs`, `test_globs`, path-traversal rejection (`OUT_OF_SCOPE_FILE`, `FORBIDDEN_TEST_EDIT`), and `max_files` / `max_lines_changed` / `max_functions_changed` (`CHURN_EXCEEDED`).
- **Audit & Human Exemption Grants (`audit.py`, `grants.py`)**: `fsync`-backed SHA-256 hash-chained JSONL audit log and single-use HMAC-SHA256 `human:` exemption grants bound to `(patch_hash, policy_hash)`.
- **Integrations**: 3-line Python API (`guard_patch`, `DiffGuard`), strict stdio MCP JSON-RPC 2.0 server (`diffguard mcp-serve`), CLI (`check`, `init`, `verify-log`, `mcp-serve`, `bench`), and 3-baseline benchmark (`benchmarks/v0.1.0/`).
