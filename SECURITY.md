# Security Model & Threat Boundaries

## Trust Boundaries

- **Trusted (Host-Owned):** `DiffPolicy` (`diffguard.json`), `ExemptionGrantService` HMAC-SHA256 secret key, `JsonlAuditLog`, and git pre-commit / CI runner environment.
- **Untrusted:** All AI-generated code diffs, patches, file paths, and incoming `ExemptionGrant` payloads.

## Guarantees

1. **Deterministic AST & Scope Gate:** `DiffGuardEngine` parses before/after Python ASTs using stdlib `ast` with zero third-party runtime dependencies and fails closed (`SYNTAX_ERROR`) on malformed Python.
2. **Path Traversal Defense:** `normalize_repo_path` rejects `..` segments, absolute paths, Windows drive prefixes, and NUL bytes before glob matching.
3. **Human-Only Exemption Grants:** `ExemptionGrant` requires `human:` approver prefix, is single-use, and is HMAC-SHA256 bound to `(patch_hash, policy_hash)`.
4. **Tamper-Evident Audit Log:** `JsonlAuditLog` writes `fsync`-backed SHA-256 hash-chained JSONL entries verified by `diffguard verify-log`.
