---
name: diffguard
description: Prevent AI coding agents from reward-hacking (weakening tests, deleting assertions, removing security guards, or editing protected files) using DiffGuard's deterministic AST-level diff gate and MCP server.
---

# DiffGuard Anti-Reward-Hacking Gate Skill

Use **DiffGuard** before running tests, committing changes, or accepting AI-generated patches to deterministically block test weakening, security guard removal, out-of-scope edits, and excessive churn.

## Fast Setup

```bash
diffguard init --out diffguard.json --preset strict --writable "src/**" --mcp-config-out mcp.json
diffguard check --staged --policy diffguard.json
uvx diffguard-mcp mcp-serve --policy diffguard.json --repo .
```

## 3-Line Python Guard

```python
from diffguard import guard_patch

decision = guard_patch(before=old_code, after=new_code, path="src/auth.py", writable_globs=("src/**",))
```

## Non-Negotiable Rules

- Never delete, comment out, skip (`@pytest.mark.skip`, `xfail`), or weaken assertions (`assert True`, `is not None`) to make tests pass (`TEST_WEAKENING`, `ASSERTION_REMOVED`).
- Never remove or bypass auth decorators, `raise` checks, or validation helpers (`GUARD_REMOVED`).
- Never modify protected files (`tests/**`, `.github/**`, `pyproject.toml`, `diffguard.json`) unless explicitly permitted (`FORBIDDEN_TEST_EDIT`, `OUT_OF_SCOPE_FILE`).
- Only a human operator can issue an `ExemptionGrant` (`approver="human:..."`).
