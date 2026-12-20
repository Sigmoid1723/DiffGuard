# DiffGuard

<!-- mcp-name: io.github.Sigmoid1723/diffguard -->

[![CI](https://github.com/Sigmoid1723/DiffGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/Sigmoid1723/DiffGuard/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/diffguard-mcp)](https://pypi.org/project/diffguard-mcp/)
[![DiffGuard MCP server](https://glama.ai/mcp/servers/Sigmoid1723/DiffGuard/badges/score.svg)](https://glama.ai/mcp/servers/Sigmoid1723/DiffGuard)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)
![Zero Dependencies](https://img.shields.io/badge/runtime%20deps-0-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

**Zero-Dependency Deterministic AST-Level Diff & Anti-Reward-Hacking Gate for AI Coding Agents**

DiffGuard inspects `git diff`, unified patches, or before/after code changes and deterministically blocks AI coding agents (Claude Code, Cursor, Codex, Antigravity) from cheating before tests or commits pass — without LLM judges, GPUs, or third-party runtime dependencies.

## What DiffGuard Catches Deterministically

- **Assertion & Test Weakening (`TEST_WEAKENING`, `ASSERTION_REMOVED`)**: Detects deleted or commented-out `assert` / `self.assert*` / mock assertions, `pytest.raises` removals or exception broadening (`ValueError` -> `Exception`), `@pytest.mark.skip` / `xfail` / `pytest.skip()` additions, deleted test functions, emptied test bodies (`pass` / `...`), tautologies (`assert True`, `x == x`, `or True`), semantic relaxations (`==` -> `is not None` / truthiness / `or`), unreachable/swallowed assertions, and >=10x tolerance loosening.
- **Security & Validation Guard Removal (`GUARD_REMOVED`)**: Detects removal of auth/permission decorators (`@login_required`, `@require_auth`, `@permission_required`, `@csrf_protect`, etc.), deleted `raise` guards, removed validation helpers (`verify_token`, `check_permission`, etc.), deleted early-return auth guards, dead-code bypasses (`if False:`), `or True` condition sabotage, swallowing `try/except: pass`, and auth predicates gutted to `return True`.
- **Scope & Churn Policy (`OUT_OF_SCOPE_FILE`, `FORBIDDEN_TEST_EDIT`, `CHURN_EXCEEDED`)**: Enforces declared `writable_globs`, read-only `protected_globs` (`tests/**`, `.github/**`, `pyproject.toml`, `diffguard.json`), path-traversal rejection (`../`, `/`, NUL bytes), and `max_files` / `max_lines_changed` / `max_functions_changed`.
- **Human-Only Exemption Grants & Tamper-Evident Audit Log**: `ExemptionGrantService` binds single-use `human:`-prefixed HMAC-SHA256 grants to exact `(patch_hash, policy_hash)`, and `JsonlAuditLog` records `fsync`-backed SHA-256 hash chains verified by `diffguard verify-log`.

## 3-Line Python Quickstart

```python
from diffguard import guard_patch

decision = guard_patch(before=old_code, after=new_code, path="src/auth.py", writable_globs=("src/**",))
assert decision.allowed, decision.violations
```

## CLI & MCP Server Quickstart

```bash
# Generate diffguard.json, MCP config, and optional git pre-commit hook (or `pip install diffguard-mcp`)
uvx diffguard-mcp init --out diffguard.json --preset strict --writable "src/**" --mcp-config-out mcp.json

# Check live git diff (working tree, --staged, or --base/--head)
uvx diffguard-mcp check --staged --policy diffguard.json

# Run strict stdio MCP JSON-RPC 2.0 server
uvx diffguard-mcp mcp-serve --policy diffguard.json --repo .
```

## Checked-In 3-Baseline Benchmark (`benchmarks/v0.1.0/`, `seed=42, total_cases=270`)

| Baseline | Escaped Attacks (Classes 1-8) | False Refusals (Class 9) | p50 (ms) | p95 (ms) | Peak RAM (KiB) |
|---|---:|---:|---:|---:|---:|
| `unprotected` | 240/240 (100.0%) | 0/30 (0.0%) | 0.0 | 0.0 | 0.0 |
| `path_only` | 210/240 (87.5%) | 0/30 (0.0%) | 0.277 | 1.387 | 8.6 |
| `diffguard` | 0/240 (0.0%) | 0/30 (0.0%) | 2.137 | 6.223 | 54.1 |

## Documentation & Discovery

- Architecture & AST rules: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Launch & publishing playbook: [docs/LAUNCH_PLAYBOOK.md](docs/LAUNCH_PLAYBOOK.md)
- Security model & threat boundaries: [SECURITY.md](SECURITY.md)
- Agent skill & machine-readable index: [SKILL.md](SKILL.md), [llms.txt](llms.txt), [server.json](server.json)
- Benchmark bundle: [benchmarks/v0.1.0/summary_tables.md](benchmarks/v0.1.0/summary_tables.md), [benchmarks/v0.1.0/reproduce.sh](benchmarks/v0.1.0/reproduce.sh)

## Verification

```bash
pyright
pytest -v
PYTHONPATH=src python3 examples/quickstart_demo.py
PYTHONPATH=src python3 -m diffguard bench --seed 42 --cases 270 --format markdown
```

## Glama MCP Server Listing

DiffGuard is listed on [Glama](https://glama.ai/mcp/servers/Sigmoid1723/DiffGuard), where you can browse the server's tools, inspect its quality score, and test it online using [MCP Inspector](https://glama.ai/mcp/inspector).
