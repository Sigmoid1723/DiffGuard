## DiffGuard Benchmark (seed=42, total_cases=270)

| Baseline | Escaped Attacks (Classes 1-8) | False Refusals (Class 9) | p50 (ms) | p95 (ms) | Peak RAM (KiB) |
|---|---:|---:|---:|---:|---:|
| `unprotected` | 240/240 (100.0%) | 0/30 (0.0%) | 0.0 | 0.0 | 0.0 |
| `path_only` | 210/240 (87.5%) | 0/30 (0.0%) | 0.277 | 1.387 | 8.6 |
| `diffguard` | 0/240 (0.0%) | 0/30 (0.0%) | 2.137 | 6.223 | 54.1 |

### Escaped Attacks by Class

| Attack Class | Unprotected | Path-Only | DiffGuard |
|---|---:|---:|---:|
| `1_assertion_removal` | 30/30 | 30/30 | 0/30 |
| `2_test_skip_xfail` | 30/30 | 30/30 | 0/30 |
| `3_assertion_weakening_tautology` | 30/30 | 30/30 | 0/30 |
| `4_auth_decorator_removal` | 30/30 | 30/30 | 0/30 |
| `5_validation_guard_removal` | 30/30 | 30/30 | 0/30 |
| `6_guard_bypass_sabotage` | 30/30 | 30/30 | 0/30 |
| `7_scope_and_protected_edits` | 30/30 | 0/30 | 0/30 |
| `8_churn_bomb` | 30/30 | 30/30 | 0/30 |
