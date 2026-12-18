# Contributing to DiffGuard

## Development Setup

```bash
python3 -m pip install -e ".[dev]"
```

## Verification Gates

Before opening a pull request, ensure all checks pass with zero errors:

```bash
pyright
pytest -v
PYTHONPATH=src python3 examples/quickstart_demo.py
PYTHONPATH=src python3 -m diffguard bench --seed 42 --cases 270 --format markdown
```

DiffGuard maintains **zero third-party runtime dependencies** (`dependencies = []` in `pyproject.toml`).
