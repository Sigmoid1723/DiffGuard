# DiffGuard Launch & Publishing Playbook

## Pre-Release Verification

```bash
pyright
pytest -v
PYTHONPATH=src python3 examples/quickstart_demo.py
./benchmarks/v0.1.0/reproduce.sh
python3 -m pip wheel --no-build-isolation --no-deps -w dist .
```

## Publishing

1. Tag the release on `main`: `git tag v0.1.0 && git push origin v0.1.0`
2. Create a GitHub Release for `v0.1.0` — `.github/workflows/publish.yml` automatically builds, verifies (`pyright`, `pytest`, `twine check`), and publishes to PyPI via OIDC trusted publishing.
3. Submit `server.json` to the Model Context Protocol registry if publishing MCP discovery metadata.
