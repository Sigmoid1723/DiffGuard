#!/usr/bin/env bash
set -euo pipefail
PYTHONPATH=src python3 -m diffguard bench --seed 42 --cases 270 --format markdown
