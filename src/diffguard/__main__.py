"""Allow `python -m diffguard` execution."""

import sys

from diffguard.cli import main

if __name__ == "__main__":
    sys.exit(main())
