"""Allow running the CLI as ``python -m netdiff``."""

import sys

from netdiff.cli import main

if __name__ == "__main__":
    sys.exit(main())
