"""Allow running pipeward via ``python -m pipeward``."""

import sys

from pipeward.cli import main

if __name__ == "__main__":
    sys.exit(main())
