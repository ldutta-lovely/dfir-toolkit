
"""Allow execution through python -m dfir_toolkit."""

import sys

from dfir_toolkit.cli import main


if __name__ == "__main__":
    sys.exit(main())
