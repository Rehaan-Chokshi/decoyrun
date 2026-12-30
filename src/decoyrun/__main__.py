"""Allow `python -m decoyrun`."""

import sys

from .cli import main

sys.exit(main())
