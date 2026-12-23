"""``python -m doccrypt.app``: start the desktop application."""

import sys

from doccrypt.app.gui import main

if __name__ == "__main__":
    sys.exit(main())
