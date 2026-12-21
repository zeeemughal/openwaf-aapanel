#!/www/server/panel/pyenv/bin/python3
# SPDX-License-Identifier: Apache-2.0
"""Entry point for the daily update notice (openwaf.updatecheck), started by lib/lists.py in its own process."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from openwaf import lists, paths, util  # noqa: E402

if __name__ == "__main__":
    util.setup_logging(paths.LOG_DIR)
    sys.exit(lists.main([sys.argv[0], "update-check"]))
