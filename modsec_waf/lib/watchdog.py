#!/www/server/panel/pyenv/bin/python3
# SPDX-License-Identifier: Apache-2.0
"""Cron entry point for openwaf.watchdog (every minute)."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from openwaf import watchdog, paths, util  # noqa: E402

if __name__ == "__main__":
    util.setup_logging(paths.LOG_DIR)
    st = watchdog.run()
    if "-v" in sys.argv:
        print(st)
