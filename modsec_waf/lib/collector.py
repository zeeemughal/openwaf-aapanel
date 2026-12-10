#!/www/server/panel/pyenv/bin/python3
# SPDX-License-Identifier: Apache-2.0
"""Cron / panel entry point for openwaf.collector (every minute). -v prints how many events were stored."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from openwaf import collector, paths, util  # noqa: E402

if __name__ == "__main__":
    util.setup_logging(paths.LOG_DIR)
    collector.run(quiet="-v" not in sys.argv, block=False)
