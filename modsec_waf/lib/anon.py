#!/www/server/panel/pyenv/bin/python3
# SPDX-License-Identifier: Apache-2.0
"""Cron / panel entry point for openwaf.anon."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from openwaf import anon, paths, util  # noqa: E402

if __name__ == "__main__":
    util.setup_logging(paths.LOG_DIR)
    sys.exit(anon.main(sys.argv))
