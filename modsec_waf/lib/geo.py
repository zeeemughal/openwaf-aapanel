#!/www/server/panel/pyenv/bin/python3
# SPDX-License-Identifier: Apache-2.0
"""Cron / panel entry point for openwaf.geo."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from openwaf import geo, paths, util  # noqa: E402

if __name__ == "__main__":
    util.setup_logging(paths.LOG_DIR)
    sys.exit(geo.main(sys.argv))
