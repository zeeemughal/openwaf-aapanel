#!/www/server/panel/pyenv/bin/python3
# SPDX-License-Identifier: Apache-2.0
"""Cron / panel entry point for openwaf.collector."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from openwaf import collector  # noqa: E402

if __name__ == "__main__":
    print("stored {} events".format(collector.run(quiet=True, block=False)))
