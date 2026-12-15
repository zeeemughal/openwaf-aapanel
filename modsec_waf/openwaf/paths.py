# SPDX-License-Identifier: Apache-2.0
"""All filesystem locations. OPENWAF_DATA / OPENWAF_APACHE / OPENWAF_PLUGIN override them (tests, CI)."""

import os

DATA_DIR = os.environ.get("OPENWAF_DATA", "/www/server/modsec_waf")
APACHE = os.environ.get("OPENWAF_APACHE", "/www/server/apache")
PLUGIN_DIR = os.environ.get("OPENWAF_PLUGIN", "/www/server/panel/plugin/modsec_waf")

CONF_DIR = DATA_DIR + "/conf"
STATE_DIR = DATA_DIR + "/state"
LOG_DIR = DATA_DIR + "/logs"
DB_FILE = DATA_DIR + "/db/waf.db"
GEO_DIR = DATA_DIR + "/geo"
ANON_DIR = DATA_DIR + "/anon"
CONFIG_FILE = DATA_DIR + "/config.json"
CRS_DIR = DATA_DIR + "/crs/current"
# LOG_DIR is root-owned (0750): Apache opens audit.log in its root parent process; everything else there is written by
# root (panel, cron), so the web server user must not be able to plant symlinks in it (see util.secure_root_dir).
AUDIT_LOG = LOG_DIR + "/audit.log"
BUILD_LOG = LOG_DIR + "/build.log"
GEO_LOG = LOG_DIR + "/geo.log"
ANON_LOG = LOG_DIR + "/anon.log"
MODES_FILE = STATE_DIR + "/site_modes.json"
ENGINE_STATE = STATE_DIR + "/engine.json"
LOCK_FILE = STATE_DIR + "/openwaf.lock"  # settings read-modify-write + apply (config.lock)

MODULE_SO = APACHE + "/modules/mod_security2.so"
HTTPD = APACHE + "/bin/httpd"
INCLUDE_FILE = os.environ.get("OPENWAF_INCLUDE", "/www/server/panel/vhost/apache/0.modsec_waf.conf")
# aaPanel itself (paths in lib/build_modsec.sh and install.sh mirror DATA_DIR / APACHE / PANEL_PY: keep the three in sync)
PANEL_DIR = "/www/server/panel"
PANEL_PY = PANEL_DIR + "/pyenv/bin/python3"
PANEL_TEMP = PANEL_DIR + "/temp"  # files the panel lets the user download
VHOST_DIR = PANEL_DIR + "/vhost/apache"  # aaPanel's Apache vhost files (CustomLog of each site: preview.py)
WWWLOGS = os.environ.get("OPENWAF_WWWLOGS", "/www/wwwlogs")  # aaPanel's access logs (read by the block preview)
COUNTRY_CODES_JSON = PANEL_DIR + "/BTPanel/static/js/countryCode.json"  # aaPanel's country names
