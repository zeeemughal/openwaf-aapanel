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
CONFIG_FILE = DATA_DIR + "/config.json"
CRS_DIR = DATA_DIR + "/crs/current"
AUDIT_LOG = LOG_DIR + "/audit.log"
MODES_FILE = STATE_DIR + "/site_modes.json"
ENGINE_STATE = STATE_DIR + "/engine.json"

MODULE_SO = APACHE + "/modules/mod_security2.so"
HTTPD = APACHE + "/bin/httpd"
INCLUDE_FILE = os.environ.get("OPENWAF_INCLUDE", "/www/server/panel/vhost/apache/0.modsec_waf.conf")
PANEL_PY = "/www/server/panel/pyenv/bin/python3"
