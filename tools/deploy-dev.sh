#!/bin/bash
# Dev only: copy the plugin straight into a test panel over SSH (DEV_HOST). Releases go through the panel's import.
set -e
cd "$(dirname "$0")/.."
H=${DEV_HOST:?set DEV_HOST, e.g. DEV_HOST=root@your-test-server}
tar --no-xattrs -czf - --exclude='__pycache__' --exclude='.DS_Store' modsec_waf | ssh "$H" 'tar xzf - -C /www/server/panel/plugin/ && chmod -R 600 /www/server/panel/plugin/modsec_waf && find /www/server/panel/plugin/modsec_waf -type d -exec chmod 700 {} + && rm -rf /www/server/panel/plugin/modsec_waf/__pycache__ /www/server/panel/plugin/modsec_waf/lib/__pycache__ && cp /www/server/panel/plugin/modsec_waf/icon.png /www/server/panel/BTPanel/static/img/soft_ico/ico-modsec_waf.png'
echo deployed
