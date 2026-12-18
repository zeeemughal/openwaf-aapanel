#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# CI: load the REAL Tor / VPN / datacenter / crawler / iCloud Relay lists into Apache and measure the memory cost.
# Runs after e2e.sh on the same runner (Apache + ModSecurity already installed and configured).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
export OPENWAF_NO_PANEL=1
rss() { ps -C apache2 -o rss= | awk '{s+=$1} END {printf "%d", s/1024}'; }
sudo systemctl restart apache2; sleep 2
before=$(rss)
python3 - <<PY
import sys
sys.path.insert(0, "$ROOT/modsec_waf")
import os, shutil
from openwaf import anon, paths
# e2e.sh left tiny fake lists (one entry each): real lists replacing them would be held - the real download here is a
# first download, as on a new install
for name in anon.SOURCES:
    if os.path.exists(anon.path(name)):
        os.remove(anon.path(name))
shutil.rmtree(anon.history_dir(), ignore_errors=True)
if os.path.exists(anon.state_file()):
    os.remove(anon.state_file())
anon.cleanup_held([])  # no state: every held file goes
r = anon.update()
assert len(r) == 5, "some lists failed to download: %s" % r
print("downloaded", r)
PY
python3 - <<PY
import sys
sys.path.insert(0, "$ROOT/modsec_waf"); sys.path.insert(0, "$ROOT/tools/ci")
import render
from openwaf import config, engine, generator, paths
cfg = render.scenario()
cfg["anon"] = {"categories": {"tor": "monitor", "vpn": "monitor", "datacenter": "monitor"}, "allow_crawlers": True,
               "allow_relay": True, "paths": [], "exempt_sites": [], "status": 403}
ctx = engine.context(); ctx["modsec_version"] = "2.9.7"
files = generator.generate(cfg, render.SITES, ctx)
open(paths.CONF_DIR + "/pre.conf", "w").write(files["pre.conf"])
print("anon rules:", sum(1 for l in files["pre.conf"].splitlines() if "anon" in l.lower()))
PY
sudo apache2ctl -t
t0=$(date +%s%N); sudo systemctl restart apache2; sleep 3; t1=$(date +%s%N)
after=$(rss)
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: site-a.test' http://127.0.0.1/)
echo "Apache RSS (all processes): before ${before} MB, after ${after} MB (+$((after-before)) MB); restart $(( (t1-t0)/1000000 )) ms; site: $code"
[ "$code" = "200" ]
