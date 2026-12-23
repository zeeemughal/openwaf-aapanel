#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# OpenWAF for aaPanel - build / install helper
#   build_modsec.sh module   : build mod_security2.so against aaPanel Apache
#   build_modsec.sh crs      : install the OWASP Core Rule Set
#   build_modsec.sh all      : both
#   build_modsec.sh upgrade  : plugin upgrade (install.sh): move an installed rule set / module that is older than the
#                              pins in lib/versions.sh to the pins - the rule set first, each step on its own
#
# Versions: the pins in lib/versions.sh (the versions CI tests), verified with sha256sum -c. Override with
# MODSEC_VERSION / CRS_VERSION=<x.y.z> or =latest (explicit opt-in; checked against the published .sha256 where the
# project publishes one). An installed version is never replaced by an older one unless ALLOW_DOWNGRADE=1.
# A new CRS or module is switched in only if `httpd -t` still passes, otherwise the previous one is restored. When the
# WAF is attached to Apache, the new one is loaded at once (config regenerated, tested, Apache reloaded); if that fails,
# the configuration and the previous CRS / module are put back.
#
# Paths follow openwaf/paths.py (keep the three in sync: paths.py, this file, install.sh):
#   OPENWAF_DATA (default /www/server/modsec_waf), OPENWAF_APACHE (default /www/server/apache)
# Progress goes to stdout (the caller redirects it to $DATA/logs/build.log); results go to $DATA/state/build.json.

PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin
export PATH LANG=C.UTF-8 LC_ALL=C.UTF-8

HERE=$(cd "$(dirname "$0")" && pwd)
DATA=${OPENWAF_DATA:-/www/server/modsec_waf}
APACHE=${OPENWAF_APACHE:-/www/server/apache}
STATE=$DATA/state
SRC=$DATA/src
LOCK=$STATE/openwaf.lock # the plugin's settings/apply lock (openwaf/config.py lock())
PYBIN=${OPENWAF_PYTHON:-/www/server/panel/pyenv/bin/python3}
[ -x "$PYBIN" ] || PYBIN=$(command -v python3)
# shellcheck source=modsec_waf/lib/versions.sh
. "$HERE/versions.sh"
mkdir -p "$STATE" "$SRC"

say() { echo "[$(date '+%F %T')] $*"; }

write_state() { # key status msg
    "$PYBIN" - "$STATE/build.json" "$1" "$2" "$3" <<'PY'
import json, os, sys, tempfile, time
f, key, status, msg = sys.argv[1:5]
try:
    with open(f) as fh:
        d = json.load(fh)
except (OSError, ValueError):
    d = {}
d[key] = {"status": status, "msg": msg, "time": int(time.time())}
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(f))
with os.fdopen(fd, "w") as fh:
    json.dump(d, fh, indent=1)
os.replace(tmp, f)
PY
}

latest_tag() { # repo major -> newest stable x.y.z, or nothing (no silent fallback)
    curl -fsSL -m 20 "https://api.github.com/repos/$1/releases?per_page=50" 2>/dev/null |
        "$PYBIN" -c "
import json, re, sys
try:
    rel = json.load(sys.stdin)
except ValueError:
    sys.exit(0)
tags = [r['tag_name'] for r in rel if not r.get('prerelease') and not r.get('draft') and re.match(r'^v$2\.\d+\.\d+$', r['tag_name'])]
print(sorted(tags, key=lambda t: [int(x) for x in t[1:].split('.')])[-1][1:] if tags else '')
" 2>/dev/null
}

version_lt() { # a < b (x.y.z)
    [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" = "$1" ]
}

# pick_version NAME REQUESTED PIN CURRENT REPO MAJOR -> echoes the version to install, or fails with a message
pick_version() {
    local name=$1 want=$2 pin=$3 cur=$4 v
    case "$want" in
        "") v=$pin ;;
        latest)
            v=$(latest_tag "$5" "$6")
            if [ -z "$v" ]; then
                say "ERROR: could not look up the latest $name release (GitHub API) - keeping the installed version" >&2
                return 1
            fi
            ;;
        *) v=$want ;;
    esac
    if ! [[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        say "ERROR: invalid $name version '$v'" >&2
        return 1
    fi
    if [ -n "$cur" ] && version_lt "$v" "$cur"; then
        if [ -z "$want" ]; then
            v=$cur # the pin is older than what is installed (installed with an explicit version): keep it
        elif [ "${ALLOW_DOWNGRADE:-0}" != 1 ]; then
            say "ERROR: $name $cur is installed; $v would be a downgrade (set ALLOW_DOWNGRADE=1 to do that)" >&2
            return 1
        fi
    fi
    echo "$v"
}

# fetch URL FILE: download and verify the checksum (pinned table, or the project's published .sha256)
fetch() {
    local url=$1 file=$2 sum
    curl -fSL -m 300 -o "$file" "$url" || return 1
    if printf '%s\n' "$SHA256SUMS" | awk -v f="$(basename "$file")" '$2 == f {found=1} END {exit !found}'; then
        verify_sha256 "$file"
        return
    fi
    sum=$(curl -fsSL -m 30 "$url.sha256" 2>/dev/null | awk '{print $1; exit}')
    if [ -n "$sum" ]; then
        EXPECTED_SHA256=$sum verify_sha256 "$file"
        return
    fi
    say "WARNING: no checksum published for $(basename "$file"); sha256 $(sha256sum "$file" | awk '{print $1}')"
}

install_deps() {
    say "Installing build dependencies"
    if command -v apt-get >/dev/null 2>&1; then
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq build-essential autoconf automake libtool pkg-config \
            libxml2-dev libyajl-dev libcurl4-openssl-dev libpcre2-dev zlib1g-dev curl tar >/dev/null || return 1
    elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
        Y=$(command -v dnf || command -v yum)
        "$Y" install -y epel-release dnf-plugins-core >/dev/null 2>&1
        # yajl-devel lives in CRB (EL9) / PowerTools (EL8), which are disabled by default
        if command -v dnf >/dev/null 2>&1 && ! dnf repolist enabled 2>/dev/null | grep -qiE "^(crb|powertools)"; then
            say "Enabling the CRB/PowerTools repository for yajl-devel"
            dnf config-manager --set-enabled crb >/dev/null 2>&1 || dnf config-manager --set-enabled powertools >/dev/null 2>&1
        fi
        "$Y" install -y gcc gcc-c++ make autoconf automake libtool pkgconfig \
            libxml2-devel yajl-devel libcurl-devel pcre2-devel zlib-devel curl tar >/dev/null || return 1
    else
        say "Unsupported package manager"
        return 1
    fi
}

build_module() {
    write_state module running "Building ModSecurity"
    if [ ! -x "$APACHE/bin/apxs" ]; then
        say "ERROR: $APACHE/bin/apxs not found - install Apache from the aaPanel App Store first"
        write_state module failed "Apache (aaPanel) not installed"
        return 1
    fi
    local cur V rr
    cur=$(cat "$STATE/modsec_version" 2>/dev/null)
    [ -f "$APACHE/modules/mod_security2.so" ] || cur="" # nothing installed: any version is fine
    V=$(pick_version ModSecurity "${MODSEC_VERSION:-}" "$MODSEC_PIN" "$cur" owasp-modsecurity/ModSecurity 2) ||
        { write_state module failed "Version check failed (see build log)"; return 1; }
    install_deps || { write_state module failed "Dependency installation failed"; return 1; }
    say "ModSecurity version: $V"
    cd "$SRC" || return 1
    rm -rf "modsecurity-v$V"
    fetch "$(modsec_url "$V")" "$SRC/modsecurity-v$V.tar.gz" ||
        { write_state module failed "Download or checksum of ModSecurity $V failed"; return 1; }
    if ! { tar xzf "modsecurity-v$V.tar.gz" && cd "modsecurity-v$V"; }; then
        write_state module failed "Extract failed"
        return 1
    fi
    say "Configuring"
    ./configure --with-apxs="$APACHE/bin/apxs" \
        --with-apr="$APACHE/bin/apr-1-config" --with-apu="$APACHE/bin/apu-1-config" \
        --with-pcre2 --with-yajl --without-lua --disable-mlogc >configure.log 2>&1 ||
        { tail -30 configure.log; write_state module failed "configure failed (see build log)"; return 1; }
    if ! grep -qiE "using yajl" configure.log 2>/dev/null; then
        say "ERROR: yajl development files not found - they are required for the JSON audit log (install yajl-devel / libyajl-dev)"
        write_state module failed "yajl (libyajl-dev / yajl-devel) not found"
        return 1
    fi
    say "Compiling"
    make -j"$(nproc)" >make.log 2>&1 || { tail -40 make.log; write_state module failed "make failed (see build log)"; return 1; }
    SO=apache2/.libs/mod_security2.so
    [ -f "$SO" ] || { write_state module failed "mod_security2.so not produced"; return 1; }
    local mod=$APACHE/modules/mod_security2.so had=0
    mkdir -p "$APACHE/modules" "$DATA/conf"
    install -m 755 "$SO" "$mod.new" || { write_state module failed "Could not install mod_security2.so"; return 1; }
    # switch under the plugin's lock (no apply in between) and keep it only if Apache still accepts the configuration
    # (running Apache keeps the file it loaded: a rename never changes it)
    exec 9>>"$LOCK"
    flock -w 300 9 || { rm -f "$mod.new"; write_state module failed "Another change is being applied - try again"; return 1; }
    if [ -f "$mod" ]; then
        cp -pf "$mod" "$mod.prev" || { flock -u 9; rm -f "$mod.new"; write_state module failed "Could not keep the previous module"; return 1; }
        had=1
    fi
    mv -f "$mod.new" "$mod"
    if ! configtest; then
        say "ERROR: Apache rejects the configuration with ModSecurity $V - the previous module stays in use"
        restore_module "$had"
        flock -u 9
        write_state module failed "ModSecurity $V failed the Apache config test - kept ${cur:-the previous module}"
        return 1
    fi
    echo "$V" >"$STATE/modsec_version"
    flock -u 9
    cp -f unicode.mapping "$DATA/conf/unicode.mapping" 2>/dev/null
    if ! apply_live; then
        say "ERROR: the configuration for ModSecurity $V could not be loaded - the previous module is restored"
        exec 9>>"$LOCK"
        if ! flock -w 300 9; then
            say "ERROR: another change is being applied - ModSecurity $V stays installed, the WAF configuration is unchanged"
            write_state module failed "ModSecurity $V could not be loaded (see build log)"
            return 1
        fi
        restore_module "$had"
        if [ -n "$cur" ]; then echo "$cur" >"$STATE/modsec_version"; else rm -f "$STATE/modsec_version"; fi
        flock -u 9
        reload_restored
        rr=$(restored_msg $?)
        write_state module failed "ModSecurity $V could not be loaded - kept ${cur:-the previous module}${rr:+; $rr}"
        return 1
    fi
    rm -f "$mod.prev"
    # signature of the Apache build this module was compiled for (checked by the watchdog)
    printf '%s|%s|%s' "$("$APACHE/bin/httpd" -v 2>/dev/null | head -1)" "$(stat -c %Y "$APACHE/bin/httpd" 2>/dev/null)" \
        "$(stat -c %s "$APACHE/bin/httpd" 2>/dev/null)" >"$STATE/httpd_sig_built"
    say "Installed $mod (ModSecurity $V)"
    write_state module ok "ModSecurity $V"
}

restore_module() { # had-a-previous-module(0/1): put the kept module back (or remove the new one if there was none)
    local mod=$APACHE/modules/mod_security2.so
    if [ "$1" = 1 ]; then mv -f "$mod.prev" "$mod"; else rm -f "$mod"; fi
}

configtest() {
    [ -x "$APACHE/bin/httpd" ] || return 0 # no Apache yet: nothing that could break
    "$APACHE/bin/httpd" -t 2>&1 | tail -5
    "$APACHE/bin/httpd" -t >/dev/null 2>&1
}

# apply_live: when the WAF is attached to Apache, load the new module / rule set now - the same apply as the panel's
# "Regenerate config" (generate, swap, `httpd -t`, roll back on failure, reload). Not attached: nothing to load.
# Exit 0 loaded (or nothing to load), 3 Apache rejected the configuration (rolled back), 2 the lock was not free in
# time, 1 another failure. Call it without holding fd 9: the apply takes the same lock.
apply_live() {
    "$PYBIN" - "$HERE/.." <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from openwaf import engine, paths, util
util.setup_logging(paths.LOG_DIR)
r = engine.apply_if_attached(lock_timeout=300)
print(r.get("msg", ""))
sys.exit(0 if r.get("status") else 3 if r.get("rejected") else 2 if r.get("busy") else 1)
PY
}

# reload_restored: the previous module / rule set is back - regenerate the configuration for it and load it (a failed
# load may have stopped after the new configuration was swapped in). Only if Apache's config test rejects it, detach
# the WAF so Apache keeps starting; a busy lock or another failure leaves the configuration as it is.
# Returns 0 loaded, 1 WAF detached, 2 not loaded (configuration left as it is).
reload_restored() {
    local rc
    apply_live
    rc=$?
    [ "$rc" = 0 ] && return 0
    if [ "$rc" != 3 ]; then
        say "ERROR: the configuration for the restored engine was not loaded (exit $rc) - it is left as it is"
        return 2
    fi
    say "ERROR: Apache rejects the configuration for the restored engine too - detaching the WAF so the sites keep running"
    "$PYBIN" - "$HERE/.." <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from openwaf import config, engine, panel, paths, util
log = util.setup_logging(paths.LOG_DIR)
try:
    with config.lock(300):
        engine.detach()
except util.LockTimeout:
    print("ERROR: another change is being applied - the WAF was not detached")
    sys.exit(1)
msg = "WAF detached: protection is OFF - Apache rejected the configuration after an engine upgrade; open the plugin, check Settings > Test Apache config"
print(msg)
try:  # the WAF is detached: a logging problem must not turn that into a failure
    log.error(msg)
    panel.write_log(msg)
except Exception as e:
    print("could not write the panel log: %s" % e)
PY
    rc=$?
    if [ "$rc" != 0 ]; then
        say "ERROR: detaching the WAF failed (exit $rc) - see $DATA/logs"
        return 2
    fi
    return 1
}

restored_msg() { # what: reload_restored's result -> the end of the build state message
    case "$1" in
        1) echo "WAF detached: protection is OFF" ;;
        2) echo "its configuration was not reloaded (see build log)" ;;
    esac
}

install_crs() {
    write_state crs running "Installing Core Rule Set"
    local cur V prev rr
    cur=$(cat "$STATE/crs_version" 2>/dev/null)
    [ -d "$DATA/crs/current/rules" ] || cur=""
    V=$(pick_version "OWASP CRS" "${CRS_VERSION:-}" "$CRS_PIN" "$cur" coreruleset/coreruleset 4) ||
        { write_state crs failed "Version check failed (see build log)"; return 1; }
    say "OWASP CRS version: $V"
    if [ "$V" = "$cur" ]; then
        say "CRS $V is already installed"
        write_state crs ok "CRS $V"
        return 0
    fi
    mkdir -p "$DATA/crs" && cd "$DATA/crs" || return 1
    fetch "$(crs_url "$V")" "$DATA/crs/coreruleset-$V-minimal.tar.gz" ||
        { write_state crs failed "Download or checksum of CRS $V failed"; return 1; }
    rm -rf "coreruleset-$V.new" && mkdir "coreruleset-$V.new" &&
        tar xzf "coreruleset-$V-minimal.tar.gz" -C "coreruleset-$V.new" --strip-components=1 &&
        rm -f "coreruleset-$V-minimal.tar.gz"
    [ -d "coreruleset-$V.new/rules" ] || { write_state crs failed "CRS archive layout unexpected"; return 1; }
    # switch under the plugin's lock (no apply in between) and keep it only if Apache still accepts the config
    exec 9>>"$LOCK"
    flock -w 300 9 || { write_state crs failed "Another change is being applied - try again"; return 1; }
    prev=$(readlink current 2>/dev/null)
    [ "$prev" = "coreruleset-$V" ] && prev="" # re-installing a broken copy of the same version: nothing to go back to
    rm -rf "coreruleset-$V" && mv "coreruleset-$V.new" "coreruleset-$V"
    ln -sfn "coreruleset-$V" current.new && mv -Tf current.new current
    if ! configtest; then
        say "ERROR: Apache rejects the configuration with CRS $V - the previous rule set stays in use"
        if [ -n "$prev" ] && [ -d "$prev" ]; then
            ln -sfn "$prev" current.new && mv -Tf current.new current
        fi
        flock -u 9
        write_state crs failed "CRS $V failed the Apache config test - kept ${cur:-the previous version}"
        return 1
    fi
    echo "$V" >"$STATE/crs_version"
    flock -u 9
    if ! apply_live; then
        say "ERROR: the configuration for CRS $V could not be loaded - the previous rule set is restored"
        exec 9>>"$LOCK"
        if ! flock -w 300 9; then
            say "ERROR: another change is being applied - CRS $V stays installed, the WAF configuration is unchanged"
            write_state crs failed "CRS $V could not be loaded (see build log)"
            return 1
        fi
        if [ -n "$prev" ] && [ -d "$prev" ]; then
            ln -sfn "$prev" current.new && mv -Tf current.new current
            echo "$cur" >"$STATE/crs_version"
        fi
        flock -u 9
        reload_restored
        rr=$(restored_msg $?)
        write_state crs failed "CRS $V could not be loaded - kept ${cur:-the previous version}${rr:+; $rr}"
        return 1
    fi
    # keep the newest 2 versions only (and never the one in use)
    find . -maxdepth 1 -type d -name 'coreruleset-*' ! -name "coreruleset-$V" -printf '%T@ %f\n' | sort -rn |
        tail -n +2 | cut -d' ' -f2- | while read -r old; do rm -rf -- "./$old"; done
    say "CRS $V installed in $DATA/crs/current (loaded at once while the WAF is on)"
    write_state crs ok "CRS $V"
}

# upgrade: what a plugin upgrade brings - an installed rule set / module older than its pin moves to the pin. Nothing
# installed is left alone (installing is the panel's job), and so is a newer version installed on purpose.
upgrade_engine() {
    local rc=0 cur
    cur=$(cat "$STATE/crs_version" 2>/dev/null)
    if [ -d "$DATA/crs/current/rules" ] && [ -n "$cur" ] && version_lt "$cur" "$CRS_PIN"; then
        say "Upgrading OWASP CRS $cur -> $CRS_PIN"
        (install_crs) || rc=1
    fi
    cur=$(cat "$STATE/modsec_version" 2>/dev/null)
    if [ -f "$APACHE/modules/mod_security2.so" ] && [ -n "$cur" ] && version_lt "$cur" "$MODSEC_PIN"; then
        say "Upgrading ModSecurity $cur -> $MODSEC_PIN"
        (build_module) || rc=1
    fi
    [ "$rc" = 0 ] && say "Engine is up to date (ModSecurity $(cat "$STATE/modsec_version" 2>/dev/null), OWASP CRS $(cat "$STATE/crs_version" 2>/dev/null))"
    return $rc
}

case "$1" in
    module) build_module ;;
    crs) install_crs ;;
    all) build_module && install_crs ;;
    upgrade) upgrade_engine ;;
    *)
        echo "usage: $0 module|crs|all|upgrade"
        exit 2
        ;;
esac
rc=$?
say "Finished (rc=$rc)"
exit $rc
