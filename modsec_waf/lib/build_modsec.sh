#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# OpenWAF for aaPanel - build / install helper
#   build_modsec.sh module   : build mod_security2.so against aaPanel Apache
#   build_modsec.sh crs      : download/refresh OWASP Core Rule Set
#   build_modsec.sh all      : both
# Progress goes to stdout (caller redirects to /www/server/modsec_waf/logs/build.log)
# Result is written to /www/server/modsec_waf/state/build.json

PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin
export PATH LANG=C.UTF-8 LC_ALL=C.UTF-8

DATA=/www/server/modsec_waf
APACHE=/www/server/apache
STATE=$DATA/state
SRC=$DATA/src
FALLBACK_MODSEC=2.9.8
FALLBACK_CRS=4.8.0
mkdir -p $STATE $SRC

say() { echo "[$(date '+%F %T')] $*"; }

write_state() { # key status msg
    python3 - "$STATE/build.json" "$1" "$2" "$3" <<'PY'
import json, sys, time, os
f, key, status, msg = sys.argv[1:5]
d = {}
if os.path.exists(f):
    try: d = json.load(open(f))
    except Exception: d = {}
d[key] = {"status": status, "msg": msg, "time": int(time.time())}
json.dump(d, open(f, "w"), indent=1)
PY
}

latest_tag() { # repo prefix fallback
    local t
    t=$(curl -fsSL -m 20 "https://api.github.com/repos/$1/releases?per_page=50" 2>/dev/null |
        python3 -c "
import json,sys,re
try: rel=json.load(sys.stdin)
except Exception: sys.exit(0)
tags=[r['tag_name'] for r in rel if not r.get('prerelease') and not r.get('draft') and re.match(r'^v$2\.\d+\.\d+$', r['tag_name'])]
def k(t): return [int(x) for x in t[1:].split('.')]
print(sorted(tags,key=k)[-1][1:] if tags else '')
" 2>/dev/null)
    [ -n "$t" ] && echo "$t" || echo "$3"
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
        $Y install -y epel-release dnf-plugins-core >/dev/null 2>&1
        # yajl-devel lives in CRB (EL9) / PowerTools (EL8), which are disabled by default
        if command -v dnf >/dev/null 2>&1 && ! dnf repolist enabled 2>/dev/null | grep -qiE "^(crb|powertools)"; then
            say "Enabling the CRB/PowerTools repository for yajl-devel"
            dnf config-manager --set-enabled crb >/dev/null 2>&1 || dnf config-manager --set-enabled powertools >/dev/null 2>&1
        fi
        $Y install -y gcc gcc-c++ make autoconf automake libtool pkgconfig \
            libxml2-devel yajl-devel libcurl-devel pcre2-devel zlib-devel curl tar >/dev/null || return 1
    else
        say "Unsupported package manager"; return 1
    fi
}

build_module() {
    write_state module running "Building ModSecurity"
    if [ ! -x $APACHE/bin/apxs ]; then
        say "ERROR: $APACHE/bin/apxs not found - install Apache from the aaPanel App Store first"
        write_state module failed "Apache (aaPanel) not installed"; return 1
    fi
    install_deps || { write_state module failed "Dependency installation failed"; return 1; }
    V=${MODSEC_VERSION:-$(latest_tag owasp-modsecurity/ModSecurity 2 $FALLBACK_MODSEC)}
    say "ModSecurity version: $V"
    cd $SRC || return 1
    rm -rf modsecurity-v$V
    curl -fSL -m 300 -o modsecurity-v$V.tar.gz \
        "https://github.com/owasp-modsecurity/ModSecurity/releases/download/v$V/modsecurity-v$V.tar.gz" ||
        { write_state module failed "Download of ModSecurity $V failed"; return 1; }
    tar xzf modsecurity-v$V.tar.gz && cd modsecurity-v$V || { write_state module failed "Extract failed"; return 1; }
    say "Configuring"
    ./configure --with-apxs=$APACHE/bin/apxs \
        --with-apr=$APACHE/bin/apr-1-config --with-apu=$APACHE/bin/apu-1-config \
        --with-pcre2 --with-yajl --without-lua --disable-mlogc >configure.log 2>&1 ||
        { tail -30 configure.log; write_state module failed "configure failed (see build log)"; return 1; }
    if ! grep -qiE "using yajl" configure.log 2>/dev/null; then
        say "ERROR: yajl development files not found - they are required for the JSON audit log (install yajl-devel / libyajl-dev)"
        write_state module failed "yajl (libyajl-dev / yajl-devel) not found"; return 1
    fi
    say "Compiling"
    make -j"$(nproc)" >make.log 2>&1 || { tail -40 make.log; write_state module failed "make failed (see build log)"; return 1; }
    SO=apache2/.libs/mod_security2.so
    [ -f $SO ] || { write_state module failed "mod_security2.so not produced"; return 1; }
    install -m 755 $SO $APACHE/modules/mod_security2.so.new && mv -f $APACHE/modules/mod_security2.so.new $APACHE/modules/mod_security2.so
    mkdir -p $DATA/conf
    cp -f unicode.mapping $DATA/conf/unicode.mapping 2>/dev/null
    echo "$V" > $STATE/modsec_version
    # signature of the Apache build this module was compiled for (checked by the watchdog)
    printf '%s|%s|%s' "$($APACHE/bin/httpd -v 2>/dev/null | head -1)" "$(stat -c %Y $APACHE/bin/httpd)" "$(stat -c %s $APACHE/bin/httpd)" > $STATE/httpd_sig_built
    say "Installed $APACHE/modules/mod_security2.so (ModSecurity $V)"
    write_state module ok "ModSecurity $V"
}

install_crs() {
    write_state crs running "Downloading Core Rule Set"
    V=${CRS_VERSION:-$(latest_tag coreruleset/coreruleset 4 $FALLBACK_CRS)}
    say "OWASP CRS version: $V"
    mkdir -p $DATA/crs && cd $DATA/crs || return 1
    curl -fSL -m 300 -o crs-$V.tar.gz "https://github.com/coreruleset/coreruleset/archive/refs/tags/v$V.tar.gz" ||
        { write_state crs failed "Download of CRS $V failed"; return 1; }
    rm -rf coreruleset-$V && tar xzf crs-$V.tar.gz && rm -f crs-$V.tar.gz
    [ -d coreruleset-$V/rules ] || { write_state crs failed "CRS archive layout unexpected"; return 1; }
    ln -sfn coreruleset-$V current
    echo "$V" > $STATE/crs_version
    # keep the newest 2 versions only
    ls -1dt coreruleset-*/ 2>/dev/null | tail -n +3 | xargs -r rm -rf
    say "CRS $V ready in $DATA/crs/current"
    write_state crs ok "CRS $V"
}

case "$1" in
    module) build_module ;;
    crs) install_crs ;;
    all) build_module && install_crs ;;
    *) echo "usage: $0 module|crs|all"; exit 2 ;;
esac
rc=$?
say "Finished (rc=$rc)"
exit $rc
