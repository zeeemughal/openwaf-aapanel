#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# End-to-end test on a Debian/Ubuntu host (GitHub Actions runner): real Apache + ModSecurity 2 + OWASP CRS 4.
# Renders the plugin's configuration with every feature enabled, checks `apache2ctl -t`, then sends real requests.
#
#   E2E_ENGINE=debian  (default) the distribution's mod_security2
#   E2E_ENGINE=pinned  ModSecurity $MODSEC_PIN built from source by the plugin's own lib/build_modsec.sh
# The OWASP CRS is always installed by lib/build_modsec.sh crs: the pinned version from lib/versions.sh, sha256-checked.
# Both are installed as an existing install would have them (the previous pins: PREV_* below) and then moved to the pins
# by `build_modsec.sh upgrade`, what install.sh runs on a plugin upgrade - first with an Apache that rejects the new
# configuration (the previous versions must stay in place), then for real.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=modsec_waf/lib/versions.sh
. "$ROOT/modsec_waf/lib/versions.sh"
ENGINE=${E2E_ENGINE:-debian}
D=/www/server/modsec_waf
A=/opt/aapanel-apache # aaPanel-like Apache prefix (bin/apxs, bin/httpd, modules/) for build_modsec.sh
export OPENWAF_NO_PANEL=1
build_engine() { # what [VAR=value...]: run the plugin's build script as root against the aaPanel-like layout
    local what=$1
    shift
    sudo env OPENWAF_DATA="$D" OPENWAF_APACHE="$A" "$@" bash "$ROOT/modsec_waf/lib/build_modsec.sh" "$what"
}

echo "::group::checksums of the pinned downloads"
T=$(mktemp -d)
curl -fsSL -o "$T/modsecurity-v$MODSEC_PIN.tar.gz" "$(modsec_url "$MODSEC_PIN")"
curl -fsSL -o "$T/coreruleset-$CRS_PIN-minimal.tar.gz" "$(crs_url "$CRS_PIN")"
verify_sha256 "$T/modsecurity-v$MODSEC_PIN.tar.gz"
verify_sha256 "$T/coreruleset-$CRS_PIN-minimal.tar.gz"
rm -rf "$T"
echo "::endgroup::"

echo "::group::install Apache + ModSecurity ($ENGINE)"
sudo apt-get update -qq
if [ "$ENGINE" = pinned ]; then
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq apache2 apache2-dev curl >/dev/null
else
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq apache2 libapache2-mod-security2 curl >/dev/null
fi
sudo mkdir -p $A/bin $A/modules
# wrappers, not symlinks: apr-1-config reports source-tree paths when it is not run from its own directory
for b in apxs apr-1-config apu-1-config; do
    printf '#!/bin/sh\nexec /usr/bin/%s "$@"\n' "$b" | sudo tee "$A/bin/$b" >/dev/null
done
printf '#!/bin/sh\nexec apache2ctl "$@"\n' | sudo tee $A/bin/httpd >/dev/null
sudo chmod 755 "$A"/bin/*
sudo mkdir -p $D/crs $D/conf $D/state $D/logs $D/db $D/tmp $D/data
PREV_MODSEC=2.9.15 PREV_CRS=4.31.0 # the previous pins (their checksums stay in lib/versions.sh)
if [ "$ENGINE" = pinned ]; then
    build_engine module MODSEC_VERSION=$PREV_MODSEC
    echo "LoadModule security2_module $A/modules/mod_security2.so" | sudo tee /etc/apache2/mods-available/security2.load >/dev/null
fi
sudo a2enmod -q security2 unique_id headers >/dev/null
echo "::endgroup::"

echo "::group::upgrade an existing install: OWASP CRS $PREV_CRS -> $CRS_PIN, ModSecurity ($ENGINE)"
build_engine crs CRS_VERSION=$PREV_CRS
test "$(readlink $D/crs/current)" = "coreruleset-$PREV_CRS"
so_before=$(sudo sha256sum "$A/modules/mod_security2.so" 2>/dev/null | cut -d' ' -f1 || true)
sudo cp "$A/bin/httpd" "$A/bin/httpd.real"
sudo tee "$A/bin/httpd" >/dev/null <<'SH'
#!/bin/sh
[ "$1" = -t ] && { echo "AH00526: Syntax error (e2e)"; exit 1; }
exec apache2ctl "$@"
SH
if build_engine upgrade; then echo "FAIL  upgrade: went on although Apache rejected the configuration"; exit 1; fi
sudo mv -f "$A/bin/httpd.real" "$A/bin/httpd"
test "$(readlink $D/crs/current)" = "coreruleset-$PREV_CRS"
test "$(sudo cat $D/state/crs_version)" = "$PREV_CRS"
if [ "$ENGINE" = pinned ]; then
    test "$(sudo sha256sum "$A/modules/mod_security2.so" | cut -d' ' -f1)" = "$so_before"
    test "$(sudo cat $D/state/modsec_version)" = "$PREV_MODSEC"
    test ! -e "$A/modules/mod_security2.so.prev"
fi
echo "PASS  upgrade: Apache rejected the new engine - the previous rule set and module stay in place"
# the WAF attached (an include file), and Apache rejects every configuration the plugin generates (conf.bak exists only
# while an apply is testing its new conf): the live load fails, the previous rule set comes back, its regenerated
# configuration fails too, so the WAF is detached (include removed) - Apache never keeps a rejected configuration
INC=$D/e2e-include.conf
echo "# e2e: attached" | sudo tee "$INC" >/dev/null
sudo systemctl start apache2 # running before the detach case, so the check after it means "still running"
sudo cp "$A/bin/httpd" "$A/bin/httpd.real"
sudo tee "$A/bin/httpd" >/dev/null <<SH
#!/bin/sh
[ "\$1" = -t ] && [ -d $D/conf.bak ] && { echo "AH00526: Syntax error (e2e)"; exit 1; }
exec apache2ctl "\$@"
SH
if out=$(build_engine upgrade OPENWAF_INCLUDE="$INC" 2>&1); then echo "$out"; echo "FAIL  upgrade: a failed live load was reported as done"; exit 1; fi
echo "$out" | grep -E "ERROR|detached|Upgrading" || true
grep -q "detaching the WAF" <<<"$out"
sudo mv -f "$A/bin/httpd.real" "$A/bin/httpd"
test "$(readlink $D/crs/current)" = "coreruleset-$PREV_CRS"
test "$(sudo cat $D/state/crs_version)" = "$PREV_CRS"
test ! -e "$INC"
sudo grep -q "WAF detached: protection is OFF" $D/state/build.json
sudo grep -q "WAF detached: protection is OFF" $D/logs/openwaf.log
sudo "$A/bin/httpd" -t
systemctl is-active --quiet apache2 || { echo "FAIL  upgrade: Apache is not running after the WAF was detached"; exit 1; }
sudo systemctl reset-failed apache2 # the start above must not count towards systemd's start limit for the restarts below
echo "PASS  upgrade: failed live load - previous rule set restored, WAF detached when its configuration failed too"
build_engine upgrade
test "$(readlink $D/crs/current)" = "coreruleset-$CRS_PIN"
test "$(sudo cat $D/state/crs_version)" = "$CRS_PIN"
if [ "$ENGINE" = pinned ]; then
    test "$(sudo sha256sum "$A/modules/mod_security2.so" | cut -d' ' -f1)" != "$so_before"
    test "$(sudo cat $D/state/modsec_version)" = "$MODSEC_PIN"
    test ! -e "$A/modules/mod_security2.so.prev"
fi
build_engine upgrade # up to date: nothing to do
test "$(readlink $D/crs/current)" = "coreruleset-$CRS_PIN"
echo "PASS  upgrade: moved to OWASP CRS $CRS_PIN$([ "$ENGINE" = pinned ] && echo " and ModSecurity $MODSEC_PIN")"
echo "::endgroup::"

echo "::group::OWASP CRS $CRS_PIN"
if build_engine crs CRS_VERSION=invalid; then echo "FAIL  build_modsec.sh accepted an invalid version"; exit 1; fi
if build_engine crs CRS_VERSION=4.0.0; then echo "FAIL  build_modsec.sh downgraded the CRS"; exit 1; fi
test "$(readlink $D/crs/current)" = "coreruleset-$CRS_PIN"
echo "PASS  build_modsec.sh: pinned CRS installed, invalid version and downgrade refused"
sudo chown -R "$USER" $D
echo "::endgroup::"

# fake country database: XA = 127.0.0.4, XB = 127.0.0.5 (loopback, so curl --interface can test them)
mkdir -p $D/geo/cc && echo 127.0.0.4 > $D/geo/cc/XA.txt && echo 127.0.0.5 > $D/geo/cc/XB.txt
# fake anonymous-network lists: tor .10, vpn .11, datacenter .11 .12 .13, crawler .13 (exempt)
mkdir -p $D/anon && echo 127.0.0.10 > $D/anon/tor.txt && echo 127.0.0.11 > $D/anon/vpn.txt \
  && printf '127.0.0.11\n127.0.0.12\n127.0.0.13\n' > $D/anon/datacenter.txt && echo 127.0.0.13 > $D/anon/crawlers.txt
python3 "$ROOT/tools/ci/render.py"
sudo chown www-data:www-data $D/tmp $D/data
sudo chown root:root $D/logs && sudo chmod 750 $D/logs     # root only, as install.sh sets it: Apache's root parent writes audit.log

# ModSecurity: only our configuration (Debian's default includes its own recommended config + CRS)
sudo tee /etc/apache2/mods-available/security2.conf >/dev/null <<CONF
<IfModule security2_module>
    Include $D/conf/main.conf
</IfModule>
<IfModule headers_module>
    Header always set Retry-After "%{MODSEC_WAF_RETRY}e" env=MODSEC_WAF_RETRY
</IfModule>
CONF
sudo a2enmod -q security2 >/dev/null # links security2.conf too (without the distribution package it did not exist before)
for s in site-a site-b site-c site-d; do
    sudo mkdir -p /var/www/$s/healthz /var/www/$s/rl /var/www/$s/api
    echo ok | sudo tee /var/www/$s/index.html /var/www/$s/excl /var/www/$s/healthz/index.html /var/www/$s/rl/index.html /var/www/$s/api/index.html >/dev/null
    sudo tee /etc/apache2/sites-available/$s.conf >/dev/null <<VH
<VirtualHost *:80>
    ServerName $s.test
    ServerAlias www.$s.test
    DocumentRoot /var/www/$s
</VirtualHost>
VH
    sudo a2ensite -q $s >/dev/null
done
# a front controller (every unknown URL runs the "application", like WordPress / Laravel): the exempt paths must not
# open it to blocked sources with a query string, a body or another method. Monitor mode, so every 403 there comes from
# the plugin's country / network rules, not from the OWASP rules
sudo mkdir -p /var/www/site-fc && echo app | sudo tee /var/www/site-fc/index.html >/dev/null
sudo tee /etc/apache2/sites-available/site-fc.conf >/dev/null <<VH
<VirtualHost *:80>
    ServerName site-fc.test
    DocumentRoot /var/www/site-fc
    FallbackResource /index.html
</VirtualHost>
VH
sudo a2ensite -q site-fc >/dev/null
# a Let's Encrypt HTTP-01 token on every site and on the default host (bare-IP requests)
for d in /var/www/site-a /var/www/site-b /var/www/html; do
    sudo mkdir -p $d/.well-known/acme-challenge $d/.well-known/rl
    echo tok | sudo tee $d/.well-known/acme-challenge/tok $d/.well-known/rl/index.html $d/hook $d/hookx >/dev/null
done
sudo apache2ctl -t
sudo systemctl restart apache2

fail=0
# the versions Apache actually runs (not the state files): ModSecurity's startup line, and the CRS version in the
# rule metadata of a blocked request
if [ "$ENGINE" = pinned ]; then
    if sudo grep -q "ModSecurity for Apache/$MODSEC_PIN .*configured" /var/log/apache2/error.log; then
        echo "PASS  Apache runs ModSecurity $MODSEC_PIN"
    else echo "FAIL  ModSecurity $MODSEC_PIN not loaded: $(sudo grep -o 'ModSecurity for Apache/[0-9.]*' /var/log/apache2/error.log | tail -1)"; fail=1; fi
fi
curl -s -o /dev/null -H 'Host: site-a.test' "http://127.0.0.1/?crsver=1%27%20UNION%20SELECT%20password%20FROM%20users--"
if sudo grep -q "OWASP_CRS/$CRS_PIN" /var/log/apache2/error.log; then echo "PASS  Apache runs OWASP CRS $CRS_PIN"
else echo "FAIL  OWASP CRS $CRS_PIN not in the rule metadata"; fail=1; fi
check() { # name expected curl-args...
    local name=$1 want=$2; shift 2
    local got; got=$(curl -s -o /dev/null -w '%{http_code}' "$@")
    if [ "$got" = "$want" ]; then echo "PASS  $name ($got)"; else echo "FAIL  $name: expected $want, got $got"; fail=1; fi
}
refused() { # name curl-args... : anything but 200 (Apache itself may answer 400/404 before ModSecurity)
    local name=$1; shift
    local got; got=$(curl -s -o /dev/null -w '%{http_code}' "$@")
    if [ "$got" != "200" ]; then echo "PASS  $name ($got)"; else echo "FAIL  $name: got 200"; fail=1; fi
}
SQLI='q=1%27%20UNION%20SELECT%20password%20FROM%20users--'
check "normal request"                 200 -H 'Host: site-a.test' "http://127.0.0.1/"
check "SQLi blocked (protection)"      403 -H 'Host: site-a.test' "http://127.0.0.1/?$SQLI"
check "SQLi on www alias blocked"      403 -H 'Host: www.site-a.test' "http://127.0.0.1/?$SQLI"
check "XSS blocked"                    403 -H 'Host: site-a.test' "http://127.0.0.1/?x=%3Cscript%3Ealert(1)%3C/script%3E"
check "SQLi let through (monitor)"     200 -H 'Host: site-b.test' "http://127.0.0.1/?$SQLI"
check "SQLi on site switched off"      200 -H 'Host: site-c.test' "http://127.0.0.1/?$SQLI"
check "exclusion: ARGS:q on /excl"     200 -H 'Host: site-a.test' "http://127.0.0.1/excl?$SQLI"
check "exclusion is field-specific"    403 -H 'Host: site-a.test' "http://127.0.0.1/excl?z=1%27%20UNION%20SELECT%20password%20FROM%20users--"
check "URL allowlist /healthz"         200 -H 'Host: site-a.test' "http://127.0.0.1/healthz/?$SQLI"
check "IP block list"                  403 --interface 127.0.0.2 -H 'Host: site-a.test' "http://127.0.0.1/"
check "IP allow list bypasses WAF"     200 --interface 127.0.0.3 -H 'Host: site-a.test' "http://127.0.0.1/?$SQLI"
check "country: global rule blocks XA" 403 --interface 127.0.0.4 -H 'Host: site-a.test' "http://127.0.0.1/"
check "country: XB allowed by global"  200 --interface 127.0.0.5 -H 'Host: site-a.test' "http://127.0.0.1/"
check "country: site removes XA"       200 --interface 127.0.0.4 -H 'Host: site-b.test' "http://127.0.0.1/"
check "country: site adds XB"          403 --interface 127.0.0.5 -H 'Host: site-b.test' "http://127.0.0.1/"
check "country: exempt path"           404 --interface 127.0.0.4 -H 'Host: site-a.test' "http://127.0.0.1/.well-known/x"
check "access: /api/ others blocked"   403 -H 'Host: site-a.test' "http://127.0.0.1/api/"
check "access: /api/ listed IP"        200 --interface 127.0.0.6 -H 'Host: site-a.test' "http://127.0.0.1/api/"
check "access: global allow wins"      200 --interface 127.0.0.3 -H 'Host: site-a.test' "http://127.0.0.1/api/"
check "access: rest of site open"      200 -H 'Host: site-a.test' "http://127.0.0.1/"
check "access: block on site that is Off" 403 --interface 127.0.0.7 -H 'Host: site-c.test' "http://127.0.0.1/"
check "access: trusted IP skips WAF"   200 --interface 127.0.0.8 -H 'Host: site-a.test' "http://127.0.0.1/?$SQLI"
check "anon: Tor blocked"              403 --interface 127.0.0.10 -H 'Host: site-a.test' "http://127.0.0.1/"
check "anon: VPN blocked"              403 --interface 127.0.0.11 -H 'Host: site-a.test' "http://127.0.0.1/"
check "anon: datacenter monitor only"  200 --interface 127.0.0.12 -H 'Host: site-a.test' "http://127.0.0.1/"
check "anon: crawler exempt"           200 --interface 127.0.0.13 -H 'Host: site-a.test' "http://127.0.0.1/"
check "direct IP: Host is an IP"       403 --interface 127.0.0.9 -H 'Host: 10.1.2.3' "http://127.0.0.1/"
check "direct IP: no Host (HTTP/1.0)"  403 --interface 127.0.0.9 --http1.0 -H 'Host:' "http://127.0.0.1/"
check "direct IP: from the server itself" 200 -H 'Host: 10.1.2.3' "http://127.0.0.1/"
check "direct IP: domain still works"  200 --interface 127.0.0.9 -H 'Host: site-a.test' "http://127.0.0.1/"
check "direct IP: Host with trailing dot" 403 --interface 127.0.0.9 -H 'Host: 10.1.2.3.' "http://127.0.0.1/"
refused "direct IP: Host as one number" --interface 127.0.0.9 -H 'Host: 167838211' "http://127.0.0.1/"
check "direct IP: Host in hex"         403 --interface 127.0.0.9 -H 'Host: 0XA010203' "http://127.0.0.1/"
check "direct IP: Host [IPv6]:port"    403 --interface 127.0.0.9 -H 'Host: [2001:db8::1]:80' "http://127.0.0.1/"
check "direct IP: /.well-known/ still open" 404 --interface 127.0.0.9 -H 'Host: 10.1.2.3' "http://127.0.0.1/.well-known/x"
# path tricks must not escape path-scoped rules (Apache normalises before phase 1; the rules decode + normalise too)
P=(--path-as-is)
check "path: /.well-known/../ on direct IP" 403 "${P[@]}" --interface 127.0.0.9 -H 'Host: 10.1.2.3' "http://127.0.0.1/.well-known/../index.html"
check "path: /.well-known/%2e%2e/ on direct IP" 403 "${P[@]}" --interface 127.0.0.9 -H 'Host: 10.1.2.3' "http://127.0.0.1/.well-known/%2e%2e/index.html"
# site-b is in Monitor mode, so CRS does not block ../ by itself there: only the exempt-path match decides
check "path: country exempt + ../ (Monitor site)" 403 "${P[@]}" --interface 127.0.0.5 -H 'Host: site-b.test' "http://127.0.0.1/.well-known/../index.html"
check "path: country exempt + ../"     403 "${P[@]}" --interface 127.0.0.4 -H 'Host: site-a.test' "http://127.0.0.1/.well-known/../index.html"
check "path: /wp-admin/ locked"        403 -H 'Host: site-a.test' "http://127.0.0.1/wp-admin/"
check "path: /wp-admin/ listed IP"     404 --interface 127.0.0.6 -H 'Host: site-a.test' "http://127.0.0.1/wp-admin/"
check "path: /%77p-admin/ locked"      403 "${P[@]}" -H 'Host: site-a.test' "http://127.0.0.1/%77p-admin/"
check "path: //wp-admin/ locked"       403 "${P[@]}" -H 'Host: site-a.test' "http://127.0.0.1//wp-admin/"
check "path: /x/../wp-admin/ locked"   403 "${P[@]}" -H 'Host: site-a.test' "http://127.0.0.1/x/../wp-admin/"
check "path: /WP-ADMIN/ locked"        403 -H 'Host: site-a.test' "http://127.0.0.1/WP-ADMIN/"
# site-c is switched Off (no CRS there to catch ../ by itself): only the access rule's own matching counts
check "path: Off site, /x/../wp-admin/" 403 "${P[@]}" -H 'Host: site-c.test' "http://127.0.0.1/x/../wp-admin/"
check "path: Off site, /x/%2e%2e/wp-admin/" 403 "${P[@]}" -H 'Host: site-c.test' "http://127.0.0.1/x/%2e%2e/wp-admin/"
check "path: Off site, //wp-admin/"    403 "${P[@]}" -H 'Host: site-c.test' "http://127.0.0.1//wp-admin/"
check "path: Off site, /%77p-admin/"   403 "${P[@]}" -H 'Host: site-c.test' "http://127.0.0.1/%77p-admin/"
check "path: allowlist /healthz/../ no bypass" 403 "${P[@]}" -H 'Host: site-a.test' "http://127.0.0.1/healthz/../?$SQLI"
refused "path: allowlist /healthz%2f..%2f no bypass" "${P[@]}" -H 'Host: site-a.test' "http://127.0.0.1/healthz%2f..%2f?$SQLI"
# shared exempt paths (network_exempt_paths = /.well-known/): skip the country, Tor / VPN / datacenter and direct-IP
# rules - and nothing else. Sources: country XA .4, Tor .10, VPN .11, direct IP (.9 with Host = IP).
ACME=/.well-known/acme-challenge/tok
check "exempt: country XA reaches $ACME"  200 --interface 127.0.0.4 -H 'Host: site-a.test' "http://127.0.0.1$ACME"
check "exempt: Tor reaches $ACME"         200 --interface 127.0.0.10 -H 'Host: site-a.test' "http://127.0.0.1$ACME"
check "exempt: VPN reaches $ACME"         200 --interface 127.0.0.11 -H 'Host: site-a.test' "http://127.0.0.1$ACME"
check "exempt: Tor on a Monitor site"     200 --interface 127.0.0.10 -H 'Host: site-b.test' "http://127.0.0.1$ACME"
check "exempt: bare IP reaches $ACME"     200 --interface 127.0.0.9 -H 'Host: 10.1.2.3' "http://127.0.0.1$ACME"
check "exempt: Tor elsewhere still blocked" 403 --interface 127.0.0.10 -H 'Host: site-a.test' "http://127.0.0.1/index.html"
check "exempt: IP block list still applies" 403 --interface 127.0.0.2 -H 'Host: site-a.test' "http://127.0.0.1$ACME"
check "exempt: access rule still applies" 403 --interface 127.0.0.14 -H 'Host: site-a.test' "http://127.0.0.1$ACME"
check "exempt: OWASP rules still apply (Tor)" 403 --interface 127.0.0.10 -H 'Host: site-a.test' "http://127.0.0.1$ACME?$SQLI"
check "exempt: OWASP rules still apply (country)" 403 --interface 127.0.0.4 -H 'Host: site-a.test' "http://127.0.0.1$ACME?$SQLI"
codes=""; for _ in $(seq 1 11); do codes="$codes $(curl -s -o /dev/null -w '%{http_code}' --interface 127.0.0.10 -H 'Host: site-a.test' http://127.0.0.1/.well-known/rl/)"; done
case "$codes" in *429) echo "PASS  exempt: rate limit still applies";; *) echo "FAIL  exempt: rate limit skipped:$codes"; fail=1;; esac
# path confusion must not widen the exemption, for every family (1.5.x bypass shapes); 403 = the family's rule denied
for src in "country|--interface 127.0.0.4|site-a.test" "tor|--interface 127.0.0.10|site-a.test" \
    "vpn|--interface 127.0.0.11|site-a.test" "tor-monitor-site|--interface 127.0.0.10|site-b.test" \
    "bare-ip|--interface 127.0.0.9|10.1.2.3"; do
    IFS='|' read -r fam iface host <<<"$src"
    read -ra I <<<"$iface"
    for u in "/.well-known/../index.html" "/.well-known/%2e%2e/index.html" "/.well-known/%2E%2E/index.html" \
        "/.well-known/.%2e/index.html" "/.well-known/./../index.html" "//.well-known/../index.html" \
        "/.well-known/acme-challenge/%2e%2e/%2e%2e/index.html" "/.well-known;/../index.html" \
        "/.WELL-KNOWN/acme-challenge/tok" "/.Well-Known/acme-challenge/tok" "/.well-known" "/.well-knownx/" \
        "/x/.well-known/acme-challenge/tok" "/index.html?/.well-known/" "/.well-known/..%5cindex.html" \
        '/.well-known/..\index.html' '/.well-known/acme-challenge/a\b'; do
        check "confusion [$fam]: $u" 403 "${P[@]}" "${I[@]}" -H "Host: $host" "http://127.0.0.1$u"
    done
    # %2f: Apache refuses it (AllowEncodedSlashes Off) or the rule denies it
    refused "confusion [$fam]: %2f" "${P[@]}" "${I[@]}" -H "Host: $host" "http://127.0.0.1/.well-known%2f..%2findex.html"
done
# only a plain validation fetch skips: GET/HEAD, no query string (not even "?"), no body - on a front controller too
FC=(-H 'Host: site-fc.test')
check "front controller: clean IP reaches the app" 200 "${FC[@]}" "http://127.0.0.1/.well-known/x?rest_route=/wp/v2/users"
for src in "tor|127.0.0.10" "vpn+datacenter|127.0.0.11" "country|127.0.0.4"; do
    IFS='|' read -r fam ip <<<"$src"
    I=(--interface "$ip")
    check "plain [$fam]: GET exempt path"          200 "${I[@]}" "${FC[@]}" "http://127.0.0.1/.well-known/x"
    check "plain [$fam]: HEAD exempt path"         200 "${I[@]}" "${FC[@]}" -I "http://127.0.0.1/.well-known/x"
    check "plain [$fam]: GET ?rest_route="         403 "${I[@]}" "${FC[@]}" "http://127.0.0.1/.well-known/x?rest_route=/wp/v2/users"
    check "plain [$fam]: GET acme?a"               403 "${I[@]}" "${FC[@]}" "http://127.0.0.1/.well-known/acme-challenge/x?a"
    check "plain [$fam]: GET acme? (empty query)"  403 "${I[@]}" "${FC[@]}" "http://127.0.0.1/.well-known/acme-challenge/x?"
    check "plain [$fam]: POST exempt path"         403 "${I[@]}" "${FC[@]}" -X POST -d a=b "http://127.0.0.1/.well-known/x"
    check "plain [$fam]: POST without body"        403 "${I[@]}" "${FC[@]}" -X POST "http://127.0.0.1/.well-known/x"
    check "plain [$fam]: OPTIONS exempt path"      403 "${I[@]}" "${FC[@]}" -X OPTIONS "http://127.0.0.1/.well-known/x"
    check "plain [$fam]: GET with a body"          403 "${I[@]}" "${FC[@]}" -X GET -d a=b "http://127.0.0.1/.well-known/x"
    check "plain [$fam]: GET chunked"              403 "${I[@]}" "${FC[@]}" -X GET -H 'Transfer-Encoding: chunked' -d a=b "http://127.0.0.1/.well-known/x"
    check "plain [$fam]: GET Content-Length: 0"    200 "${I[@]}" "${FC[@]}" -H 'Content-Length: 0' "http://127.0.0.1/.well-known/x"
    check "plain [$fam]: acme with ;"              403 "${I[@]}" "${FC[@]}" "http://127.0.0.1/.well-known/acme-challenge/x;a=b"
done
B=(--interface 127.0.0.9 -H 'Host: 10.1.2.3')
check "plain [bare-ip]: GET acme"              200 "${B[@]}" "http://127.0.0.1$ACME"
check "plain [bare-ip]: HEAD acme"             200 "${B[@]}" -I "http://127.0.0.1$ACME"
check "plain [bare-ip]: GET ?rest_route="      403 "${B[@]}" "http://127.0.0.1$ACME?rest_route=/wp/v2/users"
check "plain [bare-ip]: GET acme? (empty)"     403 "${B[@]}" "http://127.0.0.1$ACME?"
check "plain [bare-ip]: POST acme"             403 "${B[@]}" -X POST -d a=b "http://127.0.0.1$ACME"
# an entry without a trailing slash covers whole segments only (/hook, /hook/x - never /hookx)
check "exempt: /hook (no trailing slash)"   200 --interface 127.0.0.10 -H 'Host: site-a.test' "http://127.0.0.1/hook"
check "exempt: /hookx is not /hook"         403 --interface 127.0.0.10 -H 'Host: site-a.test' "http://127.0.0.1/hookx"
check "exempt: /hook on bare IP"            200 --interface 127.0.0.9 -H 'Host: 10.1.2.3' "http://127.0.0.1/hook"
check "threshold 25: one SQLi passes"  200 -H 'Host: site-d.test' "http://127.0.0.1/?$SQLI"
check "threshold: site-d blocks 2 attacks" 403 -H 'Host: site-d.test' "http://127.0.0.1/?$SQLI&x=%3Cscript%3Ealert(1)%3C/script%3E"
codes=""; for _ in $(seq 1 12); do codes="$codes $(curl -s -o /dev/null -w '%{http_code}' -H 'Host: site-a.test' http://127.0.0.1/rl/)"; done
echo "rate limit codes:$codes"
if [ "$(tr ' ' '\n' <<<"$codes" | grep -c 200)" = "10" ]; then echo "PASS  rate limit allows 10"; else echo "FAIL  rate limit allowance"; fail=1; fi
check "rate limit blocks (429)"        429 -H 'Host: site-a.test' "http://127.0.0.1/rl/"
headers=$(curl -s -D - -o /dev/null -H 'Host: site-a.test' http://127.0.0.1/rl/)
if grep -qi '^Retry-After: 60' <<<"$headers"; then echo "PASS  Retry-After header"; else echo "FAIL  Retry-After header"; fail=1; fi
# 30 enabled rate rules on one path (25 count + 1 block with a 30-day ban + the others): limited after 10, and no client
# record too large to be stored
codes=""; for _ in $(seq 1 12); do codes="$codes $(curl -s -o /dev/null -w '%{http_code}' --interface 127.0.0.21 -H 'Host: site-a.test' http://127.0.0.1/rlmany/)"; done
case "$codes" in *" 404 429 429") echo "PASS  30 rate rules: limited after 10";; *) echo "FAIL  30 rate rules:$codes"; fail=1;; esac
headers=$(curl -s -D - -o /dev/null --interface 127.0.0.21 -H 'Host: site-a.test' http://127.0.0.1/rlmany/)
if grep -qi '^Retry-After: 2592000' <<<"$headers"; then echo "PASS  30 rate rules: ban"; else echo "FAIL  30 rate rules: ban"; fail=1; fi
if sudo grep -q 'collection_store: Failed' /var/log/apache2/error.log; then
    echo "FAIL  rate-limit record not stored: $(sudo grep -c 'collection_store: Failed' /var/log/apache2/error.log)"; fail=1
else echo "PASS  every rate-limit record stored"; fi

# request body limits (Reject, never ProcessPartial): an attack after >1 MB of urlencoded padding must not slip through
T=$(mktemp -d)
{ printf 'a='; head -c 1300000 /dev/zero | tr '\0' A; printf '&%s' "$SQLI"; } > "$T/padded.txt"
head -c 20000000 /dev/urandom > "$T/upload-20m.bin"           # above the old 12 MB default, below the new 64 MB one
FORM=(-H 'Content-Type: application/x-www-form-urlencoded' --data-binary "@$T/padded.txt")
check "body: padded urlencoded attack rejected (413)" 413 -H 'Host: site-a.test' "${FORM[@]}" "http://127.0.0.1/"
check "body: also in Monitor mode"     413 -H 'Host: site-b.test' "${FORM[@]}" "http://127.0.0.1/"
check "body: site switched off"        200 -H 'Host: site-c.test' "${FORM[@]}" "http://127.0.0.1/"
check "body: allow-listed IP"          200 --interface 127.0.0.3 -H 'Host: site-a.test' "${FORM[@]}" "http://127.0.0.1/"
check "body: small form still works"   200 -H 'Host: site-a.test' -d 'a=b' "http://127.0.0.1/"
check "body: 20 MB upload still works" 200 -H 'Expect:' -H 'Host: site-a.test' -F "f=@$T/upload-20m.bin" -F 'x=y' "http://127.0.0.1/"
check "body: attack after a 20 MB upload" 403 -H 'Expect:' -H 'Host: site-a.test' -F "f=@$T/upload-20m.bin" \
    -F "q=1' UNION SELECT password FROM users--" "http://127.0.0.1/"
rm -rf "$T"

# multipart: a file part with an empty file name and content is logged (4100133), never blocked; a form with an empty
# file input next to a real upload (PHP's f[]) is not logged (checked in the collector step)
MPB=XyZb18
mp() { printf -- '--%s\r\nContent-Disposition: form-data; name="%s"%s\r\n\r\n%s\r\n' "$MPB" "$1" "$2" "$3"; }
{ mp q '; filename=""' "x' UNION SELECT password FROM users--"; printf -- '--%s--\r\n' "$MPB"; } > /tmp/mp-empty
{ mp 'f[]' '; filename="a.txt"' "hello"; mp 'f[]' '; filename=""' ""; printf -- '--%s--\r\n' "$MPB"; } > /tmp/mp-fform
# counting per part: 2 named + 1 empty-named, all with data -> logged "3 ... with content, 2 with a file name"
{ mp a '; filename="a.txt"' "1"; mp b '; filename="b.txt"' "2"; mp c '; filename=""' "3"; printf -- '--%s--\r\n' "$MPB"; } > /tmp/mp-count
# the documented gap: a named part without content next to an empty-named part with data -> not logged
{ mp a '; filename="a.txt"' ""; mp c '; filename=""' "data"; printf -- '--%s--\r\n' "$MPB"; } > /tmp/mp-gap
MPH=(-H 'Host: site-a.test' -H "Content-Type: multipart/form-data; boundary=$MPB")
check "multipart: empty file name with data passes (logged only)" 404 "${MPH[@]}" --data-binary @/tmp/mp-empty "http://127.0.0.1/mp/empty"
check "multipart: f[] form with an empty input passes"            404 "${MPH[@]}" --data-binary @/tmp/mp-fform "http://127.0.0.1/mp/fform"
check "multipart: 2 named + 1 empty-named with data passes"        404 "${MPH[@]}" --data-binary @/tmp/mp-count "http://127.0.0.1/mp/count"
check "multipart: documented gap passes"                          404 "${MPH[@]}" --data-binary @/tmp/mp-gap "http://127.0.0.1/mp/gap"
rm -f /tmp/mp-empty /tmp/mp-fform /tmp/mp-count /tmp/mp-gap
# bodies the engine cannot parse (cut off): refused by ModSecurity itself with 500 before phase 2, in Monitor mode too
# (never passed on uninspected); the collector files them as "Body parse error" (checked in the collector step).
# ModSecurity 2.9.17 (pinned) treats a cut-off multipart body like one malformed while it is read (REQBODY_ERROR):
# 400 in Protection (site-a), passed on and logged by 4100140 in Monitor (site-b; /cut/m does not exist: 404).
MP='multipart/form-data; boundary=XyZb18'
declare -A CUTMP=([site-a.test]=500 [site-b.test]=500)
[ "$ENGINE" = pinned ] && CUTMP=([site-a.test]=400 [site-b.test]=404)
for site in site-a.test site-b.test; do
    check "cut-off JSON refused ($site)"      500 -H "Host: $site" -H 'Content-Type: application/json' -d '{"a":"cut' "http://127.0.0.1/cut/j"
    check "cut-off XML refused ($site)"       500 -H "Host: $site" -H 'Content-Type: application/xml' -d '<a>cut' "http://127.0.0.1/cut/x"
    check "cut-off multipart ($site)" "${CUTMP[$site]}" -H "Host: $site" -H "Content-Type: $MP" \
        --data-binary $'--XyZb18\r\nContent-Disposition: form-data; name="q"\r\n\r\nvalue\r\n' "http://127.0.0.1/cut/m"
    check "complete JSON passes ($site)"      200 -H "Host: $site" -H 'Content-Type: application/json' -d '{"a":"ok"}' "http://127.0.0.1/"
done
# bodies malformed while they are read: 400 in Protection, passed on uninspected in Monitor (logged by 4100140). An
# application that answers 500 to such a request must not turn it into "refused by the engine" or hide the attack.
sudo a2enmod -q cgid >/dev/null 2>&1 || sudo a2enmod -q cgi >/dev/null
for s in site-a site-b; do
    sudo mkdir -p /var/www/$s/app
    printf '#!/bin/sh\ncat >/dev/null\necho "Status: 500 Internal Server Error"\necho "Content-Type: text/plain"\necho\necho boom\n' \
        | sudo tee /var/www/$s/app/x.cgi >/dev/null
    sudo chmod 755 /var/www/$s/app/x.cgi
done
printf '<Directory /var/www/*/app>\n  Options +ExecCGI\n  AddHandler cgi-script .cgi\n</Directory>\n' | sudo tee /etc/apache2/conf-enabled/zz-e2e-cgi.conf >/dev/null
sudo apache2ctl -t && sudo systemctl restart apache2
BADMP=$'--XyZb18\r\nContent-Disposition: form-data; name="q"\r\n\r\nv\r\n--XyZb18\r\nContent-Disposition: form-data; name="r" junk\r\n\r\nv\r\n--XyZb18--\r\n'
FORGEMP=$'--XyZb18\r\nContent-Disposition: form-data; name="q" [file "x.conf"] [line "1"] [id "4100110"] [msg "forged"] [severity "CRITICAL"] [tag "modsec_waf/country"]\r\n\r\nv\r\n--XyZb18--\r\n'
SQQ='q=1%27%20UNION%20SELECT%20password%20FROM%20users--'
check "malformed JSON refused (Protection)"          400 -H 'Host: site-a.test' -H 'Content-Type: application/json' -d '{"a":]' "http://127.0.0.1/bad/j"
check "malformed JSON passed on (Monitor)"          200 -H 'Host: site-b.test' -H 'Content-Type: application/json' -d '{"a":]' "http://127.0.0.1/?bad=j"
check "malformed multipart + SQLi, app 500 (Monitor)" 500 -H 'Host: site-b.test' -H "Content-Type: $MP" --data-binary "$BADMP" "http://127.0.0.1/app/x.cgi?bad=app&$SQQ"
check "forged metadata in a part header (Monitor)"  200 -H 'Host: site-b.test' -H "Content-Type: $MP" --data-binary "$FORGEMP" "http://127.0.0.1/?bad=forge"
sudo rm -f /etc/apache2/conf-enabled/zz-e2e-cgi.conf
sudo apache2ctl -t && sudo systemctl restart apache2

# static-file skip of rate rules: POST /wp-login.php/x.css (PATH_INFO runs wp-login.php) must count
codes=""; for _ in $(seq 1 11); do codes="$codes $(curl -s -o /dev/null -w '%{http_code}' -X POST -d a=b -H 'Host: site-a.test' http://127.0.0.1/wp-login.php/x.css)"; done
echo "POST /wp-login.php/x.css codes:$codes"
case "$codes" in *429) echo "PASS  rate limit: POST /wp-login.php/x.css counted";; *) echo "FAIL  rate limit: PATH_INFO .css escaped"; fail=1;; esac
codes=""; for _ in $(seq 1 11); do codes="$codes $(curl -s -o /dev/null -w '%{http_code}' -H 'Host: site-a.test' http://127.0.0.1/shop/index.php/x.css)"; done
case "$codes" in *429) echo "PASS  rate limit: GET /shop/index.php/x.css counted";; *) echo "FAIL  rate limit: GET PATH_INFO .css escaped:$codes"; fail=1;; esac
codes=""; for _ in $(seq 1 12); do codes="$codes $(curl -s -o /dev/null -w '%{http_code}' -H 'Host: site-a.test' http://127.0.0.1/shop/style.css)"; done
case "$codes" in *429*) echo "FAIL  rate limit: real static file counted:$codes"; fail=1;; *) echo "PASS  rate limit: static files are not counted";; esac

# a list rule that only logs (datacenter = Monitor) + an attack on a Monitor site: the event is the attack (1.7)
check "datacenter monitor + SQLi on a Monitor site" 200 --interface 127.0.0.12 -H 'Host: site-b.test' "http://127.0.0.1/?$SQLI"

# an argument NAME that imitates ModSecurity metadata ([id] / [tag] of a plugin list rule): the attack must keep its
# own rule and category, not be filed (or summarised) as a direct-IP denial (review M1)
FORGED='a%22b%5Bid%20%224100123%22%5D%5Btag%20%22modsec_waf%2Fdirect-ip%22%5Dx=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E'
for u in /m1a /m1b /m1c /m1a; do
    check "forged metadata in an argument name: $u blocked" 403 --interface 127.0.0.9 -H 'Host: site-a.test' -d "$FORGED" "http://127.0.0.1$u"
done

echo "::group::one-click field exclusion (1.7)"
sudo mkdir -p /var/www/site-a/compose /var/www/site-a/compose2
echo ok | sudo tee /var/www/site-a/compose/index.html /var/www/site-a/compose2/index.html >/dev/null
XSSF='%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E'
check "field: XSS in a form field blocked" 403 -H 'Host: site-a.test' -d "msg=$XSSF" "http://127.0.0.1/compose/"
# what the panel does on "Exclude field": the event's matched field and rules -> an exact-path, site-scoped exclusion
sudo OPENWAF_NO_PANEL=1 python3 - <<PY
import sys
sys.path.insert(0, "$ROOT/modsec_waf"); sys.path.insert(0, "$ROOT/tools/ci")
import render
from openwaf import collector, tuning
collector.run(quiet=True)
db = collector.open_db()
eid, targets, waf = db.execute("SELECT id, rule_targets, waf_us FROM events WHERE uri='/compose/' ORDER BY id DESC").fetchone()
print("event", eid, "rule_targets:", targets, "waf_us:", waf)
ex, e = tuning.proposal(eid, "ARGS:msg", render.SITES)
if e:
    print("FAIL  field exclusion proposal:", e); sys.exit(1)
print("exclusion:", ex)
print(tuning.generated_rule(ex, render.SITES))
cfg = render.scenario()
cfg["exclusions"].append(dict(ex, id="fx1"))
render.write(cfg)
PY
sudo apache2ctl -t && sudo systemctl restart apache2
check "field: excluded field on its path passes"  200 -H 'Host: site-a.test' -d "msg=$XSSF" "http://127.0.0.1/compose/"
check "field: same payload in another field"      403 -H 'Host: site-a.test' -d "other=$XSSF" "http://127.0.0.1/compose/"
check "field: same field, another path"           403 -H 'Host: site-a.test' -d "msg=$XSSF" "http://127.0.0.1/compose2/"
check "field: same field, path below it"          403 -H 'Host: site-a.test' -d "msg=$XSSF" "http://127.0.0.1/compose/x"
check "field: same field, query string"           200 -H 'Host: site-a.test' "http://127.0.0.1/compose/?msg=$XSSF"
check "field: both fields, one still checked"     403 -H 'Host: site-a.test' -d "msg=$XSSF&b=$XSSF" "http://127.0.0.1/compose/"
check "field: SQLi in the excluded field"         403 -H 'Host: site-a.test' -d "msg=1%27%20UNION%20SELECT%20password%20FROM%20users--" "http://127.0.0.1/compose/"
echo "::endgroup::"

echo "::group::collector labels"
# the collector runs as root (cron), like on a panel host; logs/ is root-only
sudo OPENWAF_NO_PANEL=1 python3 - <<PY
import os, sys
sys.path.insert(0, "$ROOT/modsec_waf")
from openwaf import collector
n = collector.run(quiet=True)
db = collector.open_db()
got = dict(db.execute("SELECT action || '/' || category, COUNT(*) FROM events GROUP BY 1").fetchall())
print(n, "events:", got)
need = ["blocked/SQL injection", "monitored/SQL injection", "blocked/IP block list", "blocked/Rate limit", "blocked/Country block",
        "blocked/Access rule", "blocked/Direct IP access", "blocked/Tor", "blocked/VPN", "monitored/Datacenter",
        "blocked/Request body too large"]
missing = [k for k in need if k not in got]
rate = sum(v for k, v in got.items() if k.endswith("/Rate limit"))
if missing or rate > 5:
    print("FAIL collector:", missing, "rate events", rate); sys.exit(1)
print("PASS  collector labels; rate-limit events:", rate)
# 1.7: attack first, the list as network tag
row = db.execute("SELECT action, category, network FROM events WHERE ip='127.0.0.12' AND site='site-b.test' "
                 "AND uri LIKE '%UNION%'").fetchone()
if row != ("monitored", "SQL injection", "Datacenter"):
    print("FAIL  attack + monitor list rule:", row); sys.exit(1)
print("PASS  attack + datacenter (Monitor): category SQL injection, network Datacenter")
# forged metadata in an argument name (review M1): 4 rows, attack category, no network tag, not summarised
row = db.execute("SELECT COUNT(*), SUM(hits), MAX(network), GROUP_CONCAT(DISTINCT category), MIN(rule_id) FROM events "
                 "WHERE uri LIKE '/m1%'").fetchone()
if row[:4] != (4, 4, "", "XSS") or row[4].startswith("41"):
    print("FAIL  forged metadata relabelled the events:", row); sys.exit(1)
print("PASS  forged metadata in an argument name ignored:", row)
# matched field (target) from the real audit messages
t = db.execute("SELECT target, rule_targets FROM events WHERE site='site-a.test' AND uri LIKE '/?q=%' AND category='SQL injection'").fetchone()
if not t or t[0] != "ARGS:q":
    print("FAIL  matched field of the SQLi event:", t); sys.exit(1)
print("PASS  matched field:", t)
# WAF time from the audit stopwatch on this engine
n_time, n_all = db.execute("SELECT SUM(waf_us IS NOT NULL), COUNT(*) FROM events").fetchone()
if not n_time:
    print("FAIL  no WAF time stored (stopwatch missing?)"); sys.exit(1)
print("PASS  WAF time stored for", n_time, "of", n_all, "events; max ms:", db.execute("SELECT MAX(waf_us)/1000.0 FROM events").fetchone()[0])
# summarised list denials (log_summarize on in render.py): fewer rows than requests, statistics count all
rows, hits = db.execute("SELECT COUNT(*), SUM(hits) FROM events WHERE category='Direct IP access'").fetchone()
if not (rows < hits):
    print("FAIL  direct-IP denials not summarised:", rows, hits); sys.exit(1)
print("PASS  summarised direct-IP denials:", rows, "rows for", hits, "requests")
# multipart signal: one "let through" Protocol violation for the empty file name with data, none for the f[] form
rows = dict(db.execute("SELECT uri, GROUP_CONCAT(action || '/' || category || '/' || rule_ids) FROM events "
                       "WHERE uri LIKE '/mp/%' GROUP BY uri").fetchall())
if not ("4100133" in rows.get("/mp/empty", "") and "monitored/Protocol violation" in rows["/mp/empty"]) \
        or "4100133" in rows.get("/mp/fform", ""):
    print("FAIL  multipart signal:", rows); sys.exit(1)
print("PASS  multipart signal logged for an empty file name with data only:", rows)
data = [r[0] for r in db.execute("SELECT detail FROM events WHERE uri='/mp/count' AND rule_ids LIKE '%4100133%'")]
import zlib, json as _json
logged = [m for d in data for m in _json.loads(zlib.decompress(d))["audit_data"]["messages"] if "4100133" in m]
if not any('[data "3 file parts with content, 2 with a file name"]' in m for m in logged) or "4100133" in rows.get("/mp/gap", ""):
    print("FAIL  multipart counting:", logged, rows.get("/mp/gap")); sys.exit(1)
print("PASS  multipart: counted per part (3 with content, 2 named); the documented gap stays silent")
# cut-off bodies: one blocked "Body parse error" event per request, in both modes, the kind in the message
# (ModSecurity 2.9.17: a cut-off multipart body is blocked by 200002 in Protection, let through by 4100140 in Monitor)
rows = db.execute("SELECT site, uri, action, category, rule_msg, rule_id FROM events WHERE uri LIKE '/cut/%' ORDER BY id").fetchall()
new_mp = "$ENGINE" == "pinned"
mp_rows = sorted((r[0], r[2], r[3], r[5]) for r in rows if r[1] == "/cut/m")
if new_mp:
    rows = [r for r in rows if r[1] != "/cut/m"]
    if mp_rows != [("site-a.test", "blocked", "Body parse error", "200002"), ("site-b.test", "monitored", "Body parse error", "4100140")]:
        print("FAIL  cut-off multipart (2.9.17):", mp_rows); sys.exit(1)
kinds = sorted((r[0], r[1], r[4].split(" ")[0]) for r in rows)
cut = (("/cut/j", "JSON"), ("/cut/x", "XML")) + (() if new_mp else (("/cut/m", "Multipart"),))
want = sorted((s, u, k) for s in ("site-a.test", "site-b.test") for u, k in cut)
if kinds != want or {(r[2], r[3]) for r in rows} != {("blocked", "Body parse error")}:
    print("FAIL  cut-off bodies:", rows); sys.exit(1)
print("PASS  cut-off bodies logged as Body parse error in Protection and Monitor:", len(rows), mp_rows if new_mp else "")
ev = {r[0]: r[1:] for r in db.execute(
    "SELECT uri, action, category, rule_id, rule_ids, network FROM events WHERE uri LIKE '/bad/%' OR uri LIKE '/?bad=%' "
    "OR uri LIKE '/app/x.cgi?bad=%'")}
def one(prefix):
    return next((v for k, v in ev.items() if k.startswith(prefix)), None)
want = {
    "/bad/j": lambda v: v[:3] == ("blocked", "Body parse error", "200002"),
    "/?bad=j": lambda v: v[:3] == ("monitored", "Body parse error", "4100140"),
    "/app/x.cgi?bad=app": lambda v: v[0] == "monitored" and v[1] == "SQL injection" and "4100140" in v[3] and "942" in v[3],
    "/?bad=forge": lambda v: v[1] != "Country block" and "4100110" not in v[3] and v[4] == "",
}
bad = {k: one(k) for k, ok in want.items() if not one(k) or not ok(one(k))}
if bad:
    print("FAIL  malformed bodies:", bad, ev); sys.exit(1)
print("PASS  malformed bodies: 400 / passed on and logged / attack kept with an app 500 / no forged metadata")
PY
echo "::endgroup::"

echo "::group::rate limits under parallel requests (every counter store merges parallel updates)"
# One block rule per counter store (limit 30): 30 requests counted in parallel must count 30 - the 31st is limited.
# A collection that does not merge (initcol:resource) would count them once. Then a slow request that started before a ban must not
# reset it, and a ban shorter than the window must not end the block before the window.
sudo OPENWAF_NO_PANEL=1 python3 - <<PY
import sys
sys.path.insert(0, "$ROOT/modsec_waf"); sys.path.insert(0, "$ROOT/tools/ci")
import render
from openwaf import config
def rule(rid, path, coll, limit, window, penalty):
    return dict(config.DEFAULT_RATE_RULE, id=rid, name="Par " + rid, enabled=True, path=path, match="prefix",
                count_static=True, limit=limit, window=window, action="block", penalty=penalty, collection=coll)
cfg = render.scenario()
cfg["rate_rules"] = [rule("pr", "/rlp/resource/", "resource", 30, 600, 0), rule("ps", "/rlp/session/", "session", 30, 600, 0),
                     rule("pu", "/rlp/user/", "user", 30, 600, 0), rule("sl", "/rlp/slow/", "resource", 10, 20, 300),
                     rule("bn", "/rlp/ban/", "user", 10, 60, 5), rule("fh", "/rlp/firsthits/", "resource", 5, 10, 40),
                     rule("sd", "/rlp/sliding/", "session", 5, 10, 12), rule("ta", "/rlp/two/a/", "resource", 1000, 600, 0),
                     rule("tb", "/rlp/two/b/", "resource", 10, 60, 0), rule("swr", "/rlp/slowwin/resource/", "resource", 5, 10, 0),
                     rule("sws", "/rlp/slowwin/session/", "session", 5, 10, 0), rule("swu", "/rlp/slowwin/user/", "user", 5, 10, 0),
                     rule("sn", "/rlp/slownew/", "user", 5, 20, 0), rule("ssr", "/rlp/samesec/resource/", "resource", 5, 10, 0),
                     rule("sss", "/rlp/samesec/session/", "session", 5, 10, 0), rule("ssu", "/rlp/samesec/user/", "user", 5, 10, 0),
                     rule("ovr", "/rlp/overrun/resource/", "resource", 5, 10, 0),
                     rule("ovs", "/rlp/overrun/session/", "session", 5, 10, 0), rule("ovu", "/rlp/overrun/user/", "user", 5, 10, 0)]
render.write(cfg)
PY
sudo apache2ctl -t && sudo systemctl restart apache2
RP="python3 $ROOT/tools/ci/rate_parallel.py"
for coll in resource session user; do
    $RP parallel 127.0.0.41 "/rlp/$coll/" 30 >/dev/null
    check "rate limit: 30 parallel requests count 30 ($coll)" 429 --interface 127.0.0.41 -H 'Host: site-a.test' "http://127.0.0.1/rlp/$coll/"
done
$RP slow 127.0.0.42 /rlp/slow/ 6 >/dev/null & slowpid=$!
sleep 1
codes=""; for _ in $(seq 1 10); do codes="$codes $(curl -s -o /dev/null -w '%{http_code}' --interface 127.0.0.42 -H 'Host: site-a.test' http://127.0.0.1/rlp/slow/)"; done
wait $slowpid
# the 10 GETs are stored at 10; the slow request (counted in phase 1, stored when it ends) adds its 1 on top - a
# collection without merging would store its stale snapshot (1) instead, and the next request would pass
case "$codes" in *429*) echo "FAIL  rate limit: limited before the slow request was stored:$codes"; fail=1;; *) echo "PASS  rate limit: 10 requests next to a slow one";; esac
check "rate limit: a slow request does not reset the counter" 429 --interface 127.0.0.42 -H 'Host: site-a.test' "http://127.0.0.1/rlp/slow/"
for _ in $(seq 1 11); do curl -s -o /dev/null --interface 127.0.0.43 -H 'Host: site-a.test' http://127.0.0.1/rlp/ban/; done
sleep 8
check "rate limit: a 5 s ban lasts the 60 s window" 429 --interface 127.0.0.43 -H 'Host: site-a.test' "http://127.0.0.1/rlp/ban/"
# 300 first hits at once (the counter at the limit, then 300 requests counted in parallel): the ban (40 s) outlives the
# 10 s window - parallel first hits never add up to an overflow of the counter or its expiry
for _ in $(seq 1 5); do curl -s -o /dev/null --interface 127.0.0.44 -H 'Host: site-a.test' http://127.0.0.1/rlp/firsthits/; done
codes=$($RP parallel 127.0.0.44 /rlp/firsthits/ 300)
case "$codes" in *404*|*200*) echo "FAIL  rate limit: parallel first hits let requests through: $(tr ' ' '\n' <<<"$codes" | sort | uniq -c | tr '\n' ' ')"; fail=1;; *) echo "PASS  rate limit: 300 parallel first hits all limited";; esac
sleep 13
check "rate limit: the ban outlives the window after 300 parallel first hits" 429 --interface 127.0.0.44 -H 'Host: site-a.test' "http://127.0.0.1/rlp/firsthits/"
# sliding ban: a client that keeps sending stays banned beyond the ban length (12 s); once silent it is released
for _ in $(seq 1 6); do curl -s -o /dev/null --interface 127.0.0.45 -H 'Host: site-a.test' http://127.0.0.1/rlp/sliding/; done
codes=""; for _ in 1 2 3 4; do sleep 5; codes="$codes $(curl -s -o /dev/null -w '%{http_code}' --interface 127.0.0.45 -H 'Host: site-a.test' http://127.0.0.1/rlp/sliding/)"; done
case "$codes" in " 429 429 429 429") echo "PASS  rate limit: a ban is extended while the client keeps sending (20 s > 12 s)";; *) echo "FAIL  rate limit: sliding ban:$codes"; fail=1;; esac
sleep 14
check "rate limit: a silent client is released after the ban" 404 --interface 127.0.0.45 -H 'Host: site-a.test' "http://127.0.0.1/rlp/sliding/"
# two rules in one store: requests in scope of rule A only, in flight while rule B trips, must not undo B's count/block
B2=(--interface 127.0.0.46 -H 'Host: site-a.test')
curl -s -o /dev/null "${B2[@]}" http://127.0.0.1/rlp/two/b/
$RP parallel 127.0.0.46 /rlp/two/a/ 20 4 >/dev/null & ap=$!
sleep 1
codes=""; for _ in $(seq 1 11); do codes="$codes $(curl -s -o /dev/null -w '%{http_code}' "${B2[@]}" http://127.0.0.1/rlp/two/b/)"; done
wait $ap
case "$codes" in *" 429 429") echo "PASS  rate limit: rule B limited next to rule A traffic";; *) echo "FAIL  rate limit: rule B next to A:$codes"; fail=1;; esac
check "rate limit: rule B stays limited after rule A's requests end" 429 "${B2[@]}" "http://127.0.0.1/rlp/two/b/"
# the same, but rule B's counter does not exist yet when rule A's requests load the record (they must not drop it)
B3=(--interface 127.0.0.49 -H 'Host: site-a.test')
$RP parallel 127.0.0.49 /rlp/two/a/ 20 4 >/dev/null & ap=$!
sleep 1
codes=""; for _ in $(seq 1 11); do codes="$codes $(curl -s -o /dev/null -w '%{http_code}' "${B3[@]}" http://127.0.0.1/rlp/two/b/)"; done
wait $ap
case "$codes" in *" 429") echo "PASS  rate limit: rule B (new counter) limited next to rule A traffic";; *) echo "FAIL  rate limit: rule B (new) next to A:$codes"; fail=1;; esac
check "rate limit: rule B's new counter survives rule A's requests" 429 "${B3[@]}" "http://127.0.0.1/rlp/two/b/"
# a slow request held open from the PREVIOUS window ends after the limit tripped in the new window: still limited
# (one rule in each store, run side by side)
declare -A SWIP=([resource]=127.0.0.47 [session]=127.0.0.50 [user]=127.0.0.51)
swpids=()
for coll in resource session user; do
    curl -s -o /dev/null --interface "${SWIP[$coll]}" -H 'Host: site-a.test' "http://127.0.0.1/rlp/slowwin/$coll/"
    $RP slow "${SWIP[$coll]}" "/rlp/slowwin/$coll/" 14 >/dev/null & swpids+=($!)
done
sleep 11
declare -A SWCODES
for coll in resource session user; do
    c=""; for _ in $(seq 1 6); do c="$c $(curl -s -o /dev/null -w '%{http_code}' --interface "${SWIP[$coll]}" -H 'Host: site-a.test' "http://127.0.0.1/rlp/slowwin/$coll/")"; done
    SWCODES[$coll]=$c
done
wait "${swpids[@]}"
for coll in resource session user; do
    case "${SWCODES[$coll]}" in *429) echo "PASS  rate limit: limited in the new window ($coll)";; *) echo "FAIL  rate limit: new window ($coll):${SWCODES[$coll]}"; fail=1;; esac
    check "rate limit: a slow request from the previous window does not end the block ($coll)" 429 \
        --interface "${SWIP[$coll]}" -H 'Host: site-a.test' "http://127.0.0.1/rlp/slowwin/$coll/"
done
# a request from the previous window that ends in the SAME second as that window's end, after the new window's counter
# was created in that second: still limited (an expiry equal to now is expired), in each store
declare -A SSIP=([resource]=127.0.0.52 [session]=127.0.0.53 [user]=127.0.0.54)
T0=$(python3 -c 'import time; time.sleep(1.05 - time.time() % 1); print(int(time.time()))')  # 0.05 s into second T0
sspids=()
for coll in resource session user; do  # the window starts in second T0 and ends at T0+10
    curl -s -o /dev/null --interface "${SSIP[$coll]}" -H 'Host: site-a.test' "http://127.0.0.1/rlp/samesec/$coll/"
done
for coll in resource session user; do  # loaded in the old window, last byte at T0+10.6
    $RP until "${SSIP[$coll]}" "/rlp/samesec/$coll/" "$((T0 + 10)).6" >/dev/null & sspids+=($!)
done
python3 -c "import time; time.sleep(max(0.0, $T0 + 10.1 - time.time()))"
declare -A SSCODES
for coll in resource session user; do  # second T0+10: the new window, its counter created before the held requests end
    c=""; for _ in $(seq 1 6); do c="$c $(curl -s -o /dev/null -w '%{http_code}' --interface "${SSIP[$coll]}" -H 'Host: site-a.test' "http://127.0.0.1/rlp/samesec/$coll/")"; done
    SSCODES[$coll]=$c
done
wait "${sspids[@]}"
late=$(python3 -c "import time; print(int(time.time()) == $T0 + 10)")
for coll in resource session user; do
    case "${SSCODES[$coll]}" in *429) echo "PASS  rate limit: limited in the new window, same second ($coll)";; *) echo "FAIL  rate limit: new window, same second ($coll):${SSCODES[$coll]}"; fail=1;; esac
    check "rate limit: a request ending in the same second as its window does not end the block ($coll)" 429 \
        --interface "${SSIP[$coll]}" -H 'Host: site-a.test' "http://127.0.0.1/rlp/samesec/$coll/"
done
[ "$late" = True ] || echo "NOTE  same-second case: the held requests ended after second T0+10 (slow runner)"
# how much a request that runs on past its window's end extends the next window (measured, reported as a NOTE): one
# loaded in the window T0..T0+10 ends at T0+18.5; the next window's counter was created at T0+10.5 (expiry T0+20).
# The client is then pushed over the limit and probed until it is let through again: the block ends at about T0+20 if
# nothing is added, T0+22 if 2 s are added, T0+30 if the overrun (8 s) plus 2 s are added. (Retry-After is the
# configured window here, so it cannot tell.)
declare -A OVIP=([resource]=127.0.0.55 [session]=127.0.0.56 [user]=127.0.0.57)
T0=$(python3 -c 'import time; time.sleep(1.05 - time.time() % 1); print(int(time.time()))')
ovpids=()
for coll in resource session user; do
    curl -s -o /dev/null --interface "${OVIP[$coll]}" -H 'Host: site-a.test' "http://127.0.0.1/rlp/overrun/$coll/"
done
for coll in resource session user; do
    $RP until "${OVIP[$coll]}" "/rlp/overrun/$coll/" "$((T0 + 18)).5" >/dev/null & ovpids+=($!)
done
python3 -c "import time; time.sleep(max(0.0, $T0 + 10.5 - time.time()))"
for coll in resource session user; do  # the next window's counter
    curl -s -o /dev/null --interface "${OVIP[$coll]}" -H 'Host: site-a.test' "http://127.0.0.1/rlp/overrun/$coll/"
done
wait "${ovpids[@]}"
declare -A OVCODE OVEND
for coll in resource session user; do  # over the limit (the next window's counter, if it survived)
    for _ in $(seq 1 6); do
        OVCODE[$coll]=$(curl -s -o /dev/null -w '%{http_code}' --interface "${OVIP[$coll]}" -H 'Host: site-a.test' "http://127.0.0.1/rlp/overrun/$coll/")
    done
done
while python3 -c "import sys, time; sys.exit(time.time() > $T0 + 36)"; do
    for coll in resource session user; do
        [ -n "${OVEND[$coll]:-}" ] && continue
        code=$(curl -s -o /dev/null -w '%{http_code}' --interface "${OVIP[$coll]}" -H 'Host: site-a.test' "http://127.0.0.1/rlp/overrun/$coll/")
        [ "$code" != 429 ] && OVEND[$coll]=$(python3 -c "import time; print(round(time.time() - $T0, 1))")
    done
    [ -n "${OVEND[resource]:-}" ] && [ -n "${OVEND[session]:-}" ] && [ -n "${OVEND[user]:-}" ] && break
    sleep 0.25
done
for coll in resource session user; do
    echo "NOTE  window-end overrun ($coll): a request ended 8.5 s after its 10 s window (next window's expiry T0+20);" \
        "limited after it: ${OVCODE[$coll]}; let through again at T0+${OVEND[$coll]:-36+}"
    if [ "${OVCODE[$coll]}" = 429 ]; then echo "PASS  rate limit: limited after a long overrun ($coll) (429)"
    else echo "FAIL  rate limit: after a long overrun ($coll): ${OVCODE[$coll]}"; fail=1; fi
    # the documented behaviour: the next window is extended by 2 s, not by the overrun (block ends at about T0+22)
    if python3 -c "import sys; sys.exit(not 21.0 <= float('${OVEND[$coll]:-99}') <= 24.5)"; then
        echo "PASS  rate limit: a long overrun extends the next window by 2 s ($coll) (T0+${OVEND[$coll]})"
    else echo "FAIL  rate limit: block after a long overrun ended at T0+${OVEND[$coll]:-36+}, expected about T0+22 ($coll)"; fail=1; fi
done
# a slow request started before the counter existed ends after the limit tripped: still limited until the window ends
N2=(--interface 127.0.0.48 -H 'Host: site-a.test')
$RP slow 127.0.0.48 /rlp/slownew/ 5 >/dev/null & slowpid=$!
sleep 1
codes=""; for _ in $(seq 1 6); do codes="$codes $(curl -s -o /dev/null -w '%{http_code}' "${N2[@]}" http://127.0.0.1/rlp/slownew/)"; done
wait $slowpid
check "rate limit: a slow request from before the counter does not end the block" 429 "${N2[@]}" "http://127.0.0.1/rlp/slownew/"
if sudo grep -q 'collection_store: Failed' /var/log/apache2/error.log; then echo "FAIL  rate-limit record not stored"; fail=1; fi
echo "::endgroup::"
sudo tail -5 /var/log/apache2/error.log || true
exit $fail
