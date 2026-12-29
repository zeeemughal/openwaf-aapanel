#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# OpenWAF for aaPanel - install / uninstall (called by the panel)
PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin:~/bin
export PATH

# paths: keep in sync with openwaf/paths.py and lib/build_modsec.sh
install_path=/www/server/panel/plugin/modsec_waf
data_path=/www/server/modsec_waf
include_file=/www/server/panel/vhost/apache/0.modsec_waf.conf
apache=/www/server/apache
pybin=/www/server/panel/pyenv/bin/python3
cron_file=/etc/cron.d/modsec_waf

# Every step that must work ends with `|| return 1`: a failed step makes the script exit non-zero instead of
# reporting "complete", so a caller (the plugin's "Install update") sees the failure.

Install()
{
	echo 'Installing OpenWAF...'
	mkdir -p "$data_path"/{conf,state,logs,db,geo,anon,tmp,data,src} || return 1
	chown root:root "$data_path" || return 1
	chmod 755 "$data_path" || return 1
	# SecTmpDir / SecDataDir are written by Apache's children (user www)
	if id www >/dev/null 2>&1; then
		chown www:www "$data_path"/{tmp,data} || return 1
		chmod 750 "$data_path"/{tmp,data} || return 1
	fi
	# logs/ is written by root only (Apache's root parent opens audit.log; cron and the panel write the rest).
	# Up to 1.5.x it belonged to www, which could plant symlinks there and make root overwrite any file:
	# take the directory back first (www can no longer add entries), then remove every symlink and take the
	# contents back (-h: never follow a link).
	chown -h root:root "$data_path/logs" || return 1
	chmod 750 "$data_path/logs" || return 1
	find "$data_path/logs" -mindepth 1 -type l -delete || return 1
	chown -hR root:root "$data_path/logs" || return 1
	chmod 700 "$data_path"/{state,db,src} || return 1
	# panel imports the plugin with mode 600; scripts are run through bash/python explicitly
	chmod 700 $install_path/lib/*.sh 2>/dev/null

	cat > "$cron_file" <<EOF || return 1
# OpenWAF for aaPanel
* * * * * root $pybin $install_path/lib/collector.py >/dev/null 2>&1
* * * * * root $pybin $install_path/lib/watchdog.py >/dev/null 2>&1
23 4 * * * root $pybin $install_path/lib/lists.py update >/dev/null 2>&1
EOF
	chmod 644 "$cron_file" || return 1

	# Build the engine in the background (takes a few minutes) unless it is already there. On a plugin upgrade, move an
	# installed rule set / module that is older than this release's pins to them (lib/versions.sh): each one is switched
	# in only if Apache accepts it, and loaded at once while the WAF is on.
	if [ -x $apache/bin/apxs ] && { [ ! -f $apache/modules/mod_security2.so ] || [ ! -d $data_path/crs/current/rules ]; }; then
		nohup bash $install_path/lib/build_modsec.sh all > $data_path/logs/build.log 2>&1 &
		echo 'Engine build started in the background - open the plugin to follow progress.'
	elif [ -x $apache/bin/apxs ] && ! pgrep -f '[m]odsec_waf/lib/build_modsec.sh' >/dev/null 2>&1; then
		nohup bash $install_path/lib/build_modsec.sh upgrade >> $data_path/logs/build.log 2>&1 &
		echo 'Engine version check started in the background (Settings > Logs > Engine build).'
	fi
	echo '================================================'
	echo 'The installation is complete'
}

Uninstall()
{
	# 1. detach from Apache first so a half-removed plugin can never break the web server
	if [ -f $include_file ]; then
		rm -f $include_file
		if $apache/bin/httpd -t >/dev/null 2>&1; then
			/etc/init.d/httpd reload >/dev/null 2>&1 || $apache/bin/apachectl -k graceful >/dev/null 2>&1
		fi
	fi
	rm -f "$cron_file"
	pkill -f 'modsec_waf/lib/' >/dev/null 2>&1
	rm -f $apache/modules/mod_security2.so
	rm -rf $data_path
	rm -rf $install_path
}

if [ "${1}" == 'install' ];then
	Install || { echo 'ERROR: the installation failed (see the messages above)' >&2; exit 1; }
elif [ "${1}" == 'uninstall' ];then
	Uninstall
else
	echo 'Error!';
fi
