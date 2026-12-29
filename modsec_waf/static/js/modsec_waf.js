/* SPDX-License-Identifier: Apache-2.0
 * OpenWAF for aaPanel - plugin UI (jQuery + layer are provided by the panel) */
(function () {
    'use strict';

    /* ====================================================================================================
     * Constants and page state
     * ==================================================================================================== */
    var PLUGIN = 'modsec_waf';
    var REQUEST_TIMEOUT_MS = 120000;      /* default timeout of a plugin API call */
    var POLL_MS = 2500;                   /* build log / download progress polling */
    var OVERVIEW_REFRESH_MS = 60000;      /* auto-refresh of the Overview while showing today */
    var $body = $('#mw-body');
    var state = { page: 'overview', range: 'today', site: '', logs: { p: 1, rows: 20 }, timers: [] };

    $('.layui-layer-page').css({ width: '1120px' });
    try { $('.layui-layer-page').css({ left: Math.max(10, ($(window).width() - 1120) / 2) + 'px' }); } catch (e) {}

    /* ====================================================================================================
     * Helpers: escaping, formatting
     * ==================================================================================================== */
    function esc(v) {
        if (v === null || v === undefined) return '';
        return String(v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    /* ====================================================================================================
     * Panel API
     * ==================================================================================================== */
    /* the panel validates x-http-token on /plugin calls (CSRF); send it ourselves instead of relying on $.ajaxSetup */
    function csrfHeaders() {
        var h = {};
        var el = document.getElementById('request_token_head');
        var tok = el ? el.getAttribute('token') : '';
        if (tok) h['x-http-token'] = tok;
        var m = document.cookie.match(/(?:^|;\s*)request_token=([^;]+)/);
        if (m) h['x-cookie-token'] = decodeURIComponent(m[1]);
        return h;
    }
    function api(fn, args, cb, opts) {
        opts = opts || {};
        var load = opts.silent ? null : layer.load(1, { shade: [0.1, '#fff'] });
        $.ajax({
            type: 'POST', url: '/plugin?action=a&s=' + fn + '&name=' + PLUGIN, data: args || {}, headers: csrfHeaders(),
            timeout: opts.timeout || REQUEST_TIMEOUT_MS, dataType: 'json',
            success: function (r) {
                if (load !== null) layer.close(load);
                if (r && r.status === false && r.msg && !opts.raw) {
                    layer.msg(esc(r.msg).replace(/\n/g, '<br>'), { icon: 2, time: 6000, area: r.msg.length > 120 ? ['600px'] : undefined });
                    if (opts.fail) opts.fail(r);
                    return;
                }
                if (cb) cb(r);
            },
            error: function (x) {
                if (load !== null) layer.close(load);
                if (!opts.quietError) layer.msg('Request failed (' + (x.status || 'network') + ')', { icon: 2 });
                if (opts.fail) opts.fail();
            }
        });
    }

    /* ====================================================================================================
     * Markup builders
     * ==================================================================================================== */
    /* <option> list. items: [value, label] pairs or plain values; `cur` is selected (compared as strings).
       bare: plain values are written without a value attribute (the option's text is its value). */
    function options(items, cur, bare) {
        return items.map(function (o) {
            var pair = $.isArray(o), v = pair ? o[0] : o, l = pair ? o[1] : o;
            var sel = String(v) === String(cur) ? ' selected' : '';
            return (bare && !pair ? '<option' : '<option value="' + esc(v) + '"') + sel + '>' + esc(l) + '</option>';
        }).join('');
    }
    function select(attrs, items, cur, bare) { return '<select ' + attrs + '>' + options(items, cur, bare) + '</select>'; }
    /* radio buttons, one <label> each. items: [value, label HTML] pairs; labelCls: class of the labels */
    function radio(name, items, cur, labelCls) {
        return items.map(function (o) {
            var checked = String(o[0]) === String(cur) ? ' checked' : '';
            return '<label' + (labelCls ? ' class="' + labelCls + '"' : '') + '>'
                + '<input type="radio" name="' + name + '" value="' + esc(o[0]) + '"' + checked + '> ' + o[1] + '</label>';
        }).join('');
    }
    /* one label + content row of a .mw-form grid */
    function formRow(label, body, cls) {
        cls = cls ? ' ' + cls : '';
        return '<span class="l' + cls + '">' + label + '</span><span class="r' + cls + '">' + body + '</span>';
    }
    /* min / max attributes of a number input from the backend's limits table (get_config: limits = {key: [min, max, default]}) */
    var LIMITS = {
        inbound_threshold: [1, 1000, 5], outbound_threshold: [1, 1000, 4], body_limit_mb: [1, 1024, 12],
        body_nofiles_limit_mb: [1, 64, 1], log_days: [1, 365, 30], log_max_mb: [50, 102400, 1024]
    };
    function limit(cfg, key) { return ((cfg.limits || {})[key]) || LIMITS[key]; }
    function numInput(id, cls, cfg, key) {
        var l = limit(cfg, key), v = cfg[key] === undefined || cfg[key] === null ? l[2] : cfg[key];
        return '<input class="mw-input ' + cls + '" id="' + id + '" type="number" min="' + l[0] + '" max="' + l[1] + '"'
            + ' value="' + esc(v) + '">';
    }
    /* "All sites" + one option per site name */
    function siteOptions(sites, cur) { return '<option value="">All sites</option>' + options(sites, cur); }
    var PARANOIA_LEVELS = [[1, 'Level 1'], [2, 'Level 2'], [3, 'Level 3'], [4, 'Level 4']];
    var MATCH_TYPES = [['prefix', 'starts with'], ['exact', 'is exactly'], ['regex', 'matches regex']];
    function done(r, after) {
        layer.msg(esc(r.msg || 'Saved'), { icon: r.status === false ? 2 : 1 });
        if (after) after(r);
    }
    /* "Monitor until" periods in days; the backend sends its list (get_sites / get_config: monitor_days) */
    var monitorDays = [3, 7, 14, 30];
    function setMonitorDays(days) {
        if ($.isArray(days) && days.length) monitorDays = days.filter(function (d) { return +d > 0; });
    }
    /* "Monitor until": select for how long Monitor mode lasts before switching to Protection */
    function monitorSelect(cls, until) {
        var o = '';
        if (until) o += '<option value="keep" selected>until ' + esc(new Date(until * 1000).toLocaleString()) + '</option>';
        o += '<option value="0"' + (until ? '' : ' selected') + '>until I change it</option>';
        monitorDays.forEach(function (d) { o += '<option value="' + d + '">for ' + d + (+d === 1 ? ' day' : ' days') + '</option>'; });
        return '<select class="mw-select ' + cls + '" title="When Monitor ends, the site switches to Protection automatically">' + o
            + '</select>';
    }
    function untilText(until) {
        var s = until - Math.floor(Date.now() / 1000);
        if (s <= 0) return 'Protection within a minute';
        var d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600);
        return 'Protection in ' + (d ? d + ' d ' : '') + (d < 3 ? h + ' h' : '');
    }
    if (!$('#mw-menu p[data-p="anon"]').length) {     /* index.html is cached by the panel for a day */
        $('<p data-p="anon">VPN &amp; Datacenter</p>').insertAfter('#mw-menu p[data-p="country"]').on('click', function () {
            $(this).addClass('on').siblings().removeClass('on');
            show('anon');
        });
    }
    if (!$('#mw-menu p[data-p="access"]').length) {
        $('<p data-p="access">Access Rules</p>').insertAfter('#mw-menu p[data-p="iplist"]').on('click', function () {
            $(this).addClass('on').siblings().removeClass('on');
            show('access');
        });
    }
    function clearTimers() { state.timers.forEach(clearTimeout); state.timers = []; }
    function num(n) { n = n || 0; return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ','); }
    var ACTIONS = {
        blocked: ['mw-b-red', 'Blocked', 'Stopped by the WAF.'],
        server: ['mw-b-red', 'Blocked by server',
            'Over the WAF threshold; the web server itself rejected it (e.g. aaPanel denies .env/.git files) before the WAF had to.'],
        monitored: ['mw-b-orange', 'Let through',
            'Over the WAF threshold but NOT blocked - the site is in Monitor mode, so the request reached the website.'],
        counted: ['mw-b-blue', 'Counted', 'Rate-limit rule in Count mode: logged only, by design.'],
        logged: ['mw-b-gray', 'Low score', 'Matched some rules but stayed below the blocking threshold.']
    };
    function badgeAction(a) {
        var x = ACTIONS[a] || ACTIONS.logged;
        return '<span class="mw-badge ' + x[0] + '" title="' + esc(x[2]) + '">' + x[1] + '</span>';
    }
    function modeLabel(m) {
        return { block: 'Protection (block)', detect: 'Monitor only', off: 'Off', inherit: 'Global' }[m] || m;
    }
    function flag(cc) { return cc ? '<span class="mw-badge mw-b-blue" title="Country">' + esc(cc) + '</span> ' : ''; }
    function sw(on, id) { return '<span class="mw-switch' + (on ? ' on' : '') + '" id="' + id + '"></span>'; }
    /* small "?" icon; the explanation shows in a tooltip on hover / tap (keeps forms clean) */
    function tip(html) {
        return ' <span class="mw-q" tabindex="0" data-tip="' + esc(html) + '">?</span>';
    }
    if (!$('#mw-q-css').length) {
        $('head').append('<style id="mw-q-css">.mw-q{display:inline-block;width:15px;height:15px;line-height:15px;border-radius:50%;'
            + 'background:#e8e8e8;color:#666;font-size:11px;font-weight:bold;text-align:center;cursor:help;margin-left:4px;'
            + 'vertical-align:middle;user-select:none}'
            + '.mw-q:hover,.mw-q:focus{background:#20a53a;color:#fff;outline:none}</style>');
        $(document).on('mouseenter focus click', '.mw-q', function () {
            layer.tips('<div class="mw-tip">' + $(this).attr('data-tip') + '</div>', this,
                { tips: [1, '#333'], time: 0, area: ['360px', 'auto'] });
        }).on('mouseleave blur', '.mw-q', function () { layer.closeAll('tips'); });
    }

    /* ====================================================================================================
     * Styles
     * ==================================================================================================== */
    /* Utility classes for the plugin's markup. index.html (and its <style>) is cached by the panel for a day, so CSS
       added after 1.5.1 is injected here, once per panel page. The rules are !important because they replaced inline
       style attributes, which win over every stylesheet rule; !important keeps exactly that precedence. */
    var UTIL_CSS = {
        /* dialogs and forms */
        'mw-dlg': 'padding:16px 20px;font-size:12px', 'mw-dlg-cs': 'padding:14px 20px;font-size:12px',
        'mw-dlg-ev': 'padding:14px 18px;font-size:12px', 'mw-form-wide': 'max-width:none',
        'mw-form-110': 'grid-template-columns:110px 1fr', 'mw-form-120': 'grid-template-columns:120px 1fr',
        'mw-form-130': 'grid-template-columns:130px 1fr', 'mw-form-140': 'grid-template-columns:140px 1fr',
        'mw-form-150': 'grid-template-columns:150px 1fr', 'mw-form-170': 'grid-template-columns:170px 1fr',
        'mw-cols-2-1': 'grid-template-columns:2fr 1fr', 'mw-cols-3': 'grid-template-columns:1fr 1fr 1fr',
        'mw-choice': 'margin-right:14px;cursor:pointer', 'mw-choice16': 'margin-right:16px;cursor:pointer',
        'mw-choice10': 'margin-right:10px;cursor:pointer', 'mw-ip-add': 'display:flex;gap:10px;align-items:flex-start;margin-bottom:12px',
        'mw-pk-grid': 'max-height:150px;grid-template-columns:repeat(3,1fr);margin-top:4px', 'mw-build-log': 'max-height:420px',
        'mw-tip': 'white-space:normal;word-break:normal;line-height:1.5',
        /* text */
        'mw-c555': 'color:#555', 'mw-muted': 'color:#999', 'mw-match-data': 'color:#666;margin-top:2px',
        'mw-err-text': 'color:#d9363e', 'mw-fail-text': 'color:#c00', 'mw-pending-text': 'color:#c80',
        'mw-warn-text': 'color:#c77700', 'mw-ok-text': 'color:#20a53a', 'mw-v-small': 'font-size:13px;font-weight:normal',
        'mw-v-note': 'font-size:11px;font-weight:normal;color:#999', 'mw-title-link': 'font-size:12px;font-weight:normal',
        'mw-lh17': 'line-height:1.7', 'mw-wb-normal': 'word-break:normal', 'mw-wb-all': 'word-break:break-all',
        'mw-wrap-word': 'overflow-wrap:break-word',
        /* layout */
        'mw-block': 'display:block', 'mw-inline-flex': 'display:inline-flex', 'mw-grow': 'flex:1', 'mw-gap8': 'height:8px',
        'mw-pointer': 'cursor:pointer', 'mw-wfull': 'width:100%', 'mw-minw220': 'min-width:220px',
        'mw-m0': 'margin:0', 'mw-mt0': 'margin-top:0', 'mw-mt4': 'margin-top:4px', 'mw-mt-4n': 'margin-top:-4px',
            'mw-m-2-0-0': 'margin:2px 0 0', 'mw-mt6': 'margin-top:6px',
        'mw-mt8': 'margin-top:8px', 'mw-mt10': 'margin-top:10px', 'mw-mt12': 'margin-top:12px', 'mw-mt14': 'margin-top:14px',
        'mw-ml8': 'margin-left:8px', 'mw-mr14': 'margin-right:14px', 'mw-mb3': 'margin-bottom:3px', 'mw-mb4': 'margin-bottom:4px',
        'mw-m-0-0-10': 'margin:0 0 10px', 'mw-mb12': 'margin-bottom:12px', 'mw-my8': 'margin:8px 0', 'mw-m-8-0-4': 'margin:8px 0 4px',
        'mw-m-8-0-6': 'margin:8px 0 6px', 'mw-m-10-0-4': 'margin:10px 0 4px', 'mw-m-12-0-0': 'margin:12px 0 0'
    };
    /* Inline styles that remain are state (display toggled by the code) or data-driven (table column widths). */
    /* fixed widths of inputs, selects and table columns: mw-w<px> */
    [30, 40, 48, 52, 60, 62, 70, 80, 90, 100, 108, 110, 112, 115, 120, 125, 138, 140, 150, 160, 170, 180, 190, 200, 220, 260, 300, 330, 380]
        .forEach(function (px) { UTIL_CSS['mw-w' + px] = 'width:' + px + 'px'; });
    if (!$('#mw-style-v2').length) {
        $('head').append('<style id="mw-style-v2">' + Object.keys(UTIL_CSS).map(function (c) {
            return '.' + c + '{' + UTIL_CSS[c].split(';').join('!important;') + '!important}';
        }).join('\n') + '</style>');
    }
    function confirmBox(msg, yes, no) {
        layer.confirm('<div class="mw-wb-normal mw-wrap-word">' + msg + '</div>', { title: 'Confirm', icon: 3, btn: ['Confirm', 'Cancel'],
            cancel: function () { if (no) no(); } }, function (i) { layer.close(i); yes(); }, function () { if (no) no(); });
    }
    function rangeBar(cur, id) {
        var opts = [['today', 'Today'], ['yesterday', 'Yesterday'], ['7d', '7 days'], ['30d', '30 days']];
        return '<span id="' + id + '">' + opts.map(function (o) {
            return '<span class="mw-btn' + (cur === o[0] ? ' on' : '') + '" data-r="' + o[0] + '">' + o[1] + '</span>';
        }).join(' ') + '</span>';
    }
    function ensureEcharts(cb) {
        if (window.echarts) return cb();
        $.ajax({ url: '/static/js/echarts.min.js', dataType: 'script', cache: true, success: cb, error: function () { cb(); } });
    }

    /* ====================================================================================================
     * Navigation and the "protection is off" banner
     * ==================================================================================================== */
    $('#mw-menu p[data-p]').on('click', function () {
        $(this).addClass('on').siblings().removeClass('on');
        show($(this).data('p'));
    });
    function show(page, extra) {
        clearTimers();
        state.page = page;
        $('#mw-menu p[data-p]').removeClass('on').filter('[data-p="' + page + '"]').addClass('on');
        $body.html('<div class="mw-empty">Loading...</div>');
        var pages = { overview: overview, sites: sites, logs: logs, iplist: iplist, country: country, urlallow: urlallow,
            cc: ccPage, rules: rules, custom: custom, settings: settings, access: accessPage, anon: anonPage };
        (pages[page] || overview)(extra);
        problemBanner();
    }
    /* shown on every page while the watchdog reports that protection is off (e.g. after an Apache reinstall) */
    function problemBanner() {
        api('get_status', {}, function (st) {
            var $slot = $('#mw-problem-slot').empty();
            if (!st.problem || st.problem === 'apache_missing') return;
            var h = '<div id="mw-problem" class="mw-alert err"><b>Protection is OFF.</b> ' + esc(st.problem_msg)
                + (st.building ? ' <span class="mw-badge mw-b-orange">rebuilding now...</span>'
                    : ' <span class="mw-btn sm pri" id="mw-problem-fix">Rebuild now</span>') + '</div>';
            $slot.html(h);
            $('#mw-problem-fix').on('click', function () {
                api('install_engine', { what: 'module' }, function (r) { done(r); problemBanner(); });
            });
        }, { silent: true });
    }

    /* ====================================================================================================
     * Overview (and engine installation)
     * ==================================================================================================== */
    function overview() {
        api('get_status', {}, function (st) {
            if (st.webserver && st.webserver !== 'apache') {
                $body.html('<div class="mw-alert err"><b>Apache is required.</b> This version of OpenWAF supports aaPanel\'s Apache 2.4. '
                    + 'The current web server is <b>' + esc(st.webserver)
                    + '</b>. Switch to Apache in the App Store to use this plugin.</div>');
                return;
            }
            if (!st.module_installed || !st.crs_installed || st.building) return setupPage(st);
            renderOverview(st);
        });
    }

    function setupPage(st) {
        var h = '<div class="mw-title">Install the WAF engine</div>';
        if (!st.apache_installed) {
            h += '<div class="mw-alert err">Apache is not installed. Install <b>Apache 2.4</b> from the App Store first, then come back '
                + 'here.</div>';
            $body.html(h);
            return;
        }
        h += '<div class="mw-alert info">OpenWAF compiles the <b>ModSecurity 2</b> module for your aaPanel Apache and downloads the '
            + '<b>OWASP Core Rule Set</b>. This takes 1-3 minutes and does not affect your websites until you switch the WAF on.</div>';
        h += '<div class="mw-bar"><span class="mw-btn pri" id="mw-install"' + (st.building ? ' style="display:none"' : '')
            + '>Install now</span>'
            + '<span id="mw-build-state" class="mw-help"></span></div>';
        h += '<pre class="mw-pre mw-build-log" id="mw-build-log">' + (st.building ? 'Starting...' : 'Not started') + '</pre>';
        $body.html(h);
        $('#mw-install').on('click', function () {
            api('install_engine', { what: 'all' }, function (r) { done(r); $('#mw-install').hide(); poll(); });
        });
        function poll() {
            api('get_build_log', {}, function (r) {
                if (state.page !== 'overview') return;
                $('#mw-build-log').text(r.log || '').scrollTop(1e9);
                var b = r.status.build || {};
                var txt = [];
                if (b.module) txt.push('Module: ' + b.module.status + ' - ' + b.module.msg);
                if (b.crs) txt.push('Rules: ' + b.crs.status + ' - ' + b.crs.msg);
                $('#mw-build-state').text(txt.join(' | '));
                if (r.running) { state.timers.push(setTimeout(poll, POLL_MS)); return; }
                if (r.status.module_installed && r.status.crs_installed) {
                    layer.msg('Engine installed', { icon: 1 });
                    renderOverview(r.status);
                } else {
                    $('#mw-install').show().text('Retry installation');
                }
            }, { silent: true });
        }
        if (st.building) poll();
        else if (st.build && st.build.module && st.build.module.status === 'failed') {
            api('get_build_log', {}, function (r) { $('#mw-build-log').text(r.log || ''); }, { silent: true });
            $('#mw-build-state').html('<span class="mw-err-text">Last build failed: ' + esc(st.build.module.msg) + '</span>');
        }
    }

    /* "OpenWAF X.Y.Z is available": the link is built from the validated version, never from GitHub's text.
       Nothing is installed without a click on "Install update" (and its confirmation). */
    var VER_RE = /^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$/;
    function releaseLink(v) {
        return '<a class="mw-link" href="' + esc('https://github.com/zeeemughal/openwaf-aapanel/releases/tag/v' + v)
            + '" target="_blank" rel="noopener noreferrer">release notes</a>';
    }
    function installButton(u, inst) {
        if (!u || !u.update_available || !VER_RE.test(u.latest || '') || (inst && inst.running)) return '';
        return '<span class="mw-btn sm pri mw-upd-install" data-ver="' + esc(u.latest)
            + '" data-cur="' + esc(u.current) + '">Install ' + esc(u.latest) + '</span>';
    }
    function updateAlert(u, inst) {
        if (inst && inst.running) {
            return '<div class="mw-alert info" id="mw-update"><b>Updating OpenWAF to ' + esc(inst.version) + '...</b> '
                + 'Progress: Settings &rarr; Logs &rarr; Plugin update.</div>';
        }
        if (!u || !u.update_available || u.dismissed || !VER_RE.test(u.latest || '')) return '';
        return '<div class="mw-alert info" id="mw-update"><b>OpenWAF ' + esc(u.latest) + ' is available</b> (you run '
            + esc(u.current) + ') - ' + releaseLink(u.latest) + '. '
            + installButton(u, inst) + ' '
            + '<span class="mw-btn sm" id="mw-update-dismiss" data-ver="' + esc(u.latest) + '">Dismiss</span></div>';
    }
    /* "Install update": confirm, start, then follow the log in Settings (the plugin replaces its own files meanwhile,
       so a failed poll is retried quietly) */
    function bindInstall($root) {
        $root.find('.mw-upd-install').on('click', function () {
            var v = String($(this).data('ver')), cur = String($(this).data('cur'));
            if (!VER_RE.test(v)) return;
            confirmBox('Install <b>OpenWAF ' + esc(v) + '</b> (you run ' + esc(cur) + ')? It is downloaded from the GitHub '
                + 'release and its SHA-256 is checked; the plugin, its settings and the event database are backed up first. '
                + '<b>Apache is reloaded</b> and the engine may be rebuilt; this takes a few minutes.', function () {
                    api('install_update', { version: v }, function (r) { done(r); followInstall(); });
                });
        });
    }
    function followInstall() {
        if (state.page !== 'settings') { state.followInstall = true; show('settings'); return; }  /* settings() follows it */
        var later = function () {  /* one poll at a time, also when Settings is drawn again meanwhile */
            clearTimeout(state.installTimer);
            state.installTimer = setTimeout(poll, POLL_MS);
            state.timers.push(state.installTimer);
        };
        var poll = function () {
            api('get_update_install', {}, function (r) {
                if (state.page !== 'settings') return;
                $('#mw-s-log').val('update');
                $('#mw-s-out').show().text(r.log || 'Starting...').scrollTop(1e9);
                if (r.running) return later();
                var res = r.result || {};
                layer.msg(esc(res.msg || 'Finished - check the log'), { icon: res.status === 'done' ? 1 : 0, time: 8000 });
                $('#mw-upd-result').html(installNote(res));
            }, { silent: true, quietError: true, fail: function () { if (state.page === 'settings') later(); } });
        };
        later();
    }
    function installNote(inst) {
        if (!inst || !inst.status) return '';
        if (inst.running) return '<div class="mw-help mw-m0">Updating to ' + esc(inst.version) + '... ' + esc(inst.msg) + '</div>';
        var when = inst.time ? esc(new Date(inst.time * 1000).toLocaleString()) + ': ' : '';
        return '<div class="mw-help mw-m0' + (inst.status === 'failed' ? ' mw-fail-text' : '') + '">Last plugin update ' + when
            + esc(inst.msg) + '</div>';
    }

    function renderOverview(st) {
        api('get_overview', { range: state.range, site_name: state.site }, function (d) {
            st = d.status;
            var h = '<div class="mw-title">Overview</div>';
            if (st.enabled && st.acme_warning) h += acmeAlert(st.acme_warning);
            if (st.enabled && (st.monitor_open || []).length) h += monitorOpenAlert(st.monitor_open);
            if ((st.exempt_paths_dropped || []).length) h += droppedAlert(st.exempt_paths_dropped);
            h += updateAlert(st.update, st.update_install);
            if (!st.enabled) {
                h += '<div class="mw-alert warn">The WAF is installed but <b>switched off</b>. No requests are inspected. '
                    + '<span class="mw-btn pri sm" id="mw-turn-on">Turn on</span></div>';
            } else if (st.mode === 'detect') {
                h += '<div class="mw-alert info"><b>Monitor mode:</b> attacks are logged as <i>Let through</i> but not stopped. '
                    + 'Check the logs for false positives, then switch to Protection mode. '
                    + tip('Request bodies that cannot be parsed: a JSON, XML or multipart body that is cut off (incomplete) is '
                        + 'refused by ModSecurity itself (HTTP 500), in Monitor mode too. A body found malformed while it is read '
                        + 'is passed on in Monitor mode with its body uninspected (logged as <i>Body parse error</i>).')
                    + ' <span class="mw-btn sm pri" id="mw-to-block">Switch to Protection</span></div>';
            }
            h += '<div class="mw-bar">'
                + '<span>WAF ' + sw(st.enabled, 'mw-sw-enabled') + '</span>'
                + '<span class="mw-badge ' + (st.mode === 'block' ? 'mw-b-green' : 'mw-b-orange') + '">' + modeLabel(st.mode) + '</span>'
                + '<span class="mw-badge mw-b-gray">Paranoia level ' + esc(st.paranoia) + '</span>'
                + '<span class="mw-badge mw-b-gray">ModSecurity ' + esc(st.modsec_version) + '</span>'
                + '<span class="mw-badge mw-b-gray">OWASP CRS ' + esc(st.crs_version) + '</span>'
                + (st.enabled && !st.module_loaded ? '<span class="mw-badge mw-b-red">Module not loaded by Apache</span>' : '')
                + '</div><div class="mw-bar">'
                + '<select class="mw-select mw-minw220" id="mw-ov-site" title="Show statistics for one site">'
                + siteOptions(d.sites, d.site) + '</select>'
                + rangeBar(state.range, 'mw-range') + '</div>';
            var t = d.totals;
            h += '<div class="mw-cards">'
                + card('Blocked', num(t.blocked)
                + (t.blocked_server ? '<span class="mw-v-note"> incl. ' + num(t.blocked_server) + ' by web server</span>' : ''), 'red')
                + (d.monitor_in_use || t.monitored
                    ? card('Let through (monitor mode)', num(t.monitored), 'orange')
                    : card('Let through', '<span class="mw-v-small mw-ok-text">none - ' + (d.site ? 'this site is' : 'every site is')
                        + ' in Protection mode</span>', ''))
                + card('Attacking IPs', num(t.ips), '')
                + card('Lists', '<span class="mw-v-small">' + d.lists.block + ' blocked IPs &middot; ' + d.lists.allow
                    + ' allowed &middot; ' + d.lists.exclusions + ' exclusions<br>Country: ' + esc(d.lists.country)
                    + ' &middot; Rate rules: ' + (d.lists.rate || 0) + ' active</span>', '')
                + '</div>';
            h += '<div class="mw-grid2 mw-cols-2-1"><div class="mw-box"><h4>Attacks over time</h4><div class="mw-chart" '
                + 'id="mw-ch-time"></div></div>'
                + '<div class="mw-box"><h4>Attack types</h4><div class="mw-chart" id="mw-ch-cat"></div></div></div>';
            h += '<div class="mw-grid2 mw-mt12">'
                + box('Top attacking IPs', tbl(['IP', 'Country', 'Hits', ''], d.top_ips.map(function (x) {
                    return ['<span class="mw-link" data-logip="' + esc(x.key) + '">' + esc(x.key) + '</span>', esc(x.country || '-'),
                        num(x.count),
                        '<span class="mw-btn sm dan" data-blockip="' + esc(x.key) + '">Block</span>'];
                }), [null, '70px', '60px', '60px']))
                + box('Top rules', tbl(['Rule', 'Message', 'Hits'], d.top_rules.map(function (x) {
                    return ['<span class="mw-link" data-logrule="' + esc(x.key) + '">' + esc(x.key) + '</span>',
                        '<span class="mw-ell" title="' + esc(x.msg) + '">' + esc(x.msg) + '</span>', num(x.count)];
                }), ['70px', null, '60px']))
                + box('Top targeted URLs', tbl(['URL', 'Hits'], d.top_urls.map(function (x) {
                    return ['<span class="mw-ell" title="' + esc(x.key) + '">' + esc(x.key) + '</span>', num(x.count)];
                }), [null, '60px']))
                + box(d.site ? 'Domains / countries' : 'Top sites / countries',
                tbl([d.site ? 'Domain' : 'Site', 'Hits'], d.top_sites.map(function (x) { return [esc(x.key), num(x.count)]; }),
                    [null, '60px'])
                    + '<div class="mw-gap8"></div>'
                    + tbl(['Country', 'Hits'], d.top_countries.map(function (x) { return [esc(x.key), num(x.count)]; }), [null, '60px']))
                + '</div>';
            $body.html(h);
            bindCommon();
            bindExemptLink();
            $('#mw-range [data-r]').on('click', function () { state.range = $(this).data('r'); renderOverview(st); });
            $('#mw-ov-site').on('change', function () { state.site = $(this).val(); renderOverview(st); });
            $('#mw-update-dismiss').on('click', function () {
                api('dismiss_update', { version: $(this).data('ver') }, function (r) { done(r, overview); });
            });
            bindInstall($body);
            $('#mw-turn-on').on('click',
                function () { api('set_enabled', { enabled: 1 }, function (r) { done(r, function () { renderOverview(st); }); }); });
            $('#mw-sw-enabled').on('click', function () {
                var on = !$(this).hasClass('on');
                var q = on ? 'Turn the WAF on? Apache will be reloaded.' : 'Turn the WAF off? Requests will no longer be inspected.';
                confirmBox(q, function () {
                    api('set_enabled', { enabled: on ? 1 : 0 }, function (r) { done(r, function () { renderOverview(st); }); });
                });
            });
            $('#mw-to-block').on('click', function () {
                blockPreview('crs', {}, 'Switch to Protection mode (global)',
                    'Requests over the anomaly threshold will be blocked. This is what the last days would have looked like.',
                    function () { api('set_global', { mode: 'block' }, function (r) { done(r, function () { renderOverview(st); }); }); });
            });
            $body.find('[data-mon-go]').on('click', function () { show('rules'); });
            $body.find('[data-mon-site]').on('click', function () { show('sites'); });
            ensureEcharts(function () { drawCharts(d); });
            if (state.range === 'today' || state.range === '24h') {
                state.timers.push(setTimeout(function () { if (state.page === 'overview') renderOverview(st); }, OVERVIEW_REFRESH_MS));
            }
        });
    }
    function card(k, v, cls) {
        return '<div class="mw-card"><div class="k">' + k + '</div><div class="v ' + cls + '">' + v + '</div></div>';
    }
    function box(t, inner) { return '<div class="mw-box"><h4>' + t + '</h4>' + inner + '</div>'; }
    function tbl(head, rows, widths) {
        var h = '<table class="mw-tbl"><thead><tr>' + head.map(function (x, i) {
            return '<th' + (widths && widths[i] ? ' style="width:' + widths[i] + '"' : '') + '>' + x + '</th>';
        }).join('') + '</tr></thead><tbody>';
        if (!rows.length) h += '<tr><td colspan="' + head.length + '" class="mw-empty">No data</td></tr>';
        rows.forEach(function (r) { h += '<tr>' + r.map(function (c) { return '<td>' + c + '</td>'; }).join('') + '</tr>'; });
        return h + '</tbody></table>';
    }
    function drawCharts(d) {
        if (!window.echarts) {
            $('#mw-ch-time,#mw-ch-cat').html('<div class="mw-empty">Charts unavailable</div>');
            return;
        }
        var c1 = echarts.init(document.getElementById('mw-ch-time'));
        var hourly = state.range === 'today' || state.range === 'yesterday';
        var labels = d.chart.labels.map(function (l) { return hourly ? l.slice(11) : l.slice(5); });
        c1.setOption({
            tooltip: { trigger: 'axis' }, legend: { data: ['Blocked', 'Let through'], top: 0 },
            grid: { left: 40, right: 12, top: 30, bottom: 24 },
            xAxis: { type: 'category', data: labels, axisLabel: { fontSize: 10 } },
            yAxis: { type: 'value', minInterval: 1, axisLabel: { fontSize: 10 } },
            series: [
                { name: 'Blocked', type: 'bar', stack: 't', data: d.chart.blocked, itemStyle: { color: '#ef5350' } },
                { name: 'Let through', type: 'bar', stack: 't', data: d.chart.monitored, itemStyle: { color: '#f0ad4e' } }
            ]
        });
        var c2 = echarts.init(document.getElementById('mw-ch-cat'));
        c2.setOption({
            tooltip: { trigger: 'item', formatter: '{b}: {c} ({d}%)' },
            legend: { type: 'scroll', orient: 'horizontal', bottom: 0, textStyle: { fontSize: 10 }, itemWidth: 10, itemHeight: 10 },
            series: [{ type: 'pie', radius: ['36%', '62%'], center: ['50%', '44%'], label: { show: false }, labelLine: { show: false },
                data: d.categories.length ? d.categories.map(function (x) { return { name: x.key,
                    value: x.count }; }) : [{ name: 'No attacks', value: 0 }] }]
        });
    }
    function bindCommon() {
        $body.find('[data-logip]').on('click',
            function () { state.logs = { p: 1, rows: 20, ip: $(this).data('logip'), range: state.range,
                site_name: state.site }; show('logs'); });
        $body.find('[data-logrule]').on('click',
            function () { state.logs = { p: 1, rows: 20, rule_id: String($(this).data('logrule')), range: state.range,
                site_name: state.site }; show('logs'); });
        $body.find('[data-blockip]').on('click', function () { quickIp('block', $(this).data('blockip')); });
    }
    function quickIp(list, ip, after) {
        var txt = list === 'block' ? 'Add <b>' + esc(ip) + '</b> to the block list? All its requests will get 403.'
            : 'Add <b>' + esc(ip) + '</b> to the allow list? The WAF will skip ALL its requests.';
        confirmBox(txt, function () {
            api('add_ip', { list_type: list, ips: ip, note: 'from logs' }, function (r) { done(r, after); });
        });
    }

    /* ====================================================================================================
     * Preview before switching to Block (server: openwaf/preview.py)
     * ==================================================================================================== */
    var PREVIEW_DAYS = [1, 3, 7, 14, 30];
    function fmtDate(ts) { return ts ? new Date(ts * 1000).toLocaleString() : '-'; }
    function previewHtml(d) {
        var h = '';
        var from = d.covered_from && d.covered_from > d.since ? d.covered_from : d.since;
        h += '<div class="mw-alert ' + (d.requests ? 'warn' : 'ok') + '">'
            + (d.requests ? '<b>' + num(d.requests) + ' request(s) from ' + num(d.ips) + ' client IP(s)</b> would have been blocked'
                : '<b>Nothing</b> in this period would have been blocked')
            + ' between ' + esc(fmtDate(from)) + ' and ' + esc(fmtDate(d.until)) + '.'
            + (d.covered_from && d.covered_from > d.since ? ' <span class="mw-warn-text">The logs only go back to '
                + esc(fmtDate(d.covered_from)) + '.</span>' : '')
            + (d.already_denied ? ' ' + num(d.already_denied) + ' of them were refused (HTTP 403) anyway.' : '')
            + '</div>';
        (d.warnings || []).forEach(function (w) {
            var items = (w.items || []).map(function (x) {
                return esc(x.ip) + ' <span class="mw-muted">(' + (x.ok !== undefined ? num(x.ok) + ' successful of ' + num(x.requests)
                    + ' requests, ' + num(x.paths) + ' paths' : num(x.count) + ' requests') + ')</span>';
            });
            h += '<div class="mw-alert err mw-pv-warn" data-w="' + esc(w.kind) + '"><b>' + esc(w.text) + '</b>'
                + (items.length ? '<div class="mw-mt4">' + items.join('<br>') + '</div>' : '') + '</div>';
        });
        if (d.requests) {
            h += '<div class="mw-grid2 mw-cols-3">'
                + box('By rule', tbl(['Rule / list', 'Requests'], (d.by || []).map(function (x) {
                    return [esc(x.key), num(x.count)]; }), [null, '70px']))
                + box('Top client IPs', tbl(['IP', 'Country', 'Requests'], (d.top_ips || []).map(function (x) {
                    return [esc(x.ip), esc(x.country || '-'), num(x.count)]; }), [null, '60px', '70px']))
                + box('Top paths', tbl(['Site and path', 'Requests'], (d.top_paths || []).map(function (x) {
                    return ['<span class="mw-ell" title="' + esc(x.path) + '">' + esc(x.path) + '</span>', num(x.count)]; }),
                    [null, '70px']))
                + '</div>';
        }
        var src = (d.sources || []).map(function (x) {
            return esc(x.site) + ': ' + (x.error ? '<span class="mw-warn-text">' + esc(x.error) + '</span>'
                : num(x.lines) + ' requests' + (x.truncated ? ' (newest part of a large log)' : ''));
        });
        h += '<div class="mw-help mw-mt8">' + (d.notes || []).map(esc).join('<br>')
            + (src.length ? '<br>Access logs read: ' + src.join(' &middot; ') : '') + '</div>';
        return h;
    }
    /* Shows what `kind` (crs | country | anon | direct_ip) would have blocked; `yes` runs when the user confirms. */
    function blockPreview(kind, args, title, confirmText, yes) {
        var days = state.previewDays || 7;
        var idx = layer.open({ type: 1, title: esc(title), area: ['980px', '640px'], shadeClose: false,
            content: '<div class="mw-dlg"><div class="mw-bar"><span>Look back</span>'
                + select('class="mw-select" id="mw-pv-days"', PREVIEW_DAYS.map(function (n) {
                    return [n, n === 1 ? '1 day' : n + ' days']; }), days)
                + '<span class="mw-help mw-m0">' + esc(confirmText) + '</span></div><div id="mw-pv-out">'
                + '<div class="mw-empty">Checking the logs...</div></div></div>',
            btn: ['Continue', 'Cancel'],
            yes: function () { layer.close(idx); yes(); } });
        function load() {
            var a = $.extend({}, args, { kind: kind, days: state.previewDays || 7 });
            $('#mw-pv-days').prop('disabled', true);   /* one preview at a time (the server refuses a second one) */
            api('preview_block', a, function (d) {
                $('#mw-pv-days').prop('disabled', false);
                $('#mw-pv-out').html(previewHtml(d));
            }, { silent: true, fail: function () {
                $('#mw-pv-days').prop('disabled', false);
                $('#mw-pv-out').html('<div class="mw-empty">Preview unavailable</div>');
            } });
        }
        $('#mw-pv-days').on('change', function () {
            state.previewDays = +$(this).val();
            $('#mw-pv-out').html('<div class="mw-empty">Checking the logs...</div>');
            load();
        });
        load();
        return idx;
    }

    /* ====================================================================================================
     * Sites
     * ==================================================================================================== */
    function sites() {
        api('get_sites', {}, function (d) {
            setMonitorDays(d.monitor_days);
            var shortMode = { block: 'Protection', detect: 'Monitor', off: 'Off' };
            var open = true;
            try { open = localStorage.getItem('openwaf_sites_help') !== 'closed'; } catch (e) {}
            var h = '<div class="mw-title">Sites <span class="mw-link mw-title-link" id="mw-s-help-t">'
                + (open ? 'Hide explanation' : 'What do these settings mean?') + '</span></div>';
            h += '<div id="mw-s-help" style="display:' + (open ? 'block' : 'none') + '">'
                + '<div class="mw-grid2 mw-cols-3 mw-mb12">'
                + '<div class="mw-box"><h4>Mode - what happens to an attack</h4><div class="mw-help mw-m0 mw-c555">'
                + '<b>Protection</b> - blocked (HTTP 403) and logged.<br>'
                + '<b>Monitor</b> - logged as <i>Let through</i>, but it reaches the site. '
                + 'Use it on a new site to find false alarms first; '
                + 'pick <i>for 7 days</i> and it switches to Protection by itself.<br>'
                + '<b>Off</b> - the WAF ignores the site completely: no inspection, no logs, IP and country lists do not apply.<br>'
                + '<b>Default</b> - follow the global mode (now: <b>' + modeLabel(d.global_mode)
                + '</b>), set under Rules &amp; Exclusions.</div></div>'
                + '<div class="mw-box"><h4>Paranoia - how strict the attack rules are</h4><div class="mw-help mw-m0 mw-c555">'
                + '<b>1</b> - recommended. Catches common attacks (SQL injection, XSS, path traversal, scanners) with very few false '
                + 'alarms.<br>'
                + '<b>2</b> - more rules for less obvious attacks; some tuning usually needed.<br>'
                + '<b>3</b> - strict, for sensitive applications; expect false alarms.<br>'
                + '<b>4</b> - paranoid; many false alarms, needs a lot of tuning.<br>'
                + 'Higher levels <i>add</i> rules, so raise one step at a time and watch the logs.<br>'
                + '<b>Threshold</b> - score at which a request is blocked (each matching rule adds points). A higher value is more '
                + 'tolerant: '
                + 'a gentler fix for a noisy site than Monitor or Off. Default is ' + d.global_threshold + '.</div></div>'
                + '<div class="mw-box"><h4>New sites and what is per site</h4><div class="mw-help mw-m0 mw-c555">'
                + '<b>New sites are protected immediately</b> with the default mode and paranoia (now: <b>' + modeLabel(d.global_mode)
                + ', level ' + d.global_paranoia + '</b>) - nothing to do here.<br>'
                + '<b>Per site:</b> mode, paranoia and threshold (this page); country rules (Country &rarr; Per-site rules); access rules, '
                + 'rate rules and exclusions can be limited to one site.<br>'
                + '<b>All sites:</b> the IP lists, URL allowlist and rule categories.</div></div>'
                + '</div></div>';
            if (!d.enabled) h += '<div class="mw-alert warn">The WAF is switched off globally (Settings); nothing is inspected until it '
                + 'is on.</div>';
            h += '<table class="mw-tbl"><thead><tr><th>Site</th><th class="mw-w190">Mode</th><th class="mw-w125">Paranoia</th>'
                + '<th class="mw-w125" title="Anomaly score at which a request is blocked">Threshold</th>'
                + '<th class="mw-w80">Blocked 24h</th><th class="mw-w80" title="Attacks that reached the site because it is in Monitor '
                + 'mode">Let through</th><th class="mw-w60"></th></tr></thead><tbody>';
            if (!d.sites.length) h += '<tr><td colspan="7" class="mw-empty">No websites yet</td></tr>';
            d.sites.forEach(function (s) {
                var eff = s.mode === 'inherit' ? d.global_mode : s.mode;
                var until = s.mode === 'detect' ? s.monitor_until
                    : (s.mode === 'inherit' && d.global_mode === 'detect' ? d.global_monitor_until : 0);
                h += '<tr data-site="' + esc(s.name) + '"><td><b>' + esc(s.name) + '</b> '
                    + '<span class="mw-badge ' + ({ block: 'mw-b-green', detect: 'mw-b-orange', off: 'mw-b-gray' }[eff] || 'mw-b-gray')
                    + '">' + (d.enabled ? shortMode[eff] : 'WAF off')
                    + (d.enabled && eff === 'detect' && until ? ' &middot; ' + untilText(until) : '') + '</span>'
                    + '<div class="mw-help mw-m-2-0-0">' + esc(s.domains.join(', ')) + '</div></td>'
                    + '<td>' + select('class="mw-select mw-s-mode mw-w190"', ['inherit', 'block', 'detect', 'off'].map(function (m) {
                        return [m, m === 'inherit' ? 'Default: ' + shortMode[d.global_mode] : shortMode[m]];
                    }), s.mode)
                    + '<div class="mw-s-mon mw-mt4" style="display:' + (s.mode === 'detect' ? 'block' : 'none') + '">'
                    + monitorSelect('mw-s-mdays', s.mode === 'detect' ? s.monitor_until : 0) + '</div></td>'
                    + '<td><select class="mw-select mw-s-pl mw-w115"><option value="0">Default: level ' + d.global_paranoia + '</option>'
                    + options(PARANOIA_LEVELS, s.paranoia) + '</select></td>'
                    + '<td><select class="mw-select mw-s-thr mw-w115"><option value="0">Default: ' + d.global_threshold + '</option>'
                    + options([3, 5, 7, 10, 15, 20, 30, 50].map(function (v) { return [v, v]; }), s.inbound_threshold) + '</select></td>'
                    + '<td>' + (s.blocked_24h ? '<span class="mw-link" data-sitelog="' + esc(s.name) + '">' + num(s.blocked_24h)
                    + '</span>' : '0') + '</td>'
                    + '<td>' + num(s.monitored_24h) + '</td>'
                    + '<td><span class="mw-btn sm pri mw-s-save">Save</span></td></tr>';
            });
            h += '</tbody></table><div class="mw-help mw-mt10">Per-site request limits: create a rule limited to the site under '
                + '<span class="mw-link" id="mw-s-rate">Rate Limiting</span>. Domains added to a site in aaPanel are picked up '
                + 'automatically within a minute.</div>';
            $body.html(h);
            $('#mw-s-help-t').on('click', function () {
                var vis = !$('#mw-s-help').is(':visible');
                $('#mw-s-help').toggle(vis);
                $(this).text(vis ? 'Hide explanation' : 'What do these settings mean?');
                try { localStorage.setItem('openwaf_sites_help', vis ? 'open' : 'closed'); } catch (e) {}
            });
            $('#mw-s-rate').on('click', function () { show('cc'); });
            var byName = {};
            d.sites.forEach(function (s) { byName[s.name] = s; });
            $body.find('.mw-s-save').on('click', function () {
                var tr = $(this).closest('tr'), name = String(tr.data('site')), s = byName[name] || {};
                var mode = tr.find('.mw-s-mode').val();
                var before = s.mode === 'inherit' ? d.global_mode : s.mode, after = mode === 'inherit' ? d.global_mode : mode;
                var go = function () {
                    api('set_site', { site_name: name, mode: mode, paranoia: tr.find('.mw-s-pl').val(),
                        inbound_threshold: tr.find('.mw-s-thr').val(), monitor_days: tr.find('.mw-s-mdays').val() },
                            function (r) { done(r, sites); });
                };
                if (d.enabled && before === 'detect' && after === 'block') {
                    blockPreview('crs', { site_name: name }, 'Protection mode for ' + name,
                        'Requests over the anomaly threshold will be blocked on this site.', go);
                } else go();
            });
            $body.find('.mw-s-mode').on('change',
                function () { $(this).closest('td').find('.mw-s-mon').toggle($(this).val() === 'detect'); });
            $body.find('[data-sitelog]').on('click', function () {
                state.logs = { p: 1, rows: 20, site_name: $(this).data('sitelog'), range: '24h' };
                show('logs');
            });
        });
    }

    /* ====================================================================================================
     * Attack logs, event details, exclusion form
     * ==================================================================================================== */
    function logs() {
        var f = state.logs;
        if (!f.range) f.range = 'today';
        var h = '<div class="mw-title">Attack Logs</div>'
            + '<div class="mw-bar">'
            + select('class="mw-select" id="mw-f-range"', [['today', 'Today'], ['yesterday', 'Yesterday'], ['24h', 'Last 24 hours'],
                ['7d', 'Last 7 days'], ['30d', 'Last 30 days'], ['custom', 'Custom...']], f.range)
            + '<span id="mw-f-dates" style="display:' + (f.range === 'custom' ? 'inline' : 'none')
            + '"><input type="date" class="mw-input" id="mw-f-start" value="' + esc(f.start || '') + '"> - '
            + '<input type="date" class="mw-input" id="mw-f-end" value="' + esc(f.end || '') + '"></span>'
            + select('class="mw-select" id="mw-f-action"', [['attacks', 'All attacks'], ['blocked', 'Blocked by WAF'],
                ['server', 'Blocked by server'], ['monitored', 'Let through'], ['counted', 'Counted (rate)'], ['logged', 'Low score'],
                ['all', 'Everything']], f.log_action || 'attacks')
            + '<select class="mw-select" id="mw-f-site"><option value="">All sites</option></select>'
            + '<select class="mw-select" id="mw-f-cat"><option value="">All types</option></select>'
            + '<select class="mw-select" id="mw-f-net" title="Country / network lists that matched (also when the event is an '
            + 'attack)"><option value="">All networks</option></select>'
            + '<input class="mw-input mw-w120" id="mw-f-ip" placeholder="IP" value="' + esc(f.ip || '') + '">'
            + '<input class="mw-input mw-w80" id="mw-f-rule" placeholder="Rule ID" value="' + esc(f.rule_id || '') + '">'
            + '<input class="mw-input mw-w150" id="mw-f-kw" placeholder="URL / message / UA" value="' + esc(f.keyword || '') + '">'
            + '<span class="mw-btn pri" id="mw-f-go">Search</span><span class="mw-btn" id="mw-f-reset">Reset</span>'
            + '<span class="mw-grow"></span><span class="mw-btn' + (f.view === 'slow' ? ' on' : '') + '" id="mw-f-slow" '
            + 'title="Requests that took ModSecurity longest to inspect">Slow requests</span>'
            + '<span class="mw-btn" id="mw-f-export">Export CSV</span><span class="mw-btn dan" '
            + 'id="mw-f-clear">Clear logs</span>'
            + '</div><div id="mw-slow"></div><div id="mw-log-tbl"><div class="mw-empty">Loading...</div></div>';
        $body.html(h);
        $('#mw-f-range').on('change', function () { $('#mw-f-dates').toggle($(this).val() === 'custom'); });
        $('#mw-f-go').on('click', function () { readFilters(); state.logs.p = 1; loadLogs(); });
        $('#mw-f-reset').on('click', function () { state.logs = { p: 1, rows: 20, range: 'today' }; logs(); });
        $('#mw-f-slow').on('click', function () {
            readFilters();
            state.logs.view = state.logs.view === 'slow' ? '' : 'slow';
            state.logs.p = 1;
            $(this).toggleClass('on', state.logs.view === 'slow');
            loadLogs();
        });
        $body.find('.mw-input').on('keydown', function (e) { if (e.keyCode === 13) $('#mw-f-go').click(); });
        $('#mw-f-export').on('click', function () {
            readFilters();
            api('export_logs', filterArgs(), function (r) {
                window.open('/download?filename=' + encodeURIComponent(r.msg));
            });
        });
        $('#mw-f-clear').on('click', function () {
            confirmBox('Delete ALL stored attack logs? This cannot be undone.', function () {
                api('clear_logs', {}, function (r) { done(r, loadLogs); });
            });
        });
        loadLogs(true);
    }
    function readFilters() {
        var f = state.logs;
        f.range = $('#mw-f-range').val(); f.start = $('#mw-f-start').val(); f.end = $('#mw-f-end').val();
        f.log_action = $('#mw-f-action').val(); f.site_name = $('#mw-f-site').val(); f.category = $('#mw-f-cat').val();
        f.network = $('#mw-f-net').val();
        f.ip = $.trim($('#mw-f-ip').val()); f.rule_id = $.trim($('#mw-f-rule').val()); f.keyword = $.trim($('#mw-f-kw').val());
    }
    function filterArgs() {
        var f = state.logs, a = {};
        ['range', 'start', 'end', 'log_action', 'site_name', 'category', 'network', 'target', 'ip', 'rule_id', 'keyword', 'p',
            'rows'].forEach(function (k) {
            if (f[k] !== undefined && f[k] !== null && f[k] !== '') a[k] = f[k];
        });
        if (f.view === 'slow') a.sort = 'waf';
        return a;
    }
    function loadLogs(first) {
        api('get_logs', filterArgs(), function (d) {
            if (state.page !== 'logs') return;
            if (first || $('#mw-f-site option').length <= 1) {
                var sel = state.logs.site_name || '';
                /* a site filter from another page may name a site that has no events yet: keep it selectable */
                $('#mw-f-site').html(siteOptions(d.sites, sel) + (sel && d.sites.indexOf(sel) < 0 ? options([sel], sel) : ''));
                $('#mw-f-cat').html('<option value="">All types</option>' + options(d.categories, state.logs.category || ''));
                $('#mw-f-net').html('<option value="">All networks</option>' + options(d.networks || [], state.logs.network || ''));
            }
            if (state.logs.view === 'slow') loadSlow(); else $('#mw-slow').empty();
            var slowView = state.logs.view === 'slow';
            var h = '<table class="mw-tbl"><thead><tr><th class="mw-w120">Time</th><th class="mw-w108">Site</th><th '
                + 'class="mw-w138">Client IP</th>'
                + '<th>Request</th><th class="mw-w112">Type</th><th class="mw-w62">Rule</th>'
                + (slowView ? '<th class="mw-w40" title="WAF time: ModSecurity processing time in milliseconds">ms</th>' : '<th class="mw-w40">Score</th>')
                + '<th class="mw-w112">Result</th><th class="mw-w48"></th></tr></thead><tbody>';
            if (!d.data.length) h += '<tr><td colspan="9" class="mw-empty">No matching events</td></tr>';
            d.data.forEach(function (x) {
                h += '<tr><td class="nw">' + esc(x.time) + (x.hits > 1 ? '<div><span class="mw-badge mw-b-gray" title="Summarised: '
                    + esc(num(x.hits)) + ' requests of this IP for this rule and site, last at ' + esc(x.last) + '">&times;'
                    + num(x.hits) + '</span></div>' : '') + '</td><td><span class="mw-ell" title="' + esc(x.site) + '">' + esc(x.site)
                    + '</span></td>'
                    + '<td class="nw">' + flag(x.country) + '<span class="mw-link" data-fip="' + esc(x.ip) + '">' + esc(x.ip)
                    + '</span></td>'
                    + '<td><span class="mw-ell" title="' + esc(x.method + ' ' + x.uri) + '"><b>' + esc(x.method) + '</b> ' + esc(x.uri)
                    + '</span>'
                    + '<span class="mw-ell mw-muted" title="' + esc(x.rule_msg) + '">' + esc(x.rule_msg) + '</span>'
                    + (x.target ? '<span class="mw-ell mw-muted" title="Field the rule matched">field <code>' + esc(x.target)
                        + '</code></span>' : '') + '</td>'
                    + '<td>' + esc(x.category) + netBadges(x.network, x.category) + '</td><td>' + esc(x.rule_id) + '</td>'
                    + (slowView ? '<td>' + (x.waf_ms === null || x.waf_ms === undefined ? '-' : esc(x.waf_ms)) + '</td>'
                        : '<td>' + esc(x.score) + '</td>')
                    + '<td>' + badgeAction(x.action) + '</td>'
                    + '<td><span class="mw-link" data-detail="' + x.id + '">Details</span></td></tr>';
            });
            h += '</tbody></table>';
            var pages = Math.max(1, Math.ceil(d.count / d.rows));
            h += '<div class="mw-pager"><span class="mw-help mw-m0">' + num(d.count) + ' events'
                + (d.requests > d.count ? ' (' + num(d.requests) + ' requests)' : '') + ' &middot; page ' + d.p + ' / ' + pages
                + '</span>'
                + '<span class="mw-btn sm" data-pg="1">First</span><span class="mw-btn sm" data-pg="' + Math.max(1, d.p - 1)
                + '">Prev</span>'
                + '<span class="mw-btn sm" data-pg="' + Math.min(pages, d.p + 1) + '">Next</span><span class="mw-btn sm" data-pg="' + pages
                + '">Last</span>'
                + select('class="mw-select" id="mw-rows"', [20, 50, 100], d.rows, true) + '</div>';
            $('#mw-log-tbl').html(h);
            $('#mw-log-tbl [data-pg]').on('click', function () { state.logs.p = +$(this).data('pg'); loadLogs(); });
            $('#mw-rows').on('change', function () { state.logs.rows = +$(this).val(); state.logs.p = 1; loadLogs(); });
            $('#mw-log-tbl [data-fip]').on('click', function () { $('#mw-f-ip').val($(this).data('fip')); $('#mw-f-go').click(); });
            $('#mw-log-tbl [data-detail]').on('click', function () { logDetail($(this).data('detail')); });
        });
    }

    /* country / network lists that matched besides the event's category (e.g. an XSS attack from a VPN) */
    function netBadges(network, category) {
        return (network ? String(network).split(',') : []).filter(function (n) { return n && n !== category; })
            .map(function (n) { return ' <span class="mw-badge mw-b-blue" title="Also on this list">' + esc(n) + '</span>'; }).join('');
    }
    function loadSlow() {
        api('get_slow', filterArgs(), function (d) {
            if (state.page !== 'logs' || state.logs.view !== 'slow') return;
            var h = '<div class="mw-alert info">ModSecurity processing time of logged requests: <b>' + num(d.events)
                + '</b> events, average <b>' + esc(d.avg_ms) + ' ms</b>, slowest <b>' + esc(d.max_ms) + ' ms</b>.'
                + tip('From the audit log\'s stopwatch (phases 1-5): the time the WAF itself spent on the request - what the '
                    + 'OWASP rules cost - not the full response time of the site. Only requests in the attack log have it '
                    + '(ModSecurity writes nothing for clean requests), and events stored before 1.7 have no time.')
                + ' The list below is sorted by WAF time.</div>'
                + '<div class="mw-grid2 mw-mb12">'
                + box('Slowest paths', tbl(['Site and path', 'Events', 'Avg ms', 'Max ms'], (d.paths || []).map(function (x) {
                    return ['<span class="mw-ell" title="' + esc(x.path) + '">' + esc(x.path) + '</span>', num(x.count), esc(x.avg_ms),
                        esc(x.max_ms)];
                }), [null, '55px', '60px', '60px']))
                + box('Slowest rules', tbl(['Rule', 'Events', 'Avg ms', 'Max ms'], (d.rules || []).map(function (x) {
                    return [esc(x.rule), num(x.count), esc(x.avg_ms), esc(x.max_ms)];
                }), [null, '55px', '60px', '60px']))
                + '</div>';
            $('#mw-slow').html(h);
        }, { silent: true });
    }

    /* "exclude this field from these rules on this path (and site)": preview + apply (server: openwaf/tuning.py) */
    function fieldExclusion(d, target, parentIdx) {
        var rules = (d.messages || []).filter(function (m) { return m.target === target; }).map(function (m) { return m.id; })
            .filter(function (x, i, a) { return a.indexOf(x) === i; });
        var h = '<div class="mw-dlg"><div class="mw-help mw-mt0">Stop checking the field <code>' + esc(target) + '</code> with the '
            + 'rules that matched it, only on this exact path' + (d.site ? ' and site' : '') + '. Every other field, path and rule '
            + 'stays protected. <b>Only do this for a false positive</b>: the application must handle this field safely itself.</div>'
            + '<div class="mw-form mw-form-110 mw-mt8">'
            + formRow('Field', '<code>' + esc(target) + '</code>')
            + formRow('Rules', rules.map(function (r) {
                return '<label class="mw-choice"><input type="checkbox" class="mw-fx-rule" value="' + esc(r) + '" checked> '
                    + esc(r) + '</label>';
            }).join(''))
            + formRow('Path', '<code>' + esc((d.uri || '').split('?')[0]) + '</code> <span class="mw-help">(exactly this path)</span>')
            + formRow('Site', '<label><input type="checkbox" id="mw-fx-site" checked> only on <b>' + esc(d.site || '-') + '</b></label>')
            + '</div><div id="mw-fx-prev" class="mw-mt10"><div class="mw-empty">Loading preview...</div></div></div>';
        var idx = layer.open({ type: 1, title: 'Exclude a field', area: ['760px', '620px'], content: h, btn: ['Add exclusion', 'Cancel'],
            yes: function () {
                api('add_field_exclusion', args(), function (r) {
                    done(r);
                    layer.close(idx);
                    if (parentIdx) layer.close(parentIdx);
                });
            } });
        function args() {
            return { log_id: d.id, target: target, with_site: $('#mw-fx-site').is(':checked') ? 1 : 0,
                rule_list: $('.mw-fx-rule:checked').map(function () { return this.value; }).get().join(',') };
        }
        function prev() {
            if (!$('.mw-fx-rule:checked').length) { $('#mw-fx-prev').html('<div class="mw-alert warn">Choose at least one rule.</div>'); return; }
            api('preview_field_exclusion', args(), function (r) {
                var im = r.impact || {};
                $('#mw-fx-prev').html((r.exists ? '<div class="mw-alert warn">This exclusion exists already.</div>' : '')
                    + '<div class="mw-alert info">In the last ' + esc(im.days) + ' days <b>' + num(im.events) + '</b> event(s) had '
                    + 'these matches on this path; <b>' + num(im.below) + '</b> of them would have stayed under the blocking threshold '
                    + 'without them.' + ((im.ips || []).length ? ' Clients: ' + im.ips.map(function (x) {
                        return esc(x.ip) + ' (' + num(x.count) + ')'; }).join(', ') : '') + '</div>'
                    + '<div class="mw-sub mw-mt6">Generated rule</div><pre class="mw-pre">' + esc(r.rule_text) + '</pre>');
            }, { silent: true, fail: function (r) {
                $('#mw-fx-prev').html('<div class="mw-alert err">' + esc((r && r.msg) || 'Preview unavailable') + '</div>');
            }, raw: false });
        }
        $('.mw-fx-rule, #mw-fx-site').on('change', prev);
        if (!d.site) $('#mw-fx-site').prop('checked', false).prop('disabled', true);
        prev();
    }

    function logDetail(id) {
        api('get_log_detail', { log_id: id }, function (d) {
            var req = d.request || {};
            var h = '<div class="mw-dlg-ev">'
                + '<div class="mw-kv">'
                + '<span class="k">Time</span><span>' + esc(d.time) + '</span>'
                + '<span class="k">Result</span><span>' + badgeAction(d.action) + ' &nbsp;HTTP ' + esc(d.status) + ' &nbsp;anomaly score '
                + esc(d.score)
                + '<div class="mw-help mw-m-2-0-0">' + esc((ACTIONS[d.action] || ACTIONS.logged)[2]) + '</div></span>'
                + '<span class="k">Client</span><span>' + flag(d.country) + esc(d.ip)
                + ' &nbsp;<span class="mw-btn sm dan" id="mw-d-block">Block IP</span> <span class="mw-btn sm" id="mw-d-allow">Allow '
                + 'IP</span></span>'
                + '<span class="k">Site</span><span>' + esc(d.site) + '</span>'
                + '<span class="k">Request</span><span class="mw-wb-all">' + esc(req.request_line || (d.method + ' ' + d.uri)) + '</span>'
                + '<span class="k">Type</span><span>' + esc(d.category) + netBadges(d.network, d.category) + '</span>'
                + (d.target ? '<span class="k">Field</span><span><code>' + esc(d.target) + '</code></span>' : '')
                + (d.hits > 1 ? '<span class="k">Requests</span><span>' + num(d.hits) + ' from this IP for this rule and site '
                    + 'in this hour (summarised; last ' + esc(d.last) + '). Details below are of the first one.'
                    + ((d.paths || []).length ? '<div class="mw-help mw-m-2-0-0">Paths: ' + d.paths.map(function (x) {
                        return (x.path ? '<code>' + esc(x.path) + '</code>' : 'other paths') + ' &times;' + num(x.count);
                    }).join(', ') + '</div>' : '') + '</span>' : '')
                + (d.waf_ms !== null && d.waf_ms !== undefined ? '<span class="k">WAF time</span><span>' + esc(d.waf_ms)
                    + ' ms</span>' : '')
                + '<span class="k">Unique ID</span><span>' + esc(d.unique_id) + '</span>'
                + '</div>'
                + '<div class="mw-sub mw-mt6">Matched rules <span class="mw-btn sm pri mw-ml8" id="mw-d-excl">This is a false positive '
                + '- create exclusion</span></div>'
                + tbl(['ID', 'Severity', 'Message / matched data', 'Field'], (d.messages || []).map(function (m) {
                    return [esc(m.id), esc(m.severity) + (m.pl ? '<br><span class="mw-help">PL' + esc(m.pl) + '</span>' : ''),
                        '<b>' + esc(m.msg) + '</b>' + (m.data ? '<div class="mw-match-data">' + esc(m.data) + '</div>' : '')
                        + '<div class="mw-help mw-m-2-0-0">' + esc(m.file) + '</div>',
                        m.target ? '<code>' + esc(m.target) + '</code><br><span class="mw-btn sm mw-mt4" data-fx="' + esc(m.target)
                            + '" title="Exclude this field from the rules that matched it, on this path">Exclude field</span>' : ''];
                }), ['70px', '80px', null, '170px'])
                + '<div class="mw-sub">Request headers</div>'
                + tbl(['Header', 'Value'], Object.keys(req.headers || {}).map(function (k) { return [esc(k), esc(req.headers[k])]; }),
                ['160px', null])
                + '<div class="mw-sub">Request body</div><pre class="mw-pre">' + (req.body ? esc(req.body) : '(empty)') + '</pre>'
                + '<div class="mw-sub">Response</div><div>HTTP ' + esc((d.response || {}).status) + '</div>'
                + '</div>';
            var idx = layer.open({ type: 1, title: 'Event details', area: ['900px', '640px'], shadeClose: true, content: h });
            $('#mw-d-block').on('click', function () { quickIp('block', d.ip); });
            $('#mw-d-allow').on('click', function () { quickIp('allow', d.ip); });
            $('#mw-d-excl').on('click', function () { exclusionForm(d, idx); });
            $('[data-fx]').on('click', function () { fieldExclusion(d, String($(this).attr('data-fx')), idx); });
        });
    }

    /* exclusion form, optionally pre-filled from a log event */
    function exclusionForm(ev, parentIdx) {
        ev = ev || {};
        var ruleIds = (ev.messages || []).map(function (m) { return m.id; }).filter(function (i) {
            return i && /^9[1-5]\d{4}$/.test(i) && ['949110', '959100', '980170'].indexOf(i) < 0;
        });
        var path = (ev.uri || '').split('?')[0];
        var targets = ev.targets || [];
        var h = '<div class="mw-dlg"><div class="mw-form mw-form-120">'
            + formRow('Rules', '<input class="mw-input mw-wfull" id="mw-x-rules" value="' + esc(ruleIds.join(', ')) + '">'
                + '<div class="mw-help">Rule IDs, ranges (942100-942999) or tags (tag:attack-sqli), comma separated.</div>')
            + formRow('Only for field', '<input class="mw-input mw-wfull" id="mw-x-target" list="mw-x-tlist" value="'
                + esc(targets[0] || '') + '" placeholder="(empty = whole request)">'
                + '<datalist id="mw-x-tlist">' + targets.map(function (t) { return '<option value="' + esc(t) + '">'; }).join('')
                + '</datalist>'
                + '<div class="mw-help">e.g. ARGS:comment, REQUEST_COOKIES:session. Narrowest and safest: exclude only the field that '
                + 'triggered.</div>')
            + formRow('Scope', select('class="mw-select" id="mw-x-scope"',
            (path ? [['exact', 'This URL only: ' + path], ['prefix', 'URLs starting with...']] : [])
                .concat([['regex', 'URLs matching regex...'], ['site', 'Whole site'], ['global', 'Everywhere (all sites)']]),
                    path ? '' : 'global'))
            + formRow('URL', '<input class="mw-input mw-wfull" id="mw-x-url" value="' + esc(path) + '">')
            + formRow('Site', '<select class="mw-select" id="mw-x-site"><option value="">All sites</option></select>')
            + formRow('Note', '<input class="mw-input mw-wfull" id="mw-x-note" value="'
                + (ev.id ? 'false positive from event #' + esc(ev.id) : '') + '">')
            + '</div></div>';
        var idx = layer.open({ type: 1, title: 'Create exclusion', area: ['640px', 'auto'], content: h, btn: ['Save', 'Cancel'],
            yes: function () {
                var scope = $('#mw-x-scope').val();
                var args = { rules: $('#mw-x-rules').val(), target: $.trim($('#mw-x-target').val()), note: $('#mw-x-note').val(),
                    site_name: $('#mw-x-site').val() };
                if (scope === 'exact' || scope === 'prefix' || scope === 'regex') {
                    args.url = $.trim($('#mw-x-url').val());
                    args.match = scope;
                }
                if (scope === 'global') args.site_name = '';
                if (scope === 'site' && !args.site_name) { layer.msg('Pick the site', { icon: 2 }); return; }
                api('add_exclusion', args, function (r) {
                    done(r);
                    layer.close(idx);
                    if (parentIdx) layer.close(parentIdx);
                    if (state.page === 'rules') rules();
                });
            } });
        api('get_url_allow', {}, function (d) {
            $('#mw-x-site').append(options(d.sites));
            if (ev.site) {
                d.sites.forEach(function (s) { if (s === ev.site || ('www.' + s) === ev.site || s === ('www.'
                    + ev.site)) $('#mw-x-site').val(s); });
            }
        }, { silent: true });
        function upd() {
            var s = $('#mw-x-scope').val();
            $('#mw-x-url').closest('.r').prev().addBack().toggle(['exact', 'prefix', 'regex'].indexOf(s) >= 0);
            $('#mw-x-site').closest('.r').prev().addBack().toggle(s !== 'global');
        }
        $('#mw-x-scope').on('change', upd);
        upd();
    }

    /* ====================================================================================================
     * IP lists
     * ==================================================================================================== */
    function iplist(tab) {
        tab = tab || state.iptab || 'block';
        state.iptab = tab;
        api('get_ip_list', {}, function (d) {
            var list = d[tab] || [];
            var h = '<div class="mw-title">IP Lists</div>'
                + '<div class="mw-tabs"><span data-t="block"' + (tab === 'block' ? ' class="on"' : '') + '>Block list (' + d.block.length
                + ')</span>'
                + '<span data-t="allow"' + (tab === 'allow' ? ' class="on"' : '') + '>Allow list (' + d.allow.length + ')</span></div>'
                + '<div class="mw-help">'
                + (tab === 'block' ? 'Requests from these addresses are always rejected (HTTP 403), in Monitor mode too.'
                    : 'Requests from these addresses <b>bypass the WAF completely</b> (no inspection, no logging). Use only for trusted '
                        + 'addresses such as your office.') + '</div>'
                + '<div class="mw-ip-add">'
                + '<textarea class="mw-text mw-w300" id="mw-ip-new" rows="3" placeholder="IPv4/IPv6 or CIDR, one per '
                + 'line&#10;203.0.113.5&#10;198.51.100.0/24"></textarea>'
                + '<div><input class="mw-input mw-w220" id="mw-ip-note" placeholder="Note (optional)"><br><span class="mw-btn pri '
                + 'mw-mt6" id="mw-ip-add">Add</span></div>'
                + '<span class="mw-grow"></span><input class="mw-input mw-w160" id="mw-ip-q" placeholder="Search"></div>'
                + '<table class="mw-tbl"><thead><tr><th class="mw-w30"><input type="checkbox" '
                + 'id="mw-ip-all"></th><th>Address</th><th>Note</th><th class="mw-w150">Added</th><th '
                + 'class="mw-w70"></th></tr></thead><tbody>';
            if (!list.length) h += '<tr><td colspan="5" class="mw-empty">The list is empty</td></tr>';
            list.slice().reverse().forEach(function (x) {
                h += '<tr data-ip="' + esc(x.ip) + '"><td><input type="checkbox" class="mw-ip-chk"></td><td>' + esc(x.ip) + '</td><td>'
                    + esc(x.note) + '</td>'
                    + '<td>' + (x.time ? new Date(x.time * 1000).toLocaleString() : '')
                    + '</td><td><span class="mw-btn sm dan mw-ip-del">Remove</span></td></tr>';
            });
            h += '</tbody></table><div class="mw-bar mw-mt8"><span class="mw-btn dan" id="mw-ip-delsel">Remove selected</span></div>';
            $body.html(h);
            $body.find('.mw-tabs span').on('click', function () { iplist($(this).data('t')); });
            $('#mw-ip-add').on('click', function () {
                api('add_ip', { list_type: tab, ips: $('#mw-ip-new').val(), note: $('#mw-ip-note').val() },
                    function (r) { done(r, function () { iplist(tab); }); });
            });
            $body.find('.mw-ip-del').on('click', function () {
                var ip = $(this).closest('tr').data('ip');
                api('del_ip', { list_type: tab, ips: ip }, function (r) { done(r, function () { iplist(tab); }); });
            });
            $('#mw-ip-all').on('change', function () { $body.find('.mw-ip-chk:visible').prop('checked', this.checked); });
            $('#mw-ip-delsel').on('click', function () {
                var ips = $body.find('.mw-ip-chk:checked').map(function () { return $(this).closest('tr').data('ip'); }).get();
                if (!ips.length) return layer.msg('Nothing selected');
                confirmBox('Remove ' + ips.length + ' address(es)?', function () {
                    api('del_ip', { list_type: tab, ips: ips.join(',') }, function (r) { done(r, function () { iplist(tab); }); });
                });
            });
            $('#mw-ip-q').on('input', function () {
                var q = $(this).val().toLowerCase();
                $body.find('tbody tr[data-ip]').each(function () { $(this).toggle($(this).text().toLowerCase().indexOf(q) >= 0); });
            });
        });
    }

    /* ====================================================================================================
     * Country rules (global and per site)
     * ==================================================================================================== */
    function country(tab) {
        tab = tab || state.ctab || 'global';
        state.ctab = tab;
        api('get_country', {}, function (d) {
            var c = d.config, sel = {};
            try {
                var dn = new Intl.DisplayNames(['en'], { type: 'region' });
                d.countries.forEach(function (x) { try { var n = dn.of(x.code); if (n && n !== x.code) x.name = n; } catch (e) {} });
                d.countries.sort(function (a, b) { return a.name.localeCompare(b.name); });
            } catch (e) {}
            (c.list || []).forEach(function (x) { sel[x] = 1; });
            var custom = d.sites.filter(function (s) { return s.setting !== 'default'; }).length;
            var h = '<div class="mw-title">Country access</div><div class="mw-tabs"><span data-ct="global"'
                + (tab === 'global' ? ' class="on"' : '') + '>Global rule</span>'
                + '<span data-ct="sites"' + (tab === 'sites' ? ' class="on"' : '') + '>Per-site rules'
                + (custom ? ' (' + custom + ' custom)' : '') + '</span></div>';
            if (tab === 'sites') {
                $body.html(h + countrySitesHtml(d));
                $body.find('.mw-tabs span').on('click', function () { country($(this).data('ct')); });
                bindCountrySites(d);
                return;
            }
            h += '<div class="mw-help mw-mt0">Applies to every site, unless a site has its own setting under <i>Per-site rules</i>.</div>';
            if (!d.geo_ready) h += '<div class="mw-alert warn">The country database has not been downloaded yet. <span class="mw-btn sm '
                + 'pri" id="mw-geo-upd2">Download now</span></div>';
            h += '<div class="mw-form mw-form-wide mw-form-140">'
                + formRow('Mode', radio('mw-cmode',
                [['off', 'Off'], ['block', 'Block the selected countries'], ['allow', 'Allow ONLY the selected countries']], c.mode,
                    'mw-choice16')
                    + '<div class="mw-help">Private and LAN addresses are always allowed. In allow-only mode make sure your own country '
                    + 'is selected, '
                    + 'otherwise you may lock yourself out of your sites (the panel itself is not affected).</div>')
                + formRow('Countries', '<input class="mw-input mw-w220" id="mw-cc-q" placeholder="Search country"> '
                    + '<span class="mw-btn sm" id="mw-cc-none">Clear selection</span><div class="mw-chips" id="mw-cc-chips"></div>'
                    + '<div class="mw-cc-grid">' + d.countries.map(function (x) {
                        return '<label title="' + esc(x.name) + '"><input type="checkbox" class="mw-cc" value="' + esc(x.code) + '"'
                            + (sel[x.code] ? ' checked' : '') + '> ' + esc(x.code) + ' &middot; ' + esc(x.name) + '</label>';
                    }).join('') + '</div>')
                + formRow('Exempt paths', exemptSummary(d.exempt_paths))
                + formRow('', '<span class="mw-btn pri" id="mw-cc-save">Save</span>')
                + formRow('Database', (d.geo_ready ? esc(d.geo_name || '') + ' ' + esc(d.geo_version) : 'not downloaded')
                    + (d.geo_running ? ' <span class="mw-badge mw-b-orange">updating...</span>' : '')
                    + ' <span class="mw-help">(choose the database in <a class="mw-link" id="mw-geo-set">Settings</a>)</span>')
                + formRow('Look up an IP', '<input class="mw-input mw-w180" id="mw-geo-ip" placeholder="IP address">'
                    + ' <span class="mw-btn sm" id="mw-geo-look">Look up</span> <span id="mw-geo-res"></span>')
                + '</div>';
            $body.html(h);
            $body.find('.mw-tabs span').on('click', function () { country($(this).data('ct')); });
            function chips() {
                var s = $body.find('.mw-cc:checked').map(function () { return this.value; }).get();
                $('#mw-cc-chips').html(s.length ? s.map(function (x) { return '<span class="mw-badge mw-b-blue">' + esc(x)
                    + '</span>'; }).join('') : '<span class="mw-help mw-m0">None selected</span>');
            }
            chips();
            $body.find('.mw-cc').on('change', chips);
            $('#mw-cc-none').on('click', function () { $body.find('.mw-cc').prop('checked', false); chips(); });
            $('#mw-cc-q').on('input', function () {
                var q = $(this).val().toLowerCase();
                $body.find('.mw-cc-grid label').each(function () { $(this).toggle($(this).text().toLowerCase().indexOf(q) >= 0); });
            });
            $('#mw-cc-save').on('click', function () {
                var mode = $('input[name=mw-cmode]:checked').val();
                var codes = $body.find('.mw-cc:checked').map(function () { return this.value; }).get();
                var go = function () {
                    api('set_country', { mode: mode, codes: codes.join(',') },
                        function (r) { done(r, country); });
                };
                var changed = mode !== c.mode || codes.slice().sort().join(',') !== (c.list || []).slice().sort().join(',');
                if (mode !== 'off' && changed && codes.length) {
                    blockPreview('country', { mode: mode, codes: codes.join(',') }, 'Country rule: '
                        + (mode === 'allow' ? 'allow only ' : 'block ') + codes.join(', '),
                        mode === 'allow' ? 'Only visitors from these countries (and private networks) will reach your sites.'
                            : 'Visitors from these countries will be blocked.', go);
                } else go();
            });
            $('#mw-geo-upd,#mw-geo-upd2').on('click', function () { api('update_geo', {}, function (r) { done(r); }); });
            $('#mw-geo-set').on('click', function () { $('#mw-menu p[data-p="settings"]').click(); });
            bindExemptLink();
            $('#mw-geo-look').on('click', function () {
                api('lookup_ip', { ip: $('#mw-geo-ip').val() },
                    function (r) { $('#mw-geo-res').html('<b>' + esc(r.country || 'unknown') + '</b>'); });
            });
        });
    }

    /* per-site country rules ("inherit plus changes") */
    var CSET = { 'default': 'Default', changes: 'Default + changes', own: 'Own rule', off: 'No country rule' };
    function countrySitesHtml(d) {
        var g = d.config, gOn = (g.mode === 'block' || g.mode === 'allow') && (g.list || []).length;
        var h = '<div class="mw-help mw-mt0">Sites without their own setting follow the global rule. '
            + '<span class="mw-link" id="mw-cs-help-t">What do the settings mean?</span></div>'
            + '<div class="mw-help mw-mt-4n" id="mw-cs-help" style="display:none">'
            + '<b>Default</b> - the global rule. &nbsp; <b>Default + changes</b> - the global rule plus countries you add or remove for '
            + 'this site; '
            + 'later changes to the global rule still apply. &nbsp; '
            + '<b>Own rule</b> - the site\'s own list, ignores the global rule. &nbsp; '
            + '<b>No country rule</b> - no country check for this site (the rest of the WAF still protects it).</div>';
        h += '<table class="mw-tbl"><thead><tr><th>Site</th><th class="mw-w260">Setting</th><th class="mw-w70"></th></tr></thead><tbody>';
        if (!d.sites.length) h += '<tr><td colspan="3" class="mw-empty">No websites yet</td></tr>';
        d.sites.forEach(function (s) {
            h += '<tr data-cs="' + esc(s.name) + '"><td><b>' + esc(s.name) + '</b><div class="mw-help mw-m-2-0-0">'
                + esc(s.domains.join(', ')) + '</div></td>'
                + '<td>' + esc(CSET[s.setting] || s.setting)
                + (s.effective.stale ? '<div class="mw-help mw-m-2-0-0 mw-warn-text">Changes ignored (made for the other global mode) - '
                + 'edit to review</div>' : '')
                + '</td><td><span class="mw-btn sm mw-cs-edit">Edit</span></td></tr>';
        });
        h += '</tbody></table>';
        if (d.ranges_loaded > 300000) h += '<div class="mw-alert warn mw-mt8">' + num(d.ranges_loaded)
            + ' IP ranges are loaded for country rules. '
            + 'Every Apache process keeps them in memory; sites with the same final list share one copy, so prefer identical lists '
            + 'where you can.</div>';
        return h;
    }
    function countryPicker(id, countries, selected) {
        var sel = {};
        (selected || []).forEach(function (x) { sel[x] = 1; });
        return '<div class="mw-picker" id="' + id + '"><input class="mw-input mw-pk-q mw-w200" placeholder="Search country"> '
            + '<span class="mw-pk-chips mw-chips mw-inline-flex"></span>'
            + '<div class="mw-cc-grid mw-pk-grid">' + countries.map(function (x) {
                return '<label title="' + esc(x.name) + '"><input type="checkbox" value="' + esc(x.code) + '"'
                    + (sel[x.code] ? ' checked' : '') + '> '
                    + esc(x.code) + ' &middot; ' + esc(x.name) + '</label>';
            }).join('') + '</div></div>';
    }
    function pickerVal(id) { return $('#' + id + ' input[type=checkbox]:checked').map(function () { return this.value; }).get(); }
    function bindPicker(id, onChange) {
        var $p = $('#' + id);
        function chips() {
            var v = pickerVal(id);
            $p.find('.mw-pk-chips').html(v.length ? v.map(function (x) { return '<span class="mw-badge mw-b-blue">' + esc(x)
                + '</span>'; }).join('') : '<span class="mw-help mw-m0">none</span>');
            if (onChange) onChange();
        }
        $p.find('input[type=checkbox]').on('change', chips);
        $p.find('.mw-pk-q').on('input', function () {
            var q = $(this).val().toLowerCase();
            $p.find('.mw-cc-grid label').each(function () { $(this).toggle($(this).text().toLowerCase().indexOf(q) >= 0); });
        });
        chips();
    }
    function bindCountrySites(d) {
        var byName = {};
        d.sites.forEach(function (s) { byName[s.name] = s; });
        $body.find('.mw-cs-edit').on('click', function () { countrySiteForm(d, byName[$(this).closest('tr').data('cs')]); });
        $('#mw-cs-help-t').on('click', function () { $('#mw-cs-help').toggle(); });
    }
    function countrySiteForm(d, s) {
        var g = d.config, gOn = (g.mode === 'block' || g.mode === 'allow') && (g.list || []).length;
        var base = d.change_base, verb = base === 'allow' ? 'allow' : 'block';
        var keep = s.setting === 'changes' && !s.effective.stale;
        var ownMode = s.own_mode === 'allow' ? 'allow' : 'block';
        var h = '<div class="mw-dlg-cs">'
            + '<div class="mw-help mw-mt0">Global rule: <b>'
            + (gOn ? (g.mode === 'block' ? 'blocks ' : 'allows only ') + esc(g.list.join(', ')) : 'off') + '</b></div>'
            + '<div class="mw-my8">'
            + radio('mw-csr', ['default', 'changes', 'own', 'off'].map(function (k) { return [k, CSET[k]]; }), s.setting,
                'mw-choice') + '</div>'
            + '<div class="mw-cs-sec" data-for="changes"><div class="mw-sub mw-m-8-0-4">Also ' + verb + ' on this site</div>'
            + countryPicker('mw-cs-add', d.countries, keep ? s.add : [])
            + (gOn ? '<div class="mw-sub mw-m-10-0-4">Do not ' + verb
            + ' on this site <span class="mw-help">(exceptions from the global list)</span></div>'
                + countryPicker('mw-cs-rem', d.countries.filter(function (x) { return g.list.indexOf(x.code) >= 0; }),
                keep ? s.remove : []) : '')
            + '</div>'
            + '<div class="mw-cs-sec" data-for="own"><div class="mw-m-8-0-6">'
            + radio('mw-cs-om', [['block', 'Block the selected countries']], ownMode, 'mw-mr14')
            + radio('mw-cs-om', [['allow', 'Allow ONLY the selected countries']], ownMode) + '</div>'
            + countryPicker('mw-cs-own', d.countries, s.setting === 'own' ? s.own_list : []) + '</div>'
            + '<div class="mw-alert info mw-m-12-0-0"><b>Result for ' + esc(s.name) + ':</b> <span id="mw-cs-prev"></span></div>'
            + '</div>';
        var idx = layer.open({ type: 1, title: 'Country rule - ' + esc(s.name), area: ['760px', 'auto'], content: h,
            btn: ['Save', 'Cancel'],
            yes: function () {
                var st = $('input[name=mw-csr]:checked').val();
                var args = { site_name: s.name, setting: st };
                if (st === 'changes') {
                    args.add = pickerVal('mw-cs-add').join(',');
                    args.remove = gOn ? pickerVal('mw-cs-rem').join(',') : '';
                }
                if (st === 'own') {
                    args.own_mode = $('input[name=mw-cs-om]:checked').val();
                    args.own_list = pickerVal('mw-cs-own').join(',');
                }
                api('set_country_site', args, function (r) { done(r); layer.close(idx); country(); });
            } });
        function preview() {
            var st = $('input[name=mw-csr]:checked').val(), mode = 'off', list = [];
            $('.mw-cs-sec').each(function () { $(this).toggle($(this).data('for') === st); });
            if (st === 'default') { mode = gOn ? g.mode : 'off'; list = gOn ? g.list.slice() : []; }
            else if (st === 'changes') {
                var add = pickerVal('mw-cs-add'), rem = gOn ? pickerVal('mw-cs-rem') : [];
                list = (gOn ? g.list : []).concat(add).filter(function (c, i,
                    a) { return a.indexOf(c) === i && rem.indexOf(c) < 0; }).sort();
                mode = list.length ? base : 'off';
            } else if (st === 'own') {
                list = pickerVal('mw-cs-own').sort();
                mode = list.length ? $('input[name=mw-cs-om]:checked').val() : 'off';
            }
            $('#mw-cs-prev').text(mode === 'off' ? 'no country rule' : (mode === 'block' ? 'blocks ' : 'allows only ') + list.join(', ')
                + (mode === 'allow' ? ' (plus private / LAN addresses)' : ''));
        }
        bindPicker('mw-cs-add', preview);
        if (gOn) bindPicker('mw-cs-rem', preview);
        bindPicker('mw-cs-own', preview);
        $('input[name=mw-csr], input[name=mw-cs-om]').on('change', preview);
        preview();
    }

    /* ====================================================================================================
     * URL allowlist
     * ==================================================================================================== */
    function urlallow() {
        api('get_url_allow', {}, function (d) {
            var h = '<div class="mw-title">URL Allowlist</div>'
                + '<div class="mw-help">Requests to these URLs <b>bypass the WAF completely</b>. '
                + 'Prefer a rule exclusion (Rules &amp; Exclusions) when only one rule or field causes a false positive.</div>'
                + '<div class="mw-bar"><select class="mw-select" id="mw-u-site">' + siteOptions(d.sites) + '</select>'
                + select('class="mw-select" id="mw-u-match"', MATCH_TYPES)
                + '<input class="mw-input mw-w260" id="mw-u-url" placeholder="/path/to/page.php"><input class="mw-input mw-w180" '
                + 'id="mw-u-note" placeholder="Note">'
                + '<span class="mw-btn pri" id="mw-u-add">Add</span></div>'
                + tbl(['Site', 'Match', 'URL', 'Note', ''], d.list.map(function (x) {
                    return [esc(x.site || 'All sites'), esc(x.match), esc(x.url), esc(x.note), '<span class="mw-btn sm dan" data-del="'
                        + esc(x.id) + '">Remove</span>'];
                }), ['160px', '90px', null, '200px', '70px']);
            $body.html(h);
            $('#mw-u-add').on('click', function () {
                api('add_url_allow', { site_name: $('#mw-u-site').val(), match: $('#mw-u-match').val(), url: $.trim($('#mw-u-url').val()),
                    note: $('#mw-u-note').val() },
                    function (r) { done(r, urlallow); });
            });
            $body.find('[data-del]').on('click',
                function () { api('del_url_allow', { item_id: $(this).data('del') }, function (r) { done(r, urlallow); }); });
        });
    }

    /* ====================================================================================================
     * Country database row (Settings)
     * ==================================================================================================== */
    function geoDbRow(d) {
        var S = d.geo_sources || {}, sel = d.geo_source || 'user', built = d.geo_built_source;
        var opts = options(['user', 'dbip'].map(function (k) {
            return [k, ((S[k] || {}).name || k) + ' (updated ' + ((S[k] || {}).updates || '') + ')'];
        }), sel);
        var cur = d.geo_ready ? esc((S[built] || {}).name || '') + ' ' + esc(d.geo_version) : 'not downloaded';
        var pending = d.geo_ready && built && built !== sel;
        var credit = Object.keys(S).filter(function (k) { return k === built || k === sel; }).map(function (k) {
            return '<a href="' + esc(S[k].link) + '" target="_blank" rel="noopener" class="mw-link">' + esc(S[k].credit) + '</a> ('
                + esc(S[k].license) + ')';
        }).join(' &middot; ');
        return formRow('Database', '<select class="mw-select" id="mw-geo-src">' + opts + '</select>'
            + ' &nbsp;In use: <b>' + cur + '</b>'
            + (d.geo_running ? ' <span class="mw-badge mw-b-orange">updating...</span>' : '')
            + ' &nbsp;<span class="mw-btn sm" id="mw-geo-upd">' + (d.geo_ready && !pending ? 'Update now' : 'Download') + '</span>'
            + (pending && !d.geo_running ? '<div class="mw-help mw-pending-text">The selected database is not built yet - the one in '
            + 'use stays until the download succeeds.</div>' : '')
            + (d.geo_error && !(d.geo_held && d.geo_held.sha256) ? '<div class="mw-help mw-fail-text">Last update failed: ' + esc(d.geo_error) + '</div>' : '')
            + (d.geo_baseline && d.geo_baseline.time && (Date.now() / 1000 - d.geo_baseline.time) < 30 * 86400
                ? '<div class="mw-help">New baseline since ' + esc(new Date(d.geo_baseline.time * 1000).toLocaleDateString())
                + ': the database source was switched, so the first database of the new source was not compared with the old one '
                + '(only checked entry by entry). Later updates are compared with it.</div>' : '')
            + (d.geo_held && d.geo_held.sha256 ? heldBox('geo', 'Country database ' + ((S[d.geo_held.source] || {}).name || '') + ' '
                + (d.geo_held.version || ''), d.geo_held) : '')
            + tip('<b>user-country</b> is rebuilt daily from internet routing data and the locations networks publish themselves '
                + '(e.g. Apple iCloud Private Relay), so it is usually more accurate for mobile, relay and cloud networks. <b>DB-IP '
                + 'Lite</b> is updated monthly. '
                + 'Checked daily; a new version is downloaded only when there is one. A failed download keeps the database in use.')
            + '<div class="mw-help">' + credit + '</div>');
    }

    /* ====================================================================================================
     * VPN & Datacenter (anonymous networks)
     * ==================================================================================================== */
    /* a list update held for review (reason, what it changes) with the Accept button, bound to the SHA-256 shown */
    function heldBox(key, title, h) {
        return '<div class="mw-alert warn mw-lh17"><b>' + esc(title) + ': update held</b> since '
            + esc(new Date((h.since || h.time) * 1000).toLocaleDateString()) + ' - ' + esc(h.problem || '') + '.'
            + (h.summary ? '<br>It changes: ' + esc(h.summary) : '')
            + '<br>The list in use is kept and the next download is checked again; a normal one applies by itself.'
            + (h.monitor ? ' Monitor mode already uses the held list (Block never does).' : '')
            + (h.beyond_hard_cap ? ' <b>It adds more than the hard limit.</b>' : '')
            + '<div class="mw-help mw-m0">SHA-256 ' + esc(h.sha256) + '</div>'
            + ' <span class="mw-btn sm" data-accept="' + esc(key) + '" data-sha="' + esc(h.sha256) + '" data-beyond="'
            + (h.beyond_hard_cap ? 1 : 0) + '" data-title="' + esc(title) + '">Accept this update</span></div>';
    }
    function bindAccept($root, after) {
        $root.find('[data-accept]').on('click', function () {
            var b = $(this);
            confirmBox('Apply the held update of <b>' + esc(b.data('title')) + '</b> (SHA-256 ' + esc(b.data('sha')) + ')?'
                + (+b.data('beyond') ? '<br><b>It adds more address space than the hard limit.</b>' : '')
                + '<br>Only accept it if the change is expected (e.g. the source reorganised its list).', function () {
                api('accept_list', { list_name: b.data('accept'), sha256: b.data('sha'), beyond_hard_cap: b.data('beyond') },
                    function (r) { done(r, after); });
            });
        });
    }

    /* list status + download button, shown at the top of the VPN & Datacenter page */
    function anonListsBar(d) {
        var got = d.lists.filter(function (l) { return l.entries; }), last = 0;
        got.forEach(function (l) { last = Math.max(last, l.updated || 0); });
        var failed = d.lists.filter(function (l) { return l.error && !l.held; }).map(function (l) {
            return '<div class="mw-help mw-fail-text">Last update of ' + esc(l.title) + ' failed: ' + esc(l.error) + '</div>';
        }).join('') + d.lists.filter(function (l) { return l.held; }).map(function (l) { return heldBox(l.key, l.title, l.held); }).join('');
        if (d.updating) {
            return '<div id="mw-an-bar" class="mw-m-0-0-10"><span class="mw-badge mw-b-orange">downloading...</span> '
                + 'Downloading the network lists - this page refreshes when they are ready.</div>';
        }
        if (!got.length) {
            return '<div class="mw-alert warn" id="mw-an-bar">The network lists have not been downloaded yet (about 1.5 MB, takes a few '
                + 'seconds). '
                + '<span class="mw-btn sm pri" id="mw-an-upd">Download now</span>' + failed + '</div>';
        }
        var missing = d.lists.length - got.length;
        return '<div id="mw-an-bar" class="mw-m-0-0-10">Lists updated <b>' + (last ? new Date(last * 1000).toLocaleDateString() : '-')
            + '</b>'
            + (missing ? ' <span class="mw-badge mw-b-orange">' + missing + ' missing</span>' : '')
            + ' &nbsp;<span class="mw-btn sm" id="mw-an-upd">Update now</span>'
            + tip('Updated automatically every day. VPN and datacenter detection is network-based and approximate: corporate VPNs and '
            + 'cloud desktops can be '
                + 'caught, and residential proxies are not detected.') + failed + '</div>';
    }

    function anonPage() {
        api('get_anon', {}, function (d) {
            var c = d.config, cats = c.categories || {}, L = {};
            d.lists.forEach(function (x) { L[x.key] = x; });
            var info = {
                tor: 'Tor exit nodes - anonymous browsing; rarely real customers, often abuse.',
                vpn: 'Commercial VPN providers (NordVPN, ExpressVPN, M247, ...). Includes Apple iCloud Private Relay unless allowed below.',
                datacenter: 'Cloud and hosting networks (AWS, Google Cloud, Azure, OVH, Hetzner, DigitalOcean, ...) - where most bots '
                    + 'and scanners run. Includes the VPN list.'
            };
            var h = '<div class="mw-title">VPN &amp; Datacenter</div>'
                + '<div class="mw-help mw-mt0">Block or monitor traffic from anonymous networks. Like country and IP rules these apply '
                + 'in Monitor mode too. '
                + 'Start with <b>Monitor</b> and check <i>Attack Logs</i> (types Tor / VPN / Datacenter) before blocking.</div>'
                + anonListsBar(d)
                + '<table class="mw-tbl mw-mb12"><thead><tr><th class="mw-w170">Network type</th><th>What it covers</th><th '
                + 'class="mw-w110">List</th><th class="mw-w140">Action</th></tr></thead><tbody>';
            ['tor', 'vpn', 'datacenter'].forEach(function (k) {
                var l = L[k] || {};
                h += '<tr><td class="mw-wb-normal"><b>' + esc(l.title || k) + '</b></td><td class="mw-help mw-c555 mw-wb-normal">' + info[k]
                    + '</td>'
                    + '<td>' + (l.entries ? num(l.entries) + ' ranges' : '<span class="mw-badge mw-b-orange">not downloaded</span>')
                    + '</td>'
                    + '<td>' + select('class="mw-select mw-an-cat" data-k="' + k + '"',
                    [['off', 'Off'], ['monitor', 'Monitor (log only)'], ['block', 'Block']],
                        cats[k] || 'off') + '</td></tr>';
            });
            h += '</tbody></table><div class="mw-form mw-form-wide mw-form-150">'
                + formRow('Always allow',
                    '<label class="mw-block"><input type="checkbox" id="mw-an-crawl"' + (c.allow_crawlers !== false ? ' checked' : '')
                        + '> Google and Bing crawlers '
                    + '<span class="mw-help">(they run in Google / Microsoft datacenters - untick only if you do not care about search '
                    + 'engines)</span></label>'
                    + '<label class="mw-block"><input type="checkbox" id="mw-an-relay"' + (c.allow_relay !== false ? ' checked' : '')
                    + '> Apple iCloud Private Relay '
                    + '<span class="mw-help">(normal iPhone / Safari users - untick to treat them as VPN)</span></label>')
                + formRow('Only on these paths', '<textarea class="mw-text mw-w380" id="mw-an-paths" rows="3" '
                    + 'placeholder="(empty = whole sites)&#10;/wp-login.php&#10;/checkout">' + esc((c.paths || []).join('\n'))
                    + '</textarea>'
                    + '<div class="mw-help">URL prefixes, one per line. Useful to stop bots on logins and forms while leaving the rest '
                    + 'of the site open.</div>')
                + formRow('Exempt paths', exemptSummary(d.exempt_paths))
                + formRow('Not on these sites', d.sites.length ? d.sites.map(function (s) {
                    return '<label class="mw-choice"><input type="checkbox" class="mw-an-ex" value="' + esc(s) + '"'
                        + ((c.exempt_sites || []).indexOf(s) >= 0 ? ' checked' : '') + '> ' + esc(s) + '</label>';
                }).join('') : '<span class="mw-help">No websites yet</span>')
                + formRow('Block response', select('class="mw-select" id="mw-an-st"', [403, 429, 503], c.status, true))
                + formRow('', '<span class="mw-btn pri" id="mw-an-save">Save</span>')
                + '</div>';
            $body.html(h);
            $body.append('<div class="mw-help mw-mt14">Sources: <a class="mw-link" href="https://www.torproject.org" target="_blank" '
                + 'rel="noopener">Tor Project</a> &middot; <a class="mw-link" href="https://github.com/X4BNet/lists_vpn" '
                + 'target="_blank" rel="noopener">X4BNet lists_vpn</a> (MIT) &middot; <a class="mw-link" '
                + 'href="https://developers.google.com/search/apis/ipranges/googlebot.json" target="_blank" rel="noopener">Google</a> '
                + '&middot; <a class="mw-link" href="https://www.bing.com/toolbox/bingbot.json" target="_blank" rel="noopener">Bing</a> '
                + '&middot; <a class="mw-link" href="https://developer.apple.com/support/prepare-your-network-for-icloud-private-relay" '
                + 'target="_blank" rel="noopener">Apple iCloud Private Relay</a></div>');
            bindExemptLink();
            $body.find('#mw-an-upd').on('click', function () { api('update_anon', {}, function (r) { done(r, anonPage); }); });
            bindAccept($body, anonPage);
            /* refresh until the download is done */
            if (d.updating) setTimeout(function () { if ($body.find('#mw-an-bar').length) anonPage(); }, POLL_MS * 2);
            $('#mw-an-save').on('click', function () {
                var args = { allow_crawlers: $('#mw-an-crawl').is(':checked') ? 1 : 0,
                    allow_relay: $('#mw-an-relay').is(':checked') ? 1 : 0,
                    anon_paths: $('#mw-an-paths').val(), status: $('#mw-an-st').val(),
                    exempt_sites: $body.find('.mw-an-ex:checked').map(function () { return this.value; }).get().join(',') };
                var blocking = [], newly = [];
                $body.find('.mw-an-cat').each(function () {
                    var k = $(this).data('k');
                    args['cat_' + k] = $(this).val();
                    if ($(this).val() === 'block') {
                        blocking.push(k);
                        if (cats[k] !== 'block') newly.push(k);
                    }
                });
                var go = function () { api('set_anon', args, function (r) { done(r, anonPage); }); };
                if (newly.length) {
                    blockPreview('anon', args, 'VPN & Datacenter: block ' + newly.join(', '),
                        'Visitors from ' + blocking.join(', ') + ' networks will get ' + args.status
                        + (args.anon_paths ? ' on the listed paths' : '') + '.', go);
                } else if (blocking.length) confirmBox('Visitors from <b>' + esc(blocking.join(', ')) + '</b> networks will get '
                    + esc(args.status)
                    + (args.anon_paths ? ' on the listed paths' : '')
                    + '. Make sure you do not need access from such a network yourself. Continue?', go);
                else go();
            });
        });
    }

    /* ====================================================================================================
     * Access rules
     * ==================================================================================================== */
    var ACCESS = {
        only: ['mw-b-orange', 'Only these IPs', 'Everyone else gets 403'],
        block: ['mw-b-red', 'Block these IPs', 'These IPs get 403'],
        trust: ['mw-b-green', 'Trust these IPs', 'These IPs skip the WAF']
    };
    function accessPage() {
        api('get_access_rules', {}, function (d) {
            var h = '<div class="mw-title">Access Rules</div>'
                + '<div class="mw-help mw-mt0">Allow or block IP addresses for one site or path, e.g. <i>only the office may open '
                + '/wp-admin</i> '
                + 'or <i>/api/ only from the partner\'s servers</i>. Access rules apply even when the site is Off or the path is on the '
                + 'URL allowlist; '
                + 'IPs on the global allow list (IP Lists) are always trusted. Order: Block, then Only these IPs, then Trust.</div>'
                + '<div class="mw-bar"><span class="mw-btn pri" id="mw-ar-add">Add rule</span><span class="mw-btn" '
                + 'id="mw-ar-admin">Lock an admin path</span>'
                + '<span class="mw-btn" id="mw-ar-api">Lock an API path</span></div>'
                + '<table class="mw-tbl"><thead><tr><th class="mw-w52">On</th><th class="mw-w170">Name</th><th>Applies to</th><th '
                + 'class="mw-w150">Action</th>'
                + '<th class="mw-w200">IPs</th><th class="mw-w110"></th></tr></thead><tbody>';
            if (!d.rules.length) h += '<tr><td colspan="6" class="mw-empty">No access rules</td></tr>';
            d.rules.forEach(function (r) {
                var a = ACCESS[r.action] || ACCESS.block;
                var scope = (r.site ? esc(r.site) : 'All sites') + ' &middot; '
                    + (r.path ? ({ exact: '= ', regex: '~ ' }[r.match] || 'starts with ') + esc(r.path) : 'all paths');
                var ips = r.ips.slice(0, 3).join(', ') + (r.ips.length > 3 ? ' +' + (r.ips.length - 3) + ' more' : '');
                h += '<tr data-ar="' + esc(r.id) + '"><td>' + sw(r.enabled, 'mw-ar-sw-' + esc(r.id)) + '</td><td><b>' + esc(r.name) + '</b>'
                    + (r.note ? '<div class="mw-help mw-m-2-0-0">' + esc(r.note) + '</div>' : '') + '</td><td>' + scope + '</td>'
                    + '<td><span class="mw-badge ' + a[0] + '" title="' + esc(a[2]) + '">' + a[1]
                    + '</span></td><td><span class="mw-ell" title="' + esc(r.ips.join(', ')) + '">' + esc(ips) + '</span></td>'
                    + '<td><span class="mw-btn sm mw-ar-edit">Edit</span> <span class="mw-btn sm dan mw-ar-del">Delete</span></td></tr>';
            });
            $body.html(h + '</tbody></table>');
            var byId = {};
            d.rules.forEach(function (r) { byId[r.id] = r; });
            $body.find('[id^="mw-ar-sw-"]').on('click', function () {
                var id = $(this).closest('tr').data('ar'), on = !$(this).hasClass('on');
                api('toggle_access_rule', { rule_id: id, enabled: on ? 1 : 0 }, function (r) { done(r, accessPage); });
            });
            $body.find('.mw-ar-edit').on('click', function () { accessForm(byId[$(this).closest('tr').data('ar')], d); });
            $body.find('.mw-ar-del').on('click', function () {
                var r = byId[$(this).closest('tr').data('ar')];
                confirmBox('Delete access rule <b>' + esc(r.name) + '</b>?',
                    function () { api('del_access_rule', { rule_id: r.id }, function (x) { done(x, accessPage); }); });
            });
            $('#mw-ar-add').on('click', function () { accessForm(null, d); });
            $('#mw-ar-admin').on('click', function () {
                accessForm({ name: 'Admin area', site: '', path: '^/(?:wp-admin|wp-login\\.php|admin|administrator)(?:/|$)', match: 'regex',
                    action: 'only', ips: [], note: '' }, d, true);
            });
            $('#mw-ar-api').on('click', function () {
                accessForm({ name: 'API', site: '', path: '/api/', match: 'prefix', action: 'only', ips: [], note: '' }, d, true);
            });
        });
    }
    function accessForm(r, d, isNew) {
        var edit = r && !isNew;
        r = r || { name: '', site: '', path: '', match: 'prefix', action: 'only', ips: [], note: '' };
        var h = '<div class="mw-dlg"><div class="mw-form mw-form-110">'
            + formRow('Name', '<input class="mw-input mw-w260" id="mw-af-name" value="' + esc(r.name) + '">')
            + formRow('Action', radio('mw-af-act', ['only', 'block', 'trust'].map(function (k) {
                return [k, '<b>' + ACCESS[k][1] + '</b> <span class="mw-help">- ' + ACCESS[k][2] + '</span>'];
            }), r.action, 'mw-block mw-mb3 mw-pointer'))
            + formRow('Site', '<select class="mw-select" id="mw-af-site">' + siteOptions(d.sites, r.site) + '</select>')
            + formRow('Path', select('class="mw-select" id="mw-af-match"', MATCH_TYPES, r.match || 'prefix')
                + ' <input class="mw-input mw-w330" id="mw-af-path" placeholder="(empty = the whole site)" value="' + esc(r.path) + '">')
            + formRow('IP addresses', '<textarea class="mw-text" id="mw-af-ips" rows="5" '
                + 'placeholder="One per line - IPv4, IPv6 or CIDR, e.g. 203.0.113.10 or 198.51.100.0/24">' + esc(r.ips.join('\n'))
                + '</textarea>')
            + formRow('Note', '<input class="mw-input mw-wfull" id="mw-af-note" value="' + esc(r.note || '') + '">')
            + '</div><div class="mw-alert warn mw-m-12-0-0" id="mw-af-warn" style="display:none">Make sure your own IP is in the list, '
            + 'or you will lock yourself out of this site/path (the aaPanel panel itself is not affected).</div></div>';
        var idx = layer.open({ type: 1, title: edit ? 'Edit access rule' : 'Add access rule', area: ['700px', '600px'], content: h,
            btn: ['Save', 'Cancel'],
            yes: function () {
                api('save_access_rule', { rule_id: edit ? r.id : '', rule_name: $.trim($('#mw-af-name').val()),
                    rule_action: $('input[name=mw-af-act]:checked').val(),
                    site_name: $('#mw-af-site').val(), rule_path: $.trim($('#mw-af-path').val()), match: $('#mw-af-match').val(),
                    ips: $('#mw-af-ips').val(), note: $('#mw-af-note').val(), enabled: r.enabled === false ? 0 : 1 },
                        function (x) { done(x); layer.close(idx); accessPage(); });
            } });
        function upd() { $('#mw-af-warn').toggle($('input[name=mw-af-act]:checked').val() === 'only'); }
        $('input[name=mw-af-act]').on('change', upd);
        upd();
    }

    /* ====================================================================================================
     * Rate limiting
     * ==================================================================================================== */
    function fmtSecs(s) {
        s = +s || 0;
        if (!s) return '-';
        if (s % 3600 === 0) return (s / 3600) + ' h';
        if (s % 60 === 0) return (s / 60) + ' min';
        return s + ' s';
    }
    function ccPage() {
        api('get_rate_rules', {}, function (d) {
            var h = '<div class="mw-title">Rate Limiting</div>'
                + '<div class="mw-alert info mw-lh17">Each rule counts requests <b>per client IP</b> in a time window. '
                + 'By default a client that goes over the limit is blocked <b>only until the window ends</b>, then it is allowed again '
                + 'automatically '
                + '(the same behaviour as AWS WAF rate-based rules). Add a <b>ban</b> only for brute-force targets such as login pages. '
                + tip('A ban lasts at least until the window ends and is extended while the client keeps sending (each blocked request '
                    + 'starts it again). A request that was already in progress when the ban started can shorten the ban of a client '
                    + 'that then stays silent, down to the end of the window (a ModSecurity 2 limitation). Each request still in progress '
                    + 'when a window ends extends the next window by 2 seconds, however long it ran past the window\'s end; several '
                    + 'such requests add up.') + ' '
                + 'Use <b>Count</b> to try a rule safely: it logs clients that would be limited without blocking them. '
                + '<br><span class="mw-help mw-m0">Counting is approximate (fixed windows; a few % over the limit can pass under heavy '
                + 'parallel load). '
                + 'Visitors behind one shared IP (office, mobile carrier, CDN) count as one client. At most ' + esc(d.max_enabled)
                + ' rules can be enabled at the same time.</span></div>';
            if ((d.notice || []).length) {
                h += '<div class="mw-alert warn mw-lh17"><b>Some rate rules were disabled by the upgrade</b> (each client\'s counters '
                    + 'must fit in a fixed-size record):<br>' + d.notice.map(esc).join('<br>')
                    + ' <span class="mw-btn sm" id="mw-rl-notice-ok">Dismiss</span></div>';
            }
            if (d.store_errors) {
                h += '<div class="mw-alert warn mw-lh17">'
                    + (d.store_errors.count ? '<b>Rate-limit counters could not be saved or read ' + num(d.store_errors.count)
                        + ' times</b> (last ' + esc(new Date(d.store_errors.last * 1000).toLocaleString()) + '): the clients concerned '
                        + 'were not counted. This can follow many rule changes in a short time. ' : '')
                    + (d.store_errors.skipped_bytes ? '<b>' + num(Math.round(d.store_errors.skipped_bytes / 1048576)) + ' MB of '
                        + 'Apache error log arrived too fast to be checked</b> for such errors. ' : '')
                    + 'Click <b>Reset all counters</b> to start every client from zero and clear this warning.</div>';
            }
            if (d.removed_dropped) {
                h += '<div class="mw-alert warn mw-lh17"><b>Many rate rules were changed or removed recently</b> ('
                    + esc(new Date(d.removed_dropped.time * 1000).toLocaleString()) + '): the old counters of '
                    + num(d.removed_dropped.count) + ' of them are no longer removed from clients\' records and expire by '
                    + 'themselves. If rate limits stop working for some clients, click <b>Reset all counters</b>.</div>';
            }
            h += '<div class="mw-bar"><span class="mw-btn pri" id="mw-rl-add">Add rule</span><span class="mw-btn" id="mw-rl-login">Add '
                + 'login protection</span>'
                + '<span class="mw-btn" id="mw-rl-api">Add API limit</span><span class="mw-grow"></span>'
                + '<span class="mw-btn" id="mw-rl-reset">Reset all counters</span><span class="mw-btn" id="mw-rl-logs">View rate-limit '
                + 'events</span></div>';
            h += '<table class="mw-tbl"><thead><tr><th class="mw-w52">On</th><th class="mw-w170">Name</th><th>Applies to</th><th '
                + 'class="mw-w120">Limit</th>'
                + '<th class="mw-w80">Action</th><th class="mw-w150">When exceeded</th><th class="mw-w110"></th></tr></thead><tbody>';
            if (!d.rules.length) h += '<tr><td colspan="7" class="mw-empty">No rules - click "Add rule"</td></tr>';
            d.rules.forEach(function (r) {
                var scope = [r.site ? esc(r.site) : 'All sites', r.methods.length ? esc(r.methods.join('/')) : 'any method',
                    r.path ? ({ exact: '= ', regex: '~ ' }[r.match] || 'starts with ') + esc(r.path) : 'all paths'].join(' &middot; ')
                    + (r.count_static ? '' : '<div class="mw-help mw-m0">static files not counted</div>');
                h += '<tr data-rid="' + esc(r.id) + '"><td>' + sw(r.enabled, 'mw-rl-sw-' + esc(r.id)) + '</td><td><b>' + esc(r.name)
                    + '</b></td><td>' + scope + '</td>'
                    + '<td>' + num(r.limit) + ' / ' + fmtSecs(r.window) + '</td>'
                    + '<td>' + (r.action === 'block' ? '<span class="mw-badge mw-b-red">Block ' + esc(r.status)
                    + '</span>' : '<span class="mw-badge mw-b-orange">Count</span>') + '</td>'
                    + '<td>' + (r.action === 'count' ? 'log only' : (+r.penalty ? 'ban ' + fmtSecs(r.penalty) : 'block until window ends'))
                    + '</td>'
                    + '<td><span class="mw-btn sm mw-rl-edit">Edit</span> <span class="mw-btn sm dan mw-rl-del">Delete</span></td></tr>';
            });
            h += '</tbody></table>';
            h += '<div class="mw-sub">Recently limited clients</div>'
                + tbl(['Client IP', 'Rule', 'Last limited', 'Status', ''], d.recent.map(function (x) {
                    var st = x.action === 'counted' ? '<span class="mw-badge mw-b-blue">counted only</span>'
                        : x.active ? '<span class="mw-badge mw-b-red">limited until ' + new Date(x.until * 1000).toLocaleTimeString()
                            + '</span>'
                        : '<span class="mw-badge mw-b-gray">released</span>';
                    return [flag(x.country) + esc(x.ip), esc(x.rule), new Date(x.last * 1000).toLocaleString(), st,
                        '<span class="mw-btn sm" data-rlallow="' + esc(x.ip)
                            + '">Allow IP</span> <span class="mw-btn sm dan" data-rlblock="' + esc(x.ip) + '">Block IP</span>'];
                }), ['170px', null, '160px', '170px', '140px']);
            $body.html(h);
            var byId = {};
            d.rules.forEach(function (r) { byId[r.id] = r; });
            $body.find('[id^="mw-rl-sw-"]').on('click', function () {
                var rid = $(this).closest('tr').data('rid'), on = !$(this).hasClass('on');
                api('toggle_rate_rule', { rule_id: rid, enabled: on ? 1 : 0 }, function (r) { done(r, ccPage); });
            });
            $body.find('.mw-rl-edit').on('click', function () { rateForm(byId[$(this).closest('tr').data('rid')], d); });
            $body.find('.mw-rl-del').on('click', function () {
                var r = byId[$(this).closest('tr').data('rid')];
                confirmBox('Delete rate rule <b>' + esc(r.name) + '</b>?',
                    function () { api('del_rate_rule', { rule_id: r.id }, function (x) { done(x, ccPage); }); });
            });
            $('#mw-rl-add').on('click', function () { rateForm(null, d); });
            $('#mw-rl-notice-ok').on('click', function () { api('clear_rate_notice', {}, function (r) { done(r, ccPage); }); });
            $('#mw-rl-login').on('click', function () {
                rateForm({ name: 'Login brute force', enabled: true, site: '',
                    path: '^/(?:wp-login\\.php|xmlrpc\\.php|.*log-?in.*|.*sign-?in.*)', match: 'regex',
                    methods: ['POST'], count_static: false, limit: 20, window: 300, action: 'block', penalty: 900, status: 429 }, d, true);
            });
            $('#mw-rl-api').on('click', function () {
                rateForm({ name: 'API', enabled: true, site: '', path: '/api/', match: 'prefix', methods: [], count_static: true,
                    limit: 300, window: 60, action: 'block', penalty: 0, status: 429 }, d, true);
            });
            $('#mw-rl-reset').on('click', function () {
                confirmBox('Reset all rate-limit counters and bans? Every client starts from zero.',
                    function () { api('clear_cc_bans', {}, function (r) { done(r, ccPage); }); });
            });
            $('#mw-rl-logs').on('click',
                function () { state.logs = { p: 1, rows: 20, range: '24h', category: 'Rate limit', log_action: 'all' }; show('logs'); });
            $body.find('[data-rlallow]').on('click', function () { quickIp('allow', $(this).data('rlallow'), ccPage); });
            $body.find('[data-rlblock]').on('click', function () { quickIp('block', $(this).data('rlblock'), ccPage); });
        });
    }

    function rateForm(r, d, isNew) {
        var edit = r && !isNew;
        r = r || { name: '', enabled: true, site: '', path: '', match: 'prefix', methods: [], count_static: false, limit: 600, window: 60,
            action: 'block', penalty: 0, status: 429 };
        var banMin = +r.penalty ? Math.round(r.penalty / 60) : 15;
        var act = r.action === 'count' ? 'count' : 'block', pen = +r.penalty ? '1' : '0';
        var h = '<div class="mw-dlg"><div class="mw-form mw-form-130">'
            + formRow('Name', '<input class="mw-input mw-w260" id="mw-rf-name" value="' + esc(r.name) + '">')
            + formRow('Site', '<select class="mw-select" id="mw-rf-site">' + siteOptions(d.sites, r.site) + '</select>')
            + formRow('Path', select('class="mw-select" id="mw-rf-match"', MATCH_TYPES, r.match || 'prefix')
                + ' <input class="mw-input mw-w300" id="mw-rf-path" placeholder="(empty = all paths)" value="' + esc(r.path) + '">')
            + formRow('Methods', d.methods.map(function (m) {
                return '<label class="mw-choice10"><input type="checkbox" class="mw-rf-m" value="' + m + '"'
                    + (r.methods.indexOf(m) >= 0 ? ' checked' : '') + '> ' + m + '</label>';
            }).join('') + '<div class="mw-help">None selected = any method.</div>')
            + formRow('Limit', '<input class="mw-input mw-w100" id="mw-rf-limit" type="number" min="10" value="' + esc(r.limit) + '">'
                + ' requests per ' + select('class="mw-select" id="mw-rf-window"', d.windows.map(function (w) { return [w, fmtSecs(w)]; }),
                r.window)
                + ' per client IP')
            + formRow('Static files', '<label><input type="checkbox" id="mw-rf-static"' + (r.count_static ? ' checked' : '') + '>'
                + ' Count images, CSS, JS, fonts and media too</label>')
            + formRow('Action', radio('mw-rf-act', [['block', 'Block']], act, 'mw-mr14')
                + radio('mw-rf-act', [['count', 'Count only (log, do not block)']], act))
            + formRow('When exceeded', radio('mw-rf-pen', [['0', 'Block until the window ends (recommended)']], pen, 'mw-block mw-mb4')
                + radio('mw-rf-pen', [['1', 'Ban the client for <input class="mw-input mw-w70" id="mw-rf-ban" type="number" min="1" value="'
                    + banMin + '"> minutes']], pen), 'mw-rf-b')
            + formRow('Response code', select('class="mw-select" id="mw-rf-status"', [429, 403, 503], r.status, true)
                + ' <span class="mw-help">429 includes a Retry-After header.</span>', 'mw-rf-b')
            + '</div></div>';
        var idx = layer.open({ type: 1, title: edit ? 'Edit rate rule' : 'Add rate rule', area: ['720px', 'auto'], content: h,
            btn: ['Save', 'Cancel'],
            yes: function () {
                var act = $('input[name=mw-rf-act]:checked').val();
                var pen = act === 'block' && $('input[name=mw-rf-pen]:checked').val() === '1' ? Math.max(1,
                    +$('#mw-rf-ban').val() || 0) * 60 : 0;
                api('save_rate_rule', {
                    rule_id: edit ? r.id : '', rule_name: $.trim($('#mw-rf-name').val()), enabled: r.enabled === false ? 0 : 1,
                    site_name: $('#mw-rf-site').val(), rule_path: $.trim($('#mw-rf-path').val()), match: $('#mw-rf-match').val(),
                    methods: $('.mw-rf-m:checked').map(function () { return this.value; }).get().join(','),
                    count_static: $('#mw-rf-static').is(':checked') ? 1 : 0, limit: $('#mw-rf-limit').val(),
                        window: $('#mw-rf-window').val(),
                    rule_action: act, penalty: pen, status: $('#mw-rf-status').val()
                }, function (x) { done(x); layer.close(idx); ccPage(); });
            } });
        function upd() { $('.mw-rf-b').toggle($('input[name=mw-rf-act]:checked').val() === 'block'); }
        $('input[name=mw-rf-act]').on('change', upd);
        upd();
    }

    /* ====================================================================================================
     * Rules & exclusions
     * ==================================================================================================== */
    function rules() {
        api('get_config', {}, function (cfg) {
            setMonitorDays(cfg.monitor_days);
            var plDesc = { 1: 'Recommended. Very few false positives.',
                2: 'More rules (e.g. extra SQL/XSS checks). Some tuning usually needed.',
                3: 'Strict. Expect false positives; for sensitive applications.',
                    4: 'Paranoid. Many false positives; needs extensive tuning.' };
            var h = '<div class="mw-title">Rules &amp; Exclusions</div>'
                + '<div class="mw-sub mw-mt0">Detection settings</div>'
                + '<div class="mw-form">'
                + formRow('Mode', select('class="mw-select" id="mw-r-mode"', [['detect', 'Monitor only (log, do not block)'],
                    ['block', 'Protection (block attacks)']], cfg.mode)
                    + ' <span id="mw-r-mon">' + monitorSelect('mw-r-mdays', cfg.mode === 'detect' ? cfg.monitor_until : 0) + '</span>'
                    + '<div class="mw-help">Monitor logs attacks without blocking; choose how long before it switches to Protection by '
                    + 'itself.</div>')
                + formRow('Paranoia level', select('class="mw-select" id="mw-r-pl"', PARANOIA_LEVELS, cfg.paranoia)
                    + ' <span class="mw-help" id="mw-r-pldesc">' + plDesc[cfg.paranoia] + '</span>')
                + formRow('Anomaly threshold', 'inbound ' + numInput('mw-r-in', 'mw-w70', cfg, 'inbound_threshold')
                    + ' &nbsp; outbound ' + numInput('mw-r-out', 'mw-w70', cfg, 'outbound_threshold')
                    + '<div class="mw-help">Each matching rule adds points (critical 5, error 4, warning 3, notice 2). '
                    + 'A request is blocked when it reaches the threshold. Default 5 / 4.</div>')
                + formRow('Block response code',
                    select('class="mw-select" id="mw-r-deny"', [403, 406, 400, 404, 444, 503], cfg.deny_status, true))
                + formRow('Max request body', numInput('mw-r-body', 'mw-w80', cfg, 'body_limit_mb') + ' MB'
                    + ' <span class="mw-help">including file uploads; larger requests are rejected with HTTP 413</span>')
                + formRow('Non-file body limit', numInput('mw-r-nofiles', 'mw-w80', cfg, 'body_nofiles_limit_mb') + ' MB'
                    + tip('Request bodies without file uploads (forms, JSON, XML) larger than this are rejected with HTTP 413, so an '
                        + 'attack cannot hide behind padding the WAF does not read. The total limit above (including uploads) also '
                        + 'rejects with 413. Raise this only if an application posts very large forms or JSON.'))
                + formRow('Inspect responses', '<label><input type="checkbox" id="mw-r-resp"'
                    + (cfg.response_inspection ? ' checked' : '') + '>'
                    + ' Scan responses for data leakage (uses more CPU and memory)</label>')
                + '</div>'
                + '<div class="mw-sub">Rule categories</div><div class="mw-cat">' + cfg.category_info.map(function (c) {
                    return '<label><input type="checkbox" class="mw-r-cat" value="' + esc(c.key) + '"'
                        + (cfg.categories[c.key] ? ' checked' : '') + '><span><b>' + esc(c.title) + '</b><small>' + esc(c.desc)
                        + '</small></span></label>';
                }).join('') + '</div>'
                + '<div class="mw-bar mw-mt12"><span class="mw-btn pri" id="mw-r-save">Save detection settings</span></div>'
                + '<div class="mw-sub">Exclusions (false positive fixes) <span class="mw-btn sm pri mw-ml8" id="mw-x-add">Add '
                + 'exclusion</span></div>'
                + '<div class="mw-help">Turn off specific rules, optionally only for one field (parameter, cookie, header), one URL or '
                + 'one site. '
                + 'Tip: open an event in Attack Logs and click <i>create exclusion</i> to fill this in automatically.</div>'
                + tbl(['Rules', 'Field', 'Where', 'Note', ''], cfg.exclusions.map(function (x) {
                    var where = x.url ? (x.match === 'exact' ? '= ' : x.match === 'regex' ? '~ ' : '^ ') + x.url : '';
                    where = (x.site ? x.site : 'All sites') + (where ? ' &middot; ' + esc(where) : '');
                    return [esc(x.rules.join(', ')), esc(x.target || 'whole request'), where, esc(x.note),
                        '<span class="mw-btn sm dan" data-xdel="' + esc(x.id) + '">Remove</span>'];
                }), ['180px', '160px', null, '180px', '70px']);
            $body.html(h);
            $('#mw-r-mode').on('change', function () { $('#mw-r-mon').toggle($(this).val() === 'detect'); }).change();
            $('#mw-r-pl').on('change', function () { $('#mw-r-pldesc').text(plDesc[$(this).val()]); });
            $('#mw-r-save').on('click', function () {
                var cats = {};
                $body.find('.mw-r-cat').each(function () { cats[this.value] = this.checked; });
                var save = function () { api('set_global', { mode: $('#mw-r-mode').val(), monitor_days: $('.mw-r-mdays').val(), paranoia: $('#mw-r-pl').val(),
                    inbound_threshold: $('#mw-r-in').val(), outbound_threshold: $('#mw-r-out').val(),
                    deny_status: $('#mw-r-deny').val(), body_limit_mb: $('#mw-r-body').val(),
                    body_nofiles_limit_mb: $('#mw-r-nofiles').val(),
                        response_inspection: $('#mw-r-resp').is(':checked') ? 1 : 0,
                    categories: JSON.stringify(cats) }, function (r) { done(r, rules); }); };
                if (cfg.enabled && cfg.mode === 'detect' && $('#mw-r-mode').val() === 'block') {
                    blockPreview('crs', {}, 'Switch to Protection mode (global)',
                        'Requests over the anomaly threshold will be blocked on every site that follows the global mode.', save);
                } else save();
            });
            $('#mw-x-add').on('click', function () { exclusionForm(null); });
            $body.find('[data-xdel]').on('click', function () {
                var id = $(this).data('xdel');
                confirmBox('Remove this exclusion?',
                    function () { api('del_exclusion', { item_id: id }, function (r) { done(r, rules); }); });
            });
        });
    }

    /* ====================================================================================================
     * Custom rules
     * ==================================================================================================== */
    function custom() {
        api('get_config', {}, function (cfg) {
            var sample = '# Example: block a bad bot by User-Agent\n'
                + '# SecRule REQUEST_HEADERS:User-Agent "@contains BadBot" "id:10001,phase:1,deny,status:403,log,msg:\'Bad '
                + 'bot\',tag:\'modsec_waf/custom\'"\n';
            var h = '<div class="mw-title">Custom rules</div>'
                + '<div class="mw-help">Your own ModSecurity rules, loaded after the Core Rule Set. Use rule ids 1-99999 or '
                + '1000000-3999999. Do not use <code>setrsc</code> / <code>initcol:resource</code>, <code>setsid</code> or <code>setuid</code>: the '
                + 'rate limits keep their per-client counters there (a collection is opened once per request). '
                + 'The configuration is tested with <code>httpd -t</code> before it is applied; if the test fails nothing changes.</div>'
                + '<textarea class="mw-text" id="mw-cust" rows="24" spellcheck="false">' + esc(cfg.custom_rules || sample) + '</textarea>'
                + '<div class="mw-bar mw-mt10"><span class="mw-btn pri" id="mw-cust-save">Test &amp; save</span>'
                + '<a class="mw-link" href="https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-(v2.x)" '
                + 'target="_blank" rel="noopener">ModSecurity reference manual</a></div>';
            $body.html(h);
            $('#mw-cust-save').on('click',
                function () { api('save_custom_rules', { rules: $('#mw-cust').val() }, function (r) { done(r); }); });
        });
    }

    /* ====================================================================================================
     * Settings
     * ==================================================================================================== */
    /* Paths that skip the country, VPN & Datacenter and direct-IP rules (one shared list, server: openwaf/exempt.py) */
    var EXEMPT_PATH_RE = /^\/[A-Za-z0-9_\-.\/~%+=:@!,;()*]{0,500}$/;
    var ACME_PATH = '/.well-known/acme-challenge/token';
    function exemptCovers(list, p) {
        return (list || []).some(function (e) {
            return e.slice(-1) === '/' ? p.indexOf(e) === 0 : (p === e || p.indexOf(e + '/') === 0);
        });
    }
    function exemptPathError(p, list) {
        if (!EXEMPT_PATH_RE.test(p)) return 'The path must start with / and contain only URL-safe characters';
        if (/%|\+|\/\/|\/\.\.?(\/|$)/.test(p)) return 'Write the path plainly: no %-encoding, +, //, /./ or /../';
        if (p.indexOf(';') >= 0) return 'The path must not contain ;';
        if (p === '/') return '/ would exempt the whole site';
        if (exemptCovers(list, p)) return 'This path is already covered by the list';
        return '';
    }
    function acmeAlert(msg, here) {
        /* "<title>: <details>" -> bold title, details */
        var m = String(msg), k = m.indexOf(': '), title = k > 0 ? m.slice(0, k) : m, rest = k > 0 ? m.slice(k + 2) : '';
        return '<div class="mw-alert warn"><b>' + esc(title) + '.</b> ' + esc(rest.charAt(0).toUpperCase() + rest.slice(1))
            + (here ? '' : ' <span class="mw-btn sm pri" data-exempt-go="1">Open Settings</span>') + '</div>';
    }
    function monitorOpenAlert(list) {
        var glob = list.indexOf('global') >= 0, sitesOpen = list.filter(function (x) { return x !== 'global'; });
        return '<div class="mw-alert warn" id="mw-mon-open"><b>Monitor mode has no end date.</b> '
            + (glob ? 'The global mode stays in Monitor until you change it' : '')
            + (glob && sitesOpen.length ? '; so do ' : '')
            + (sitesOpen.length ? (glob ? '' : 'These sites stay in Monitor until you change them: ') + '<b>'
                + sitesOpen.map(esc).join(', ') + '</b>' : '')
            + '. Attacks there are only logged. Set an end date ("for 7 days") or switch to Protection after checking the '
            + 'preview. ' + (glob ? '<span class="mw-btn sm" data-mon-go="1">Rules &amp; Exclusions</span> ' : '')
            + (sitesOpen.length ? '<span class="mw-btn sm" data-mon-site="1">Sites</span>' : '') + '</div>';
    }
    function droppedAlert(list, here) {
        return '<div class="mw-alert info"><b>Not migrated:</b> the old country exempt path(s) <code>'
            + list.map(esc).join('</code>, <code>') + '</code> are not accepted any more (for example / would switch off the '
            + 'country, network and bare-IP rules for the whole site) and were removed during the upgrade. Country rules now '
            + 'apply there.'
            + (here ? ' This note disappears when you save the list.' : ' <span class="mw-btn sm" data-exempt-go="1">Open Settings</span>')
            + '</div>';
    }
    function exemptSummary(list) {
        list = list || [];
        return (list.length ? list.map(function (p) { return '<code>' + esc(p) + '</code>'; }).join(' ') : '<i>none</i>')
            + ' <span class="mw-help">(shared with the country, VPN &amp; Datacenter and direct IP rules - '
            + '<a class="mw-link" data-exempt-go="1">change in Settings</a>)</span>';
    }
    function bindExemptLink() {
        $body.find('[data-exempt-go]').on('click', function () {
            state.exemptFocus = true;
            $('#mw-menu p[data-p="settings"]').click();
        });
    }
    function exemptCard(cfg, st) {
        var list = cfg.network_exempt_paths || [];
        return '<div class="mw-sub" id="mw-ex-card">Paths that skip country, network and bare-IP blocks'
            + tip('Requests to these paths are not checked by the <b>country rules</b>, <b>VPN &amp; Datacenter</b> (Tor, VPN, '
                + 'datacenter) and <b>direct IP</b> blocking. Everything else still applies to them: the IP block list, access rules, '
                + 'rate limits and the OWASP rules.<br><br>Only plain <b>GET / HEAD</b> requests without a query string or body '
                + 'skip (that is what certificate validators send): <code>/.well-known/x?rest_route=...</code> or a POST are '
                + 'checked like any other request.<br><br>Let\'s Encrypt and other certificate validators connect from cloud '
                + 'datacenters in many countries (and to the server\'s IP address for IP certificates). Without '
                + '<code>/.well-known/</code> here, certificate renewals fail as soon as one of these rules blocks.<br><br>'
                + 'A path ending in / covers everything below it; any other path covers itself and everything below it. '
                + 'Matching is case-sensitive and done after decoding, so /.well-known/../wp-login.php is not exempt (nor any '
                + 'path with a backslash or ;).')
            + '</div>'
            + '<div class="mw-help mw-mt0">Keep <code>/.well-known/</code> so Let\'s Encrypt and other domain validations keep '
            + 'working when countries, datacenters or bare-IP requests are blocked.</div>'
            + (st.acme_warning ? acmeAlert(st.acme_warning, true) : '')
            + ((st.exempt_paths_dropped || []).length ? droppedAlert(st.exempt_paths_dropped, true) : '')
            + '<table class="mw-tbl mw-w380 mw-mb4"><tbody>' + (list.length ? list.map(function (p) {
                return '<tr><td><code>' + esc(p) + '</code></td><td class="mw-w70"><span class="mw-btn sm dan" data-exdel="'
                    + esc(p) + '">Remove</span></td></tr>';
            }).join('') : '<tr><td class="mw-help">No paths - every request is checked</td></tr>') + '</tbody></table>'
            + '<div class="mw-bar"><input class="mw-input mw-w300" id="mw-ex-new" placeholder="e.g. /.well-known/pki-validation/" maxlength="500">'
            + '<span class="mw-btn pri" id="mw-ex-add">Add path</span>'
            + (exemptCovers(list, ACME_PATH) ? '' : '<span class="mw-btn" id="mw-ex-wk">Add /.well-known/</span>') + '</div>';
    }
    function bindExemptCard(cfg) {
        var list = (cfg.network_exempt_paths || []).slice();
        var save = function (next) {
            api('set_network_exempt_paths', { exempt_list: next.join('\n') }, function (r) { done(r, settings); });
        };
        var add = function (p) {
            var e = exemptPathError(p, list);
            if (e) return layer.msg(e, { icon: 2 });
            save(list.concat([p]));
        };
        $('#mw-ex-add').on('click', function () { add($.trim($('#mw-ex-new').val())); });
        $('#mw-ex-new').on('keydown', function (e) { if (e.keyCode === 13) $('#mw-ex-add').click(); });
        $('#mw-ex-wk').on('click', function () { add('/.well-known/'); });
        $body.find('[data-exdel]').on('click', function () {
            var p = String($(this).data('exdel'));
            var next = list.filter(function (x) { return x !== p; });
            var q = 'Remove <code>' + esc(p) + '</code>? Requests to it will be checked by the country, VPN &amp; Datacenter and '
                + 'direct IP rules again.';
            if (exemptCovers(list, ACME_PATH) && !exemptCovers(next, ACME_PATH)) {
                q += '<br><b class="mw-warn-text">Let\'s Encrypt validation (/.well-known/acme-challenge/) will no longer be '
                    + 'exempt: certificate renewals fail while any of these rules blocks.</b>';
            }
            confirmBox(q, function () { save(next); });
        });
        if (state.exemptFocus) {
            state.exemptFocus = false;
            var el = document.getElementById('mw-ex-card');
            if (el && el.scrollIntoView) el.scrollIntoView();
        }
    }
    /* Settings: last check (also for a dismissed version), "Check now", "Install X.Y.Z" and the last update's result */
    function updateCheckNote(u, inst) {
        var h = '';
        if (u && u.enabled && u.checked_at) {
            h += '<div class="mw-help mw-m0">Last check ' + esc(new Date(u.checked_at * 1000).toLocaleString()) + ': '
                + (u.ok ? 'latest release ' + esc(u.latest || '-') : '<span class="mw-fail-text">could not check (' + esc(u.error) + ')</span>')
                + (u.update_available && VER_RE.test(u.latest || '') ? ' - newer than this one (' + esc(u.current) + '), '
                    + releaseLink(u.latest) : '')
                + '</div>';
        }
        h += '<div class="mw-bar mw-m0"><span class="mw-btn sm" id="mw-upd-check">Check now</span>' + installButton(u, inst) + '</div>';
        return h + '<div id="mw-upd-result">' + installNote(inst) + '</div>';
    }

    function settings() {
        api('get_config', {}, function (cfg) {
            api('get_status', {}, function (st) {
                var h = '<div class="mw-title">Settings</div><div class="mw-form">'
                    + formRow('WAF', sw(st.enabled, 'mw-s-en')
                        + ' <span class="mw-help">Master switch. Off = Apache does not load the WAF configuration.</span>')
                    + formRow('Keep logs for', numInput('mw-s-days', 'mw-w80', cfg, 'log_days') + ' days')
                    + formRow('Direct IP access', '<label><input type="checkbox" id="mw-s-dip"'
                        + (cfg.block_direct_ip !== false ? ' checked' : '') + '> '
                        + 'Block requests to the server\'s IP address or without a hostname (403)</label>'
                        + tip('Visitors use your domains; requests to http://&lt;server IP&gt;/ are almost always scanners. '
                            + 'Always enforced (also in Monitor mode). '
                            + 'Not affected: requests from the server itself, IPs on the allow list and the exempt paths below.'))
                    + formRow('Max log size', numInput('mw-s-maxmb', 'mw-w90', cfg, 'log_max_mb')
                        + ' MB <span class="mw-help">currently ' + (st.db_size / 1048576).toFixed(1)
                        + ' MB - the oldest events are deleted when the limit is reached</span>')
                    + formRow('Low-score events', '<label><input type="checkbox" id="mw-s-low"' + (cfg.log_lowscore ? ' checked' : '') + '>'
                        + ' Also store requests that matched a rule but stayed below the threshold (noisy)</label>')
                    + formRow('List denials', '<label><input type="checkbox" id="mw-s-sum"' + (cfg.log_summarize ? ' checked' : '') + '>'
                        + ' Summarise: one log row per IP, rule and site per hour</label>'
                        + tip('Country, direct-IP (bare IP / no Host) and Tor / VPN / datacenter denials are usually most of the log. '
                            + 'With this on, repeats from the same IP for the same rule and site within an hour only raise a counter '
                            + '(shown as &times;N in Attack Logs); the first request is kept with its details. Statistics still count '
                            + 'every request. Off (default) stores one row per request.'))
                    + formRow('Apache updates', '<label><input type="checkbox" id="mw-s-auto"'
                    + (cfg.auto_rebuild !== false ? ' checked' : '') + '>'
                        + ' Rebuild the ModSecurity module automatically when Apache is reinstalled or upgraded</label>')
                    + formRow('Update notice', '<label><input type="checkbox" id="mw-s-upd"' + (cfg.update_check !== false ? ' checked' : '')
                        + '> Check once a day whether a newer OpenWAF release exists</label>'
                        + tip('One HTTPS request a day to api.github.com with a generic User-Agent (no install id, host name or '
                            + 'settings); GitHub sees the server\'s IP address. It only shows a notice on the Overview; '
                            + '"Check now" asks at once (at most once a minute). An update is installed only when you click '
                            + '"Install" and confirm. Off: no request at all.')
                        + updateCheckNote(st.update, st.update_install))
                    + formRow('', '<span class="mw-btn pri" id="mw-s-save">Save</span>')
                    + '</div>'
                    + exemptCard(cfg, st)
                    + '<div class="mw-sub">Country database</div><div class="mw-form">' + geoDbRow(st) + '</div>'
                    + '<div class="mw-sub">Engine</div><div class="mw-kv mw-form-170">'
                    + '<span class="k">ModSecurity</span><span>' + (st.module_installed ? esc(st.modsec_version) : 'not installed')
                    + (st.module_loaded ? ' <span class="mw-badge mw-b-green">loaded</span>' : '') + '</span>'
                    + '<span class="k">OWASP Core Rule Set</span><span>' + (st.crs_installed ? esc(st.crs_version) : 'not installed')
                    + '</span>'
                    + '<span class="k">Plugin version</span><span>OpenWAF ' + esc(st.version)
                    + ' &middot; <a class="mw-link" href="https://github.com/zeeemughal/openwaf-aapanel" target="_blank" '
                    + 'rel="noopener">GitHub</a></span>'
                    + '</div><div class="mw-bar">'
                    + '<span class="mw-btn" id="mw-s-crs">Update rule set</span><span class="mw-btn" id="mw-s-mod">Rebuild ModSecurity '
                    + 'module</span>'
                    + '<span class="mw-btn" id="mw-s-test">Test Apache config</span><span class="mw-btn" id="mw-s-regen">Regenerate '
                    + 'config</span></div>'
                    + '<div class="mw-help">Rebuild the module after Apache is reinstalled or upgraded from the App Store.</div>'
                    + '<div class="mw-sub">Logs</div><div class="mw-bar">'
                    + select('class="mw-select" id="mw-s-log"', [['build', 'Engine build'],
                        ['geo', 'Country database'], ['anon', 'VPN & datacenter lists'], ['update', 'Plugin update'],
                        ['apache', 'Apache error log']])
                    + '<span class="mw-btn" id="mw-s-show">Show</span></div>'
                    + '<pre class="mw-pre" id="mw-s-out" style="display:none"></pre>';
                $body.html(h);
                $('#mw-s-en').on('click', function () {
                    var on = !$(this).hasClass('on');
                    api('set_enabled', { enabled: on ? 1 : 0 }, function (r) { done(r, settings); });
                });
                bindExemptCard(cfg);
                bindInstall($body);
                $('#mw-upd-check').on('click', function () {
                    if (!st.update || !st.update.enabled) {
                        layer.msg('The update notice is off: turn it on and save first (no request was made)', { icon: 0 });
                        return;
                    }
                    api('check_update', {}, function (r) { done(r, settings); }, { fail: function (r) { if (r) settings(); } });
                });
                if ((st.update_install && st.update_install.running) || state.followInstall) {
                    state.followInstall = false;
                    followInstall();
                }
                $('#mw-s-save').on('click', function () {
                    var dip = $('#mw-s-dip').is(':checked');
                    var go = function () {
                        api('set_global', { log_days: $('#mw-s-days').val(), log_max_mb: $('#mw-s-maxmb').val(),
                            log_lowscore: $('#mw-s-low').is(':checked') ? 1 : 0, auto_rebuild: $('#mw-s-auto').is(':checked') ? 1 : 0,
                            log_summarize: $('#mw-s-sum').is(':checked') ? 1 : 0,
                            update_check: $('#mw-s-upd').is(':checked') ? 1 : 0,
                            block_direct_ip: dip ? 1 : 0 }, function (r) { done(r, settings); });
                    };
                    if (dip && cfg.block_direct_ip === false) {
                        blockPreview('direct_ip', {}, 'Block direct IP access',
                            'Requests to the server\'s IP address (and without a Host) will get 403.', go);
                    } else go();
                });
                function build(what) {
                    api('install_engine', { what: what }, function (r) {
                        done(r);
                        $('#mw-s-log').val('build');
                        var poll = function () {
                            api('get_build_log', {}, function (b) {
                                $('#mw-s-out').show().text(b.log || '').scrollTop(1e9);
                                if (b.running && state.page === 'settings') state.timers.push(setTimeout(poll, POLL_MS));
                                else if (!b.running) layer.msg('Finished - check the log, then click "Regenerate config"',
                                    { icon: 1, time: 4000 });
                            }, { silent: true });
                        };
                        poll();
                    });
                }
                $('#mw-geo-upd').on('click', function () { api('update_geo', {}, function (r) { done(r, settings); }); });
                bindAccept($body, settings);
                $('#mw-geo-src').on('change', function () {
                    var v = $(this).val();
                    confirmBox('Switch the country database to <b>' + esc(st.geo_sources[v].name)
                        + '</b>? It is downloaded now; country rules '
                        + 'keep using the current database until the new one is ready.',
                        function () { api('set_geo_source', { geo_source: v }, function (r) { done(r, settings); }); },
                        function () { $('#mw-geo-src').val(st.geo_source); });
                });
                $('#mw-s-crs').on('click',
                    function () {
                        confirmBox('Install the OWASP Core Rule Set version this plugin release was tested with '
                            + '(checksum-verified)?', function () { build('crs'); });
                    });
                $('#mw-s-mod').on('click',
                    function () { confirmBox('Rebuild the ModSecurity module for the installed Apache?',
                        function () { build('module'); }); });
                $('#mw-s-test').on('click', function () {
                    api('config_test', {}, function (r) { $('#mw-s-out').show().text(r.msg); }, { raw: true });
                });
                $('#mw-s-regen').on('click', function () { api('apply_now', {}, function (r) { done(r); }); });
                $('#mw-s-show').on('click', function () {
                    api('get_text_log', { log_name: $('#mw-s-log').val() },
                        function (r) { $('#mw-s-out').show().text(r.log || '(empty)').scrollTop(1e9); });
                });
            });
        });
    }

    show('overview');
})();
