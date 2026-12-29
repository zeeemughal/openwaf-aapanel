#!/usr/bin/env node
/* SPDX-License-Identifier: Apache-2.0
 * Headless smoke test of the plugin UI - there is no panel or browser in CI.
 *
 * Loads modsec_waf/index.html (markup + CSS, without its loader script) into jsdom with the real jQuery 2.2.4 (the
 * panel's version), a minimal stand-in for aaPanel's `layer`, a frozen clock and canned API responses (fixtures.js),
 * then clicks through every menu page and the main dialogs and writes one HTML snapshot per step.
 *
 *   cd tools/ui-smoke && npm ci
 *   node run.js OUT_DIR [JS_FILE]       write snapshots (JS_FILE defaults to the shipped modsec_waf.js)
 *   node compare.js DIR_A DIR_B         byte-compare two snapshot sets (see compare.js for --styles)
 *
 * Fails (exit 1) on any uncaught error, layer error message or failed request. */
'use strict';
var fs = require('fs');
var path = require('path');
var JSDOM = require('jsdom').JSDOM;
var fixtures = require('./fixtures');

var ROOT = path.join(__dirname, '..', '..', 'modsec_waf');
var OUT = process.argv[2] || path.join(__dirname, 'out');
var JS = process.argv[3] || path.join(ROOT, 'static', 'js', 'modsec_waf.js');
var JQUERY = fs.readFileSync(require.resolve('jquery/dist/jquery.min.js'), 'utf8');
var failures = [];

function markup() {
    /* index.html without its loader <script> (the harness injects the JS itself) */
    return fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8').replace(/<script[\s\S]*?<\/script>/g, '');
}

function makeWindow(variant) {
    var dom = new JSDOM('<!doctype html><html><head></head><body><div class="layui-layer-page">' + markup() + '</div></body></html>',
        { url: 'http://panel.test/', runScripts: 'outside-only', pretendToBeVisual: true });
    var w = dom.window;
    var t0 = fixtures.NOW * 1000;
    w.Date.now = function () { return t0; };
    w.open = function () {};
    w.eval(JQUERY);
    var resp = fixtures.responses(variant);
    var log = [];
    var layers = 0;
    w.layer = {
        load: function () { return ++layers; },
        close: function (i) { w.$('#layui-layer' + i).remove(); },
        closeAll: function () {},
        msg: function (m, o) {
            log.push('msg: ' + m);
            if (o && o.icon === 2) failures.push(variant + ': layer error message: ' + m);
        },
        /* tips and confirm dialogs are rendered into the page (like layer does), so their markup is part of the snapshot */
        tips: function (h) { w.$('body').append('<div class="layui-layer-tips">' + h + '</div>'); },
        confirm: function (m) { var i = ++layers; w.$('body').append('<div class="layui-layer-dialog" id="layui-layer' + i + '">' + m + '</div>'); return i; },
        open: function (o) {
            var i = ++layers;
            w.$('body').append('<div class="layui-layer" id="layui-layer' + i + '"><div class="layui-layer-title">' + o.title
                + '</div><div class="layui-layer-content">' + o.content + '</div></div>');
            return i;
        }
    };
    w.$.ajax = function (o) {
        var m = /[?&]s=(\w+)/.exec(o.url || '');
        if (!m) { if (o.error) o.error({ status: 404 }); return; }
        log.push('api: ' + m[1] + ' ' + JSON.stringify(o.data || {}));
        if (o.timeout === undefined) failures.push(variant + ': request without timeout: ' + m[1]);
        var r = resp[m[1]];
        if (r === undefined) r = { status: true, msg: 'ok' };
        o.success(JSON.parse(JSON.stringify(r)));
    };
    w.addEventListener('error', function (e) { failures.push(variant + ': ' + e.message); });
    return { w: w, log: log };
}

function run(variant, steps) {
    var env = makeWindow(variant), w = env.w, n = 0;
    var dir = path.join(OUT, variant);
    fs.mkdirSync(dir, { recursive: true });
    function snap(name) {
        var f = path.join(dir, String(++n).padStart(2, '0') + '-' + name + '.html');
        fs.writeFileSync(f, w.document.documentElement.outerHTML + '\n<!-- log -->\n' + env.log.join('\n') + '\n');
        env.log.length = 0;
    }
    try {
        w.eval(fs.readFileSync(JS, 'utf8'));
        snap('start');
        steps(w, snap);
    } catch (e) {
        failures.push(variant + ': ' + (e.stack || e));
    }
    w.close();
}

function click(w, sel) {
    var $e = w.$(sel).first();
    if (!$e.length) throw new Error('nothing to click: ' + sel);
    $e.click();
}
function page(w, p) { click(w, '#mw-menu p[data-p="' + p + '"]'); }

function allPages(w, snap) {
    ['sites', 'logs', 'iplist', 'access', 'country', 'anon', 'urlallow', 'cc', 'rules', 'custom', 'settings', 'overview'].forEach(function (p) {
        page(w, p);
        snap('page-' + p);
    });
}

fs.rmSync(OUT, { recursive: true, force: true });
['base', 'new'].forEach(function (variant) {
    run(variant, function (w, snap) {
        allPages(w, snap);
        page(w, 'settings'); click(w, '.mw-q'); snap('tip');
        page(w, 'logs'); click(w, '[data-detail]'); snap('log-detail');
        click(w, '#mw-d-excl'); snap('exclusion-form');
        w.$('#mw-x-scope').val('site').change(); snap('exclusion-scope-site');
        page(w, 'iplist'); click(w, '.mw-tabs span[data-t="allow"]'); snap('iplist-allow');
        page(w, 'country'); click(w, '.mw-tabs span[data-ct="sites"]'); snap('country-sites');
        click(w, '.mw-cs-edit'); snap('country-site-form');
        w.$('input[name=mw-csr][value=own]').prop('checked', true).change(); snap('country-site-own');
        page(w, 'access'); click(w, '#mw-ar-add'); snap('access-add');
        click(w, '.mw-ar-edit'); snap('access-edit');
        click(w, '#mw-ar-admin'); snap('access-admin');
        page(w, 'cc'); click(w, '#mw-rl-add'); snap('rate-add');
        click(w, '.mw-rl-edit'); snap('rate-edit');
        click(w, '#mw-rl-login'); snap('rate-login');
        page(w, 'rules'); click(w, '#mw-x-add'); snap('rules-exclusion');
        w.$('#mw-r-mode').val('block').change(); snap('rules-block');
        click(w, '#mw-r-save'); snap('rules-save');
        page(w, 'settings'); w.$('#mw-ex-new').val('/hooks/stripe'); click(w, '#mw-ex-add'); snap('exempt-add');
        page(w, 'settings'); click(w, '[data-exdel]'); snap('exempt-remove');
        page(w, 'anon'); click(w, '[data-exempt-go]'); snap('exempt-go');
        page(w, 'settings'); click(w, '#mw-s-show'); snap('settings-log');
        click(w, '#mw-s-save'); snap('settings-save');
        page(w, 'sites'); click(w, '.mw-s-save'); snap('sites-save');
        page(w, 'overview'); click(w, '#mw-range [data-r="7d"]'); snap('overview-7d');
        page(w, 'overview'); click(w, '#mw-to-block'); snap('preview-global');
        w.$('#mw-pv-days').val('14').change(); snap('preview-14d');
        page(w, 'logs'); click(w, '#mw-f-slow'); snap('logs-slow');
        click(w, '[data-detail]'); click(w, '[data-fx]'); snap('field-exclusion');
        w.$('#mw-fx-site').prop('checked', false).change(); snap('field-exclusion-all-sites');
        page(w, 'anon'); w.$('.mw-an-cat[data-k="datacenter"]').val('block'); click(w, '#mw-an-save'); snap('preview-anon');
        page(w, 'country'); click(w, '.mw-tabs span[data-ct="global"]'); w.$('.mw-cc[value="GB"]').prop('checked', true); click(w, '#mw-cc-save'); snap('preview-country');
        page(w, 'settings'); w.$('#mw-s-sum').prop('checked', true); click(w, '#mw-s-save'); snap('settings-summarise');
        page(w, 'settings'); click(w, '#mw-upd-check'); snap('update-check-now');
        page(w, 'settings'); click(w, '.mw-upd-install'); snap('update-install-settings');
        page(w, 'overview'); click(w, '#mw-update .mw-upd-install'); snap('update-install-confirm');
    });
});
run('setup', function () {});
run('problem', function (w, snap) { page(w, 'sites'); snap('sites'); });

if (failures.length) {
    console.error(failures.join('\n'));
    process.exit(1);
}
console.log('ui smoke OK: ' + OUT);
