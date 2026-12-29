/* SPDX-License-Identifier: Apache-2.0
 * Canned panel API responses for the UI smoke test (shapes follow modsec_waf_main.py). */
'use strict';
var NOW = 1765360800;   /* 2025-12-10 10:00:00 UTC - frozen clock */

var STATUS = {
    version: '1.5.1', webserver: 'apache', apache_installed: true, module_installed: true, module_loaded: true,
    modsec_version: '2.9.17', crs_installed: true, crs_version: '4.32.0', geo_version: '2025-12-09',
    geo_name: 'ip-location-db user-country', geo_ready: true, geo_source: 'user', geo_built_source: 'user',
    geo_sources: {
        dbip: { name: 'DB-IP Lite', credit: 'IP Geolocation by DB-IP', link: 'https://db-ip.com', license: 'CC BY 4.0', updates: 'monthly' },
        user: { name: 'ip-location-db user-country', credit: 'ip-location-db (user-country)', link: 'https://github.com/sapics/ip-location-db',
            license: 'public domain (PDDL)', updates: 'daily' }
    },
    update: { enabled: true, current: '1.8.0', latest: '1.9.0', update_available: true, dismissed: false,
        release_url: 'https://github.com/zeeemughal/openwaf-aapanel/releases/tag/v1.9.0', checked_at: NOW - 3600, ok: true, error: '' },
    update_install: { status: 'done', version: '1.8.0', from: '1.7.0', time: NOW - 86400, running: false,
        backup: '/www/server/modsec_waf/backups/20251209-100000-1.7.0', msg: 'OpenWAF 1.8.0 installed' },
    geo_error: '', geo_held: { source: 'user', version: '2026-12-18', sha256: 'cd'.repeat(32), since: NOW - 86400,
        problem: 'GB (on an allow list) loses 30,000,000 of its 140,000,000 IPv4 addresses (21%)' }, geo_running: false, building: false, build: { module: { status: 'ok', msg: 'ModSecurity 2.9.15', time: NOW } },
    enabled: true, enabled_setting: true, mode: 'detect', paranoia: 1, include_present: true, db_size: 5242880, log_max_mb: 1024,
    problem: null, problem_msg: '', since: null, last_rebuild: null, recovered: null, acme_warning: null, exempt_paths_dropped: []
};

var CATEGORIES = [
    { key: 'scanner', title: 'Scanner detection', desc: 'Known vulnerability scanners and bots by User-Agent' },
    { key: 'sqli', title: 'SQL injection', desc: 'SQL injection patterns, libinjection' },
    { key: 'leakage', title: 'Data leakage (responses)', desc: 'Error messages in responses (needs response inspection)' }
];

function config(extra) {
    var c = {
        enabled: true, mode: 'detect', paranoia: 2, inbound_threshold: 5, outbound_threshold: 4, body_limit_mb: 12,
        response_inspection: false, deny_status: 403, categories: { scanner: true, sqli: true, leakage: false },
        ip_allow: [], ip_block: [], country: { mode: 'block', list: ['CN'] }, network_exempt_paths: ['/.well-known/'], country_sites: {},
        url_allow: [], rate_rules: [], monitor_until: NOW + 3 * 86400, sites: {}, log_days: 30, log_max_mb: 1024,
        log_lowscore: false, auto_rebuild: true, block_direct_ip: true, geo_source: 'user',
        exclusions: [
            { id: 'x1', rules: ['942100'], target: 'ARGS:comment', url: '/post.php', match: 'exact', site: 'shop.example.org', note: 'fp' },
            { id: 'x2', rules: ['tag:attack-xss'], target: '', url: '', match: 'prefix', site: '', note: '' }
        ],
        category_info: CATEGORIES, custom_rules: ''
    };
    return Object.assign(c, extra || {});
}

var SITES = {
    sites: [
        { id: 1, name: 'shop.example.org', domains: ['shop.example.org', 'www.shop.example.org'], mode: 'detect', paranoia: 2,
            inbound_threshold: 10, monitor_until: NOW + 2 * 86400 + 3600, blocked_24h: 12, monitored_24h: 3 },
        { id: 2, name: 'blog.example.org', domains: ['blog.example.org'], mode: 'inherit', paranoia: 0, inbound_threshold: 0,
            monitor_until: 0, blocked_24h: 0, monitored_24h: 0 },
        { id: 3, name: 'old.example.org', domains: ['old.example.org'], mode: 'off', paranoia: 0, inbound_threshold: 0,
            monitor_until: 0, blocked_24h: 1, monitored_24h: 0 }
    ],
    global_mode: 'detect', global_paranoia: 1, enabled: true, global_threshold: 5, global_monitor_until: NOW + 86400, now: NOW,
    monitor_days: [3, 7, 14, 30]
};

var OVERVIEW = {
    range: [NOW - 3600, NOW], site: '', sites: ['blog.example.org', 'old.example.org', 'shop.example.org'],
    totals: { blocked: 15, blocked_server: 2, monitored: 4, counted: 1, logged: 0, ips: 6 }, monitor_in_use: true,
    chart: { labels: ['2025-12-10 08:00', '2025-12-10 09:00'], blocked: [5, 10], monitored: [1, 3] },
    categories: [{ key: 'SQL injection', count: 9 }, { key: 'XSS', count: 6 }],
    top_ips: [{ key: '203.0.113.7', country: 'GB', count: 9, blocked: 8 }, { key: '198.51.100.9', country: '', count: 3, blocked: 0 }],
    top_rules: [{ key: '942100', msg: 'SQL Injection Attack Detected via libinjection', count: 9 }],
    top_urls: [{ key: 'shop.example.org /login.php', count: 7 }],
    top_sites: [{ key: 'shop.example.org', count: 12 }], top_countries: [{ key: 'GB', count: 9 }, { key: '-', count: 3 }],
    lists: { allow: 1, block: 2, exclusions: 2, country: 'block', rate: 1 }, status: STATUS
};

var LOGS = {
    data: [
        { id: 41, time: '2025-12-10 09:55:01', site: 'shop.example.org', ip: '203.0.113.7', country: 'GB', method: 'GET',
            uri: '/login.php?q=1%27%20UNION', status: 403, action: 'blocked', category: 'SQL injection', rule_id: '942100',
            rule_msg: 'SQL Injection Attack Detected', score: 10, ua: 'curl/8', network: 'VPN', target: 'ARGS:q', waf_ms: 3.2, hits: 1,
            last: '' },
        { id: 39, time: '2025-12-10 09:51:00', site: '203.0.113.1', ip: '192.0.2.50', country: 'US', method: 'GET', uri: '/.env',
            status: 403, action: 'blocked', category: 'Direct IP access', rule_id: '4100123', rule_msg: 'Direct IP access: Host is an IP',
            score: 0, ua: 'zgrab', network: 'Direct IP access', target: '', waf_ms: null, hits: 37, last: '09:58:10' },
        { id: 40, time: '2025-12-10 09:50:00', site: 'blog.example.org', ip: '198.51.100.9', country: '', method: 'POST',
            uri: '/wp-login.php', status: 200, action: 'monitored', category: 'XSS', rule_id: '941100', rule_msg: 'XSS <script>',
            score: 5, ua: 'Mozilla', network: '', target: 'ARGS:<b>x', waf_ms: 1.1, hits: 1, last: '' }
    ],
    count: 3, requests: 39, p: 1, rows: 20, categories: ['SQL injection', 'XSS'], networks: ['Direct IP access', 'VPN'],
    sites: ['blog.example.org', 'shop.example.org']
};

var DETAIL = {
    id: 41, time: '2025-12-10 09:55:01', site: 'shop.example.org', ip: '203.0.113.7', country: 'GB', method: 'GET',
    uri: '/login.php?q=1', status: 403, action: 'blocked', category: 'SQL injection', rule_id: '942100', rule_msg: 'SQLi',
    rule_ids: '942100,949110', score: 10, ua: 'curl/8', unique_id: 'aBcD1234', network: 'VPN', target: 'ARGS:q',
    rule_targets: '942100=ARGS:q', waf_ms: 3.2, hits: 1, last: '',
    request: { request_line: 'GET /login.php?q=1 HTTP/1.1', headers: { Host: 'shop.example.org', 'User-Agent': 'curl/8' }, body: '' },
    response: { status: 403, headers: {} },
    messages: [
        { id: '942100', msg: 'SQL Injection Attack Detected via libinjection', data: 'Matched Data: s&1c found within ARGS:q',
            severity: 'CRITICAL', tags: ['attack-sqli'], file: 'REQUEST-942-APPLICATION-ATTACK-SQLI.conf', match: '', pl: '1',
            target: 'ARGS:q' },
        { id: '949110', msg: 'Inbound Anomaly Score Exceeded', data: '', severity: '', tags: [], file: 'REQUEST-949.conf', match: '', pl: '',
            target: '' }
    ],
    engine: 'ENABLED', targets: ['ARGS:q']
};

var IPLIST = {
    allow: [{ ip: '198.51.100.0/24', note: 'office', time: NOW - 86400 }],
    block: [{ ip: '203.0.113.9', note: 'from logs', time: NOW - 3600 }, { ip: '2001:db8::/32', note: '', time: 0 }]
};

var COUNTRIES = [{ code: 'CN', name: 'China' }, { code: 'GB', name: 'United Kingdom' }, { code: 'PK', name: 'Pakistan' },
    { code: 'XK', name: 'XK' }];
var COUNTRY = {
    config: { mode: 'block', list: ['CN'] }, exempt_paths: ['/.well-known/'], countries: COUNTRIES, geo_version: '2025-12-09',
    geo_ready: true, geo_built_source: 'user', geo_name: 'ip-location-db user-country', geo_running: false,
    sites: [
        { name: 'shop.example.org', domains: ['shop.example.org'], setting: 'changes', add: ['PK'], remove: ['CN'], own_mode: 'block',
            own_list: [], effective: { mode: 'block', list: ['PK'], source: 'site', stale: false }, summary: 'Blocks Pakistan' },
        { name: 'blog.example.org', domains: ['blog.example.org'], setting: 'default', add: [], remove: [], own_mode: 'block',
            own_list: [], effective: { mode: 'block', list: ['CN'], source: 'global', stale: true }, summary: 'Blocks China' }
    ],
    change_base: 'block', ranges_loaded: 412345
};

var ANON = {
    config: { categories: { tor: 'block', vpn: 'monitor', datacenter: 'off' }, allow_crawlers: true, allow_relay: false,
        paths: ['/wp-login.php'], exempt_sites: ['blog.example.org'], status: 403 },
    exempt_paths: ['/.well-known/'],
    lists: [
        { key: 'tor', title: 'Tor exit nodes', credit: 'Tor Project', entries: 1200, updated: NOW - 3600 },
        { key: 'vpn', title: 'VPN networks', credit: 'X4BNet', entries: 0, updated: 0,
            error: 'certificate verification failed: <b>install</b> ca-certificates' },
        { key: 'datacenter', title: 'Datacenter / hosting networks', credit: 'X4BNet', entries: 50000, updated: NOW - 7200,
            held: { since: NOW - 86400, time: NOW - 3600, problem: 'IPv4: added 2 x /8, the limit is less than /8 for a list in use 1 day old',
                summary: 'IPv4: added 2 x /8 (6% of the list); entries: 2 added, 0 removed of 50000', sha256: 'ab'.repeat(32),
                monitor: true, beyond_hard_cap: false } },
        { key: 'crawlers', title: 'Google and Bing crawlers', credit: 'Google', entries: 300, updated: NOW - 7200 },
        { key: 'relay', title: 'Apple iCloud Private Relay', credit: 'Apple', entries: 14000, updated: NOW - 7200 }
    ],
    sites: ['blog.example.org', 'shop.example.org'], updating: false
};

var URLS = { list: [{ id: 'u1', url: '/healthz', match: 'exact', site: '', note: 'probe' }], sites: ['blog.example.org', 'shop.example.org'] };

var RATE = {
    rules: [
        { id: 'default', name: 'All traffic', enabled: true, site: '', path: '', match: '', methods: [], count_static: false, limit: 600,
            window: 60, action: 'block', penalty: 0, status: 429 },
        { id: 'login1', name: 'Login', enabled: false, site: 'shop.example.org', path: '/login', match: 'prefix', methods: ['POST'],
            count_static: true, limit: 20, window: 300, action: 'block', penalty: 900, status: 429 },
        { id: 'api2', name: 'API', enabled: true, site: '', path: '^/api/', match: 'regex', methods: [], count_static: true, limit: 300,
            window: 60, action: 'count', penalty: 0, status: 429 }
    ],
    notice: ["Rate rule 'Old rule <b>' was disabled: At most 30 rate rules can be enabled at the same time"],
    store_errors: { count: 12, first: 1797600000, last: 1797600300, skipped_bytes: 52428800 },
    removed_dropped: { count: 7, time: 1797600000 },
    max_enabled: 30,
    recent: [
        { ip: '203.0.113.7', country: 'GB', rule: 'Login', first: NOW - 600, last: NOW - 60, episodes: 2, action: 'blocked',
            until: NOW + 840, active: true },
        { ip: '198.51.100.4', country: '', rule: 'API', first: NOW - 900, last: NOW - 800, episodes: 1, action: 'counted',
            until: NOW - 740, active: false }
    ],
    sites: ['blog.example.org', 'shop.example.org'], windows: [10, 30, 60, 120, 300, 600],
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'], now: NOW
};

var ACCESS = {
    rules: [
        { id: 'a1', name: 'API lock', enabled: true, site: 'shop.example.org', path: '/api/', match: 'prefix',
            ips: ['203.0.113.10', '2001:db8::/32', '192.0.2.1', '192.0.2.2'], action: 'only', status: 403, note: 'partner' },
        { id: 'a2', name: 'Bad', enabled: false, site: '', path: '', match: '', ips: ['192.0.2.7'], action: 'block', status: 403, note: '' }
    ],
    sites: ['blog.example.org', 'shop.example.org']
};

var PREVIEW = {
    kind: 'anon', title: 'VPN & Datacenter = Block', days: 7, since: NOW - 7 * 86400, until: NOW, covered_from: NOW - 5 * 86400,
    requests: 120, ips: 4, already_denied: 3,
    by: [{ key: 'Datacenter', count: 100 }, { key: 'VPN', count: 20 }],
    top_ips: [{ ip: '192.0.2.10', country: 'GB', count: 90 }, { ip: '198.51.100.20', country: '', count: 30 }],
    top_paths: [{ path: 'shop.example.org /app/inbox.php', count: 80 }, { path: '(bare IP / other host) /.well-known/acme-challenge/t', count: 6 }],
    sites: [{ site: 'shop.example.org', count: 114 }],
    warnings: [
        { kind: 'validation', text: 'Certificate validation requests would be blocked.', items: [{ ip: '198.51.100.20', count: 6 }] },
        { kind: 'users', text: 'Likely real users <script>', items: [{ ip: '192.0.2.10', ok: 85, requests: 90, paths: 12 }] },
        { kind: 'admin', text: 'Admin / login paths', items: [{ ip: '192.0.2.10', count: 4 }] }
    ],
    sources: [{ site: 'shop.example.org', file: '/www/wwwlogs/shop.example.org-access_log', lines: 5000, truncated: false, error: '' },
        { site: '(default vhost: bare IP / other hosts)', file: '/www/wwwlogs/access_log', lines: 0, truncated: false, error: 'no log file' }],
    notes: ['Estimated from the access logs.'], status: true
};
var SLOW = {
    events: 25, avg_ms: 2.5, max_ms: 40.1,
    paths: [{ path: 'shop.example.org /search.php', count: 5, avg_ms: 12.5, max_ms: 40.1 }],
    rules: [{ rule: '942100', count: 9, avg_ms: 3.1, max_ms: 9.9 }]
};
var FIELD_PREVIEW = {
    status: true, exclusion: { rules: ['942100'], target: 'ARGS:q', url: '/login.php', match: 'exact', site: 'shop.example.org' },
    rule_text: 'SecRule REQUEST_FILENAME "@streq /login.php" "id:4103001,phase:1,..."',
    impact: { days: 30, events: 4, below: 3, ips: [{ ip: '203.0.113.7', count: 4 }] }, exists: false
};

function responses(variant) {
    var st = JSON.parse(JSON.stringify(STATUS));
    if (variant === 'setup') {
        st.module_installed = false;
        st.build = { module: { status: 'failed', msg: 'make failed', time: NOW } };
    }
    if (variant === 'problem') { st.problem = 'module_missing'; st.problem_msg = 'Apache was reinstalled.'; }
    if (variant === 'new') {
        st.monitor_open = ['global', 'shop.example.org'];
        st.exempt_paths_dropped = ['/'];
        st.acme_warning = "Let's Encrypt renewals will fail: Datacenter = Block can deny /.well-known/acme-challenge/ and no path "
            + "under 'Paths that skip country, network and bare-IP blocks' (Settings) covers it. Add /.well-known/ there.";
    }
    var cfg = config(variant === 'new' ? { body_nofiles_limit_mb: 2, network_exempt_paths: ['/api/hook'], limits: {
        paranoia: [1, 4, 1], inbound_threshold: [1, 1000, 5], outbound_threshold: [1, 1000, 4], body_limit_mb: [1, 1024, 12],
        body_nofiles_limit_mb: [1, 64, 1], deny_status: [400, 599, 403], log_days: [1, 365, 30], log_max_mb: [50, 102400, 1024] } } : {});
    var ov = JSON.parse(JSON.stringify(OVERVIEW));
    ov.status = st;
    var sites = JSON.parse(JSON.stringify(SITES));
    if (variant === 'new') sites.monitor_days = [1, 7];
    else delete sites.monitor_days;
    return {
        get_status: st, get_overview: ov, get_sites: sites, get_config: cfg, get_logs: LOGS, get_log_detail: DETAIL,
        get_ip_list: IPLIST, get_country: COUNTRY, get_anon: ANON, get_url_allow: URLS, get_rate_rules: RATE,
        get_access_rules: ACCESS, get_text_log: { log: 'line 1\nline 2' },
        get_build_log: { running: false, log: 'build output', status: st }, config_test: { status: true, msg: 'Syntax OK' },
        lookup_ip: { ip: '203.0.113.7', country: 'GB' }, export_logs: { status: true, msg: '/tmp/x.csv' },
        preview_block: PREVIEW, get_slow: SLOW, preview_field_exclusion: FIELD_PREVIEW,
        check_update: { status: true, msg: 'OpenWAF 1.9.0 is available (you run 1.8.0)', update: st.update },
        install_update: { status: true, msg: 'Update to 1.9.0 started.' },
        get_update_install: { running: false, log: 'update output', result: st.update_install }
    };
}

module.exports = { NOW: NOW, responses: responses };
