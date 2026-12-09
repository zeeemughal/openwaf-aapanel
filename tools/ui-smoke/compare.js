#!/usr/bin/env node
/* SPDX-License-Identifier: Apache-2.0
 * Compare two snapshot sets written by run.js.
 *
 *   node compare.js DIR_A DIR_B            every snapshot must be byte-identical
 *   node compare.js --styles DIR_A DIR_B   B may move inline style="" declarations into classes defined in the
 *                                          <style id="mw-style-v2"> element; everything else must be identical
 *
 * --styles walks both DOMs in parallel: same tags, text and attributes, and for every element
 *   declarations(style A) == declarations(style B) + declarations of the classes B added.
 * The utility classes are !important, so they win over the stylesheet exactly like the inline styles they replace. */
'use strict';
var fs = require('fs');
var path = require('path');
var JSDOM = require('jsdom').JSDOM;

var args = process.argv.slice(2);
var styles = args[0] === '--styles';
if (styles) args.shift();
var A = args[0], B = args[1], problems = [];

function files(dir) {
    var out = [];
    fs.readdirSync(dir).forEach(function (d) {
        fs.readdirSync(path.join(dir, d)).forEach(function (f) { out.push(path.join(d, f)); });
    });
    return out.sort();
}

function decls(text) {
    var m = {};
    (text || '').split(';').forEach(function (d) {
        var i = d.indexOf(':');
        if (i < 0) return;
        m[d.slice(0, i).trim().toLowerCase()] = d.slice(i + 1).replace(/!important/, '').trim().replace(/\s+/g, ' ')
            .replace(/\b0px\b/g, '0');   /* jsdom rewrites a style attribute it touched (e.g. .toggle()) as "0px" */
    });
    return m;
}

function classRules(doc) {
    var el = doc.getElementById('mw-style-v2'), rules = {};
    if (!el) return rules;
    el.textContent.replace(/\/\*[\s\S]*?\*\//g, '').replace(/([^{}]+)\{([^}]*)\}/g, function (_, sel, body) {
        sel.split(',').forEach(function (s) {
            s = s.trim();
            if (/^\.[\w-]+$/.test(s)) rules[s.slice(1)] = Object.assign(rules[s.slice(1)] || {}, decls(body));
        });
    });
    return rules;
}

/* the injected stylesheets themselves are compared through classRules(), not node by node */
function kids(e) {
    return Array.prototype.filter.call(e.childNodes, function (n) { return !(n.nodeType === 1 && /^mw-(style-v2|q-css)$/.test(n.id)); });
}

function same(a, b) { return JSON.stringify(sortKeys(a)) === JSON.stringify(sortKeys(b)); }
function sortKeys(o) { var r = {}; Object.keys(o).sort().forEach(function (k) { r[k] = o[k]; }); return r; }

function walk(a, b, rules, where) {
    if (a.nodeType !== b.nodeType) return problems.push(where + ': node type differs');
    if (a.nodeType === 3 || a.nodeType === 8) {
        if (a.nodeValue !== b.nodeValue) problems.push(where + ': text differs: ' + a.nodeValue.slice(0, 80) + ' | ' + b.nodeValue.slice(0, 80));
        return;
    }
    if (a.nodeType !== 1) return;
    if (a.tagName !== b.tagName) return problems.push(where + ': tag ' + a.tagName + ' vs ' + b.tagName);
    var names = {};
    [a, b].forEach(function (e) { Array.prototype.forEach.call(e.attributes, function (x) { names[x.name] = 1; }); });
    Object.keys(names).forEach(function (n) {
        if (n === 'style' || n === 'class') return;
        if (a.getAttribute(n) !== b.getAttribute(n)) problems.push(where + ' <' + a.tagName + '>: attribute ' + n + ' differs');
    });
    var ca = (a.getAttribute('class') || '').split(/\s+/).filter(Boolean);
    var cb = (b.getAttribute('class') || '').split(/\s+/).filter(Boolean);
    ca.forEach(function (c) { if (cb.indexOf(c) < 0) problems.push(where + ' <' + a.tagName + '>: class ' + c + ' removed'); });
    var want = decls(a.getAttribute('style')), got = decls(b.getAttribute('style'));
    cb.filter(function (c) { return ca.indexOf(c) < 0; }).forEach(function (c) {
        if (!rules[c]) return problems.push(where + ' <' + a.tagName + '>: added class ' + c + ' has no mw-style-v2 rule');
        Object.keys(rules[c]).forEach(function (k) {
            if (k in got) problems.push(where + ': ' + k + ' set twice (class ' + c + ' and inline)');
            got[k] = rules[c][k];
        });
    });
    if (!same(want, got)) {
        problems.push(where + ' <' + a.tagName + ' class="' + cb.join(' ') + '">: style ' + JSON.stringify(sortKeys(want)) + ' vs '
            + JSON.stringify(sortKeys(got)));
    }
    var ka = kids(a), kb = kids(b);
    if (ka.length !== kb.length) return problems.push(where + ' <' + a.tagName + '>: child count differs');
    for (var i = 0; i < ka.length; i++) walk(ka[i], kb[i], rules, where);
}

var fa = files(A), fb = files(B);
if (fa.join() !== fb.join()) problems.push('snapshot lists differ:\n  ' + fa.join(' ') + '\n  ' + fb.join(' '));
fa.filter(function (f) { return fb.indexOf(f) >= 0; }).forEach(function (f) {
    var ta = fs.readFileSync(path.join(A, f), 'utf8'), tb = fs.readFileSync(path.join(B, f), 'utf8');
    if (ta === tb) return;
    if (!styles) return problems.push(f + ': differs');
    var la = ta.split('\n<!-- log -->\n'), lb = tb.split('\n<!-- log -->\n');
    if (la[1] !== lb[1]) problems.push(f + ': API calls / messages differ');
    var da = new JSDOM(la[0]).window.document, db = new JSDOM(lb[0]).window.document;
    walk(da.documentElement, db.documentElement, classRules(db), f);
});
if (problems.length) {
    console.error(problems.slice(0, 60).join('\n') + (problems.length > 60 ? '\n... ' + (problems.length - 60) + ' more' : ''));
    process.exit(1);
}
console.log('identical' + (styles ? ' (inline styles resolved through mw-style-v2 classes)' : '') + ': ' + fa.length + ' snapshots');
