# SPDX-License-Identifier: Apache-2.0
"""Dashboard statistics and log queries over the events database."""

from __future__ import annotations

import csv
import io
import json
import re
import time
import sqlite3
import zlib
from contextlib import closing

from . import collector
from .util import arg, to_int

ATTACKS = ("blocked", "server", "monitored")  # counted in dashboard totals / charts
LOG_ACTIONS = ("blocked", "monitored", "server", "counted", "logged")


def time_range(args, now: int | None = None) -> tuple:
    """(start, end, granularity) for range=today|yesterday|24h|7d|30d|custom(start,end=YYYY-MM-DD)."""
    now = now or int(time.time())
    rng = arg(args, "range", "today")
    lt = time.localtime(now)
    midnight = int(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1)))
    if rng == "yesterday":
        return midnight - 86400, midnight, "hour"
    if rng == "24h":
        return now - 86400, now + 60, "hour"
    if rng == "7d":
        return midnight - 6 * 86400, now + 60, "day"
    if rng == "30d":
        return midnight - 29 * 86400, now + 60, "day"
    if rng == "custom":
        try:
            s = int(time.mktime(time.strptime(arg(args, "start", ""), "%Y-%m-%d")))
            e = int(time.mktime(time.strptime(arg(args, "end", ""), "%Y-%m-%d"))) + 86400
            return s, e, "day" if e - s > 2 * 86400 else "hour"
        except Exception:
            pass
    return midnight, now + 60, "hour"


def site_hosts(sites: dict, name: str) -> list:
    """All domains of a panel site (logs store the Host header), or the value itself."""
    s = sites.get(name)
    return s["domains"] if s else [name.lower()]


def _in(n):
    return ",".join("?" * n)


def overview(args, cfg: dict, sites: dict, db: sqlite3.Connection | None = None) -> dict:
    start, end, gran = time_range(args)
    with closing(db or collector.open_db()) as db:
        q = lambda sql, p=(): db.execute(sql, p).fetchall()  # noqa: E731
        w, pr = "ts>=? AND ts<?", (start, end)
        site = (arg(args, "site_name", "") or "").strip()
        if site:
            hosts = site_hosts(sites, site)
            w += f" AND site IN ({_in(len(hosts))})"
            pr = pr + tuple(hosts)
        sel = "action IN ('blocked','server','monitored')"
        totals = dict((r[0], r[1]) for r in q(f"SELECT action, SUM(hits) FROM events WHERE {w} GROUP BY action", pr))
        uniq = q(f"SELECT COUNT(DISTINCT ip) FROM events WHERE {w} AND {sel}", pr)[0][0]
        fmt = "%Y-%m-%d %H:00" if gran == "hour" else "%Y-%m-%d"
        step = 3600 if gran == "hour" else 86400
        buckets: list = []
        t = start - (start % 3600 if gran == "hour" else 0)
        while t < end and len(buckets) < 800:
            buckets.append(time.strftime(fmt, time.localtime(t)))
            t += step
        series: dict = {"blocked": {}, "monitored": {}}
        for ts, action, hits in q(f"SELECT ts, action, hits FROM events WHERE {w} AND {sel}", pr):
            k = time.strftime(fmt, time.localtime(ts))
            a = "blocked" if action == "server" else action
            series[a][k] = series[a].get(k, 0) + hits  # a summarised row stands for `hits` requests of its hour

        def top(col, n=10):
            return [
                {"key": r[0] or "-", "count": r[1]}
                for r in q(
                    f"SELECT {col}, SUM(hits) c FROM events WHERE {w} AND {sel} GROUP BY {col} ORDER BY c DESC LIMIT {n}",
                    pr,
                )
            ]

        result = {
            "range": [start, end],
            "site": site,
            "sites": sorted(sites),
            "totals": {
                "blocked": totals.get("blocked", 0) + totals.get("server", 0),
                "blocked_server": totals.get("server", 0),
                "monitored": totals.get("monitored", 0),
                "counted": totals.get("counted", 0),
                "logged": totals.get("logged", 0),
                "ips": uniq,
            },
            "monitor_in_use": monitor_in_use(cfg, site),
            "chart": {
                "labels": buckets,
                "blocked": [series["blocked"].get(b, 0) for b in buckets],
                "monitored": [series["monitored"].get(b, 0) for b in buckets],
            },
            "categories": top("category", 12),
            "networks": [x for x in top("network", 8) if x["key"] != "-"],
            "top_ips": [
                {"key": r[0], "country": r[1] or "", "count": r[2], "blocked": r[3]}
                for r in q(
                    f"SELECT ip, MAX(country), SUM(hits) c, SUM((action='blocked') * hits) FROM events WHERE {w} AND {sel} "
                    "GROUP BY ip ORDER BY c DESC LIMIT 10",
                    pr,
                )
            ],
            "top_rules": [
                {"key": r[0], "msg": r[1], "count": r[2]}
                for r in q(
                    f"SELECT rule_id, MAX(rule_msg), SUM(hits) c FROM events WHERE {w} AND {sel} "
                    "GROUP BY rule_id ORDER BY c DESC LIMIT 10",
                    pr,
                )
            ],
            "top_urls": top_urls(q, w, sel, pr),
            "top_sites": top("site"),
            "top_countries": top("country"),
            "lists": {
                "allow": len(cfg["ip_allow"]),
                "block": len(cfg["ip_block"]),
                "exclusions": len(cfg["exclusions"]),
                "country": cfg["country"]["mode"],
                "rate": sum(1 for r in cfg["rate_rules"] if r.get("enabled")),
            },
        }
    return result


def top_urls(q, w: str, sel: str, pr: tuple, n: int = 10) -> list:
    """Top "site uri" by requests; a summarised row counts under each of the paths it kept (collector.summary_paths)."""
    c: dict = {}
    for key, hits in q(f"SELECT site || ' ' || uri, SUM(hits) FROM events WHERE {w} AND {sel} AND paths='' GROUP BY 1", pr):
        c[key or "-"] = c.get(key or "-", 0) + hits
    for site, uri, raw in q(f"SELECT site, uri, paths FROM events WHERE {w} AND {sel} AND paths!=''", pr):
        for path, hits in collector.summary_paths(raw, uri).items():
            key = f"{site} {path}" if path else f"{site} (other paths)"
            c[key] = c.get(key, 0) + hits
    return [{"key": k, "count": v} for k, v in sorted(c.items(), key=lambda x: -x[1])[:n]]


def monitor_in_use(cfg: dict, site: str = "") -> bool:
    """Is Monitor mode in effect for this site (or for any site when site is empty)?"""
    if site:
        m = (cfg["sites"].get(site) or {}).get("mode", "inherit")
        return m == "detect" or (m == "inherit" and cfg["mode"] == "detect")
    return cfg["mode"] == "detect" or any(sc.get("mode") == "detect" for sc in cfg["sites"].values())


def log_where(args, sites: dict) -> tuple:
    start, end, _g = time_range(args)
    where, params = ["ts>=?", "ts<?"], [start, end]
    act = arg(args, "log_action", "attacks")
    if act == "attacks":
        where.append("action IN ('blocked','server','monitored','counted')")
    elif act in LOG_ACTIONS:
        where.append("action=?")
        params.append(act)
    site = (arg(args, "site_name", "") or "").strip()
    if site:
        hosts = site_hosts(sites, site)
        where.append(f"site IN ({_in(len(hosts))})")
        params += hosts
    for key, col in (("ip", "ip"), ("category", "category"), ("country", "country"), ("target", "target")):
        v = (arg(args, key, "") or "").strip()
        if v:
            where.append(f"{col}=?")
            params.append(v)
    net = (arg(args, "network", "") or "").strip()
    if net in collector.NETWORK_TAGS.values():  # a fixed set of names (no LIKE wildcards in them)
        where.append("(',' || network || ',') LIKE ?")
        params.append("%," + net + ",%")
    slow = to_int(arg(args, "min_waf_ms", 0), 0, 0, 600000)
    if slow:
        where.append("waf_us>=?")
        params.append(slow * 1000)
    rule = (arg(args, "rule_id", "") or "").strip()
    if rule:
        where.append("(',' || rule_ids || ',') LIKE ?")
        params.append("%," + rule + ",%")
    kw = (arg(args, "keyword", "") or "").strip()
    if kw:
        where.append("(uri LIKE ? OR ua LIKE ? OR rule_msg LIKE ? OR paths LIKE ?)")  # paths: summarised rows
        params += ["%" + kw + "%"] * 4
    return " AND ".join(where), params


def logs(args, sites: dict) -> dict:
    p = to_int(arg(args, "p", 1), 1, 1)
    rows = to_int(arg(args, "rows", 20), 20, 5, 200)
    where, params = log_where(args, sites)
    order = "waf_us DESC, ts DESC, id DESC" if arg(args, "sort", "") == "waf" else "ts DESC, id DESC"
    with closing(collector.open_db()) as db:
        count, requests = db.execute("SELECT COUNT(*), COALESCE(SUM(hits), 0) FROM events WHERE " + where, params).fetchone()
        data = []
        for r in db.execute(
            "SELECT id, ts, site, ip, country, method, uri, status, action, category, rule_id, rule_msg, score, ua, "
            f"network, target, waf_us, hits, last_ts FROM events WHERE {where} ORDER BY {order} LIMIT ? OFFSET ?",
            params + [rows, (p - 1) * rows],
        ):
            data.append(
                {
                    "id": r[0],
                    "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r[1])),
                    "site": r[2],
                    "ip": r[3],
                    "country": r[4] or "",
                    "method": r[5],
                    "uri": r[6],
                    "status": r[7],
                    "action": r[8],
                    "category": r[9],
                    "rule_id": r[10],
                    "rule_msg": r[11],
                    "score": r[12],
                    "ua": r[13],
                    "network": r[14] or "",
                    "target": r[15] or "",
                    "waf_ms": None if r[16] is None else round(r[16] / 1000.0, 1),
                    "hits": r[17] or 1,
                    "last": time.strftime("%H:%M:%S", time.localtime(r[18])) if r[18] else "",
                }
            )
        cats = [r[0] for r in db.execute("SELECT DISTINCT category FROM events WHERE category IS NOT NULL ORDER BY 1")]
        nets: list = []
        for (v,) in db.execute("SELECT DISTINCT network FROM events WHERE network != ''"):
            nets += [n for n in v.split(",") if n and n not in nets]
    return {
        "data": data,
        "count": count,
        "requests": requests,
        "p": p,
        "rows": rows,
        "categories": cats,
        "networks": [n for n in collector.NETWORK_TAGS.values() if n in nets],
        "sites": sorted(sites),
    }


def slow(args, sites: dict) -> dict:
    """WAF processing time (audit stopwatch, phases 1-5) of logged events: the slowest paths and rules.

    Only events in the attack log have a time (ModSecurity writes no stopwatch for requests it does not log), so this
    shows what the OWASP rules cost on suspicious requests - not the response time of the site."""
    where, params = log_where(dict(_plain(args), log_action=arg(args, "log_action", "all")), sites)
    where += " AND waf_us IS NOT NULL"
    with closing(collector.open_db()) as db:
        n, avg, mx = db.execute(f"SELECT COUNT(*), AVG(waf_us), MAX(waf_us) FROM events WHERE {where}", params).fetchone()

        def group(col, label):
            return [
                {
                    label: r[0] or "-",
                    "count": r[1],
                    "avg_ms": round((r[2] or 0) / 1000.0, 1),
                    "max_ms": round((r[3] or 0) / 1000.0, 1),
                }
                for r in db.execute(
                    f"SELECT {col}, COUNT(*), AVG(waf_us), MAX(waf_us) FROM events WHERE {where} GROUP BY {col} "
                    "ORDER BY MAX(waf_us) DESC LIMIT 15",
                    params,
                )
            ]

        paths = group("site || ' ' || CASE WHEN instr(uri, '?') THEN substr(uri, 1, instr(uri, '?') - 1) ELSE uri END", "path")
        rules = group("rule_id", "rule")
    return {
        "events": n,
        "avg_ms": round((avg or 0) / 1000.0, 1),
        "max_ms": round((mx or 0) / 1000.0, 1),
        "paths": paths,
        "rules": rules,
    }


def _plain(args) -> dict:
    """Panel args (an object with attributes, or a dict) as a dict of the log filter keys."""
    keys = ("range", "start", "end", "site_name", "ip", "category", "country", "network", "rule_id", "keyword", "target")
    return {k: arg(args, k) for k in keys if arg(args, k) is not None}


def detail(eid: int) -> dict | None:
    with closing(collector.open_db()) as db:
        r = db.execute(
            "SELECT id, ts, site, ip, country, method, uri, status, action, category, rule_id, rule_msg, rule_ids, "
            "score, ua, uid, detail, network, target, rule_targets, waf_us, hits, last_ts, paths FROM events WHERE id=?",
            (eid,),
        ).fetchone()
    if not r:
        return None
    try:
        d = json.loads(zlib.decompress(r[16]).decode("utf-8", "replace"))
    except Exception:
        d = {}
    ad = d.get("audit_data", {}) or {}
    raw = [m for m in ad.get("messages", []) or [] if isinstance(m, str)]
    msgs = collector.parse_messages(raw)
    for m, text in zip(msgs, raw):
        m["target"] = collector.message_target(text) if collector.is_crs_rule(m["id"]) else ""
    return {
        "id": r[0],
        "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r[1])),
        "site": r[2],
        "ip": r[3],
        "country": r[4],
        "method": r[5],
        "uri": r[6],
        "status": r[7],
        "action": r[8],
        "category": r[9],
        "rule_id": r[10],
        "rule_msg": r[11],
        "rule_ids": r[12],
        "score": r[13],
        "ua": r[14],
        "unique_id": r[15],
        "network": r[17] or "",
        "target": r[18] or "",
        "rule_targets": r[19] or "",
        "waf_ms": None if r[20] is None else round(r[20] / 1000.0, 1),
        "hits": r[21] or 1,
        "last": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r[22])) if r[22] else "",
        "paths": [{"path": k, "count": v} for k, v in collector.summary_paths(r[23], r[6]).items()] if r[23] else [],
        "request": d.get("request", {}),
        "response": d.get("response", {}),
        "messages": msgs,
        "engine": ad.get("engine_mode", ""),
        "targets": collector.suggest_targets(d),
    }


def export_csv(args, sites: dict) -> str:
    where, params = log_where(args, sites)
    with closing(collector.open_db()) as db:
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(
            [
                "time",
                "site",
                "ip",
                "country",
                "method",
                "uri",
                "status",
                "action",
                "category",
                "rule_id",
                "rule_msg",
                "rule_ids",
                "score",
                "user_agent",
                "network",
                "target",
                "waf_ms",
                "requests",
            ]
        )
        for r in db.execute(
            "SELECT ts, site, ip, country, method, uri, status, action, category, rule_id, rule_msg, rule_ids, "
            f"score, ua, network, target, waf_us, hits FROM events WHERE {where} ORDER BY ts DESC LIMIT 100000",
            params,
        ):
            # neutralise spreadsheet formula injection from attacker-controlled values
            r = r[:16] + (None if r[16] is None else round(r[16] / 1000.0, 1), r[17])
            cells = [("'" + c) if isinstance(c, str) and c[:1] in ("=", "+", "-", "@", "\t", "\r") else c for c in r[1:]]
            w.writerow([time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r[0]))] + cells)
    return buf.getvalue()


def recently_limited(rules: list, now: int | None = None) -> list:
    """Clients limited by rate rules recently (from the logs; SDBM collections are not readable from Python)."""
    now = now or int(time.time())
    by_name = dict((r["name"], r) for r in rules)
    horizon = max([max(int(r["window"]), int(r.get("penalty") or 0)) for r in rules] + [600])
    out = []
    with closing(collector.open_db()) as db:
        for ip, country, msg, first, last, n, act in db.execute(
            "SELECT ip, MAX(country), rule_msg, MIN(ts), MAX(ts), COUNT(*), MAX(action) FROM events "
            "WHERE category='Rate limit' AND ts>=? GROUP BY ip, rule_msg ORDER BY MAX(ts) DESC LIMIT 200",
            (now - horizon,),
        ):
            m = re.search(r"\[(.+?)\]", msg or "")
            rule = by_name.get(m.group(1)) if m else None
            hold = (int(rule.get("penalty") or 0) or int(rule["window"])) if rule else 60
            out.append(
                {
                    "ip": ip,
                    "country": country or "",
                    "rule": m.group(1) if m else (msg or ""),
                    "first": first,
                    "last": last,
                    "episodes": n,
                    "action": act,
                    "until": last + hold,
                    "active": last + hold > now,
                }
            )
    return out


def site_counts_24h(now: int | None = None) -> dict:
    """{host: {action: count}} for the last 24 hours (Sites page)."""
    now = now or int(time.time())
    counts: dict = {}
    with closing(collector.open_db()) as db:
        for site, action, n in db.execute(
            "SELECT site, action, SUM(hits) FROM events WHERE ts>=? GROUP BY site, action", (now - 86400,)
        ):
            counts.setdefault(site, {})[action] = n
    return counts
