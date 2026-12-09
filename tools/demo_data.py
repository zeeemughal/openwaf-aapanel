#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Dev tool: replace a TEST box's attack log with realistic demo events (for screenshots / UI work).

Uses the real audit-log fixtures in tests/fixtures/events.json, spread over the last 24 hours with documentation
IP addresses (RFC 5737) and sample countries. DELETES the existing attack log on that box.

  scp tests/fixtures/events.json tools/demo_data.py root@test-box:/tmp/
  ssh root@test-box /www/server/panel/pyenv/bin/python3 /tmp/demo_data.py /tmp/events.json
"""

import json
import random
import sys
import time
import zlib

sys.path.insert(0, "/www/server/panel/plugin/modsec_waf")
from openwaf import collector  # noqa: E402

COUNTRIES = ["US", "CN", "RU", "DE", "NL", "IN", "BR", "VN", "FR", "GB", "SG", "UA"]
WEIGHTS = {
    "SQL injection": 30,
    "XSS": 18,
    "Scanner": 22,
    "Local file inclusion": 10,
    "Remote code execution": 8,
    "Remote file inclusion": 4,
    "Rate limit": 3,
}


def main(path):
    random.seed(7)
    with open(path) as f:
        fixtures = json.load(f)
    ips = (
        [f"203.0.113.{i}" for i in range(2, 60)]
        + [f"198.51.100.{i}" for i in range(2, 40)]
        + [f"192.0.2.{i}" for i in range(2, 20)]
    )
    ip_country = dict((ip, random.choice(COUNTRIES)) for ip in ips)
    heavy = random.sample(ips, 6)
    db = collector.open_db()
    db.execute("DELETE FROM events")
    now = int(time.time())
    rows = []
    for n in range(900):
        ev = random.choices(fixtures, weights=[WEIGHTS.get(f["expect_category"], 3) for f in fixtures])[0]
        entry = json.loads(json.dumps(ev["entry"]))
        ip = random.choice(heavy) if random.random() < 0.45 else random.choice(ips)
        ts = now - int(random.triangular(0, 86400, 3600 * 3))
        entry["transaction"]["remote_address"] = ip
        entry["transaction"]["transaction_id"] = f"demo{n:05d}"
        c = collector.classify(entry, collector.load_config())
        req = entry["request"]
        line = req.get("request_line", "")
        host = collector.header(req.get("headers"), "host").split(":")[0]
        rows.append(
            (
                f"demo{n:05d}",
                ts,
                host,
                ip,
                ip_country[ip],
                line.split(" ")[0],
                line.split(" ")[1] if " " in line else "",
                int(entry["response"].get("status") or 0),
                c.action,
                c.category,
                c.rule_id,
                c.rule_msg,
                c.rule_ids,
                c.score,
                collector.header(req.get("headers"), "user-agent"),
                zlib.compress(json.dumps(entry).encode()),
            )
        )
    db.executemany(
        "INSERT INTO events(uid, ts, site, ip, country, method, uri, status, action, category, rule_id, rule_msg, "
        "rule_ids, score, ua, detail) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        rows,
    )
    db.commit()
    print("inserted", len(rows), "demo events")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "events.json")
