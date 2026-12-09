#!/www/server/panel/pyenv/bin/python3
# coding: utf-8
"""ModSecurity WAF (aaPanel plugin) - country database.

Uses the free "IP to Country Lite" database by DB-IP (https://db-ip.com),
licensed under CC BY 4.0.

  geo.py update   download the current monthly CSV, build lookup DB and
                  per-country CIDR lists, then regenerate the WAF config
  geo.py lookup IP
"""
import os, sys, gzip, csv, io, time, sqlite3, ipaddress, shutil, json, urllib.request
from functools import lru_cache

DATA_DIR = "/www/server/modsec_waf"
GEO_DIR = DATA_DIR + "/geo"
GEO_DB = GEO_DIR + "/geo.db"
STATE_DIR = DATA_DIR + "/state"
URL = "https://download.db-ip.com/free/dbip-country-lite-{}.csv.gz"


def log(msg):
    print("[{}] {}".format(time.strftime("%F %T"), msg), flush=True)


def _months():
    t = time.gmtime()
    y, m = t.tm_year, t.tm_mon
    out = []
    for _ in range(3):
        out.append("{:04d}-{:02d}".format(y, m))
        m -= 1
        if m == 0:
            y, m = y - 1, 12
    return out


def download():
    for ym in _months():
        url = URL.format(ym)
        log("Downloading " + url)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "aaPanel-modsec-waf/1.0"})
            with urllib.request.urlopen(req, timeout=120) as r:
                data = r.read()
            if len(data) > 1000000:
                return ym, data
        except Exception as e:
            log("  failed: {}".format(e))
    raise RuntimeError("Could not download the DB-IP country database")


def build(ym, gz):
    tmp_dir = GEO_DIR + ".new"
    shutil.rmtree(tmp_dir, ignore_errors=True)
    os.makedirs(tmp_dir + "/cc")
    db = sqlite3.connect(tmp_dir + "/geo.db")
    db.executescript("CREATE TABLE v4(start INTEGER PRIMARY KEY, stop INTEGER, cc TEXT);"
                     "CREATE TABLE v6(start TEXT PRIMARY KEY, stop TEXT, cc TEXT);")
    files = {}
    n = 0
    rows4, rows6 = [], []
    text = io.TextIOWrapper(gzip.GzipFile(fileobj=io.BytesIO(gz)), encoding="utf-8")
    for row in csv.reader(text):
        if len(row) < 3:
            continue
        s, e, cc = row[0].strip(), row[1].strip(), row[2].strip().upper()
        if not cc or cc == "ZZ" or len(cc) != 2:
            continue
        try:
            a, b = ipaddress.ip_address(s), ipaddress.ip_address(e)
        except ValueError:
            continue
        if a.version == 4:
            rows4.append((int(a), int(b), cc))
        else:
            rows6.append(("%032x" % int(a), "%032x" % int(b), cc))
        f = files.get(cc)
        if f is None:
            f = files[cc] = open("{}/cc/{}.txt".format(tmp_dir, cc), "w")
        for net in ipaddress.summarize_address_range(a, b):
            f.write((str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)) + "\n")
        n += 1
        if len(rows4) > 50000:
            db.executemany("INSERT OR REPLACE INTO v4 VALUES (?,?,?)", rows4)
            rows4 = []
        if len(rows6) > 50000:
            db.executemany("INSERT OR REPLACE INTO v6 VALUES (?,?,?)", rows6)
            rows6 = []
    db.executemany("INSERT OR REPLACE INTO v4 VALUES (?,?,?)", rows4)
    db.executemany("INSERT OR REPLACE INTO v6 VALUES (?,?,?)", rows6)
    db.commit()
    db.close()
    for f in files.values():
        f.close()
    if n < 100000:
        raise RuntimeError("Database looks incomplete ({} ranges)".format(n))
    os.chmod(tmp_dir, 0o755)
    old = GEO_DIR + ".old"
    shutil.rmtree(old, ignore_errors=True)
    if os.path.exists(GEO_DIR):
        os.rename(GEO_DIR, old)
    os.rename(tmp_dir, GEO_DIR)
    shutil.rmtree(old, ignore_errors=True)
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(STATE_DIR + "/geo_version", "w") as f:
        f.write(ym)
    log("Built {} ranges for {} countries".format(n, len(files)))


@lru_cache(maxsize=50000)
def lookup(ip):
    if not ip or not os.path.exists(GEO_DB):
        return ""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    if a.is_private or a.is_loopback:
        return "LAN"
    try:
        db = _conn()
        if a.version == 4:
            r = db.execute("SELECT stop, cc FROM v4 WHERE start<=? ORDER BY start DESC LIMIT 1", (int(a),)).fetchone()
            return r[1] if r and int(a) <= r[0] else ""
        k = "%032x" % int(a)
        r = db.execute("SELECT stop, cc FROM v6 WHERE start<=? ORDER BY start DESC LIMIT 1", (k,)).fetchone()
        return r[1] if r and k <= r[0] else ""
    except sqlite3.Error:
        return ""


_db = None


def _conn():
    global _db
    if _db is None:
        _db = sqlite3.connect("file:{}?mode=ro".format(GEO_DB), uri=True, timeout=10)
    return _db


def regenerate_config():
    """Re-apply the WAF config so country lists pick up the new database."""
    try:
        cfg = json.load(open(DATA_DIR + "/config.json"))
    except Exception:
        return
    if (cfg.get("country") or {}).get("mode", "off") == "off":
        return
    sys.path.insert(0, "/www/server/panel/plugin/modsec_waf")
    import modsec_waf_main
    r = modsec_waf_main.modsec_waf_main()._apply(modsec_waf_main.modsec_waf_main()._load())
    log("Config regenerated: {}".format(r.get("msg") if isinstance(r, dict) else r))


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "update":
        try:
            ym, data = download()
            build(ym, data)
            regenerate_config()
            log("Done")
        except Exception as e:
            log("ERROR: {}".format(e))
            sys.exit(1)
    elif len(sys.argv) > 2 and sys.argv[1] == "lookup":
        print(lookup(sys.argv[2]))
    else:
        print(__doc__)
