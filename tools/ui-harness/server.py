#!/usr/bin/env python3
"""Local UI harness for the modsec_waf plugin (dev only).

Serves the plugin's index.html inside a page that mimics the aaPanel plugin dialog and
forwards /plugin?action=a&name=modsec_waf&s=<fn> to the real panel API (signed with the API key).
Usage: SK_FILE=<path to panel API secret> PANEL=https://<panel-host>:<port> python3 server.py [port]
"""

import hashlib
import json
import http.server
import os
import ssl
import sys
import time
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.join(ROOT, "..", "..", "modsec_waf")
PANEL = os.environ["PANEL"]
with open(os.environ["SK_FILE"]) as _f:
    TOKEN = hashlib.md5(_f.read().strip().encode()).hexdigest()
# DEV ONLY (never shipped: package.sh zips modsec_waf/ only): the test panel uses a self-signed certificate
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>modsec_waf UI harness</title>
<link rel="stylesheet" href="/vendor/layer/skin/layer.css">
<style>body{font-family:-apple-system,Helvetica,Arial,sans-serif;background:#f0f0f0;margin:0}
.layui-layer-page.harness{position:absolute;top:20px;left:20px;background:#fff;box-shadow:0 2px 12px rgba(0,0,0,.25)}
.layer-anim,.layui-layer{animation:none!important;-webkit-animation:none!important;opacity:1!important}
.harness .layui-layer-title{height:42px;line-height:42px;padding:0 16px;border-bottom:1px solid #eee;font-size:14px;background:#f8f8f8}</style>
<script src="/vendor/js/jquery-2.2.4.min.js"></script><script src="/vendor/layer/layer.js"></script></head>
<body><div class="layui-layer layui-layer-page harness"><div class="layui-layer-title">OpenWAF</div><div class="layui-layer-content" id="plugin"></div></div>
<script>layer.config({path:'/vendor/layer/'});$.get('/plugin-index.html',function(h){$('#plugin').html(h);
var q=new URLSearchParams(location.search);if(q.get('page'))setTimeout(function(){$('#mw-menu p[data-p="'+q.get('page')+'"]').click();},400);
if(q.get('click'))setTimeout(function(){$(q.get('click')).first().click();},2200);
if(q.get('val'))setTimeout(function(){var v=q.get('val').split('|');$(v[0]).val(v[1]).change();},2200);
if(q.get('scroll'))setTimeout(function(){$('*').each(function(){if(this.scrollHeight>this.clientHeight+5)this.scrollTop=this.scrollHeight;});},2600);
if(q.get('click2'))setTimeout(function(){$(q.get('click2')).first().click();},3800);});</script></body></html>"""


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urllib.parse.urlparse(self.path).path
        if p == "/":
            return self._send(200, PAGE.encode(), "text/html; charset=utf-8")
        if p == "/plugin-index.html":
            return self._send(200, open(os.path.join(PLUGIN, "index.html"), "rb").read(), "text/html; charset=utf-8")
        if p.startswith("/modsec_waf/static/"):
            f = os.path.normpath(os.path.join(PLUGIN, p[len("/modsec_waf/") :]))
        elif p.startswith("/static/js/echarts"):
            f = os.path.join(ROOT, "vendor/js/echarts.min.js")
        elif p.startswith("/vendor/"):
            f = os.path.normpath(os.path.join(ROOT, p[1:]))
        else:
            return self._send(404, b"not found", "text/plain")
        if not os.path.isfile(f):
            return self._send(404, b"not found", "text/plain")
        ct = (
            "application/javascript"
            if f.endswith(".js")
            else "text/css"
            if f.endswith(".css")
            else "image/png"
            if f.endswith(".png")
            else "application/octet-stream"
        )
        return self._send(200, open(f, "rb").read(), ct)

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if u.path != "/plugin" or q.get("name", [""])[0] != "modsec_waf":
            return self._send(404, b"{}", "application/json")
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qsl(self.rfile.read(n).decode())
        t = str(int(time.time()))
        form += [("request_time", t), ("request_token", hashlib.md5((t + TOKEN).encode()).hexdigest())]
        req = urllib.request.Request(
            PANEL + "/plugin?action=a&name=modsec_waf&s=" + urllib.parse.quote(q.get("s", [""])[0]),
            data=urllib.parse.urlencode(form).encode(),
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, context=CTX, timeout=180) as r:
                body = r.read()
        except Exception as e:
            body = json.dumps({"status": False, "msg": f"harness proxy error: {e}"}).encode()
        return self._send(200, body, "application/json")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    print(f"harness on http://127.0.0.1:{port}", flush=True)
    http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
