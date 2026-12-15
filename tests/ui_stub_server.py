"""CE 1.0.2 W9 UI stub server (test tool, not shipped in the image).

Serves the real console static files with FAKE API v2 answers (design-1.0.2 §7), so the UI can be checked in a
browser before the backend work packages exist: paging with cursors, partial pages, 429 busy, retention / disk /
noise fields, folded maps. Every text field carries hostile markup: if any of it renders as HTML, the
page gets an <img> element and the CDP check fails.

    python tests/ui_stub_server.py --bind 127.0.0.1 --port 18451 [--latency 7] [--busy-every 5] [--partial]

GET /_stub/log returns every /api/* request with start/end times (to check that refreshes never overlap).
No authentication: bind it to a lab address only, never to a public one.
"""
import argparse
import base64
import json
import os
import threading
import time
from datetime import datetime, timedelta, timezone

from flask import Flask, jsonify, request, send_from_directory

STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rpot", "console", "static")
XSS = '<img src=x data-xss=1>"\'&'
NOW = datetime.now(timezone.utc)


def iso(dt):
    return dt.isoformat(timespec="seconds").replace("+00:00", "Z")


def enc(v):
    return base64.urlsafe_b64encode(json.dumps(v).encode()).decode()


def dec(c):
    if c is None:
        return None
    if len(c) > 64:
        raise ValueError
    return json.loads(base64.urlsafe_b64decode(c.encode()))


EVENTS = [{"id": i, "ts": iso(NOW - timedelta(seconds=30 * (1000 - i))), "level": i % 6, "src_ip": f"203.0.113.{i % 250}",
           "sensor": "WEB-01", "proto": "http", "dst_port": 80, "type": "http.request" if i % 3 else "tcp.connect",
           "desc": f"event {i} {XSS}", "data": {"path": f"/p{i}{XSS}"}} for i in range(1, 1001)]
INCIDENTS = [{"id": i, "level": 1 + i % 5, "host": f"host-{i}{XSS}", "src_ip": f"198.51.100.{i % 250}", "internal": i % 2 == 0,
              "title": f"incident {i} {XSS}", "sensors": ["WEB-01", f"DC{XSS}"], "count": i * 3, "status": "open",
              "first_ts": iso(NOW - timedelta(hours=2)), "last_ts": iso(NOW - timedelta(seconds=i * 20)), "kind": "host",
              "note": f"note {XSS}" if i == 1 else None} for i in range(1, 701)]
HOSTS = [{"ip": f"10.{i // 250}.{i % 250}.1", "max_level": i % 6, "rdns": f"r{i}{XSS}",
          "names": {"workstation": [f"WS{i}{XSS}"], "logon": [], "tried": ["admin", XSS]}, "internal": True,
          "allowlisted": False, "first_ts": iso(NOW - timedelta(days=1)), "last_ts": iso(NOW - timedelta(seconds=i * 7))}
         for i in range(1, 451)]


def make_app(a):
    app = Flask(__name__, static_folder=None)
    log, lock, n = [], threading.Lock(), {"api": 0}

    @app.before_request
    def before():
        if request.path.startswith("/api/"):
            request._t0 = time.time()
            with lock:
                n["api"] += 1
                k = n["api"]
            if a.latency:
                time.sleep(a.latency)
            if a.busy_every and k % a.busy_every == 0:
                r = jsonify(error="busy")
                r.status_code, r.headers["Retry-After"] = 429, "2"
                return r

    @app.after_request
    def after(r):
        if request.path.startswith("/api/"):
            with lock:
                log.append({"path": request.full_path, "t0": getattr(request, "_t0", time.time()), "t1": time.time(),
                            "status": r.status_code})
        r.headers["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                                                "script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
        return r

    def page(rows, size, key):
        try:
            c = dec(request.args.get("cursor"))
        except Exception:
            return jsonify(error="bad_cursor"), 400
        lim = min(int(request.args.get("limit", size)), 500)
        start = 0 if c is None else next((i + 1 for i, r in enumerate(rows) if key(r) == c), len(rows))
        out = rows[start:start + lim]
        more = start + lim < len(rows)
        d = {"rows": out, "next": enc(key(out[-1])) if out and more else None, "partial": False}
        if a.partial and more and start // lim % 2 == 1:        # every 2nd page "ran out of budget"
            d.update(partial=True, scanned_to_ts=out[-1].get("ts") or out[-1].get("last_ts"))
        return jsonify(d)

    @app.get("/")
    @app.get("/wall")
    def index():
        return send_from_directory(STATIC, "index.html")

    @app.get("/static/<path:p>")
    def static_files(p):
        return send_from_directory(STATIC, p)

    @app.get("/_stub/log")
    def stub_log():
        with lock:
            return jsonify(log)

    @app.get("/api/whoami")
    def whoami():
        return jsonify(role="admin")

    @app.get("/api/summary")
    def summary():
        return jsonify(company=f"ACME {XSS}", domain="acme.test", version="1.0.2", edition="community", now=iso(datetime.now(timezone.utc)),
                       server_time=time.time(), clock_synced=True, real_incidents=12, critical=2, honeytokens=1, attackers=5,
                       touches=900, sensors_online=2, sensors_total=2, events=123456, sensors_offline=[],
                       retention={"events": 30, "alerts": 90, "incidents": 365}, purge={"backlog": True, "paused": False},
                       rebuilding={"rollups_from": iso(NOW - timedelta(days=3)), "indexes_pending": ["inc_lvl"]},
                       disk={"state": "low1", "free_bytes": 3 * 2 ** 30, "total_bytes": 40 * 2 ** 30},
                       db={"size_bytes": 5 * 2 ** 30}, noise={"received_24h": 350000, "stored_24h": 21000})

    @app.get("/api/events")
    def events():
        rows = sorted(EVENTS, key=lambda r: -r["id"])
        if request.args.get("src"):
            rows = [r for r in rows if r["src_ip"] == request.args["src"]]
        if request.args.get("incident"):
            rows = rows[:900]
        rows = [r for r in rows if r["level"] >= int(request.args.get("min_level", 0))] if not request.args.get("incident") else rows
        return page(rows, 100, lambda r: r["id"])

    @app.get("/api/incidents")
    def incidents():
        rows = [r for r in INCIDENTS if r["level"] >= int(request.args.get("min_level", 1))]
        rows.sort(key=lambda r: (-r["level"], r["last_ts"]), reverse=False)
        return page(rows, 300, lambda r: r["id"])

    @app.get("/api/incident/<int:iid>")
    def incident(iid):
        d = dict(INCIDENTS[(iid - 1) % len(INCIDENTS)], events=sorted(EVENTS, key=lambda r: -r["id"])[:500],
                 next=enc(EVENTS[-500]["id"]))
        return jsonify(d)

    @app.get("/api/hosts")
    def hosts():
        return page(HOSTS, 200, lambda r: r["ip"])

    @app.get("/api/host/<ip>")
    def host(ip):
        evs = [e for e in EVENTS if e["src_ip"] == ip][::-1]
        return jsonify(ip=ip, label=f"{ip} {XSS}", max_level=4, internal=False, rdns=XSS, names={"workstation": [XSS]},
                       first_ts=iso(NOW - timedelta(days=1)), last_ts=iso(NOW), path=[{"sensor": f"WEB{XSS}", "lvl": 3, "protos": "http", "first": iso(NOW)}],
                       events=evs[:2], next=enc(evs[1]["id"]) if len(evs) > 2 else None)

    @app.get("/api/sensors")
    def sensors():
        return jsonify([{"name": f"WEB-01{XSS}", "role": "linux-web-hosting", "online": True, "ip": "203.0.113.5", "os": XSS,
                         "last_seen": iso(NOW), "services": ["http", XSS], "services_down": [XSS], "health": {},
                         "noise_24h": {"received": 350000, "stored": 21000}, "suppressed_24h": 4200},
                        {"name": "DC-01", "role": "windows-domain-controller", "online": True, "ip": "10.0.0.5", "os": "Windows",
                         "last_seen": iso(NOW), "services": ["smb"], "services_down": [], "health": {}}])

    @app.get("/api/tokens")
    def tokens():
        return jsonify([{"kind": "credential", "desc": f"bait {XSS}", "username": XSS, "planted": "DC-01:x", "valid_on": ["DC-01:smb"],
                         "count": 2, "last": iso(NOW), "sources": [XSS]}])

    @app.get("/api/fleet")
    def fleet():
        return jsonify(limit={"max": 3, "used": 2, "full": False, "message": "", "edition": "community", "local": 2, "remote": 0, "pending": 0},
                       roles=[{"id": "linux-web-hosting", "title": f"Linux {XSS}"}],
                       sensors=[{"name": f"WEB-01{XSS}", "role": "linux-web-hosting", "ip": "203.0.113.5", "remote": True, "revoked": False}],
                       pending=[{"name": f"P{XSS}", "role": "linux-web-hosting", "ip": "", "expires": time.time() + 3600}])

    @app.get("/api/graph")
    def graph():
        return jsonify(nodes=[], edges=[], now=iso(datetime.now(timezone.utc)), truncated=False, folded=1234,
                       rebuilding={"from_ts": iso(NOW - timedelta(days=3))})

    @app.get("/api/worldmap")
    def worldmap():
        return jsonify(points=[], countries=[], orgs=[], feed=[], sensors=[], site={"name": ""}, geo_sources=[], nogeo=0,
                       notice=None, now=iso(datetime.now(timezone.utc)), folded=True, rebuilding=None)

    return app


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18451)
    ap.add_argument("--latency", type=float, default=0)
    ap.add_argument("--busy-every", type=int, default=0)
    ap.add_argument("--partial", action="store_true")
    a = ap.parse_args()
    make_app(a).run(host=a.bind, port=a.port, threaded=True)
