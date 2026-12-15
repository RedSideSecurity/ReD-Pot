"""ReD-Pot manager ("console").

Two HTTPS listeners share one Engine:
  * UI port     (default 8740): login, dashboard API, wall, canary beacons, fleet admin
  * sensor port (default 8741): enrollment, event ingest, config sync — sensors only
"""
import argparse
import base64
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import threading
import time
from collections import defaultdict, deque

from flask import Flask, Response, jsonify, request, send_from_directory, abort, make_response, redirect
from flask.json.provider import DefaultJSONProvider

from rpot import VERSION
from rpot.common.config import load_config
from rpot.common.edition import EDITION, MAX_DECOYS, LimitError, limit_message
from rpot.common.events import clean, now_iso
from rpot.common.iputil import ip_obj, norm_ip, strict_ip
from rpot.common.jsonsafe import NonFinite, dumps_safe, loads_strict
from rpot.console import export as X
from rpot.console import bodylimit as BL
from rpot.console.dbconn import Busy
from rpot.console.paging import BadCursor, as_dict
from rpot.console.reads import EV_LIMIT, EV_LIMIT_MAX, HOSTS_PAGE, INC_LIMIT, V1_LIMIT_MAX, EvFilter
from rpot.console.engine import Engine, iso
from rpot.console.fleet import Fleet
from rpot.console.memo import splice

HERE = os.path.dirname(os.path.abspath(__file__))
PIXEL = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=")
COOKIE = "rpot_ui"          # admin session (12 h)
WALL_COOKIE = "rpot_wall"   # read-only big-screen session (console.wall_days, default 7) — separate from the admin login


class SafeJSON(DefaultJSONProvider):
    """Pentest re-test R-4: every JSON answer is standard JSON. A NaN / Infinity (a row stored before 1.0.2) is sent
    as its text instead of a bare NaN token that makes the browser's JSON.parse fail for the whole page."""

    def dumps(self, obj, **kwargs):
        kwargs.setdefault("default", self.default)
        kwargs.setdefault("ensure_ascii", self.ensure_ascii)
        kwargs.setdefault("sort_keys", self.sort_keys)
        return dumps_safe(obj, **kwargs)


_CLOCK = {"t": 0, "v": None}


def clock_synced():
    """Kernel NTP state via adjtimex(2), read-only (modes=0: no privilege needed; in a container the clock is
    the host's). True = synchronised, False = TIME_ERROR (unsynchronised), None = unknown. Cached 60 s."""
    if time.monotonic() - _CLOCK["t"] < 60 and _CLOCK["t"]:
        return _CLOCK["v"]
    v = None
    try:
        import ctypes
        import ctypes.util
        libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
        buf = ctypes.create_string_buffer(512)            # struct timex (~208 B on 64-bit); modes (first int) = 0
        state = libc.adjtimex(buf)
        v = None if state < 0 else state != 5             # 5 = TIME_ERROR: clock not synchronised
    except (OSError, AttributeError, ValueError):
        pass
    _CLOCK.update(t=time.monotonic(), v=v)
    return v


def server_header(cfg):
    """Server header of the manager's UI + sensor API. Those ports may sit on a decoy's address (own-IP
    placement), so they answer like that host would: HTTP.sys on a Windows decoy, else nginx."""
    c = cfg.get("console") or {}
    mine = {c.get("mgmt_ip"), c.get("public_ip")} - {None, ""}
    win = any(s.get("ip") in mine and str(s.get("role", "")).startswith("windows") for s in cfg.get("sensors", []))
    return "Microsoft-HTTPAPI/2.0" if win else "nginx"


def create_app(cfg, db_path, geo_dir=None, log_dir=None):
    app = Flask(__name__, static_folder=None)
    app.json = SafeJSON(app)
    # pentest P-3: the UI has no upload; bodies are small JSON / one form field. Checked on Content-Length before
    # any parsing (ui_body_limit), enforced again while reading (Werkzeug) and by cheroot (serve_tls).
    app.config["MAX_CONTENT_LENGTH"] = BL.UI_MAX
    app.config["MAX_FORM_PARTS"] = BL.FORM_PARTS
    app.config["MAX_FORM_MEMORY_SIZE"] = BL.FORM_MEMORY
    admin_token = cfg["console"]["admin_token"]
    secret = hashlib.sha256(("rpot-ui:" + admin_token).encode()).digest()
    # wall sessions: signed with the WALL token too → a new wall link (reset-token --wall) logs out every
    # screen; bound to the screen's IP → a copied cookie is useless elsewhere
    def wall_secret():
        return hashlib.sha256(("rpot-wall:" + admin_token + ":" + (cfg["console"].get("wall_token") or "")).encode()).digest()
    try:
        wall_days = max(1, min(90, int(cfg["console"].get("wall_days", 7))))
    except (TypeError, ValueError):
        wall_days = 7
    wall_allow = []
    for c in cfg["console"].get("wall_allow") or []:
        try:
            wall_allow.append(ipaddress.ip_network(str(c).strip(), strict=False))
        except ValueError:
            print(f"[ReD-Pot manager] console.wall_allow: ignoring invalid entry {c!r}", flush=True)

    server_hdr = server_header(cfg)

    # re-review R2-L4: X-Forwarded-For is honoured only from these peers (console.trusted_proxies, CIDRs). Empty (the
    # default) = never, even with console.trust_xff on: a client that reaches the console directly could otherwise
    # name any address (e.g. an allow-listed one) as the source of a bait beacon.
    trusted_proxies = []
    for c in cfg["console"].get("trusted_proxies") or []:
        try:
            trusted_proxies.append(ipaddress.ip_network(str(c).strip(), strict=False))
        except ValueError:
            print(f"[ReD-Pot manager] console.trusted_proxies: ignoring invalid entry {c!r}", flush=True)

    def from_trusted_proxy(peer):
        a = ip_obj(peer)
        return a is not None and any(a in n for n in trusted_proxies)

    eng = Engine(cfg, db_path, geo_dir=geo_dir, log_dir=log_dir)
    app.engine = eng
    n_local = len(cfg.get("sensors", []))
    if n_local > MAX_DECOYS:          # D-6 layer 8: only the first MAX_DECOYS may talk (sensor API, layer 7)
        print(f"[ReD-Pot manager] WARNING: rpot.json lists {n_local} local decoys; this edition allows "
              f"{MAX_DECOYS}. Decoys after the first {MAX_DECOYS} are refused by the sensor API. "
              + limit_message(n_local), flush=True)

    # ---------------------------------------------------------------- auth helpers
    def sign(exp, role="admin"):
        msg = f"{exp}.{role}"
        return f"{msg}.{hmac.new(secret, msg.encode(), 'sha256').hexdigest()}"

    def wall_sign(exp, ip):
        msg = f"{exp}.wall"
        return f"{msg}.{hmac.new(wall_secret(), (msg + '|' + ip).encode(), 'sha256').hexdigest()}"

    def wall_ip_ok(ip):
        if not wall_allow:
            return True
        a = ip_obj(ip)                 # IPv4-mapped IPv6 peers match IPv4 entries
        if a is None:
            return False
        return any(a in n for n in wall_allow)

    def wall_cookie_valid():
        c = request.cookies.get(WALL_COOKIE, "")
        parts = c.split(".")
        ip = request.remote_addr or ""
        if len(parts) != 3 or not parts[0].isdigit() or parts[1] != "wall" or int(parts[0]) < time.time():
            return False
        return wall_ip_ok(ip) and hmac.compare_digest(c, wall_sign(int(parts[0]), ip))

    def cookie_valid(name, role):
        c = request.cookies.get(name, "")
        parts = c.split(".")
        if len(parts) != 3 or not parts[0].isdigit() or parts[1] != role or int(parts[0]) < time.time():
            return False
        return hmac.compare_digest(c, sign(int(parts[0]), role))

    def ui_role():
        """'admin' (full console), 'wall' (read-only big-screen view) or None.
        Admin and wall sessions live in different cookies, so both can exist in one browser."""
        if cookie_valid(COOKIE, "admin"):
            return "admin"
        if wall_cookie_valid():
            return "wall"
        return None

    def ui_ok():
        return ui_role() == "admin"

    deny = []
    for c in filter(None, os.environ.get("RPOT_UI_DENY_NETS", "").split(",")):
        try:
            deny.append(ipaddress.ip_network(c.strip(), strict=False))
        except ValueError:
            pass

    @app.before_request
    def deny_mgmt_network():
        """Decoys share the internal mgmt network with the manager: they may use the sensor API,
        never the UI port (a hijacked decoy must not even see the login page)."""
        if deny and request.remote_addr:
            a = ip_obj(request.remote_addr)     # ::ffff:<decoy> must be denied like <decoy>
            if a is None:
                return
            if any(a in n for n in deny):
                abort(403)

    @app.before_request
    def ui_body_limit():
        """Pentest P-3: a body over its route's cap is refused on its Content-Length, before anything reads it."""
        cap = BL.LOGIN_MAX if request.path == "/login" else BL.UI_MAX
        request.max_content_length = cap             # also bounds a chunked body while it is read
        n = BL.content_length(request.environ)
        if n is not None and (n < 0 or n > cap):
            return jsonify(error="payload too large"), 413

    fails = defaultdict(deque)   # key -> timestamps (brute-force / abuse protection; console may be public)
    flock = threading.Lock()

    def throttled(key, limit=10, window=600, count=False):
        """True if `key` exceeded `limit` events in `window` s. count=True records this call too.
        Never sleeps in a worker thread (that would let 12 slow requests freeze the UI)."""
        now = time.time()
        with flock:
            if len(fails) > 50000:
                for k in [k for k, q in fails.items() if not q or now - q[-1] > window]:
                    del fails[k]
            q = fails[key]
            while q and now - q[0] > window:
                q.popleft()
            over = len(q) >= limit
            if count and not over:
                q.append(now)
            return over

    def same(a, b):
        return hmac.compare_digest(str(a).encode("utf-8", "surrogatepass"), str(b).encode("utf-8", "surrogatepass"))

    @app.after_request
    def headers(r):
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["Referrer-Policy"] = "no-referrer"
        r.headers["X-Frame-Options"] = "DENY"
        r.headers["Server"] = server_hdr
        if request.path.startswith("/c/"):
            r.headers["Server"] = "Microsoft-IIS/10.0"
            r.headers["Cache-Control"] = "no-store"
        else:
            r.headers["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                                                    "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; "
                                                    "form-action 'self'; base-uri 'none'; object-src 'none'")
        return r

    @app.teardown_request
    def release_reader(_exc):
        eng.db.release()        # RC-79: this worker's SQLite page cache goes back when its request ends

    # ---------------------------------------------------------------- canary beacons
    @app.get("/c/<path:tok>")
    def canary(tok):
        tid = tok.split(".")[0]
        t = eng.fleet.all_tokens().get(tid)
        if t and t.get("kind") == "document" and not throttled("c:" + (request.remote_addr or "?"), 30, 600, count=True):
            src = norm_ip(request.remote_addr)
            data = {"token": tid, "desc": t["desc"], "planted": t["planted"],
                    "ua": (request.headers.get("User-Agent") or "")[:200]}
            xff = ",".join(request.headers.getlist("X-Forwarded-For"))
            via_proxy = False
            if cfg["console"].get("trust_xff") and xff.strip() and from_trusted_proxy(request.remote_addr):
                # security review L5: the RIGHTMOST entry is the one the trusted proxy added; everything left of it
                # is client-supplied (a client could name an allow-listed address there and mute the bait alert)
                cand = xff.split(",")[-1].strip()
                if ip_obj(cand) is not None:
                    src, via_proxy = str(ip_obj(cand)), True
                    data["via_proxy"] = norm_ip(request.remote_addr)
            eng.ingest([{"ts": now_iso(), "sensor": "CANARY", "role": "canary", "sensor_ip": None, "src_ip": src,
                         "src_port": None, "dst_port": None, "proto": "http", "type": "canary.hit", "session": None,
                         "data": data, "src_via_proxy": via_proxy}])
        r = make_response(PIXEL)
        r.headers["Content-Type"] = "image/png"
        return r

    # ---------------------------------------------------------------- UI auth

    @app.post("/login")
    def login():
        ip = request.remote_addr or "?"
        if throttled("login:" + ip):
            return redirect("/?locked=1"), 302
        # P-3: the body is at most LOGIN_MAX bytes here (ui_body_limit), so the form parse is small and cheap
        request.max_form_parts = 4
        tok = (request.form.get("token") or "").strip()[:200]
        if not same(tok, admin_token):
            throttled("login:" + ip, count=True)
            return redirect("/?bad=1")
        fails.pop("login:" + ip, None)
        r = redirect("/")
        exp = int(time.time()) + 12 * 3600
        r.set_cookie(COOKIE, sign(exp), max_age=12 * 3600, httponly=True, samesite="Strict",
                     secure=request.is_secure)
        return r

    @app.get("/wall")
    def wall():
        """Big-screen attack map.
        /wall?k=<console.wall_token> → 30-day read-only 'wall' cookie (for TVs / kiosks), then /wall.
        /wall as a logged-in admin   → same view, no token needed (opened from the console menu)."""
        k = request.args.get("k")
        if k is not None:
            wt = cfg["console"].get("wall_token") or ""
            ip = request.remote_addr or "?"
            if throttled("wall:" + ip):
                abort(429)
            if not wt or not same(k[:200], wt):
                throttled("wall:" + ip, count=True)
                print(f"[ReD-Pot manager] wall link REFUSED from {ip}: wrong token", flush=True)
                abort(403)
            if not wall_ip_ok(ip):
                print(f"[ReD-Pot manager] wall link REFUSED from {ip}: not in console.wall_allow", flush=True)
                abort(403)
            r = redirect("/wall")   # drop the token from the address bar / history
            exp = int(time.time()) + wall_days * 86400
            r.set_cookie(WALL_COOKIE, wall_sign(exp, ip), max_age=wall_days * 86400, httponly=True, samesite="Strict",
                         secure=request.is_secure)
            print(f"[ReD-Pot manager] wall screen opened from {ip} (valid {wall_days} days, this IP only)", flush=True)
            return r
        if not ui_role():
            return redirect("/")
        return send_from_directory(os.path.join(HERE, "static"), "index.html")

    @app.get("/api/whoami")
    def whoami():
        role = ui_role()
        if not role:
            abort(401)
        return jsonify(role=role)

    @app.post("/logout")
    def logout():
        r = redirect("/")
        r.delete_cookie(COOKIE)
        return r

    @app.get("/")
    def index():
        # the dashboard needs the ADMIN session; a wall-only browser gets the login page (never the wall)
        page = "index.html" if ui_role() == "admin" else "login.html"
        return send_from_directory(os.path.join(HERE, "static"), page)

    PUBLIC_STATIC = {"login.js", "app.css", "brand/rpot-logo-dark.svg", "brand/favicon.svg", "brand/rpot-icon.svg"}

    @app.get("/static/<path:p>")
    def static_files(p):
        if not ui_role() and p not in PUBLIC_STATIC:      # exact names: no '/static/login/../app.js' tricks
            abort(401)
        return send_from_directory(os.path.join(HERE, "static"), p)

    def need_ui(wall=False):
        """Admin always; the read-only wall role only where wall=True (map + counters)."""
        role = ui_role()
        if role == "admin" or (wall and role == "wall"):
            return
        abort(401 if not role else 403)

    def num(name, default, lo, hi):
        try:
            return max(lo, min(hi, float(request.args.get(name, default))))
        except ValueError:
            return default

    @app.errorhandler(Busy)
    def busy(_e):
        """ReadSlots (CE 1.0.2): too many heavy reads from this address or overall. Fixed text, no detail."""
        r = jsonify(error="busy")
        r.status_code = 429
        r.headers["Retry-After"] = "2"
        return r

    @app.errorhandler(BadCursor)
    def bad_cursor(_e):
        return jsonify(error="bad_cursor"), 400

    def slot():
        """A heavy read (pages, drawers, map memo misses): ReadSlots per client address (Busy -> 429)."""
        return eng.slots.acquire(request.remote_addr)

    def cursor_arg():
        c = request.args.get("cursor")
        if c is None or c == "":
            return None
        if len(c) > 64:                          # before any decoding
            raise BadCursor("bad cursor")
        return c

    def v1():
        """?v=1: the 1.0.1 list shape for one release (same budget, at most V1_LIMIT_MAX rows)."""
        return request.args.get("v") == "1"

    def paged(p):
        return jsonify(p.rows) if v1() else jsonify(as_dict(p))

    def slotted(fn):
        def run():
            with slot():
                return fn()
        return run

    def released(fn):
        """RC-79: a background map job (memo worker thread, no request) gives its SQLite page cache back when done."""
        def run():
            try:
                return fn()
            finally:
                eng.db.release()
        return run

    # ---------------------------------------------------------------- dashboard API
    @app.get("/api/summary")
    def api_summary():
        need_ui(wall=True)
        h = map_hours()
        d = eng.memo(("summary", h), lambda: eng.summary_counts(h), eng.summary_ttl(h))   # RC-64: 60 s above 24 h
        d.update(eng.memo(("summary_live",), eng.summary_live))    # 5 s: it carries the decoy offline state
        # server clock: the UI computes "ago" against it and warns when browser and server disagree (> 2 min)
        d.update(company=cfg["company"]["name"], domain=cfg["company"]["domain"], version=VERSION, edition=EDITION, now=now_iso(),
                 server_time=round(time.time(), 3), clock_synced=clock_synced())
        st = eng.storage()
        d["disk"] = dict(d.get("disk") or {}, state=eng.disk.state())    # low-disk state: always fresh, wall too
        pol = eng.retention
        d["retention"] = {"events": pol.events, "alerts": pol.alerts, "incidents": pol.incidents}
        ps = eng.purge_state()
        d["purge"] = {"backlog": ps["backlog"], "paused": ps["paused"]}
        rb = dict(d.get("rebuilding") or {})
        rb.setdefault("indexes_pending", list(eng.walk.pending))
        prog = getattr(eng.walk, "progress", None)
        prog = prog() if callable(prog) else None
        if isinstance(prog, dict):         # RC-65: events left + time left of the map history rebuild
            rb.update(events_left=prog.get("events_left"), eta_s=prog.get("eta_s"))
        d["rebuilding"] = rb
        if ui_role() != "admin":                 # kiosk wall: counters only, no decoy names
            d["sensors_offline"] = len(d.get("sensors_offline") or [])
            d.pop("version", None)               # F3: the version is shown to the admin only (not on a wall screen)
            if isinstance(d.get("disk"), dict):  # the wall keeps the state only, never sizes
                d["disk"] = {k: v for k, v in d["disk"].items() if k == "state"}
        else:
            if "db" in st:
                d["db"] = dict(st["db"])
            if "disk" in st:
                d["disk"] = dict(d.get("disk") or {}, **st["disk"])
        return jsonify(d)

    MAP_HOURS = (0.25, 1, 24, 168, 720, 24 * 90)   # the UI's range presets (+ the 90-day API maximum)

    def map_hours():
        """Final review R3-L3: the map APIs are cached per parameter set, so `hours` is rounded UP to a preset: a client
        cannot fill the cache (or the single-flight lock map) with thousands of distinct values."""
        h = num("hours", 24, 0.25, 24 * 90)
        return next(p for p in MAP_HOURS if p >= h)

    def map_json(raw, head):
        """A cached map answer (JSON text without "now") with the current server time and `head` in front."""
        return Response(splice(raw, dict({"now": now_iso()}, **head)), mimetype="application/json")

    @app.get("/api/graph")
    def api_graph():
        need_ui()
        args = (map_hours(), int(num("min_level", 1, 0, 5)),
                "all" if request.args.get("scope") == "all" else "internal")
        raw, meta = eng.memos.get_raw(("graph",) + args, slotted(lambda: eng.graph(*args)), eng.map_ttl(args[0]))
        return map_json(raw, {"as_of": meta["as_of"]})

    @app.get("/api/worldmap")
    def api_worldmap():
        """RC-64 / D-258: the range part of a 7 d / 30 d map is refreshed by the background worker and served up to
        Engine.map_stale(hours) s old (`as_of`, `stale`; `pending` while the first one is computed). The live feed
        and the decoys are recomputed for every request (MEMO_TTL)."""
        need_ui(wall=True)
        args = (map_hours(), int(num("min_level", 1, 0, 5)))
        key, ttl, stale = ("worldmap",) + args, eng.map_ttl(args[0]), eng.map_stale(args[0])
        if stale:
            raw, meta = eng.memos.get_raw(key, released(lambda: eng.worldmap_map(*args)), ttl, stale=stale, wait=eng.MAP_WAIT,
                                          placeholder=lambda: eng.worldmap_pending(*args))
        else:
            raw, meta = eng.memos.get_raw(key, slotted(lambda: eng.worldmap_map(*args)), ttl)
        live = eng.memo(("worldmap_live",) + args, slotted(lambda: eng.worldmap_live(*args)))
        if ui_role() != "admin":                 # kiosk wall: decoy names + positions, never their addresses
            live["sensors"] = [{k: v for k, v in x.items() if k not in ("ip", "geo_ip")} for x in live.get("sensors") or []]
        return map_json(raw, dict(meta, **live))

    @app.get("/api/incidents")
    def api_incidents():
        need_ui()
        lim = int(num("limit", INC_LIMIT, 1, V1_LIMIT_MAX if v1() else INC_LIMIT))
        with slot():
            p = eng.incidents_page(num("hours", 24 * 7, 1, 24 * 365), int(num("min_level", 1, 0, 5)),
                                   (request.args.get("status") or None), cursor_arg(), lim,
                                   limit_max=V1_LIMIT_MAX if v1() else None)
        return paged(p)

    @app.get("/api/incident/<int:iid>")
    def api_incident(iid):
        need_ui()
        with slot():
            d = eng.incident(iid)
        return jsonify(d) if d else (jsonify(error="not found"), 404)

    @app.post("/api/incident/<int:iid>/status")
    def api_incident_status(iid):
        need_ui()
        if request.headers.get("X-Requested-With") != "rpot":
            abort(403)
        b = request.get_json(silent=True) or {}
        st = b.get("status")
        if st not in ("open", "ack", "closed", "false_positive"):
            abort(400)
        eng.set_status(iid, st, (b.get("note") or "")[:1000] or None)
        return jsonify(ok=True)

    @app.get("/api/events")
    def api_events():
        need_ui()
        inc = request.args.get("incident")
        if inc is not None and not (inc.isascii() and inc.isdigit() and len(inc) <= 15):
            return jsonify(error="bad request"), 400
        f = EvFilter(hours=num("hours", 24, 0.25, 24 * 90), min_level=int(num("min_level", 0, 0, 5)),
                     src=(request.args.get("src") or None), incident=int(inc) if inc is not None else None,
                     sensor=(request.args.get("sensor") or None))
        lim = int(num("limit", EV_LIMIT, 1, EV_LIMIT_MAX))
        with slot():
            p = eng.events_page(f, cursor_arg(), lim)
        return paged(p)

    @app.get("/api/hosts")
    def api_hosts():
        need_ui()
        lim = int(num("limit", HOSTS_PAGE, 1, V1_LIMIT_MAX)) if v1() else HOSTS_PAGE
        with slot():
            p = eng.hosts_page(num("hours", 24 * 7, 1, 24 * 365), cursor_arg(), lim)
        return paged(p)

    @app.get("/api/host/<ip>")
    def api_host(ip):
        need_ui()
        with slot():
            d = eng.host(ip)
        return jsonify(d) if d else (jsonify(error="not found"), 404)

    @app.get("/api/sensors")
    def api_sensors():
        need_ui()
        return jsonify(eng.sensors())

    @app.get("/api/tokens")
    def api_tokens():
        need_ui()
        return jsonify(eng.tokens())

    @app.get("/api/export")
    def api_export():
        """JSON Export (D-4): incidents + alert records of UTC days [from, to]. Admin only, CSRF header,
        one export at a time, 10 per 10 min per IP, refused (413) instead of truncated when too large."""
        need_ui()
        if request.headers.get("X-Requested-With") != "rpot":
            abort(403)

        def out(r, code):
            r.status_code = code
            r.headers["Cache-Control"] = "no-store"
            return r

        try:
            d1, d2 = X.parse_dates(request.args.get("from"), request.args.get("to"))
        except ValueError as e:
            return out(jsonify(error=str(e)), 400)
        if throttled("export:" + (request.remote_addr or "?"), 10, 600, count=True):
            return out(jsonify(error="too many exports from this address; try again in a few minutes"), 429)
        token = X.GATE.acquire(stale=X.WALL_SECONDS + X.STALE_GRACE)
        if token is None:
            return out(jsonify(error="another export is running; try again when it has finished"), 429)
        held = {"conn": None, "owned_by_response": False}

        def release():                     # idempotent: response close, or this handler on any other path
            c, held["conn"] = held["conn"], None
            try:
                if c is not None:
                    c.close()
            finally:
                X.GATE.release(token)
        try:
            conn = held["conn"] = X.open_snapshot(eng.db_path)
            rng = X.day_range(d1, d2)
            cap = X.MAX_BYTES
            st = X.stats(conn, rng, limit=cap)     # P-5: an over-size range stops reading once it is past the cap
            if st["bytes"] > cap:
                return out(jsonify(error="export too large; narrow the date range", incidents=st["incidents"],
                                   alerts=st["alerts"], bytes=st["bytes"], max_bytes=cap), 413)
            gen = X.iter_json(conn, rng, X.build_meta(d1, d2, st), max_bytes=cap,
                              deadline=time.monotonic() + X.WALL_SECONDS)
            r = Response(gen, mimetype="application/json")
            r.headers["Content-Disposition"] = f'attachment; filename="{X.filename(d1, d2)}"'
            r.headers["Cache-Control"] = "no-store"
            r.call_on_close(release)
            held["owned_by_response"] = True
            return r
        finally:
            if not held["owned_by_response"]:
                release()

    # ---------------------------------------------------------------- fleet (sensor) admin
    def join_string(token, role=None):
        """redpot://HOST:PORT/TOKEN[?role=ID]#FP — the role hint lets the sensor installer plan host SSH
        before it redeems the one-time token (the token itself still decides the role)."""
        c = cfg["console"]
        host = c.get("public_ip") or c.get("advertise_host") or c.get("mgmt_ip") or request.host.split(":")[0]
        hint = f"?role={role}" if role and re.fullmatch(r"[a-z0-9-]{1,40}", str(role)) else ""
        return f"redpot://{host}:{c.get('sensor_port', 8741)}/{token}{hint}#{c.get('fingerprint', '')}"

    @app.get("/api/fleet")
    def api_fleet():
        need_ui()
        from rpot.common.config import load_roles
        lim = dict(eng.fleet.slots(), edition=EDITION)
        lim["full"] = lim["used"] >= lim["max"]                # used may be > max (tampering / race): still full
        lim["message"] = limit_message(lim["used"]) if lim["full"] else None
        return jsonify(sensors=eng.fleet.listing(), pending=eng.fleet.pending(), limit=lim,
                       roles=[{"id": r["id"], "title": r["title"]} for r in load_roles().values()])

    @app.post("/api/fleet/enroll")
    def api_fleet_enroll():
        need_ui()
        if request.headers.get("X-Requested-With") != "rpot":
            abort(403)
        b = request.get_json(silent=True) or {}
        try:
            tok = eng.fleet.create_enrollment(b.get("name"), b.get("role"), b.get("ip") or None)
        except LimitError as e:
            return jsonify(error=str(e), used=getattr(e, "used", None)), 400
        except ValueError as e:
            return jsonify(error=str(e)), 400
        j = join_string(tok, b.get("role"))
        # RC-22 / VM defect B7: the one-time join string is never part of a command line (ps shows argv, and sudo
        # keeps it for the whole install): the installer asks for it, or reads it with --join - / --join-file.
        return jsonify(join=j, command="sudo ./install.sh sensor", expires_hours=24,
                       hint="Paste the join string when the installer asks for it. Unattended installs: --join-file "
                            "FILE (root-only, chmod 600) or --join - (standard input). Never put it on the command line.")

    @app.post("/api/fleet/<name>/revoke")
    def api_fleet_revoke(name):
        need_ui()
        if request.headers.get("X-Requested-With") != "rpot":
            abort(403)
        return jsonify(ok=eng.fleet.revoke(name))

    @app.post("/api/fleet/<name>/cancel")
    def api_fleet_cancel(name):
        """Cancel a pending (unused) join command: frees its decoy slot immediately."""
        need_ui()
        if request.headers.get("X-Requested-With") != "rpot":
            abort(403)
        ok = eng.fleet.cancel_enrollment(name[:64])
        return (jsonify(ok=True), 200) if ok else (jsonify(error="no pending join for this name"), 404)

    @app.post("/api/fleet/<name>/delete")
    def api_fleet_delete(name):
        need_ui()
        if request.headers.get("X-Requested-With") != "rpot":
            abort(403)
        ok = eng.fleet.delete(name)
        return (jsonify(ok=True), 200) if ok else (jsonify(error="only a revoked remote sensor can be deleted"), 400)

    @app.get("/healthz")
    def healthz():
        return jsonify(ok=True)

    return app


def create_sensor_app(eng):
    """Sensor-facing API (separate port). Every request except enrollment needs
    `Authorization: Bearer NAME:SECRET`; events are force-stamped with the authenticated name
    so one sensor can never speak for another."""
    app = Flask("rpot-sensor-api", static_folder=None)
    app.json = SafeJSON(app)
    app.config["MAX_CONTENT_LENGTH"] = BL.INGEST_MAX
    slots = BL.BodySlots()

    def route_cap():
        if request.method == "POST" and request.path == "/api/ingest":
            return BL.INGEST_MAX
        if request.method == "POST" and request.path == "/api/enroll":
            return BL.ENROLL_MAX
        return BL.SENSOR_OTHER_MAX

    @app.before_request
    def body_limit():
        """Pentest P-2: nothing is read, inflated or parsed here. A body over its route's cap is refused on its
        Content-Length (413) before authentication; bodies are read later, by the route, after its own checks."""
        cap = route_cap()
        request.max_content_length = cap
        n = BL.content_length(request.environ)
        if n is not None and (n < 0 or n > cap):
            return jsonify(error="payload too large"), 413
        try:
            BL.encoding(request.environ)
        except BL.BadBody as e:
            return jsonify(error=str(e)), e.status

    def json_body(cap, hold=None):
        """The route's JSON body (dict/list/...) or None when it is not JSON. Streamed, gzip inflated with a hard
        cap (BL.read_body); raises BL.TooLarge / BL.BadBody / BL.NoSlot (mapped to 413 / 400 / 503 below)."""
        raw = BL.read_body(request.stream, cap, BL.encoding(request.environ) == "gzip",
                           BL.content_length(request.environ), hold.grow if hold is not None else None)
        try:        # R-4: NaN / Infinity / 1e999 are not JSON; NonFinite propagates (the route answers 400 + log line)
            return loads_strict(raw) if raw else None
        except NonFinite:
            raise
        except (ValueError, RecursionError):
            return None

    @app.errorhandler(BL.TooLarge)
    def too_large(_e):
        return jsonify(error="payload too large"), 413

    @app.errorhandler(BL.BadBody)
    def bad_body(e):
        return jsonify(error=str(e)), e.status

    @app.errorhandler(BL.NoSlot)
    def no_slot(_e):
        r = jsonify(error="busy")
        r.status_code = 503
        r.headers["Retry-After"] = "2"
        return r

    tries = defaultdict(deque)
    lock = threading.Lock()
    over_logged = set()       # over-limit decoy names already logged (bounded)
    bad_logged = {}           # R-4: decoy name -> monotonic time of its last "invalid event" log line (bounded)

    def log_invalid(name, what):
        """At most one line per decoy per minute: a decoy key holder must not be able to flood the console log."""
        now = time.monotonic()
        with lock:
            if now - bad_logged.get(name, -1e9) < 60:
                return
            if len(bad_logged) >= 1000:
                for k in [k for k, t in bad_logged.items() if now - t >= 60]:
                    del bad_logged[k]
                if len(bad_logged) >= 1000:
                    return
            bad_logged[name] = now
        print(f"[ReD-Pot manager] decoy {name}: {what} (further lines for this decoy muted for 60 s)", flush=True)

    def who():
        h = request.headers.get("Authorization", "")
        name = eng.fleet.authenticate(h[7:]) if h.startswith("Bearer ") else None
        if not name:
            abort(401)
        if name not in eng.fleet.allowed_names():      # D-6 layer 7: authenticated but beyond the decoy cap
            with lock:
                first = name not in over_logged and len(over_logged) < 1000
                if first:
                    over_logged.add(name)
            if first:
                print(f"[ReD-Pot manager] decoy {name} refused: beyond the {EDITION} edition limit of {MAX_DECOYS} "
                      "decoys (newest / un-enrolled decoys lose). " + limit_message(eng.fleet.slots()["used"]), flush=True)
            abort(403)
        return name

    @app.after_request
    def headers(r):
        r.headers["Server"] = server_header(eng.cfg)
        r.headers["Cache-Control"] = "no-store"
        return r

    @app.teardown_request
    def release_reader(_exc):
        eng.db.release()        # RC-79: as on the UI port (every ingest request reads the fleet table)

    @app.post("/api/enroll")
    def enroll():
        ip = request.remote_addr or "?"
        with lock:
            q = tries[ip]
            now = time.time()
            while q and now - q[0] > 600:
                q.popleft()
            if len(q) >= 20:
                abort(429)
            q.append(now)
            if len(tries) > 20000:
                for k in [k for k, v in tries.items() if not v]:
                    del tries[k]
        try:
            b = json_body(BL.ENROLL_MAX)  # the token is inside the body: tiny cap, read only after the rate limit
        except NonFinite:                 # R-4: not JSON
            b = None
        if not isinstance(b, dict) or not isinstance(b.get("token", ""), str):
            return jsonify(error="bad request"), 400
        raw = b.get("info") if isinstance(b.get("info"), dict) else {}
        info = {str(k)[:40]: str(v)[:200] for k, v in list(raw.items())[:20]}
        info["source_ip"] = norm_ip(ip)          # ::ffff:a.b.c.d → a.b.c.d (dual-stack listener)
        try:
            res = eng.fleet.redeem(b.get("token", "")[:200], info)
        except LimitError as e:          # only reached with a VALID token; the token stays unused
            print(f"[ReD-Pot manager] enrollment from {ip} refused: decoy limit reached", flush=True)
            return jsonify(error="decoy limit reached", used=getattr(e, "used", None)), 409
        if not res:
            return jsonify(error="invalid, used or expired enrollment token"), 403
        sensor_json, baits = res
        sensor_json["manager"] = {"fingerprint": eng.cfg["console"].get("fingerprint")}
        return jsonify(sensor=sensor_json, baits=base64.b64encode(baits).decode())

    @app.post("/api/ingest")
    def ingest():
        name = who()
        if eng.disk.state() == "stop":  # RC-70 hard floor: nothing is written; the decoy retries, then logs locally (D-9)
            return jsonify(error="manager disk full", disk="stop"), 503
        with slots.hold() as hold:        # P-2: authenticated first; a big body holds one of BL.BIG_SLOTS
            try:
                body = json_body(BL.INGEST_MAX, hold)
            except NonFinite:             # R-4: not JSON (RFC 8259); a real decoy never sends it (clean() drops it)
                log_invalid(name, "batch refused: it holds NaN / Infinity (not valid JSON)")
                return jsonify(error="bad request: NaN / Infinity is not valid JSON"), 400
            if not isinstance(body, dict) or not isinstance(body.get("events", []), list):
                return jsonify(error="bad request"), 400
            evs, pos, bad = [], [], []
            for i, e in enumerate(body.get("events", [])[:5000]):
                if isinstance(e, dict):
                    out = intake(e, name)
                    if out is None:
                        bad.append(i)
                        continue
                    evs.append(out)
                    pos.append(i)
            del body
        if bad:           # R-4: an event whose src_ip is not an address is dropped; the rest of the batch is stored
            log_invalid(name, f"{len(bad)} event(s) refused: src_ip is not an IPv4/IPv6 address (first at index {bad[0]})")
        if evs and evs[-1].get("sensor_ip"):
            eng.fleet.note_ip(name, evs[-1]["sensor_ip"])
        refused = []
        stored = eng.committer.submit(evs, refused=refused)     # RC-63 F1: answered after the group COMMIT
        if refused:     # RC-58: disk low2 takes only L4+ / honeytoken / decoy health; the decoy logs the rest (D-9)
            return jsonify(ok=True, stored=stored, version=eng.fleet.version(),
                           disk="stop" if eng.disk.state() == "stop" else "low2", refused=[pos[j] for j in refused])
        return jsonify(ok=True, stored=stored, version=eng.fleet.version())

    def intake(e, name):
        """A decoy's event as the console stores it: the decoy's own clean() again (a modified sensor could send
        control characters or a lone surrogate that would roll back the whole batch), `data` cleaned from its own
        top level (the decoy's depth limit), `sensor` = the authenticated name."""
        data = e.get("data")
        out = clean({k: v for k, v in e.items() if k != "data"})
        if "data" in e:
            out["data"] = clean(data) if isinstance(data, dict) else data
        out["sensor"] = name
        # R-4: src_ip is null / absent (no source) or exactly one address; anything else drops the event (None)
        if out.get("src_ip") is not None:
            out["src_ip"] = strict_ip(out["src_ip"])
            if out["src_ip"] is None:
                return None
        # sensor_ip is the decoy's own address (its config): a bad one is not stored, the event is kept
        if out.get("sensor_ip") is not None:
            out["sensor_ip"] = strict_ip(out["sensor_ip"])
        return out

    @app.get("/api/config")
    def config():
        return jsonify(eng.fleet.sensor_config(who()))

    @app.get("/healthz")
    def healthz():
        return jsonify(ok=True)

    return app


def serve_tls(app, host, port, cert, key, name, keepalive=None):
    """Production WSGI server (cheroot) with TLS; plain HTTP only if no certificate is given.
    keepalive: idle seconds a connection may stay open (cheroot parks idle keep-alive sockets in a
    selector, so they cost no worker thread) — sensors reuse one connection for every heartbeat."""
    from cheroot import wsgi
    cap = app.config.get("MAX_CONTENT_LENGTH") or 0
    srv = wsgi.Server((host, port), BL.DrainUnread(app, cap) if cap else app, numthreads=24, server_name=name,
                      timeout=keepalive or 10)
    srv.max_request_body_size = cap        # pentest P-2/P-3: cheroot refuses a bigger body before the app runs
    srv.error_log = BL.QuietLog(name, srv.error_log)    # P-5: a client gone mid-answer is one line, no traceback
    if cert and key:
        from cheroot.ssl.builtin import BuiltinSSLAdapter
        srv.ssl_adapter = BuiltinSSLAdapter(cert, key)
    t = threading.Thread(target=srv.start, name=name, daemon=True)
    t.start()
    return srv


def main(argv=None):
    ap = argparse.ArgumentParser(description="ReD-Pot manager")
    ap.add_argument("--config", default=os.environ.get("RPOT_CONFIG", "/etc/rpot/rpot.json"))
    ap.add_argument("--db", default=os.environ.get("RPOT_DB", "/var/lib/rpot/rpot.db"))
    ap.add_argument("--bind", default=os.environ.get("RPOT_BIND", "0.0.0.0"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("RPOT_PORT", "8740")), help="UI port (inside the container)")
    ap.add_argument("--sensor-port", type=int, default=int(os.environ.get("RPOT_SENSOR_PORT", "8741")))
    ap.add_argument("--tls-dir", default=os.environ.get("RPOT_TLS_DIR", "/etc/rpot/tls"))
    ap.add_argument("--no-tls", action="store_true", help="dev only")
    a = ap.parse_args(argv)
    cfg = load_config(a.config)
    os.makedirs(os.path.dirname(os.path.abspath(a.db)), exist_ok=True)
    dbdir = os.path.dirname(os.path.abspath(a.db))
    cert = key = None
    if not a.no_tls:
        cert, key = os.path.join(a.tls_dir, "manager.crt"), os.path.join(a.tls_dir, "manager.key")
        if not (os.path.exists(cert) and os.path.exists(key)):
            raise SystemExit(f"TLS certificate missing in {a.tls_dir} (created by rpotctl init / installer)")
        from rpot.common.tlsutil import fingerprint_file
        cfg["console"]["fingerprint"] = fingerprint_file(cert)
    app = create_app(cfg, a.db, os.environ.get("RPOT_GEOIP_DIR") or os.path.join(dbdir, "geoip"),
                     os.environ.get("RPOT_LOG_DIR") or os.path.join(dbdir, "logs"))
    sapp = create_sensor_app(app.engine)
    al = app.engine.alert_log
    print(f"[ReD-Pot manager] logs: {al.path if al else 'alerts.json disabled'}"
          f"{' + events.json' if app.engine.event_log else ''}", flush=True)
    g = app.engine.geo
    print(f"[ReD-Pot manager] GeoIP: {', '.join(g.sources) if g.sources else 'none (run rpotctl.py geoip)'}", flush=True)
    if clock_synced() is False:
        print("[ReD-Pot manager] WARNING: the system clock is NOT synchronised (NTP). Incident times, 'ago' values and "
              "login sessions depend on it - enable NTP on the host (timedatectl set-ntp true).", flush=True)
    proto = "http" if a.no_tls else "https"
    serve_tls(app, a.bind, a.port, cert, key, "ui")
    serve_tls(sapp, a.bind, a.sensor_port, cert, key, "sensor-api", keepalive=75)
    from rpot.console.memtrim import Trimmer
    Trimmer().start()           # RC-79: free heap pages go back to the OS (384 MiB container)
    print(f"[ReD-Pot manager {VERSION}] {cfg['company']['name']}: UI {proto}://{a.bind}:{a.port}  "
          f"sensor API {proto}://{a.bind}:{a.sensor_port}  fingerprint {cfg['console'].get('fingerprint', '-')}", flush=True)
    stop = threading.Event()
    import signal
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    stop.wait()
    app.engine.shutdown()       # RC-63: waiting decoy batches committed, deferred last-seen times written


if __name__ == "__main__":
    main()
