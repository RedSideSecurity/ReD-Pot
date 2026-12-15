"""RC-90 (CE 1.0.2 pentest P-2, P-3, P-5, founder D-308): no request costs much console memory before it is
authenticated, and big bodies / exports stay bounded after.

P-2 sensor API: a 32 KB gzip body inflated to 32 MiB and was parsed as JSON before any check (/api/enroll), and the
32 MiB inflate ran for every route before authentication (+210 MiB per request in the 384 MiB console).
P-3 UI: an 8 MiB urlencoded /login body became ~330 MiB of form fields.
P-5 export: a range far over the size cap read every row of the range before it was refused; a client that went
away mid-download left a cheroot traceback in the console log.

Resource checks use tracemalloc peaks and read/operation counts (no wall-clock asserts).
"""
import contextlib
import errno
import gzip
import http.client
import io
import json
import os
import socket
import ssl
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest
from unittest import mock

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rpot.common import events as E  # noqa: E402
from rpot.console import bodylimit as BL  # noqa: E402
from rpot.console import export as X  # noqa: E402
from rpot.console.app import create_app, create_sensor_app, serve_tls  # noqa: E402
from test_unit import ev, mkcfg  # noqa: E402

MIB = 1 << 20
FS = {"Authorization": "Bearer FS01:fs01-secret"}
GZ = {"Content-Encoding": "gzip", "Content-Type": "application/json"}


def bomb(size=32 * MIB):
    """The pentest body (tools/gzbomb.py 'list'): '[0,0,...]' of `size` bytes, gzip -9 (~32 KB for 32 MiB)."""
    raw = b"[" + b"0," * ((size - 2) // 2 - 1) + b"0]"
    return gzip.compress(raw, 9)


BOMB = bomb()


class Exploding(io.BytesIO):
    """A request body that must never be read (tell/seek work: the test client probes the stream)."""

    def read(self, *a):
        raise AssertionError("the body was read")

    readline = readinto = read1 = read


def unread(n):
    """Test-client kwargs: a declared Content-Length of n over a body that must not be read (the client would
    otherwise derive Content-Length from the stream)."""
    return {"input_stream": Exploding(), "environ_overrides": {"CONTENT_LENGTH": str(n)}}


def peak_of(fn):
    tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        out = fn()
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return out, peak


class Apps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.cfg = mkcfg(cls._tmp.name)
        with contextlib.redirect_stdout(io.StringIO()):
            cls.app = create_app(cls.cfg, os.path.join(cls._tmp.name, "c.db"))
            cls.sapp = create_sensor_app(cls.app.engine)

    @classmethod
    def tearDownClass(cls):
        cls.app.engine.db.close()
        cls._tmp.cleanup()

    def setUp(self):
        self.s = self.sapp.test_client()
        self.c = self.app.test_client()


# ------------------------------------------------------------------------------------------------ P-2: sensor API
class TestReadBody(unittest.TestCase):
    def test_gzip_bomb_stops_at_the_cap_with_bounded_memory(self):
        cap = BL.INGEST_MAX

        def run():
            with self.assertRaises(BL.TooLarge):
                BL.read_body(io.BytesIO(BOMB), cap, gz=True, declared=len(BOMB))
        _, peak = peak_of(run)
        self.assertLess(peak, cap + 1 * MIB, peak)            # never the 32 MiB of the bomb

    def test_small_cap_bounds_the_inflate(self):
        _, peak = peak_of(lambda: self.assertRaises(BL.TooLarge, BL.read_body, io.BytesIO(BOMB), BL.ENROLL_MAX, True))
        self.assertLess(peak, 512 * 1024, peak)

    def test_declared_size_over_cap_is_refused_unread(self):
        with self.assertRaises(BL.TooLarge):
            BL.read_body(Exploding(), 1000, declared=1001)
        with self.assertRaises(BL.TooLarge):
            BL.read_body(Exploding(), 1000, declared=-1)

    def test_identity_and_gzip_roundtrip(self):
        doc = json.dumps({"events": [{"i": i, "pad": "x" * 100} for i in range(500)]}).encode()
        self.assertEqual(bytes(BL.read_body(io.BytesIO(doc), len(doc))), doc)
        z = gzip.compress(doc)
        self.assertEqual(bytes(BL.read_body(io.BytesIO(z), len(doc), gz=True, declared=len(z))), doc)
        with self.assertRaises(BL.TooLarge):
            BL.read_body(io.BytesIO(doc), len(doc) - 1)                 # identity, no Content-Length (chunked)
        with self.assertRaises(BL.TooLarge):
            BL.read_body(io.BytesIO(z), len(doc) - 1, gz=True)          # inflated size counts

    def test_broken_gzip(self):
        z = gzip.compress(b'{"events":[]}')
        for bad in (z[:-6], b"not gzip at all", z + b"trailing", z + z):
            with self.assertRaises(BL.BadBody, msg=bad[:20]):
                BL.read_body(io.BytesIO(bad), 1 << 20, gz=True)

    def test_encoding(self):
        self.assertEqual(BL.encoding({}), "identity")
        self.assertEqual(BL.encoding({"HTTP_CONTENT_ENCODING": "GZip"}), "gzip")
        with self.assertRaises(BL.BadBody) as cm:
            BL.encoding({"HTTP_CONTENT_ENCODING": "br"})
        self.assertEqual(cm.exception.status, 415)

    def test_real_batch_sizes_fit(self):
        """A decoy POST is at most events.DRAIN_MAX_BYTES (500 events); one larger event goes alone. The ingest cap
        leaves 2x room, so no batch a decoy builds is refused."""
        self.assertGreaterEqual(BL.INGEST_MAX, 2 * E.DRAIN_MAX_BYTES)
        self.assertLess(BL.INGEST_MAX, 32 * MIB)
        self.assertGreater(BL.ENROLL_MAX, 4 * 1024)          # token (<= 200) + info (20 x 240 chars) fits


class TestBodySlots(unittest.TestCase):
    def test_big_bodies_take_a_slot_small_ones_never_wait(self):
        slots = BL.BodySlots(n=1, wait=0.05)
        with slots.hold() as a:
            a.grow(BL.BIG_BODY + 1)
            self.assertTrue(a.held)
            with slots.hold() as b:
                b.grow(BL.BIG_BODY)                          # small: no slot needed
                self.assertFalse(b.held)
                with self.assertRaises(BL.NoSlot):
                    b.grow(BL.BIG_BODY + 1)
        with slots.hold() as c:                              # released on exit (also after an error)
            c.grow(BL.BIG_BODY + 1)
            self.assertTrue(c.held)

    def test_parallel_requests_do_not_multiply_the_peak(self):
        """Only BIG_SLOTS bodies past BIG_BODY are held at once; the others wait or get 503."""
        slots = BL.BodySlots(n=2, wait=0.05)
        inside, most, gate, lock = [0], [0], threading.Event(), threading.Lock()
        res = []

        def one():
            try:
                with slots.hold() as h:
                    h.grow(BL.BIG_BODY + 1)
                    with lock:
                        inside[0] += 1
                        most[0] = max(most[0], inside[0])
                    gate.wait(2)
                    with lock:
                        inside[0] -= 1
                res.append("ok")
            except BL.NoSlot:
                res.append("busy")
        ts = [threading.Thread(target=one) for _ in range(5)]
        for t in ts:
            t.start()
        deadline = time.monotonic() + 5
        while res.count("busy") < 3 and time.monotonic() < deadline:
            time.sleep(0.01)
        gate.set()
        for t in ts:
            t.join(5)
        self.assertEqual(most[0], 2)
        self.assertEqual(sorted(res), ["busy"] * 3 + ["ok"] * 2)


class TestSensorApi(Apps):
    def test_enroll_gzip_bomb_refused_with_bounded_memory(self):
        """Pentest A8: one 32 KB pre-auth request cost ~210 MiB; now the inflate stops at ENROLL_MAX."""
        r, peak = peak_of(lambda: self.s.post("/api/enroll", data=BOMB, headers=GZ))
        self.assertEqual(r.status_code, 413)
        self.assertLess(peak, 2 * MIB, peak)

    def test_enroll_oversize_body_refused_before_read_and_parse(self):
        with mock.patch("rpot.console.app.loads_strict") as loads:      # RC-100: the body parser (was json.loads)
            r = self.s.post("/api/enroll", **unread(BL.ENROLL_MAX + 1),
                            content_type="application/json")
            self.assertEqual(r.status_code, 413)
            loads.assert_not_called()

    def test_enroll_bad_token_small_body(self):
        self.assertEqual(self.s.post("/api/enroll", json={"token": "nope", "info": {"hostname": "h"}},
                                     environ_base={"REMOTE_ADDR": "198.51.100.40"}).status_code, 403)
        z = gzip.compress(json.dumps({"token": "nope", "info": {"hostname": "h" * 2000}}).encode())
        self.assertEqual(self.s.post("/api/enroll", data=z, headers=GZ,
                                     environ_base={"REMOTE_ADDR": "198.51.100.41"}).status_code, 403)

    def test_ingest_without_key_never_reads_the_body(self):
        for h in ({}, {"Authorization": "Bearer FS01:wrong"}):
            with mock.patch.object(BL, "read_body", side_effect=AssertionError("read before auth")):
                r = self.s.post("/api/ingest", **unread(len(BOMB)), headers=dict(GZ, **h))
            self.assertEqual(r.status_code, 401)
        r, peak = peak_of(lambda: self.s.post("/api/ingest", data=BOMB, headers=GZ))
        self.assertEqual(r.status_code, 401)
        self.assertLess(peak, 2 * MIB, peak)

    def test_ingest_bomb_with_key_stops_at_the_cap(self):
        r, peak = peak_of(lambda: self.s.post("/api/ingest", data=BOMB, headers=dict(GZ, **FS)))
        self.assertEqual(r.status_code, 413)
        self.assertLess(peak, BL.INGEST_MAX + 3 * MIB, peak)

    def test_ingest_full_decoy_batch_is_stored(self):
        """A batch at the decoy's byte cap (events.DRAIN_MAX_BYTES), gzipped as PinnedClient sends it."""
        evs, size = [], 0
        while True:
            e = ev("http.request", src="172.30.0.91", path="/" + "a" * 1900, ua="b" * 1900, n=len(evs))
            c = E.Emitter._cost(e)
            if size + c > E.DRAIN_MAX_BYTES - E._DRAIN_RESERVE or len(evs) >= E.DRAIN_MAX_EVENTS:
                break
            evs.append(e)
            size += c
        body = json.dumps({"events": evs}, separators=(",", ":")).encode()
        self.assertGreater(len(body), 1.5 * MIB)
        r = self.s.post("/api/ingest", data=gzip.compress(body, 6), headers=dict(GZ, **FS))
        self.assertEqual(r.status_code, 200, r.data[:200])
        self.assertEqual(r.get_json()["stored"], len(evs))

    def test_ingest_plain_json_and_errors(self):
        self.assertEqual(self.s.post("/api/ingest", json={"events": [ev("tcp.connect")]}, headers=FS).status_code, 200)
        self.assertEqual(self.s.post("/api/ingest", data=b"{nope", headers=dict(FS, **{"Content-Type": "application/json"})
                                     ).status_code, 400)
        self.assertEqual(self.s.post("/api/ingest", data=b"\x1f\x8b broken", headers=dict(GZ, **FS)).status_code, 400)
        r = self.s.post("/api/ingest", data=b"{}", headers=dict(FS, **{"Content-Encoding": "br"}))
        self.assertEqual(r.status_code, 415)
        r = self.s.post("/api/ingest", **unread(BL.INGEST_MAX + 1), headers=FS)
        self.assertEqual(r.status_code, 413)

    def test_no_slot_is_503_with_retry_after(self):
        with mock.patch.object(BL.BodySlots, "hold", side_effect=BL.NoSlot("busy")):
            r = self.s.post("/api/ingest", json={"events": []}, headers=FS)
        self.assertEqual(r.status_code, 503)
        self.assertEqual(r.headers["Retry-After"], "2")

    def test_other_routes_take_no_body(self):
        r = self.s.get("/api/config", **unread(BL.SENSOR_OTHER_MAX + 1), headers=FS)
        self.assertEqual(r.status_code, 413)
        self.assertEqual(self.s.get("/api/config", headers=FS).status_code, 200)


# ------------------------------------------------------------------------------------------------ P-3: UI /login
class TestLogin(Apps):
    def test_big_form_refused_before_parse(self):
        """Pentest A9: 8 MiB of 'a=&' became ~330 MiB of form fields. Refused on Content-Length, nothing parsed
        (2 MiB here keeps the test fast; the real-server test below sends the pentest's 8 MiB header)."""
        body = b"&".join([b"a="] * ((2 * MIB - 64) // 3))
        r, peak = peak_of(lambda: self.c.post("/login", input_stream=io.BytesIO(body), content_length=len(body),
                                              content_type="application/x-www-form-urlencoded",
                                              environ_base={"REMOTE_ADDR": "198.51.100.50"}))
        self.assertEqual(r.status_code, 413)
        self.assertLess(peak, 1 * MIB, peak)

    def test_just_over_login_cap_unread(self):
        r = self.c.post("/login", **unread(BL.LOGIN_MAX + 1),
                        content_type="application/x-www-form-urlencoded")
        self.assertEqual(r.status_code, 413)

    def test_login_still_works(self):
        ip = {"REMOTE_ADDR": "198.51.100.51"}
        r = self.c.post("/login", data={"token": "at"}, environ_base=ip)
        self.assertEqual((r.status_code, r.headers["Location"]), (302, "/"))
        self.assertIn("rpot_ui=", r.headers.get("Set-Cookie", ""))
        r = self.c.post("/login", data={"token": "wrong"}, environ_base=ip)
        self.assertIn("bad=1", r.headers["Location"])
        body = "&".join(["x="] * 1000) + "&token=at"                   # < LOGIN_MAX, many fields: still cheap
        r = self.c.post("/login", data=body, content_type="application/x-www-form-urlencoded",
                        environ_base={"REMOTE_ADDR": "198.51.100.52"})
        self.assertEqual(r.status_code, 302)

    def test_ui_routes_capped(self):
        self.c.post("/login", data={"token": "at"})
        r = self.c.post("/api/incident/1/status", **unread(BL.UI_MAX + 1),
                        headers={"X-Requested-With": "rpot"}, content_type="application/json")
        self.assertEqual(r.status_code, 413)
        self.assertEqual(self.app.config["MAX_CONTENT_LENGTH"], BL.UI_MAX)
        self.assertEqual(self.app.config["MAX_FORM_PARTS"], BL.FORM_PARTS)


# ------------------------------------------------------------------------------------------------ server plumbing
class FakeInput:
    def __init__(self, n):
        self.remaining, self.reads = n, []

    def read(self, size=-1):
        k = min(self.remaining, size if size and size > 0 else self.remaining)
        self.reads.append(k)
        self.remaining -= k
        return b"x" * k


class TestDrainAndQuietLog(unittest.TestCase):
    def wsgi(self, status):
        def app(environ, start_response):
            start_response(status, [("Content-Type", "text/plain")])
            return [b"ok"]
        return app

    def test_unread_body_is_drained_in_chunks(self):
        inp = FakeInput(3 * MIB)
        res = BL.DrainUnread(self.wsgi("401 UNAUTHORIZED"), 4 * MIB)({"wsgi.input": inp}, lambda *a: None)
        self.assertEqual(res, [b"ok"])
        self.assertEqual(inp.remaining, 0)
        self.assertLessEqual(max(inp.reads), BL.CHUNK)

    def test_no_drain_after_413_or_over_cap(self):
        inp = FakeInput(3 * MIB)
        BL.DrainUnread(self.wsgi("413 REQUEST ENTITY TOO LARGE"), 4 * MIB)({"wsgi.input": inp}, lambda *a: None)
        self.assertEqual(inp.reads, [])
        inp = FakeInput(5 * MIB)
        BL.DrainUnread(self.wsgi("200 OK"), 4 * MIB)({"wsgi.input": inp}, lambda *a: None)
        self.assertEqual(inp.reads, [])

    def test_client_gone_is_one_quiet_line(self):
        out, seen = io.StringIO(), []
        t = [100.0]
        log = BL.QuietLog("ui", lambda *a, **k: seen.append((a, k)), every=60, out=out, clock=lambda: t[0])
        for exc in (OSError(errno.EBADF, "Bad file descriptor"), BrokenPipeError(), ConnectionResetError(),
                    ssl.SSLEOFError()):
            try:
                raise exc
            except OSError:
                log("socket.error 9", level=30, traceback=True)
        self.assertEqual(seen, [])
        self.assertEqual(out.getvalue().count("\n"), 1)
        self.assertNotIn("Traceback", out.getvalue())
        t[0] += 61
        try:
            raise OSError(errno.EBADF, "Bad file descriptor")
        except OSError:
            log("x", traceback=True)
        self.assertIn("3 more since the last note", out.getvalue())

    def test_other_errors_keep_cheroots_log(self):
        seen = []
        log = BL.QuietLog("ui", lambda *a, **k: seen.append((a, k)), out=io.StringIO())
        try:
            raise ValueError("boom")
        except ValueError:
            log("ValueError('boom')", level=40, traceback=True)
        log("plain message")
        self.assertEqual(seen, [(("ValueError('boom')",), {"level": 40, "traceback": True}),
                                (("plain message",), {"level": 20, "traceback": False})])


def _wait_port(port):
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            return
        except OSError:
            time.sleep(0.05)


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.mark.slow
class TestRealServer(unittest.TestCase):
    """cheroot + TLS as in production: body caps hold on the wire, keep-alive survives a refused body."""

    @classmethod
    def setUpClass(cls):
        from rpot.common.tlsutil import make_cert
        cls._tmp = tempfile.TemporaryDirectory()
        tmp = cls._tmp.name
        crt, key, fp = make_cert(os.path.join(tmp, "tls"), "127.0.0.1")
        cfg = mkcfg(tmp)
        cfg["console"]["fingerprint"] = fp
        with contextlib.redirect_stdout(io.StringIO()):
            cls.app = create_app(cfg, os.path.join(tmp, "t.db"))
        cls.up, cls.sp = _free_port(), _free_port()
        cls.srv = [serve_tls(cls.app, "127.0.0.1", cls.up, crt, key, "ui"),
                   serve_tls(create_sensor_app(cls.app.engine), "127.0.0.1", cls.sp, crt, key, "sensor-api", keepalive=75)]
        _wait_port(cls.up)
        _wait_port(cls.sp)
        cls.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        cls.ctx.check_hostname = False
        cls.ctx.verify_mode = ssl.CERT_NONE

    @classmethod
    def tearDownClass(cls):
        for s in cls.srv:
            s.stop()
        cls.app.engine.db.close()
        cls._tmp.cleanup()

    def conn(self, port):
        return http.client.HTTPSConnection("127.0.0.1", port, context=self.ctx, timeout=20)

    def test_sensor_api_caps(self):
        self.assertEqual(self.srv[1].max_request_body_size, BL.INGEST_MAX)
        h = self.conn(self.sp)
        try:
            h.request("POST", "/api/enroll", body=BOMB, headers=GZ)
            r = h.getresponse()
            self.assertEqual(r.status, 413)
            r.read()
        finally:
            h.close()
        h = self.conn(self.sp)
        try:                                                   # unauthenticated 3 MiB: 401, drained, connection kept
            h.request("POST", "/api/ingest", body=b"x" * (3 * MIB), headers={"Content-Type": "application/json"})
            r = h.getresponse()
            self.assertEqual(r.status, 401)
            r.read()
            h.request("GET", "/healthz")
            r = h.getresponse()
            self.assertEqual(r.status, 200)
            r.read()
        finally:
            h.close()
        h = self.conn(self.sp)
        try:                                                   # over the server cap: cheroot refuses before the app
            h.putrequest("POST", "/api/ingest")
            h.putheader("Content-Length", str(BL.INGEST_MAX + 1))
            h.endheaders()
            r = h.getresponse()
            self.assertEqual(r.status, 413)
        finally:
            h.close()

    def test_ui_login_cap(self):
        self.assertEqual(self.srv[0].max_request_body_size, BL.UI_MAX)
        body = b"&".join([b"a="] * ((8 * MIB - 64) // 3))
        h = self.conn(self.up)
        try:
            h.putrequest("POST", "/login")
            h.putheader("Content-Length", str(len(body)))
            h.putheader("Content-Type", "application/x-www-form-urlencoded")
            h.endheaders()
            r = h.getresponse()                               # answered without reading the 8 MiB
            self.assertEqual(r.status, 413)
        finally:
            h.close()
        h = self.conn(self.up)
        try:
            h.request("POST", "/login", body=b"token=at", headers={"Content-Type": "application/x-www-form-urlencoded"})
            r = h.getresponse()
            self.assertEqual(r.status, 302)
            self.assertIn("rpot_ui=", r.getheader("Set-Cookie") or "")
        finally:
            h.close()


# ------------------------------------------------------------------------------------------------ P-5: export
class TestExportStats(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        with contextlib.redirect_stdout(io.StringIO()):
            self.app = create_app(mkcfg(self._tmp.name), os.path.join(self._tmp.name, "c.db"))
        self.db = self.app.engine.db
        self.path = os.path.join(self._tmp.name, "c.db")
        t = "2026-06-01T10:00:00.000Z"
        self.db.execute("BEGIN")
        self.db.execute("INSERT INTO incidents(src_ip, first_ts, last_ts, level, title, sensors, count) "
                        "VALUES('198.51.100.9', ?, ?, 3, 't', '[\"FS01\"]', 1)", (t, t))
        self.db.executemany("INSERT INTO alert_records(ts, incident_id, level, record) VALUES(?,?,?,?)",
                            ((t, 1, 3, json.dumps({"i": i, "pad": "x" * 500})) for i in range(4000)))
        self.db.execute("COMMIT")
        self.rng = X.parse_range("2026-06-01", "2026-06-01", today=X.date(2026, 6, 2))

    def tearDown(self):
        X.GATE._owner = None
        self.db.close()
        self._tmp.cleanup()

    def steps(self, fn):
        conn = X.open_snapshot(self.path)
        n = [0]

        def tick():
            n[0] += 1
            return 0
        conn.set_progress_handler(tick, 100)
        try:
            return fn(conn), n[0]
        finally:
            conn.close()

    @pytest.mark.slow
    def test_limit_stops_reading_early_counts_stay_exact(self):
        full, s_full = self.steps(lambda c: X.stats(c, self.rng))
        cut, s_cut = self.steps(lambda c: X.stats(c, self.rng, limit=100_000))
        self.assertEqual((cut["incidents"], cut["alerts"]), (full["incidents"], full["alerts"]))
        self.assertGreater(cut["bytes"], 100_000)
        self.assertLess(cut["bytes"], full["bytes"])
        self.assertLess(s_cut * 5, s_full, (s_cut, s_full))         # far fewer VM steps than the full sum
        same, _ = self.steps(lambda c: X.stats(c, self.rng, limit=full["bytes"]))
        self.assertEqual(same, full)                                 # under the limit: the exact same estimate

    def test_http_413_counts_and_bounded(self):
        c = self.app.test_client()
        c.post("/login", data={"token": "at"})
        with mock.patch.object(X, "MAX_BYTES", 100_000), \
                mock.patch.object(X, "parse_dates", return_value=(X.date(2026, 6, 1), X.date(2026, 6, 1))):
            r = c.get("/api/export?from=2026-06-01&to=2026-06-01", headers={"X-Requested-With": "rpot"})
        self.assertEqual(r.status_code, 413)
        j = r.get_json()
        self.assertEqual((j["incidents"], j["alerts"]), (1, 4000))
        self.assertGreater(j["bytes"], j["max_bytes"])

    @pytest.mark.slow
    def test_http_export_memory_does_not_grow_with_the_range(self):
        """Streaming: the peak while reading the whole response stays near one chunk, for 1x and 3x the rows."""
        c = self.app.test_client()
        c.post("/login", data={"token": "at"})

        def stream():
            with mock.patch.object(X, "parse_dates", return_value=(X.date(2026, 6, 1), X.date(2026, 6, 1))), \
                    mock.patch.object(X, "BATCH_BYTES", 256 * 1024):
                r = c.get("/api/export?from=2026-06-01&to=2026-06-01", headers={"X-Requested-With": "rpot"},
                          buffered=False)
                n = 0
                for chunk in r.response:
                    n += len(chunk)
                r.close()
            return n
        n1, p1 = peak_of(stream)
        t = "2026-06-01T11:00:00.000Z"
        self.db.execute("BEGIN")
        self.db.executemany("INSERT INTO alert_records(ts, incident_id, level, record) VALUES(?,?,?,?)",
                            ((t, 1, 3, json.dumps({"i": i, "pad": "y" * 500})) for i in range(6000)))
        self.db.execute("COMMIT")
        n3, p3 = peak_of(stream)
        self.assertGreater(n3, 2.5 * n1)
        self.assertLess(p3, 2 * MIB, (p1, p3))
        self.assertLess(p3, p1 + 512 * 1024, (p1, p3))
        self.assertFalse(X.GATE.busy())


@pytest.mark.slow
def test_aborted_export_download_leaves_no_traceback(capfd):
    """A client that resets the connection mid-download: gate released, no traceback in the console output."""
    from rpot.common.tlsutil import make_cert
    with tempfile.TemporaryDirectory() as tmp:
        crt, key, _fp = make_cert(os.path.join(tmp, "tls"), "127.0.0.1")
        with contextlib.redirect_stdout(io.StringIO()):
            app = create_app(mkcfg(tmp), os.path.join(tmp, "t.db"))
        db = app.engine.db
        today = X.datetime.now(X.timezone.utc).date().isoformat()
        t = today + "T00:00:01.000Z"
        db.execute("BEGIN")
        db.executemany("INSERT INTO alert_records(ts, incident_id, level, record) VALUES(?,?,?,?)",
                       ((t, 1, 3, json.dumps({"i": i, "pad": "z" * 2000})) for i in range(6000)))
        db.execute("COMMIT")
        port = _free_port()
        srv = serve_tls(app, "127.0.0.1", port, crt, key, "ui")
        try:
            _wait_port(port)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            h = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=20)
            h.request("POST", "/login", body=b"token=at", headers={"Content-Type": "application/x-www-form-urlencoded"})
            r = h.getresponse()
            ck = r.getheader("Set-Cookie").split(";")[0]
            r.read()
            h.close()
            with mock.patch.object(X, "BATCH_BYTES", 64 * 1024):
                sk = ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), 20))
                sk.sendall(f"GET /api/export?from={today}&to={today} HTTP/1.1\r\nHost: x\r\nCookie: {ck}\r\n"
                           "X-Requested-With: rpot\r\n\r\n".encode())
                got = 0
                while got < 256 * 1024:
                    d = sk.recv(65536)
                    if not d:
                        break
                    got += len(d)
                import struct
                sk.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                sk.close()
                deadline = time.monotonic() + 15
                while X.GATE.busy() and time.monotonic() < deadline:
                    time.sleep(0.05)
            assert not X.GATE.busy()
        finally:
            X.GATE._owner = None
            srv.stop()
            db.close()
    out, err = capfd.readouterr()
    assert "Traceback" not in out + err, (out + err)[-2000:]
