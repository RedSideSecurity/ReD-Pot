"""RC-100 (pentest re-test R-4, CE 1.0.2): the sensor API refuses NaN / Infinity and non-address src_ip, and the
console views stay usable with rows stored before the fix.

R-4: json.loads accepted NaN / Infinity / -Infinity; clean() kept them and the console answered them as bare NaN,
which a browser's JSON.parse refuses, so one event from a decoy key holder broke the whole "All events" view. A
src_ip that is not an address ("300.1.1.1", "10.97.97.12/8", "", 5000 x "A", HTML) was stored as it was.
"""
import contextlib
import io
import json
import math
import os
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timezone

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rpot.common import events as E  # noqa: E402
from rpot.common.iputil import strict_ip  # noqa: E402
from rpot.common.jsonsafe import NonFinite, dumps_safe, finite, loads_lenient, loads_strict  # noqa: E402
from rpot.console import memo  # noqa: E402
from rpot.console.app import create_app, create_sensor_app  # noqa: E402
from rpot.console.logfile import JsonlLog  # noqa: E402
from test_unit import mkcfg  # noqa: E402

FS = {"Authorization": "Bearer FS01:fs01-secret", "Content-Type": "application/json"}


def browser_parse(text):
    """What JSON.parse in the browser accepts: no NaN / Infinity tokens."""
    def no(name):
        raise AssertionError(f"bare {name} in a JSON answer")
    return json.loads(text, parse_constant=no)


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def ev_text(src='"10.97.97.7"', data='{"k": 1}', extra=""):
    """One event as raw JSON text (NaN tokens cannot come from json.dumps of a test dict by accident)."""
    return ('{"ts": "%s", "type": "http.request", "role": "x", "sensor_ip": "172.30.0.21", "src_ip": %s, '
            '"src_port": 50000, "dst_port": 80, "proto": "http", "session": "s"%s, "data": %s}'
            % (now_iso(), src, extra, data))


def batch(*events):
    return ('{"events": [' + ",".join(events) + "]}").encode()


# ------------------------------------------------------------------------------------------------ helpers (unit)
class TestJsonSafe(unittest.TestCase):
    def test_strict_refuses_every_non_finite_form(self):
        for raw in ('NaN', 'Infinity', '-Infinity', '{"a": NaN}', '{"a": {"b": [1, {"c": -Infinity}]}}',
                    '[1e999]', '{"x": -1e400}', '{"events": [{"src_port": NaN}]}'):
            with self.subTest(raw=raw), self.assertRaises(NonFinite):
                loads_strict(raw)

    def test_strict_keeps_normal_json(self):
        self.assertEqual(loads_strict('{"a": 1.5, "b": [0, -2e10], "c": "NaN", "d": null}'),
                         {"a": 1.5, "b": [0, -2e10], "c": "NaN", "d": None})

    def test_non_finite_is_a_value_error(self):
        self.assertTrue(issubclass(NonFinite, ValueError))

    def test_lenient_gives_the_text(self):
        self.assertEqual(loads_lenient('{"x": NaN, "y": -Infinity, "z": [Infinity, 1e999], "w": 2.5}'),
                         {"x": "NaN", "y": "-Infinity", "z": ["Infinity", "1e999"], "w": 2.5})

    def test_dumps_safe_never_writes_a_bare_token(self):
        obj = {"x": float("nan"), "y": [float("inf"), {"z": float("-inf")}], "ok": 1.25}
        out = dumps_safe(obj)
        self.assertEqual(browser_parse(out), {"x": "NaN", "y": ["Infinity", {"z": "-Infinity"}], "ok": 1.25})
        self.assertEqual(dumps_safe({"a": 1}, separators=(",", ":")), '{"a":1}')      # common case unchanged

    def test_finite_copies_tuples_and_leaves_others(self):
        self.assertEqual(finite((1, float("nan"), "s", None)), [1, "NaN", "s", None])

    def test_clean_drops_non_finite_floats(self):
        out = E.clean({"a": float("nan"), "b": [float("inf"), 1.0], "c": {"d": float("-inf")}})
        self.assertEqual(out, {"a": None, "b": [None, 1.0], "c": {"d": None}})
        self.assertEqual(json.loads(json.dumps(out), parse_constant=lambda n: self.fail(n)), out)


class TestStrictIp(unittest.TestCase):
    def test_bad_sources(self):
        for v in ("300.1.1.1", "10.97.97.12/8", "", " ", " 10.0.0.1", "10.0.0.1\n", "A" * 5000,
                  '<img src=x onerror=alert(1)>', "fe80::1%<b>x</b>", "fe80::1%a b", "1.2.3", "::1::2", "localhost",
                  12345, 1.5, True, [], {}):
            with self.subTest(v=v):
                self.assertIsNone(strict_ip(v))

    def test_good_sources(self):
        self.assertEqual(strict_ip("10.97.97.7"), "10.97.97.7")
        self.assertEqual(strict_ip("2001:db8::5"), "2001:db8::5")
        self.assertEqual(strict_ip("2001:DB8:0:0::5"), "2001:db8::5")
        self.assertEqual(strict_ip("::ffff:10.1.2.3"), "10.1.2.3")         # dual-stack peer -> plain IPv4
        self.assertEqual(strict_ip("fe80::1%eth0"), "fe80::1%eth0")        # link-local peer with its interface
        self.assertEqual(strict_ip("::1"), "::1")


# ------------------------------------------------------------------------------------------------ sensor API
class Api(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.path = os.path.join(cls._tmp.name, "c.db")
        with contextlib.redirect_stdout(io.StringIO()):
            cls.app = create_app(mkcfg(cls._tmp.name), cls.path)
            cls.sapp = create_sensor_app(cls.app.engine)
        cls.eng = cls.app.engine

    @classmethod
    def tearDownClass(cls):
        cls.eng.db.close()
        cls._tmp.cleanup()

    def setUp(self):
        self.s = self.sapp.test_client()
        self.c = self.app.test_client()
        self.c.post("/login", data={"token": "at"})

    def post(self, body):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            r = self.s.post("/api/ingest", data=body, headers=FS)
        return r, out.getvalue()

    def rows(self, where="", args=()):
        c = sqlite3.connect(self.path)
        c.row_factory = sqlite3.Row
        try:
            return [dict(r) for r in c.execute("SELECT * FROM events WHERE sensor='FS01' " + where, args)]
        finally:
            c.close()


class TestIngestNonFinite(Api):
    def test_each_non_finite_form_refuses_the_batch(self):
        cases = {
            "NaN port": ev_text(extra=', "x_port": NaN'),
            "Infinity port": ev_text().replace('"dst_port": 80', '"dst_port": Infinity'),
            "-Infinity data": ev_text(data='{"y": -Infinity}'),
            "nested NaN": ev_text(data='{"a": {"b": [1, 2, {"c": NaN}]}}'),
            "deep nested Infinity": ev_text(data='{"a": {"b": {"c": {"d": {"e": {"f": [Infinity]}}}}}}'),
            "overflow 1e999": ev_text(data='{"big": 1e999}'),
            "pentest repro": ('{"type":"http.request","src_ip":"10.97.97.7","src_port":NaN,"dst_port":Infinity,'
                              '"data":{"x":NaN,"y":-Infinity}}'),
        }
        before = len(self.rows())
        for name, e in cases.items():
            with self.subTest(name):
                r, _ = self.post(batch(ev_text(src='"10.97.97.8"'), e))
                self.assertEqual(r.status_code, 400)
                self.assertIn("NaN", r.get_json()["error"])
        self.assertEqual(len(self.rows()), before)          # nothing of any refused batch was stored

    def fresh(self):
        """A new sensor app: its own log throttle (one line per decoy per minute)."""
        return create_sensor_app(self.eng).test_client()

    def test_refusal_is_logged_once_per_minute_per_decoy(self):
        s = self.fresh()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            for _ in range(3):
                self.assertEqual(s.post("/api/ingest", data=batch(ev_text(data='{"x": NaN}')), headers=FS).status_code, 400)
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), 1, lines)
        self.assertIn("decoy FS01: batch refused: it holds NaN / Infinity", lines[0])

    def test_gzip_body_with_nan_is_refused_too(self):
        import gzip
        r, _ = self.post_gz(gzip.compress(batch(ev_text(data='{"x": NaN}'))))
        self.assertEqual(r.status_code, 400)

    def post_gz(self, body):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            r = self.s.post("/api/ingest", data=body, headers=dict(FS, **{"Content-Encoding": "gzip"}))
        return r, out.getvalue()

    def test_nan_as_a_string_is_ordinary_text(self):
        r, _ = self.post(batch(ev_text(src='"10.97.97.31"', data='{"x": "NaN", "y": "Infinity"}')))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["stored"], 1)
        row = self.rows("AND src_ip=?", ("10.97.97.31",))[0]
        self.assertEqual(json.loads(row["data"]), {"x": "NaN", "y": "Infinity"})

    def test_enroll_with_nan_is_a_bad_request(self):
        with contextlib.redirect_stdout(io.StringIO()):
            r = self.s.post("/api/enroll", data=b'{"token": "x", "info": {"a": NaN}}',
                            headers={"Content-Type": "application/json"}, environ_base={"REMOTE_ADDR": "10.9.9.1"})
        self.assertEqual(r.status_code, 400)


class TestIngestSrcIp(Api):
    BAD = ['"300.1.1.1"', '"10.97.97.12/8"', '""', '"%s"' % ("A" * 5000), '"<img src=x onerror=alert(1)>"',
           '"fe80::1%<b>x</b>"', '" 10.0.0.1"', '12345', '1.5', 'true', '[]', '{}', '"10.0.0.1\\u0000"']

    def test_each_bad_src_drops_only_that_event(self):
        for i, src in enumerate(self.BAD):
            with self.subTest(src=src[:40]):
                good = "10.97.%d.1" % (100 + i)
                r, log = self.post(batch(ev_text(src='"%s"' % good), ev_text(src=src), ev_text(src='"%s"' % good)))
                self.assertEqual(r.status_code, 200, r.data[:200])
                self.assertEqual(len(self.rows("AND src_ip=?", (good,))), 2)
        stored = {r["src_ip"] for r in self.rows()}
        self.assertTrue(all(s is None or strict_ip(s) == s for s in stored), stored)

    def test_log_line_names_the_decoy_and_the_reason(self):
        s = create_sensor_app(self.eng).test_client()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            for _ in range(3):
                r = s.post("/api/ingest", data=batch(ev_text(src='"10.97.97.3"'), ev_text(src='"999.1.1.1"')), headers=FS)
                self.assertEqual(r.status_code, 200)
                self.assertEqual(r.get_json()["stored"], 1)
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), 1, lines)              # one line per decoy per minute
        self.assertIn("decoy FS01: 1 event(s) refused: src_ip is not an IPv4/IPv6 address (first at index 1)", lines[0])
        self.assertNotIn("999.1.1.1", lines[0])             # never the attacker's text in the console log

    def test_valid_ipv4_ipv6_and_null_are_stored(self):
        body = batch(ev_text(src='"10.97.98.1"'), ev_text(src='"2001:db8::77"'), ev_text(src='"::ffff:10.97.98.2"'),
                     ev_text(src='"fe80::1%eth0"'), ev_text(src="null"))
        r, _ = self.post(body)
        self.assertEqual(r.status_code, 200)
        for ip in ("10.97.98.1", "2001:db8::77", "10.97.98.2", "fe80::1%eth0"):
            self.assertEqual(len(self.rows("AND src_ip=?", (ip,))), 1, ip)

    def test_bad_sensor_ip_is_dropped_but_the_event_kept(self):
        e = ev_text(src='"10.97.99.1"').replace('"sensor_ip": "172.30.0.21"', '"sensor_ip": "<b>not-an-ip</b>"')
        r, _ = self.post(batch(e))
        self.assertEqual(r.status_code, 200)
        rows = self.rows("AND src_ip=?", ("10.97.99.1",))
        self.assertEqual(len(rows), 1)
        self.assertIsNone(rows[0]["sensor_ip"])

    def test_refused_positions_still_match_the_original_batch(self):
        """The low-disk `refused` list indexes the decoy's batch: a dropped bad event must not shift it."""
        eng = self.eng
        seen = {}
        real = eng.committer.submit

        def submit(evs, refused=None):
            seen["n"] = len(evs)
            refused.append(1)           # the second stored event
            return real(evs)
        eng.committer.submit = submit
        try:
            r, _ = self.post(batch(ev_text(src='"bad"'), ev_text(src='"10.97.97.50"'), ev_text(src='"10.97.97.51"')))
        finally:
            eng.committer.submit = real
        self.assertEqual(seen["n"], 2)
        self.assertEqual(r.get_json()["refused"], [2])


# ------------------------------------------------------------------------------------------------ console views
class TestBadRowsAlreadyStored(Api):
    """vm1 holds such rows (R-4 repro before the fix): every view must still load, the bad values shown as text."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        c = sqlite3.connect(cls.path, isolation_level=None)
        ts = now_iso()
        rows = [
            ("10.97.97.7", '{"x": NaN, "y": -Infinity, "z": [Infinity]}', 4, 1),
            ("<img src=x onerror=alert(1)>", '{"k": "v"}', 2, None),
            ("A" * 300, "not json at all", 2, None),
            ("10.97.97.7", '[1, 2]', 1, 1),
            ("10.97.97.9", '{"fine": 1}', 3, None),
        ]
        c.executemany("INSERT INTO events(ts,sensor,role,sensor_ip,src_ip,src_port,dst_port,proto,type,session,level,"
                      "data,incident_id,allowlisted) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,0)",
                      [(ts, "FS01", "x", "172.30.0.21", s, 50000, 80, "http", "http.request", "s", lvl, d, inc)
                       for s, d, lvl, inc in rows])
        c.execute("INSERT INTO incidents(id, src_ip, first_ts, last_ts, level, title, status, sensors, count) "
                  "VALUES(1, '10.97.97.7', ?, ?, 4, 't', 'open', '[\"FS01\"]', 2)", (ts, ts))
        c.execute("INSERT INTO hosts(ip, first_ts, last_ts, max_level, internal, names) "
                  "VALUES('10.97.97.7', ?, ?, 4, 1, '{}')", (ts, ts))
        c.close()

    def get(self, url):
        r = self.c.get(url)
        self.assertEqual(r.status_code, 200, (url, r.data[:300]))
        return browser_parse(r.get_data(as_text=True))

    def test_all_events_view_loads_and_shows_nan_as_text(self):
        for url in ("/api/events?hours=24", "/api/events?hours=24&v=1", "/api/events?hours=24&src=10.97.97.7",
                    "/api/events?incident=1", "/api/events?hours=24&min_level=0&limit=500"):
            with self.subTest(url=url):
                body = self.get(url)
                rows = body if isinstance(body, list) else body["rows"]
                nan = [r for r in rows if r.get("src_ip") == "10.97.97.7" and r["data"].get("x") is not None]
                self.assertTrue(nan, rows)
                self.assertEqual(nan[0]["data"], {"x": "NaN", "y": "-Infinity", "z": ["Infinity"]})

    def test_garbage_and_non_object_data_rows_do_not_break_the_page(self):
        rows = self.get("/api/events?hours=24")["rows"]
        srcs = {r["src_ip"] for r in rows}
        self.assertIn("<img src=x onerror=alert(1)>", srcs)       # shown as text (the UI escapes it)
        self.assertIn("A" * 300, srcs)
        self.assertIn("10.97.97.9", srcs)
        for r in rows:
            self.assertIsInstance(r["data"], dict)
        self.assertIn({"value": [1, 2]}, [r["data"] for r in rows])

    def test_incident_drawer_host_drawer_and_map_feed(self):
        self.get("/api/incident/1")
        self.get("/api/host/10.97.97.7")
        self.get("/api/worldmap?hours=1")
        self.get("/api/hosts")
        self.get("/api/incidents")
        evs = self.eng.events(incident=1)
        self.assertTrue(evs)
        self.assertTrue(all(isinstance(e["data"], dict) for e in evs))
        feed = self.eng._worldmap_feed(self.eng._since(1), 1)
        browser_parse(dumps_safe(feed))

    def test_json_answers_never_carry_a_bare_nan(self):
        with self.app.test_request_context():
            from flask import jsonify
            text = jsonify(a=float("nan"), b=[float("inf")]).get_data(as_text=True)
        self.assertEqual(browser_parse(text), {"a": "NaN", "b": ["Infinity"]})


class TestAlertLinesAndCache(unittest.TestCase):
    def test_alert_line_is_standard_json(self):
        with tempfile.TemporaryDirectory() as d:
            log = JsonlLog(d, "alerts")
            log.write({"alert": {"data": {"x": float("nan"), "y": float("-inf")}}})
            with open(os.path.join(d, "alerts.json"), encoding="utf-8") as f:
                line = f.read().strip()
        self.assertEqual(browser_parse(line), {"alert": {"data": {"x": "NaN", "y": "-Infinity"}}})

    def test_engine_stores_standard_json_even_from_an_internal_caller(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            app = create_app(mkcfg(d), os.path.join(d, "c.db"))
            eng = app.engine
            try:
                eng.ingest([{"ts": now_iso(), "sensor": "FS01", "role": "x", "sensor_ip": "172.30.0.21",
                             "src_ip": "10.97.97.60", "src_port": 1, "dst_port": 445, "proto": "smb",
                             "type": "file.read", "session": "s", "data": {"bait": True, "v": float("nan")}}])
                c = sqlite3.connect(os.path.join(d, "c.db"))
                data = [r[0] for r in c.execute("SELECT data FROM events")]
                recs = [r[0] for r in c.execute("SELECT record FROM alert_records")]
                c.close()
            finally:
                eng.db.close()
        for t in data + recs:
            browser_parse(t)
        self.assertTrue(any('"v": "NaN"' in t or '"v":"NaN"' in t for t in data), data)

    def test_map_cache_text_is_standard_json(self):
        self.assertEqual(browser_parse(memo.dumps({"x": float("nan")})), {"x": "NaN"})
        self.assertTrue(math.isnan(float("nan")))


if __name__ == "__main__":
    unittest.main()
