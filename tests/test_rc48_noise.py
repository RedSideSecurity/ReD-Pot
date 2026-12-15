"""CE 1.0.2 W6: public-noise gate (console), decoy FloodGate (+ the per-source L3 floor), sensor.sampled intake,
public alert level, low-disk states."""
import json
import os
import re
import socket
import sys
import tempfile
import time
import unittest

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rpot.common import events as E  # noqa: E402
from rpot.console import noise, rollup, scoring  # noqa: E402
from rpot.console.engine import Engine  # noqa: E402
from test_unit import FS, mkcfg  # noqa: E402

PUB = "198.51.100.22"       # WEB01's public address: an internet-facing decoy


def ev(t, src, sensor="WEB01", port=80, proto="http", **data):
    return {"ts": E.now_iso(), "sensor": sensor, "role": "x", "sensor_ip": "172.30.0.22", "src_ip": src,
            "src_port": 40000, "dst_port": port, "proto": proto, "type": t, "session": "s", "data": data}


def count(db, sql, *a):
    return db.execute(sql, a).fetchone()[0]


class Base(unittest.TestCase):
    def cfg_over(self, cfg):
        pass

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = mkcfg(self.tmp.name)
        self.cfg["sensors"][1]["public_ip"] = PUB
        self.cfg["allowlist"] = ["172.30.0.5/32", "45.9.9.9/32"]
        self.cfg_over(self.cfg)
        self.e = Engine(self.cfg, os.path.join(self.tmp.name, "t.db"))

    def tearDown(self):
        self.e.db.close()
        self.tmp.cleanup()


class TestExposed(Base):
    def test_exposed_decoys(self):
        self.assertEqual(self.e.fleet.exposed_names(), frozenset({"WEB01"}))
        self.cfg["sensors"][2]["ip"] = "203.0.113.23"                    # BKP01 on its own public address
        self.cfg["console"]["public_ip"] = "192.0.2.10"
        self.cfg["console"]["mgmt_ip"] = "172.30.0.21"                  # FS01 shares the manager's address (VPS)
        self.e.fleet._exposed = None
        self.assertEqual(self.e.fleet.exposed_names(), frozenset({"WEB01", "BKP01", "FS01"}))


class TestNoiseGate(Base):
    def cfg_over(self, cfg):
        cfg["noise"] = {"sample_per_hour": 20, "sources_per_hour": 30}

    def test_public_noise_counted_no_incident_host_alert_and_sampled_rows(self):
        evs = [ev("http.request", "45.1.%d.%d" % (i // 200, i % 200), path="/") for i in range(100)] * 2
        evs += [ev("tls.failed", "45.2.0.%d" % i, port=443, proto="https") for i in range(40)]
        n = self.e.ingest(evs)
        self.assertEqual(n, 240)                                       # counted as stored: no decoy retry
        db = self.e.db
        self.assertEqual((count(db, "SELECT COUNT(*) FROM incidents"), count(db, "SELECT COUNT(*) FROM hosts"),
                          count(db, "SELECT COUNT(*) FROM alert_records")), (0, 0, 0))
        # (decoy, type, hour): the first 30 sources get one row each (>= the 20 sample); then counted only
        self.assertEqual(count(db, "SELECT COUNT(*) FROM events WHERE type='http.request'"), 30)
        self.assertEqual(count(db, "SELECT COUNT(*) FROM events WHERE type='tls.failed'"), 30)
        self.assertLessEqual(count(db, "SELECT COUNT(*) FROM events WHERE type='http.request'"), 20 + 30)
        r = db.execute("SELECT SUM(n), SUM(stored) FROM ru_hour WHERE noise=1").fetchone()
        self.assertEqual(tuple(r), (240, 60))
        self.assertEqual(count(db, "SELECT COUNT(DISTINCT src_ip) FROM ru_pair_h"), 140)     # the map keeps them
        self.assertEqual(self.e.noise_24h(), {"received_24h": 240, "stored_24h": 60})
        s = {x["name"]: x for x in self.e.sensors()}
        self.assertEqual(s["WEB01"]["noise_24h"], {"received": 240, "stored": 60})
        self.assertEqual(s["FS01"]["noise_24h"], {"received": 0, "stored": 0})

    def test_one_row_per_source_even_after_an_early_flood(self):
        self.e.ingest([ev("http.request", "45.3.3.3") for _ in range(500)])     # one flooder uses up the sample
        self.e.ingest([ev("http.request", "45.4.0.%d" % i) for i in range(10)])  # later sources still get a row
        got = {r[0] for r in self.e.db.execute("SELECT DISTINCT src_ip FROM events")}
        self.assertEqual(len(got), 11)
        self.assertEqual(count(self.e.db, "SELECT COUNT(*) FROM events WHERE src_ip='45.3.3.3'"), 20)

    def test_lan_decoy_unchanged(self):
        self.e.ingest([ev("http.request", "45.5.5.%d" % i, sensor="FS01") for i in range(5)])
        db = self.e.db
        self.assertEqual((count(db, "SELECT COUNT(*) FROM incidents"), count(db, "SELECT COUNT(*) FROM hosts"),
                          count(db, "SELECT COUNT(*) FROM events")), (5, 5, 5))
        self.assertEqual(count(db, "SELECT COALESCE(SUM(n), 0) FROM ru_hour WHERE noise=1"), 0)

    def test_internal_source_on_public_decoy_unchanged(self):
        self.e.ingest([ev("http.request", "172.30.0.77")])
        self.assertEqual(count(self.e.db, "SELECT COUNT(*) FROM incidents"), 1)

    def test_allowlisted_and_proxied_sources_never_noise(self):
        self.e.ingest([ev("http.request", "45.9.9.9")] * 30)          # allow-listed: rows + host, as before
        self.assertEqual(count(self.e.db, "SELECT COUNT(*) FROM events WHERE src_ip='45.9.9.9'"), 30)
        self.assertEqual(count(self.e.db, "SELECT COUNT(*) FROM hosts WHERE ip='45.9.9.9'"), 1)
        p = ev("http.request", "45.8.8.8")
        p["src_via_proxy"] = True                                      # a claimed source is a normal event
        self.e.ingest([p])
        self.assertEqual(count(self.e.db, "SELECT COUNT(*) FROM incidents WHERE src_ip='45.8.8.8'"), 1)

    def test_escalations_still_raised_from_noise(self):
        self.e.ingest([ev("http.notfound", "45.6.6.6", path="/x%d" % i) for i in range(16)])
        self.e.ingest([ev("tcp.connect", "45.6.6.7", port=p, proto="tcp") for p in (21, 22, 80, 443, 445, 3389)])
        types = {r[0]: r[1] for r in self.e.db.execute("SELECT src_ip, title FROM incidents")}
        self.assertEqual(set(types), {"45.6.6.6", "45.6.6.7"})
        lv = {r[0] for r in self.e.db.execute("SELECT type FROM events WHERE level>=3")}
        self.assertEqual(lv, {"http.bruteforce", "scan.detected"})
        self.assertEqual(count(self.e.db, "SELECT COUNT(*) FROM hosts"), 2)   # the L3 events make the host row

    def test_disabled_gate_is_1_0_1(self):
        self.cfg["noise"] = {"enabled": False}
        self.e.noise._cached = None
        self.e.ingest([ev("http.request", "45.7.0.%d" % i) for i in range(3)])
        self.assertEqual(count(self.e.db, "SELECT COUNT(*) FROM incidents"), 3)


class TestPublicAlertLevel(Base):
    def test_public_l3_incident_without_alert_record_until_l4(self):
        db = self.e.db
        self.e.ingest([ev("auth.failed", "45.7.7.7", username="root")])
        self.assertEqual(count(db, "SELECT level FROM incidents WHERE src_ip='45.7.7.7'"), 3)
        self.assertEqual(count(db, "SELECT COUNT(*) FROM alert_records"), 0)
        self.e.ingest([ev("file.read", "45.7.7.7", path="/etc/passwd")])
        self.assertEqual(count(db, "SELECT COUNT(*) FROM alert_records"), 1)
        self.e.ingest([ev("auth.failed", "45.7.7.8", sensor="FS01", port=445, proto="smb")])   # LAN decoy: L3 alerts
        self.e.ingest([ev("auth.failed", "172.30.0.66", username="x")])                         # internal source too
        self.assertEqual(count(db, "SELECT COUNT(*) FROM alert_records"), 3)

    def test_public_min_level_3_restores_l3_alerts(self):
        self.cfg.setdefault("alerts", {})["public_min_level"] = 3
        self.e.ingest([ev("auth.failed", "45.7.7.9", username="root")])
        self.assertEqual(count(self.e.db, "SELECT COUNT(*) FROM alert_records"), 1)


class Statvfs:
    def __init__(self, free, total=100 << 30):
        self.free, self.total = free, total

    def __call__(self, path):
        class V:
            pass
        v = V()
        v.f_frsize, v.f_bavail, v.f_blocks = 1, self.free, self.total
        return v


class TestLowDisk(Base):
    def test_states_incident_rows_and_503(self):
        from rpot.console.app import create_sensor_app
        fake = Statvfs(50 << 30)
        out = []
        self.e.disk = noise.Disk(self.tmp.name, on_change=self.e._disk_changed, statvfs=fake)
        noise_print = []
        import rpot.console.engine as EM
        EM.print = lambda *a, **k: noise_print.append(a[0])
        try:
            for free in (50, 4.5, 3, 1.5, 2.5, 3.5, 5.5, 7):
                fake.free = int(free * (1 << 30))
                out.append(self.e.disk.check())
                if free == 4.5:                                     # low1: L0-L2 counted, L3+ and baits stored
                    self.e.ingest([ev("smb.negotiate", "172.30.0.70", sensor="FS01", port=445, proto="smb"),
                                   ev("auth.failed", "172.30.0.70", sensor="FS01", port=445, proto="smb")])
                if free == 1.5:                                     # low2 (RC-58): L3 handed back, not 503
                    sapp = create_sensor_app(self.e).test_client()
                    r = sapp.post("/api/ingest", json={"events": [ev("auth.failed", "172.30.0.71", sensor="FS01")]},
                                  headers=FS)
                    self.assertEqual((r.status_code, r.get_json()["refused"]), (200, [0]))
        finally:
            del EM.print
        self.assertEqual(out, ["ok", "low1", "low1", "low2", "low2", "low1", "low1", "ok"])
        db = self.e.db
        self.assertEqual([r[0] for r in db.execute("SELECT type FROM events WHERE src_ip='172.30.0.70'")],
                         ["auth.failed"])
        self.assertEqual(count(db, "SELECT SUM(n) - SUM(stored) FROM ru_hour WHERE type='smb.negotiate'"), 1)
        inc = db.execute("SELECT level, count, note FROM incidents WHERE subject='manager:disk'").fetchall()
        self.assertEqual(len(inc), 1)
        self.assertEqual(inc[0][0], 4)
        self.assertIn("recovered", inc[0][2])
        recs = [json.loads(r[0])["alert"]["type"] for r in db.execute("SELECT record FROM alert_records WHERE "
                                                                        "incident_id=(SELECT id FROM incidents WHERE "
                                                                        "subject='manager:disk')")]
        self.assertEqual(recs, ["manager.disk_low1", "manager.disk_low2", "manager.disk_low1"])
        self.assertEqual(len(noise_print), 4)                    # one console line per state change
        row = db.execute("SELECT * FROM incidents WHERE subject='manager:disk'").fetchone()
        self.assertEqual((self.e._inc_row(row)["kind"], self.e._inc_row(row)["host"]), ("sensor", "manager"))

    def test_small_volume_uses_the_absolute_floors(self):
        fake = Statvfs(900 << 20, total=10 << 30)                # 10 GiB volume: 1 GiB / 256 MiB floors win
        d = noise.Disk("/x", statvfs=fake)
        self.assertEqual(d.check(), "low1")
        fake.free = 200 << 20
        self.assertEqual(d.check(), "low2")


class FakeClock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def gate(**kw):
    c, w = FakeClock(), FakeClock(1_700_000_000.0)
    g = E.FloodGate(clock=c, wall=w, **kw)
    return g, c, w


class TestFloodGate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def test_keepalive_flood_60_per_minute_per_source_and_summary(self):
        g, c, w = gate()
        em = E.Emitter("WEB01", "x", None, None, sensor_ip="10.0.0.1", data_dir=self.tmp.name, stdout=False,
                       start=False, gate=g, clock=c)
        for _ in range(1000):
            em.emit("http.request", src=("198.51.100.9", 1234), dst_port=80, proto="http", path="/")
        self.assertEqual(em.q.qsize(), 60)
        c.t += 61
        s = em._sampled()
        self.assertEqual(len(s), 1)
        self.assertEqual((s[0]["type"], s[0]["data"]["type"], s[0]["data"]["suppressed"], s[0]["data"]["top"]),
                         ("sensor.sampled", "http.request", 940, [["198.51.100.9", 940]]))
        self.assertEqual(em._sampled(), [])                       # counts are reported once
        w.t += 60                                                  # next minute: the source may log again
        em.emit("http.request", src=("198.51.100.9", 1234), dst_port=80, proto="http", path="/")
        self.assertEqual(em.q.qsize(), 61)

    def test_honeytoken_auth_success_and_sensor_types_never_gated(self):
        g, c, w = gate(bulk_rate=10, other_rate=10, per_source_min=15)
        for t in ("honeytoken.used", "honeytoken.attempt", "canary.hit", "auth.success", "sensor.error"):
            self.assertTrue(all(g.allow(t, "198.51.100.9") for _ in range(30000)), t)
        self.assertEqual(g.suppressed(), 0)

    def test_per_source_l3_floor_and_share(self):
        """EE-284 port: one source floods an L3 type until the decoy bucket is empty; another source's first
        L3_FIRST_MIN events of that minute still pass, and the flooder is listed in `l3`."""
        g, c, w = gate()
        a = sum(g.allow("auth.failed", "198.51.100.1") for _ in range(30000))
        self.assertLess(a, E.OTHER_BURST)                          # the share cut the flooder below the bucket
        b = sum(g.allow("auth.failed", "198.51.100.2") for _ in range(100))
        self.assertGreaterEqual(b, E.L3_FIRST_MIN)
        smb = sum(g.allow("smb.list", "198.51.100.3") for _ in range(10))
        self.assertGreaterEqual(smb, 10)                           # another L3 type, another source: its first ones
        c.t += 61
        s = {d["type"]: d for d in g.drain_summaries()}
        self.assertIn(["198.51.100.1", 30000 - a], s["auth.failed"]["l3"])

    @pytest.mark.slow
    def test_1m_sources_memory_bounded(self):
        g, c, w = gate()
        passed = 0
        for i in range(1_000_000):
            passed += g.allow("tcp.connect", "10.%d.%d.%d" % (i >> 16 & 255, i >> 8 & 255, i & 255))
        self.assertLessEqual(len(g._tcp.win), E.GATE_SOURCE_KEYS)
        self.assertLessEqual(len(g._tcp.sup), E.GATE_COUNT_KEYS + 1)      # overflow folds into (type, "*")
        self.assertFalse(g._udp.win or g._udp.sup)
        s = g.drain_summaries(force=True)
        self.assertEqual(passed + sum(d["suppressed"] for d in s), 1_000_000)   # every event passed or counted
        self.assertLessEqual(len(s[0]["top"]), 8)

    def test_env_bounds(self):
        logs = []
        got = E.gate_env({"RPOT_EMIT_BULK_RATE": "200", "RPOT_EMIT_OTHER_RATE": "9", "RPOT_EMIT_PER_SOURCE_MIN": "x"},
                         log=logs.append)
        self.assertEqual(got, {"bulk_rate": 200, "other_rate": 100, "per_source_min": 60})
        self.assertEqual(len(logs), 2)
        g = E.FloodGate.from_env({"RPOT_EMIT_PER_SOURCE_MIN": "15"})
        self.assertEqual(sum(g.allow("http.request", "1.2.3.4") for _ in range(100)), 15)

    def test_tcp_connect_dedupe_stays_before_the_gate(self):
        g, c, w = gate()
        em = E.Emitter("WEB01", "x", None, None, sensor_ip="10.0.0.1", data_dir=self.tmp.name, stdout=False,
                       start=False, gate=g)
        for _ in range(10):
            em.emit("tcp.connect", src=("198.51.100.9", 1234), dst_port=80)
        self.assertEqual((em.q.qsize(), g.suppressed()), (1, 0))


class TestScoringLevels(unittest.TestCase):
    def test_may_reach_l3_covers_every_score_override(self):
        probes = [{"cookie_user": "x"}, {"share": "Finance"}, {"bait": True}, {"honey": True}, {"kind": "status"}]
        for t, base in scoring.BASE.items():
            top = max(scoring.score({"type": t, "data": d}) for d in probes + [{}])
            if base < 3 and top >= 3:                   # lifted into L3+: the gate must treat it as L3
                self.assertIn(t, scoring.MAY_REACH_L3, t)
        self.assertTrue(E.BULK_TYPES.isdisjoint(scoring.GATE_L3))
        self.assertTrue(all(scoring.gate_level(t) <= 2 for t in E.BULK_TYPES))

    def test_sampled_data_capped_then_filtered(self):
        d = scoring.sampled_data({"type": "x" * 100, "suppressed": 10 ** 12, "other": -5, "first_ts": 5,
                                  "top": [["a", 1]] * 50 + [[1, 2]], "l3": [["b", True]] * 40})
        self.assertEqual((len(d["type"]), d["suppressed"], d["other"], d["first_ts"]), (64, 10 ** 6, 0, None))
        self.assertEqual(len(d["top"]), 8)
        self.assertEqual(d["l3"], [["b", 0]] * 16)


class TestSampledIntake(Base):
    def test_summary_counted_l3_sources_get_incidents(self):
        summ = {"ts": E.now_iso(), "sensor": "FS01", "role": "x", "sensor_ip": "172.30.0.21", "src_ip": "6.6.6.6",
                "type": "sensor.sampled",
                "data": {"type": "auth.failed", "suppressed": 500, "top": [["198.51.100.1", 480]], "other": 20,
                         "l3": [["198.51.100.2", 3], ["2001:db8:1:2::/64", 2], ["not-ip", 1], ["172.30.0.21", 1],
                                ["45.9.9.9", 1]]}}
        self.e.ingest([summ])
        db = self.e.db
        row = db.execute("SELECT level, src_ip FROM events WHERE type='sensor.sampled'").fetchone()
        self.assertEqual(tuple(row), (0, None))
        incs = {r[0]: r[1] for r in db.execute("SELECT src_ip, level FROM incidents")}
        self.assertEqual(incs, {"198.51.100.2": 3, "2001:db8:1:2::": 3})
        self.assertIn("counted, not stored", db.execute("SELECT title FROM incidents LIMIT 1").fetchone()[0])
        s = {x["name"]: x for x in self.e.sensors()}
        self.assertEqual(s["FS01"]["suppressed_24h"], 500)


class TestResponsesUnchanged(unittest.TestCase):
    """Decoy responses byte-identical with the gate on (tight caps, really suppressing) and off (pass-all), 100
    requests on keep-alive connections. Only the Date header value is masked."""

    REQS = [b"GET / HTTP/1.1", b"GET /nope HTTP/1.1", b"GET /.git/config HTTP/1.1", b"HEAD /nope HTTP/1.1",
            b"GET /robots.txt HTTP/1.1"]

    class PassAll(E.FloodGate):
        def allow(self, type_, src=None, **kw):
            return True

    def serve(self, tmp, g):
        from rpot import baits as B
        from rpot.common.config import TokenIndex, load_roles, sensor_token_view
        from rpot.sensor.base import Ctx
        from rpot.sensor.services import http as HT
        co = B.make_persona("corp.ararat.am", "bank", seed=5)
        co["token_salt"] = "s4lt"
        sensors = [{"name": "WEB01", "role": "linux-web-hosting", "ip": "10.9.0.22"}]
        toks = B.generate({"company": co, "console": {}, "sensors": sensors}, os.path.join(tmp, "baits"))
        s = sensors[0]
        cfg = {"company": co, "tokens": sensor_token_view(toks, "s4lt", s["role"]), "sensors": [s]}
        em = E.Emitter("WEB01", s["role"], None, None, sensor_ip="10.9.0.22", data_dir=os.path.join(tmp, "d"),
                       stdout=False, start=False, gate=g)
        ctx = Ctx(cfg, s, load_roles()[s["role"]], em, TokenIndex(cfg), os.path.join(tmp, "baits", "WEB01"), tmp)
        svc = next(x for x in load_roles()[s["role"]]["services"] if x["type"] == "http" and not x.get("tls"))
        so = socket.socket()
        so.bind(("127.0.0.1", 0))
        port = so.getsockname()[1]
        so.close()
        HT.start_http(ctx, dict(svc, port=port))
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.05)
        return port

    @staticmethod
    def read_one(s, head):
        data = b""
        while b"\r\n\r\n" not in data:
            c = s.recv(65536)
            if not c:
                return data
            data += c
        hdr, _, body = data.partition(b"\r\n\r\n")
        m = re.search(rb"\r\nContent-Length: (\d+)", hdr)
        want = 0 if head or not m else int(m.group(1))
        while len(body) < want:
            c = s.recv(65536)
            if not c:
                break
            body += c
        return hdr + b"\r\n\r\n" + body

    def transcript(self, port):
        out, sent = [], 0
        while sent < 100:
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            try:
                for _ in range(20):
                    rq = self.REQS[sent % len(self.REQS)]
                    s.sendall(rq + b"\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n")
                    out.append(re.sub(rb"\r\nDate: [^\r]*", b"\r\nDate: X", self.read_one(s, rq.startswith(b"HEAD"))))
                    sent += 1
            finally:
                s.close()
        return out

    @pytest.mark.slow
    def test_byte_identical_gate_on_off(self):
        with tempfile.TemporaryDirectory() as tmp:
            on = E.FloodGate(bulk_rate=10, other_rate=10, per_source_min=15)
            got_on = self.transcript(self.serve(os.path.join(tmp, "on"), on))
            got_off = self.transcript(self.serve(os.path.join(tmp, "off"), self.PassAll()))
        self.assertGreater(on.suppressed(), 0)
        self.assertEqual(len(got_on), 100)
        self.assertTrue(all(r.startswith(b"HTTP/1.1 ") for r in got_on))
        self.assertEqual(got_on, got_off)


class TestApi(Base):
    def test_summary_and_sensors_fields(self):
        from rpot.console.app import create_app
        self.cfg["sensors"] = self.cfg["sensors"][:2]
        app = create_app(self.cfg, os.path.join(self.tmp.name, "a.db"))
        app.engine.ingest([ev("http.request", "45.1.1.%d" % i) for i in range(3)])
        c = app.test_client()
        self.assertIn(c.post("/login", data={"token": "at"}).status_code, (302, 303))
        s = c.get("/api/summary").get_json()
        self.assertEqual(s["noise"], {"received_24h": 3, "stored_24h": 3})
        self.assertEqual(s["disk"]["state"], "ok")
        se = {x["name"]: x for x in c.get("/api/sensors").get_json()}
        self.assertEqual((se["WEB01"]["noise_24h"], se["WEB01"]["suppressed_24h"]), ({"received": 3, "stored": 3}, 0))
        app.engine.db.close()


if __name__ == "__main__":
    unittest.main()
