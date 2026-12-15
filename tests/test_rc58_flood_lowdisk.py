"""RC-58 (security review 1.0.2 H1 + M1): a spoofed UDP flood must not hide a real attacker at the decoy FloodGate,
and must not push the manager into "refuse everything" on a low disk. The gate tests are the reviewer's PoCs
(fg_l3.py, fg_bypass.py, fg_health.py) turned into assertions; each one fails on af6b7ec."""
import json
import os
import random
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rpot.common import events as E  # noqa: E402
from rpot.console import noise, scoring  # noqa: E402
from test_rc48_noise import FS, Base, Statvfs, count, ev, gate  # noqa: E402

ATT = "203.0.113.9"             # the real attacker (TCP)


def spoof(r):
    return f"198.51.{r.randrange(256)}.{r.randrange(256)}"


class TestFloodGateSpoofedUdp(unittest.TestCase):
    def test_dns_version_flood_does_not_hide_attacker_l3_l4(self):
        """fg_l3.py: 45k spoofed dns.version (L3, UDP) at 1000/s, the attacker's auth.failed / cmd.exec / file.read
        interleaved. af6b7ec: 0/11 passed and the attacker was absent from every summary."""
        g, c, w = gate()
        r = random.Random(2)
        for _ in range(45000):
            c.t += 0.001
            w.t += 0.001
            g.allow("dns.version", spoof(r))
        res = {}
        for ty in ["auth.failed"] * 6 + ["cmd.exec"] * 3 + ["file.read"] * 2:
            for _ in range(50):
                c.t += 0.001
                w.t += 0.001
                g.allow("dns.version", spoof(r))
            res[ty] = res.get(ty, 0) + g.allow(ty, ATT)
        self.assertEqual(res, {"auth.failed": 6, "cmd.exec": 3, "file.read": 2})
        s = {d["type"]: d for d in g.drain_summaries(force=True)}
        self.assertEqual(set(s), {"dns.version"})                   # the flood itself is still counted
        self.assertLessEqual(len(s["dns.version"]["l3"]), scoring.SAMPLED_L3)

    def test_suppressed_l3_source_listed_after_spoofed_counter_overflow(self):
        """More than GATE_COUNT_KEYS spoofed suppressed keys, then the attacker's own auth.failed is suppressed too
        (a real TCP flood emptied the tcp other bucket): it must still be listed in `l3` (af6b7ec folded it into
        (auth.failed, "*"): no source, no incident)."""
        g, c, w = gate()
        r = random.Random(7)
        for _ in range(60000):                                     # forged sources: > 4096 suppressed keys
            g.allow("dns.version", spoof(r))
        for i in range(30000):                                     # 300 real sources empty the tcp other bucket
            g.allow("smb.pipe", f"10.1.0.{i % 300 // 2}" if i % 2 else f"10.1.1.{i % 300 // 2}")
        passed = sum(g.allow("auth.failed", ATT) for _ in range(200))
        self.assertGreaterEqual(passed, E.L3_FIRST_MIN)
        s = {d["type"]: d for d in g.drain_summaries(force=True)}
        self.assertIn([ATT, 200 - passed], s["auth.failed"]["l3"])
        self.assertGreater(s["dns.version"]["suppressed"], E.GATE_COUNT_KEYS)

    def test_each_l3_type_has_its_own_floor(self):
        """Real sources flood one L3 type (smb.list) until the other bucket and its floor are empty; another L3 type
        from a new source still gets its first L3_FIRST_MIN (af6b7ec: one shared floor -> 0)."""
        g, c, w = gate()
        for i in range(30000):                                     # 1000 real sources, 30 each: other + floor
            g.allow("smb.list", f"10.2.{i % 1000 // 256}.{i % 1000 % 256}")
        self.assertEqual(sum(g.allow("smb.list", "10.3.0.1") for _ in range(5)), 0)      # smb.list is out
        self.assertEqual(sum(g.allow("auth.failed", ATT) for _ in range(100)), E.L3_FIRST_MIN)

    def test_ntp_flood_keeps_tcp_connect_budget(self):
        """fg_bypass.py: 10k spoofed ntp.query in 10 s, then the attacker's 100 tcp.connect during the flood.
        af6b7ec: 0/100 (without the flood 60/100) and the attacker folded into "*"."""
        g, c, w = gate()
        base = sum(g.allow("tcp.connect", ATT) for _ in range(100))
        g, c, w = gate()
        r = random.Random(1)
        for _ in range(10000):
            c.t += 0.001
            g.allow("ntp.query", spoof(r))
        ok = 0
        for _ in range(100):
            c.t += 0.001
            for _ in range(10):
                g.allow("ntp.query", spoof(r))
            ok += g.allow("tcp.connect", ATT)
        self.assertEqual((base, ok), (60, 60))
        s = {d["type"]: d for d in g.drain_summaries(force=True)}
        self.assertEqual(s["tcp.connect"]["top"], [[ATT, 40]])

    def test_health_honey_and_bait_events_never_gated_l4_only_capped(self):
        """fg_health.py: after a dns.version flood, conn.flood (no source) and resource.exhaustion passed False."""
        g, c, w = gate(bulk_rate=10, other_rate=10, per_source_min=15)
        r = random.Random(3)
        for _ in range(30000):
            c.t += 0.001
            g.allow("dns.version", spoof(r))
        before = g.suppressed()
        for t in ("conn.flood", "resource.exhaustion", "smb.pipe_flood"):
            self.assertTrue(all(g.allow(t, None) for _ in range(2000)), t)
            self.assertTrue(all(g.allow(t, spoof(r)) for _ in range(2000)), t)
        for t in sorted(E.GATE_EXEMPT):
            self.assertTrue(all(g.allow(t, ATT) for _ in range(3000)), t)
        self.assertTrue(all(g.allow("auth.failed", ATT, honey=True) for _ in range(3000)))
        self.assertTrue(all(g.allow("file.read", ATT, honey=True) for _ in range(3000)))    # bait (emit: data bait)
        self.assertEqual(g.suppressed(), before)
        for t in sorted(E.CAPPED_L4):                           # D-250: L4+ only a per-(type, source) cap
            self.assertEqual(sum(g.allow(t, ATT) for _ in range(3000)), E.L4_PER_SEC, t)
            self.assertEqual(sum(g.allow(t, "203.0.113.10") for _ in range(5)), 5, t)   # other source: own budget
        self.assertTrue({"cmd.exec", "file.read", "http.sensitive"} <= E.CAPPED_L4)
        self.assertTrue(E.CAPPED_L4.isdisjoint(E.HEALTH_TYPES | E.GATE_EXEMPT))
        self.assertEqual(E.HEALTH_TYPES, noise.HEALTH_TYPES)

    def test_emitter_passes_bait_flag_and_udp_thread(self):
        """emit(): data honey/bait -> never gated; an event emitted from a UDP receive thread (serve_udp) goes to
        the udp lane even for a type that also exists over TCP (Kerberos)."""
        g, c, w = gate()
        with tempfile.TemporaryDirectory() as d:
            em = E.Emitter("DC01", "x", None, None, sensor_ip="10.0.0.1", data_dir=d, stdout=False, start=False,
                           gate=g)
            r = random.Random(4)

            calls, allow = [], g.allow

            def spy(type_, src=None, **kw):
                calls.append((type_, kw))
                return allow(type_, src, **kw)
            g.allow = spy

            def udp_flood():
                E.mark_udp_thread()
                for _ in range(3000):
                    em.emit("kerberos.as_req", src=(spoof(r), 88), dst_port=88, proto="kerberos", username="x")
            t = threading.Thread(target=udp_flood)
            t.start()
            t.join(60)
            self.assertFalse(E.in_udp_thread())                    # this (TCP) thread is not marked
            self.assertEqual({k[0] for k in g._udp.owin if k[0]}, {"kerberos.as_req"})
            self.assertFalse(g._tcp.owin)
            em.emit("kerberos.as_req", src=(ATT, 50000), dst_port=88, proto="kerberos", username="admin")
            em.emit("auth.failed", src=(ATT, 50000), dst_port=445, proto="smb", username="svc_backup", honey=True)
            em.emit("file.read", src=(ATT, 50000), dst_port=445, proto="smb", path="x", bait=True)
            self.assertEqual(set(g._tcp.owin), {("kerberos.as_req", ATT), ("", ATT)})
            self.assertEqual(calls[-3:], [("kerberos.as_req", {"udp": False, "honey": False, "bait": "admin"}),
                                          ("auth.failed", {"udp": False, "honey": True, "bait": "svc_backup"}),
                                          ("file.read", {"udp": False, "honey": True, "bait": None})])   # RC-70 bait
            self.assertTrue(all(kw == {"udp": True, "honey": False, "bait": "x"} for _, kw in calls[:-3]))

    def test_serve_udp_marks_its_thread(self):
        from rpot.sensor import base
        seen, done = [], threading.Event()

        def handler(data, addr):
            seen.append(E.in_udp_thread())
            done.set()
        ctx = mock.Mock()
        with mock.patch.object(base, "REGISTRY", base.Registry()):
            s = base.serve_udp(ctx, 0, handler, "test", host="127.0.0.1")
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
                c.sendto(b"x", s.getsockname())
            self.assertTrue(done.wait(5))
            self.assertEqual(seen, [True])
        finally:
            s.close()

    def test_spoofed_udp_flood_rate_is_bounded(self):
        """M1 relies on it: what a spoofed flood of every UDP-born type (bulk and L3) gets through one decoy after the
        start-up bursts is <= bulk_rate + other_rate + L3_FLOOR_RATE_UDP per L3 type flooded."""
        g, c, w = gate()
        r = random.Random(9)
        udp_l3 = ["dns.version", "dns.axfr", "kerberos.as_req", "kerberos.tgs_req", "kerberos.enum", "auth.failed"]
        types = sorted(E.SPOOFABLE_TYPES) + udp_l3
        E.mark_udp_thread()
        try:
            passed = []
            for sec in range(90):                                 # 1500 forged packets/s for 90 s (simulated)
                n = 0
                for i in range(1500):
                    c.t += 1 / 1500
                    w.t += 1 / 1500
                    n += g.allow(types[i % len(types)], spoof(r), udp=E.in_udp_thread())
                passed.append(n)
        finally:
            E.mark_udp_thread(False)
        bound = 50 + 100 + E.L3_FLOOR_RATE_UDP * len(udp_l3)
        steady = passed[60:]
        self.assertLessEqual(max(steady), bound * 1.05)
        self.assertLessEqual(sum(passed), 90 * bound + E.BULK_BURST + E.OTHER_BURST
                             + len(udp_l3) * E.L3_FLOOR_BURST_UDP)
        self.assertFalse(g._tcp.sup or g._tcp.sup3 or g._tcp.win or g._tcp.owin)     # the tcp lane is untouched

    @pytest.mark.slow
    def test_1m_spoofed_l3_sources_memory_bounded(self):
        g, c, w = gate()
        passed = 0
        for i in range(1_000_000):
            passed += g.allow("dns.version", "10.%d.%d.%d" % (i >> 16 & 255, i >> 8 & 255, i & 255))
        u = g._udp
        self.assertLessEqual(len(u.owin), E.GATE_SOURCE_KEYS)
        self.assertLessEqual(len(u.sup3["dns.version"]), E.L3_COUNT_KEYS + 1)
        self.assertLessEqual(len(u.floors), len(E.GATED_L3))
        s = g.drain_summaries(force=True)
        self.assertEqual(passed + sum(d["suppressed"] for d in s), 1_000_000)


class TestL4Cap(Base):
    """D-250: at most L4_PER_SEC L4+ events per second per (type, source); the first one always passes; the extra is
    counted and the source stays visible (incident + summary with counts); honeytokens are never capped."""

    def emitter(self):
        g, c, w = gate()
        em = E.Emitter("WEB01", "x", None, None, sensor_ip="172.30.0.22", data_dir=self.tmp.name, stdout=False,
                       start=False, gate=g, clock=c)
        return em, g, c

    def drain(self, em):
        out = []
        while not em.q.empty():
            out.append(em.q.get_nowait())
        return out

    def test_env_loop_at_keepalive_speed(self):
        em, g, c = self.emitter()
        per_sec = {}
        for i in range(7500):                                      # 1500 req/s keep-alive GET /.env for 5 s
            c.t = 1000.0 + i / 1500
            q = em.q.qsize()
            em.emit("http.sensitive", src=(ATT, 41000), dst_port=80, proto="http", path="/.env")
            if em.q.qsize() > q:
                per_sec[int(c.t)] = per_sec.get(int(c.t), 0) + 1
        self.assertEqual(per_sec, {s: E.L4_PER_SEC for s in range(1000, 1005)})   # <= 10/s, first one each second
        passed = self.drain(em)
        c.t += 61
        summ = em._sampled()
        self.assertEqual(len(summ), 1)
        d = summ[0]["data"]
        self.assertEqual((d["type"], d["suppressed"]), ("http.sensitive", 7500 - len(passed)))
        self.assertEqual(d["top"], [[ATT, 7500 - len(passed)]])
        self.assertEqual(d["l3"], [[ATT, 7500 - len(passed)]])
        with mock.patch("builtins.print"):
            self.e.ingest(passed + summ)
        db = self.e.db
        self.assertEqual(count(db, "SELECT COUNT(*) FROM events WHERE type='http.sensitive'"), len(passed))
        self.assertEqual(count(db, "SELECT MAX(level) FROM incidents WHERE src_ip=?", ATT), 4)
        self.assertEqual(count(db, "SELECT SUM(n) FROM ru_hour WHERE type='http.sensitive'"), 7500)

    def test_first_l4_event_of_each_source_and_type_passes(self):
        em, g, c = self.emitter()
        for i in range(500):                                       # 500 sources x 3 types, one event each
            for t in ("cmd.exec", "file.read", "http.sensitive"):
                em.emit(t, src=(f"198.51.100.{i % 250}" if i < 250 else f"198.51.101.{i % 250}", 1), dst_port=80)
        self.assertEqual((em.q.qsize(), g.suppressed()), (1500, 0))

    def test_honeytoken_loop_never_capped(self):
        em, g, c = self.emitter()
        for _ in range(3000):
            em.emit("honeytoken.used", src=(ATT, 41000), dst_port=22, proto="ssh", token="t1", username="u")
            em.emit("auth.failed", src=(ATT, 41000), dst_port=445, proto="smb", username="u", honey=True)
            em.emit("file.read", src=(ATT, 41000), dst_port=445, proto="smb", path="x", bait=True)
        self.assertEqual((em.q.qsize(), g.suppressed()), (9000, 0))

    @pytest.mark.slow
    def test_l4_table_bounded(self):
        g, c, w = gate()
        for i in range(200_000):
            g.allow("cmd.exec", "10.%d.%d.%d" % (i >> 16 & 255, i >> 8 & 255, i & 255))
            if i % 50_000 == 0:
                c.t += 1
        self.assertLessEqual(len(g._tcp.l4), E.L4_SOURCE_KEYS)


class TestScanDetectedDuringUdpFlood(Base):
    def test_scan_detected_fires(self):
        """fg_bypass.py end to end: decoy Emitter + gate under a spoofed NTP flood, then the attacker's connects to 6
        ports reach the console and raise scan.detected (af6b7ec: no tcp.connect passed, no escalation)."""
        g, c, w = gate()
        em = E.Emitter("FS01", "file-server", None, None, sensor_ip="172.30.0.21", data_dir=self.tmp.name,
                       stdout=False, start=False, gate=g)
        r = random.Random(11)
        for _ in range(6000):
            c.t += 0.001
            em.emit("ntp.query", src=(spoof(r), 123), dst_port=123, proto="ntp")
        for port in (21, 22, 80, 139, 445, 3389):
            c.t += 0.001
            em.emit("tcp.connect", src=(ATT, 40000 + port), dst_port=port, proto="tcp")
        evs = []
        while not em.q.empty():
            evs.append(em.q.get_nowait())
        mine = [e for e in evs if e["src_ip"] == ATT]
        self.assertEqual(len(mine), 6)
        self.assertGreater(len(evs) - len(mine), 0)               # the flood was logged up to its own budget
        with mock.patch("builtins.print"):
            self.e.ingest(mine)
        db = self.e.db
        self.assertEqual(count(db, "SELECT COUNT(*) FROM events WHERE type='scan.detected' AND src_ip=?", ATT), 1)
        self.assertGreaterEqual(count(db, "SELECT MAX(level) FROM incidents WHERE src_ip=?", ATT), 3)


def dc_ev(t, src, port=53, proto="dns", **data):
    return ev(t, src, sensor="FS01", port=port, proto=proto, **data)


class LowBase(Base):
    def setUp(self):
        super().setUp()
        self.fake = Statvfs(50 << 30)
        self.p = mock.patch("builtins.print")
        self.p.start()
        self.addCleanup(self.p.stop)
        self.e.disk = noise.Disk(self.tmp.name, on_change=self.e._disk_changed, statvfs=self.fake)

    def state(self, gib):
        self.fake.free = int(gib * (1 << 30))
        return self.e.disk.check()


class TestLow1(LowBase):
    def test_spoofed_l3_flood_samples_new_sources_and_caps_per_hour(self):
        self.assertEqual(self.state(4.5), "low1")
        r = random.Random(5)
        db = self.e.db
        flood = [dc_ev("dns.version", spoof(r), qname="version.bind") for _ in range(4000)]
        for i in range(0, 4000, 500):
            self.e.ingest(flood[i:i + 500])
        inc = count(db, "SELECT COUNT(*) FROM incidents WHERE src_ip IS NOT NULL")
        self.assertEqual(inc, noise.LOW1_NEW_PER_HOUR)             # 256 /24s, capped at 200 per decoy per hour
        self.assertEqual(count(db, "SELECT COUNT(*) FROM hosts"), noise.LOW1_NEW_PER_HOUR)
        self.assertEqual(count(db, "SELECT COUNT(DISTINCT src_ip) FROM events WHERE type='dns.version'"),
                         noise.LOW1_NEW_PER_HOUR)                  # (a forged address drawn twice is known then)
        self.assertEqual(count(db, "SELECT COUNT(*) FROM events WHERE src_ip NOT IN (SELECT ip FROM hosts)"), 0)
        self.assertLessEqual(count(db, "SELECT COUNT(DISTINCT src_ip) FROM ru_pair_h"), noise.LOW1_NEW_PER_HOUR)
        self.assertEqual(count(db, "SELECT SUM(n) FROM ru_hour WHERE type='dns.version'"), 4000)   # all counted
        # one /24 = one sample per type and hour
        self.e.lowdisk = noise.LowDiskCaps()
        self.e.ingest([dc_ev("dns.version", f"192.0.2.{i}") for i in range(1, 50)])
        self.assertEqual(count(db, "SELECT COUNT(*) FROM hosts WHERE ip LIKE '192.0.2.%'"), 1)

    def test_l4_honeytoken_and_known_sources_still_stored(self):
        self.e.ingest([dc_ev("auth.failed", "198.18.0.7", port=445, proto="smb", username="a")])    # known source
        self.assertEqual(self.state(4.5), "low1")
        self.e.lowdisk._new["FS01"] = noise.LOW1_NEW_PER_HOUR      # new-source budget used up by a flood
        self.e.lowdisk._hour = int(time.time() // 3600)
        self.e.ingest([dc_ev("auth.failed", "198.18.0.7", port=445, proto="smb", username="b"),
                       dc_ev("cmd.exec", ATT, port=22, proto="ssh", cmd="id"),
                       dc_ev("honeytoken.used", "198.18.0.9", port=445, proto="smb", token="t1"),
                       dc_ev("auth.failed", "198.18.0.10", port=445, proto="smb", username="x", honey=True),
                       dc_ev("dns.version", "198.18.0.11")])
        got = {(r[0], r[1]) for r in self.e.db.execute("SELECT src_ip, type FROM events")}
        self.assertEqual(got, {("198.18.0.7", "auth.failed"), (ATT, "cmd.exec"), ("198.18.0.9", "honeytoken.used"),
                               ("198.18.0.10", "auth.failed")})
        self.assertEqual(count(self.e.db, "SELECT COUNT(*) FROM events WHERE src_ip='198.18.0.7'"), 2)
        incs = {r[0] for r in self.e.db.execute("SELECT src_ip FROM incidents WHERE src_ip IS NOT NULL")}
        self.assertEqual(incs, {"198.18.0.7", ATT, "198.18.0.9", "198.18.0.10"})

    def test_sampled_l3_new_sources_capped(self):
        self.assertEqual(self.state(4.5), "low1")
        self.e.lowdisk._new["FS01"] = noise.LOW1_NEW_PER_HOUR
        self.e.lowdisk._hour = int(time.time() // 3600)
        summ = {"ts": E.now_iso(), "sensor": "FS01", "role": "x", "sensor_ip": "172.30.0.21", "type": "sensor.sampled",
                "data": {"type": "dns.version", "suppressed": 16, "top": [], "other": 16,
                         "l3": [[f"198.51.7.{i}", 1] for i in range(16)]}}
        self.e.ingest([summ])
        self.assertEqual(count(self.e.db, "SELECT COUNT(*) FROM incidents WHERE src_ip IS NOT NULL"), 0)

    @pytest.mark.slow
    def test_growth_bounded(self):
        """The reviewer's test_growth.py: 20,000 spoofed dns.version -> +34 MB and 17k incidents at af6b7ec. In low1
        the new rows are capped per decoy and hour."""
        self.assertEqual(self.state(4.5), "low1")
        path = os.path.join(self.tmp.name, "t.db")
        self.e.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        s0 = os.path.getsize(path)
        r = random.Random(5)
        for _ in range(40):
            self.e.ingest([dc_ev("dns.version", spoof(r)) for _ in range(500)])
        self.e.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        grown = os.path.getsize(path) - s0
        self.assertLessEqual(count(self.e.db, "SELECT COUNT(*) FROM incidents"), noise.LOW1_NEW_PER_HOUR + 1)
        self.assertLess(grown, 1 << 20)                            # af6b7ec: ~34 MB


class TestLow2(LowBase):
    def setUp(self):
        super().setUp()
        from rpot.console.app import create_sensor_app
        self.app = create_sensor_app(self.e).test_client()

    def test_l4_honeytoken_health_accepted_rest_refused(self):
        self.assertEqual(self.state(4.5), "low1")
        self.assertEqual(self.state(1.5), "low2")
        batch = [dc_ev("dns.version", "198.51.1.1"),                                       # 0 refused
                 dc_ev("cmd.exec", ATT, port=22, proto="ssh", cmd="id"),                      # 1
                 dc_ev("honeytoken.used", "198.18.0.9", port=445, proto="smb", token="t1"),  # 2
                 dc_ev("tcp.connect", ATT, port=80, proto="tcp"),                            # 3 refused
                 "not-an-event",                                                             # 4 (skipped)
                 {"type": "sensor.heartbeat", "sensor": "FS01", "data": {}},                 # 5
                 {"type": "sensor.sampled", "sensor": "FS01", "data": {"type": "dns.version",  # 6 refused
                                                                       "suppressed": 5}},
                 dc_ev("conn.flood", None, port=445, proto="smb", reason="global", limit=1),  # 7
                 dc_ev("auth.failed", "198.18.0.10", port=445, proto="smb", honey=True)]     # 8
        r = self.app.post("/api/ingest", json={"events": batch}, headers=FS)
        self.assertEqual(r.status_code, 200)
        body = r.get_json()
        self.assertEqual((body["disk"], body["refused"]), ("low2", [0, 3, 6]))
        types = sorted(x[0] for x in self.e.db.execute("SELECT type FROM events WHERE src_ip IS NOT NULL"))
        self.assertEqual(types, ["auth.failed", "cmd.exec", "honeytoken.used"])
        self.assertEqual(count(self.e.db, "SELECT COUNT(*) FROM incidents WHERE subject='sensor:FS01'"), 1)

    def test_l4_rows_capped_per_source_minute(self):
        self.state(4.5)
        self.assertEqual(self.state(1.5), "low2")
        batch = [dc_ev("http.sensitive", ATT, port=80, proto="http", path="/.env") for _ in range(100)]
        r = self.app.post("/api/ingest", json={"events": batch}, headers=FS)
        self.assertEqual((r.status_code, r.get_json().get("refused")), (200, None))
        self.assertEqual(count(self.e.db, "SELECT COUNT(*) FROM events WHERE type='http.sensitive'"),
                         noise.LOW2_L4_PER_MIN)
        self.assertEqual(count(self.e.db, "SELECT SUM(n) FROM ru_hour WHERE type='http.sensitive'"), 100)

    def test_ok_state_answer_unchanged(self):
        r = self.app.post("/api/ingest", json={"events": [dc_ev("dns.version", "198.51.1.1")]}, headers=FS)
        self.assertEqual(set(r.get_json()), {"ok", "stored", "version"})


class FakeClient:
    def __init__(self, res):
        self.res, self.sent = res, []

    def request(self, method, path, body):
        self.sent.append(body)
        return 200, self.res


class TestEmitterRefused(unittest.TestCase):
    def test_refused_events_go_to_the_local_log(self):
        with tempfile.TemporaryDirectory() as d:
            em = E.Emitter("FS01", "x", None, None, sensor_ip="10.0.0.1", data_dir=d, stdout=False, start=False,
                           gate=E.FloodGate())
            em.client = FakeClient({"ok": True, "stored": 1, "disk": "low2", "refused": [0, 2, 2, 9, -1, True, "1"]})
            items = [{"type": "dns.version", "n": 0}, {"type": "cmd.exec", "n": 1}, {"type": "tcp.connect", "n": 2}]
            self.assertTrue(em._post(items))
            with open(em.local_log) as f:
                logged = [json.loads(x)["n"] for x in f]
            self.assertEqual((logged, em.undelivered), ([0, 2], 2))
            em.client = FakeClient({"ok": True, "stored": 3})
            self.assertTrue(em._post(items))
            self.assertEqual(em.undelivered, 2)


if __name__ == "__main__":
    unittest.main()
