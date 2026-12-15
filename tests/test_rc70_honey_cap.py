"""RC-70 (security review 1.0.2 re-check N-M1, D-268): Kerberos AS-REQs over UDP naming a bait account from random
forged sources made one ungated L4 honeytoken.attempt each, and the console stored every one of them in every disk
state (low2 included: the volume could reach 0 bytes free). Now:
  * decoy: a honeytoken.attempt born in a UDP receive loop passes HONEY_UDP_PER_MIN per bait account per minute,
    the rest is counted in sensor.sampled (top sources, no `l3`); over TCP (a real source) it is never gated;
  * console: in low1/low2 a possibly forged honeytoken event of a new source needs the honey new-source budget, in
    low2 its rows are capped per source; below a hard floor ("stop") /api/ingest answers 503 to everything."""
import os
import random
import sys
import tempfile
import threading
import unittest
from unittest import mock

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rpot.common import events as E  # noqa: E402
from rpot.console import noise  # noqa: E402
from test_rc48_noise import FS, Base, Statvfs, count, ev, gate  # noqa: E402

ATT = "203.0.113.9"             # the real attacker (TCP)
BAIT = "svc_backup"
DESC = "bait account name in a Kerberos AS-REQ (no password: user list / AS-REP roasting)"


def forged(r):
    return f"{r.randint(1, 223)}.{r.randint(0, 255)}.{r.randint(0, 255)}.{r.randint(1, 254)}"


def emitter(d, g, c):
    return E.Emitter("DC01", "dc", None, None, sensor_ip="172.30.0.10", data_dir=d, stdout=False, start=False,
                     gate=g, clock=c)


def drain(em):
    out = []
    while not em.q.empty():
        out.append(em.q.get_nowait())
    return out


def in_udp_thread(fn):
    """Run fn() in a thread marked like a serve_udp receive loop."""
    err = []

    def run():
        E.mark_udp_thread()
        try:
            fn()
        except BaseException as e:      # noqa: BLE001 - re-raised in the test thread
            err.append(e)
    t = threading.Thread(target=run)
    t.start()
    t.join(60)
    if err:
        raise err[0]


def honey_ev(src, sensor="FS01", transport=None, **kw):
    data = dict(token="tok1", username=BAIT, desc=DESC, **kw)
    if transport:
        data["transport"] = transport
    return ev("honeytoken.attempt", src, sensor=sensor, port=88, proto="kerberos", **data)


class TestDecoyUdpHoneyCap(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_spoofed_udp_flood_capped_per_account_and_summarised(self):
        """20,000 forged-source AS-REQ honeytoken.attempt for one bait over UDP in one minute: HONEY_UDP_PER_MIN
        pass, the rest is counted in one sensor.sampled with top sources and no `l3` list."""
        g, c, w = gate()
        em = emitter(self.tmp.name, g, c)
        r = random.Random(1)

        def flood():
            for _ in range(20000):
                em.emit("honeytoken.attempt", src=(forged(r), 88), dst_port=88, proto="kerberos", token="tok1",
                        username=BAIT, desc=DESC, planted="DC01 baits")
        in_udp_thread(flood)
        passed = drain(em)
        self.assertEqual(len(passed), E.HONEY_UDP_PER_MIN)
        self.assertTrue(all(e["data"]["transport"] == "udp" for e in passed))
        self.assertEqual(g.suppressed(), 20000 - E.HONEY_UDP_PER_MIN)
        c.t += 61
        summ = em._sampled()
        self.assertEqual(len(summ), 1)
        d = summ[0]["data"]
        self.assertEqual((d["type"], d["suppressed"]), ("honeytoken.attempt", 20000 - E.HONEY_UDP_PER_MIN))
        self.assertEqual(len(d["top"]), 8)                          # top sources (all count 1 here)
        self.assertEqual(d["other"], d["suppressed"] - sum(n for _, n in d["top"]))
        self.assertNotIn("l3", d)                                   # no per-forged-source incidents
        # next minute: the first ones pass again (a real UDP attacker of the next minute is seen)
        w.t += 60
        in_udp_thread(lambda: em.emit("honeytoken.attempt", src=(ATT, 88), dst_port=88, proto="kerberos",
                                      token="tok1", username=BAIT, desc=DESC))
        self.assertEqual([e["src_ip"] for e in drain(em)], [ATT])

    def test_budget_is_per_bait_account(self):
        """A flood naming one bait does not use up the budget of another bait (token id first, else the name)."""
        g, c, w = gate()
        for i in range(1000):
            g.allow("honeytoken.attempt", f"198.51.100.{i % 250}", udp=True, bait="tok1")
        g.allow("tcp.connect", "198.51.101.1")      # RC-80: a TCP-confirmed source (else the new-source cap is used up)
        self.assertEqual(sum(g.allow("honeytoken.attempt", "198.51.101.1", udp=True, bait="tok2")
                             for _ in range(20)), E.HONEY_UDP_PER_MIN)
        self.assertEqual(sum(g.allow("honeytoken.attempt", "198.51.101.1", udp=True, bait="SVC_SQL")
                             for _ in range(20)), E.HONEY_UDP_PER_MIN)
        self.assertEqual(sum(g.allow("honeytoken.attempt", "198.51.101.1", udp=True, bait="svc_sql")
                             for _ in range(5)), 0)                 # same account, other case

    def test_account_table_bounded(self):
        g, c, w = gate()
        for i in range(5000):
            g.allow("honeytoken.attempt", "198.51.100.1", udp=True, bait=f"acct{i}")
        self.assertLessEqual(len(g._udp.honey), E.HONEY_UDP_KEYS + 1)    # + the shared "*" overflow key

    def test_real_tcp_hits_and_secret_types_never_gated(self):
        """The same honeytoken.attempt over TCP (a real source) passes every time, during a UDP flood too;
        honeytoken.used / canary.hit / auth.success of that (TCP-confirmed) source and decoy-health events also pass
        from UDP threads. RC-89 (pentest P-1): from forged sources they skip the new-source budget and are capped per
        bait account (SECRET_UDP_PER_MIN per minute); the rest is counted (the console alerts on it)."""
        g, c, w = gate()
        em = emitter(self.tmp.name, g, c)
        r = random.Random(2)
        in_udp_thread(lambda: [em.emit("honeytoken.attempt", src=(forged(r), 88), dst_port=88, proto="kerberos",
                                       token="tok1", username=BAIT, desc=DESC) for _ in range(3000)])
        drain(em)
        before = g.suppressed()
        for i in range(500):                                       # TCP 88 / LDAP: uncapped
            em.emit("honeytoken.attempt", src=(ATT, 50000 + i), dst_port=88, proto="kerberos", token="tok1",
                    username=BAIT, desc=DESC)
        got = drain(em)
        self.assertEqual(len(got), 500)
        self.assertTrue(all(e["data"]["transport"] == "tcp" for e in got))
        self.assertEqual(g.suppressed(), before)

        def secret():
            for _ in range(300):
                for t in ("honeytoken.used", "canary.hit", "auth.success"):
                    em.emit(t, src=(ATT, 88), dst_port=88, proto="kerberos", token="tok1", username=BAIT)
                em.emit("conn.flood", src=None, dst_port=88, proto="kerberos", reason="global")
        in_udp_thread(secret)
        self.assertEqual(len(drain(em)), 1200)
        self.assertEqual(g.suppressed(), before)

        def forged_secret():                    # the minute's new-source budget is used up by the flood
            for _ in range(100):
                for t in ("honeytoken.used", "auth.success"):
                    em.emit(t, src=(forged(r), 88), dst_port=88, proto="kerberos", token="tok1", username=BAIT)
        in_udp_thread(forged_secret)
        self.assertEqual(len(drain(em)), E.SECRET_UDP_PER_MIN)      # one account (tok1): its secret budget
        self.assertEqual(g.suppressed(), before + 200 - E.SECRET_UDP_PER_MIN)

    def test_udp_bait_flagged_event_capped_too(self):
        """An event that names a bait without proving the secret (honey=True) is capped the same way over UDP;
        over TCP it stays ungated (RC-58)."""
        g, c, w = gate()
        self.assertEqual(sum(g.allow("auth.failed", f"198.51.100.{i}", udp=True, honey=True, bait="tok9")
                             for i in range(50)), E.HONEY_UDP_PER_MIN)
        self.assertTrue(all(g.allow("auth.failed", ATT, honey=True, bait="tok9") for _ in range(500)))

    def test_kerberos_udp_as_req_end_to_end(self):
        """The reviewer's path: rpot.sensor.services.kerberos KDC.handle() over UDP (forged sources, AS-REQ without
        pre-auth naming a bait) through the real Emitter + FloodGate."""
        from rpot.sensor.services import kerberos as K
        g, c, w = gate()
        em = emitter(self.tmp.name, g, c)
        kdc = K.KDC.__new__(K.KDC)
        kdc.ctx = mock.Mock()
        kdc.ctx.name = "DC01"
        kdc.ctx.emit = em.emit
        kdc.seen, kdc.lock = {}, threading.Lock()
        r = random.Random(3)
        in_udp_thread(lambda: [kdc._attempt((forged(r), 88), 88, "kerberos", None, BAIT, "tok1", DESC)
                               for _ in range(2000)])
        evs = [e for e in drain(em) if e["type"] == "honeytoken.attempt"]
        self.assertEqual(len(evs), E.HONEY_UDP_PER_MIN)
        kdc._attempt((ATT, 50000), 88, "kerberos", "s1", BAIT, "tok1", DESC)          # TCP: passes
        self.assertEqual([e["src_ip"] for e in drain(em)], [ATT])


class LowBase(Base):
    def setUp(self):
        super().setUp()
        self.fake = Statvfs(50 << 30)
        self.p = mock.patch("builtins.print")
        self.p.start()
        self.addCleanup(self.p.stop)
        self.e.disk = noise.Disk(self.tmp.name, on_change=self.e._disk_changed, statvfs=self.fake)
        from rpot.console.app import create_sensor_app
        self.app = create_sensor_app(self.e).test_client()

    def state(self, gib):
        self.fake.free = int(gib * (1 << 30))
        return self.e.disk.check()

    def flood(self, n, seed=1, sensor="FS01"):
        r = random.Random(seed)
        for i in range(0, n, 500):
            self.e.ingest([honey_ev(forged(r), sensor=sensor, transport="udp") for _ in range(min(500, n - i))])


class TestConsoleHoneyLowDisk(LowBase):
    @pytest.mark.slow
    def test_low2_forged_flood_growth_bounded(self):
        """The reviewer's poc_honey_low2.py: 20,000 forged-source honeytoken.attempt in low2. 31b654e: 20,000
        events / incidents / hosts / alert records, +49 MB. Now: at most LOW_HONEY_NEW_PER_HOUR new sources per
        decoy and hour, everything counted."""
        self.state(4.5)
        self.assertEqual(self.state(1.5), "low2")
        path = os.path.join(self.tmp.name, "t.db")
        db = self.e.db
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        s0 = os.path.getsize(path)
        self.flood(20000)
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        grown = os.path.getsize(path) - s0
        cap = noise.LOW_HONEY_NEW_PER_HOUR
        self.assertLessEqual(count(db, "SELECT COUNT(*) FROM events WHERE type='honeytoken.attempt'"), cap)
        self.assertLessEqual(count(db, "SELECT COUNT(*) FROM incidents WHERE src_ip IS NOT NULL"), cap)
        self.assertLessEqual(count(db, "SELECT COUNT(*) FROM hosts"), cap)
        self.assertLessEqual(count(db, "SELECT COUNT(*) FROM alert_records"), cap + 2)   # + the disk incident
        self.assertEqual(count(db, "SELECT SUM(n) FROM ru_hour WHERE type='honeytoken.attempt'"), 20000)
        self.assertLess(grown, 2 << 20)                            # 31b654e: ~49 MB
        # a second decoy has its own budget
        self.flood(1000, seed=2, sensor="WEB01")
        self.assertGreater(count(db, "SELECT COUNT(*) FROM events WHERE sensor='WEB01'"), 0)

    def test_low1_forged_flood_capped_and_own_budget(self):
        """low1: the forged bait flood is capped in its own pool, so it leaves the L3 new-source budget alone."""
        self.assertEqual(self.state(4.5), "low1")
        self.flood(1500)
        db = self.e.db
        self.assertEqual(count(db, "SELECT COUNT(*) FROM incidents WHERE src_ip IS NOT NULL"),
                         noise.LOW_HONEY_NEW_PER_HOUR)
        self.assertEqual(self.e.lowdisk._new.get("FS01", 0), 0)    # the L3 pool is untouched
        self.e.ingest([ev("auth.failed", ATT, sensor="FS01", port=445, proto="smb", username="x")])
        self.assertEqual(count(db, "SELECT COUNT(*) FROM incidents WHERE src_ip=?", ATT), 1)

    def test_real_hits_stay_visible_in_low_states(self):
        """During the flood, with the honey budget used up: a honeytoken.attempt over TCP (transport tcp), a
        honeytoken.used / canary.hit from new sources, and a known source's attempt are all stored with incidents."""
        self.e.ingest([ev("auth.failed", "198.18.0.7", sensor="FS01", port=445, proto="smb", username="a")])
        self.state(4.5)
        self.assertEqual(self.state(1.5), "low2")
        self.flood(3000)
        self.assertEqual(self.e.lowdisk._new[("FS01", "honey")], noise.LOW_HONEY_NEW_PER_HOUR)
        r = self.app.post("/api/ingest", json={"events": [
            honey_ev(ATT, transport="tcp"),
            honey_ev("198.18.0.7", transport="udp"),                                    # known source
            ev("honeytoken.used", "198.18.0.9", sensor="FS01", port=445, proto="smb", token="tok1"),
            honey_ev("198.18.0.20", transport="udp"),                                   # forged-looking, new: dropped
            honey_ev("198.18.0.21")]}, headers=FS)                                      # pre-RC-70 decoy: as udp
        self.assertEqual((r.status_code, r.get_json().get("refused")), (200, None))
        db = self.e.db
        got = {(x[0], x[1]) for x in db.execute("SELECT src_ip, type FROM events WHERE src_ip IN "
                                                 "(?, '198.18.0.7', '198.18.0.9', '198.18.0.20', '198.18.0.21')",
                                                 (ATT,))}
        self.assertEqual(got, {(ATT, "honeytoken.attempt"), ("198.18.0.7", "auth.failed"),
                               ("198.18.0.7", "honeytoken.attempt"), ("198.18.0.9", "honeytoken.used")})
        self.assertEqual(count(db, "SELECT MAX(level) FROM incidents WHERE src_ip=?", ATT), 4)
        self.assertEqual(count(db, "SELECT MAX(level) FROM incidents WHERE src_ip='198.18.0.9'"), 5)

    def test_low2_real_source_honey_rows_capped_incident_updates(self):
        """One real source looping LDAP bait binds (honeytoken.attempt over TCP) in low2: rows capped per minute
        like L4+, every event still counted and its incident still updated."""
        self.state(4.5)
        self.assertEqual(self.state(1.5), "low2")
        self.e.ingest([honey_ev(ATT, transport="tcp") for _ in range(200)])
        db = self.e.db
        self.assertEqual(count(db, "SELECT COUNT(*) FROM events WHERE type='honeytoken.attempt'"),
                         noise.LOW2_L4_PER_MIN)
        self.assertEqual(count(db, "SELECT SUM(n) FROM ru_hour WHERE type='honeytoken.attempt'"), 200)
        self.assertEqual(count(db, "SELECT count FROM incidents WHERE src_ip=?", ATT), 200)
        self.e.ingest([ev("honeytoken.used", ATT, sensor="FS01", port=88, proto="kerberos", token="tok1")
                       for _ in range(100)])                        # proof of the secret: never capped
        self.assertEqual(count(db, "SELECT COUNT(*) FROM events WHERE type='honeytoken.used'"), 100)

    def test_ok_state_unchanged(self):
        self.flood(300)
        self.assertEqual(count(self.e.db, "SELECT COUNT(*) FROM events WHERE type='honeytoken.attempt'"), 300)


class TestHardStop(LowBase):
    def test_stop_floor_refuses_everything_with_503(self):
        self.assertEqual(self.state(4.5), "low1")
        self.assertEqual(self.state(1.5), "low2")
        self.assertEqual(self.state(0.4), "stop")                  # < max(0.5 % of 100 GiB, 64 MiB)
        batch = [honey_ev(ATT, transport="tcp"),
                 ev("honeytoken.used", "198.18.0.9", sensor="FS01", port=445, proto="smb", token="tok1"),
                 {"type": "sensor.heartbeat", "sensor": "FS01", "data": {}},
                 ev("cmd.exec", ATT, sensor="FS01", port=22, proto="ssh", cmd="id")]
        db = self.e.db
        n0 = count(db, "SELECT COUNT(*) FROM events")
        r = self.app.post("/api/ingest", json={"events": batch}, headers=FS)
        self.assertEqual(r.status_code, 503)
        self.assertEqual(r.get_json(), {"error": "manager disk full", "disk": "stop"})
        self.assertEqual(count(db, "SELECT COUNT(*) FROM events"), n0)
        # unauthenticated: no state leak, auth first
        self.assertIn(self.app.post("/api/ingest", json={"events": []}).status_code, (401, 403))
        # direct path (UI canary beacon, race with a state change): refused, nothing written
        refused = []
        self.assertEqual(self.e.ingest(batch, refused), 0)
        self.assertEqual(refused, [0, 1, 2, 3])
        self.assertEqual(count(db, "SELECT COUNT(*) FROM events"), n0)
        recs = [x[0] for x in db.execute("SELECT json_extract(record, '$.alert.type') FROM alert_records")]
        self.assertEqual(recs, ["manager.disk_low1", "manager.disk_low2", "manager.disk_stop"])

    def test_states_and_hysteresis(self):
        out = [self.state(g) for g in (50, 0.4, 0.5, 1.2, 1.5, 3.5, 4.5, 6.5)]
        # 100 GiB volume: low1 < 5 GiB, low2 < 2 GiB, stop < 0.5 GiB, hysteresis 1 GiB
        self.assertEqual(out, ["ok", "stop", "stop", "stop", "low2", "low1", "low1", "ok"])
        self.assertEqual(self.state(0.4), "stop")
        self.assertEqual(self.state(3.0), "low1")                  # >= 2 + 1 GiB: two states up at once

    def test_small_volume_absolute_floor(self):
        fake = Statvfs(70 << 20, total=10 << 30)                 # 10 GiB: 64 MiB floor wins over 0.5 % (51 MiB)
        d = noise.Disk("/x", statvfs=fake)
        self.assertEqual(d.check(), "low2")
        fake.free = 60 << 20
        self.assertEqual(d.check(), "stop")

    def test_low_state_checks_more_often(self):
        sleeps = []
        stop = threading.Event()
        d = noise.Disk("/x", statvfs=Statvfs(1 << 30))

        def fake_sleep(s):
            sleeps.append(s)
            if len(sleeps) >= 2:
                stop.set()
        with mock.patch.object(noise.time, "sleep", fake_sleep):
            d.run(stop=stop)
        self.assertEqual(sleeps, [noise.LOW_CHECK_EVERY] * 2)

    def test_emitter_keeps_events_locally_on_503(self):
        """The decoy side of the floor: a 503 answer is a failed POST; after the retry window the batch goes to the
        local undelivered log (D-9), nothing is lost on the decoy."""
        class C503:
            def request(self, method, path, body):
                return 503, {"error": "manager disk full", "disk": "stop"}
        clock = [1000.0]
        with tempfile.TemporaryDirectory() as d:
            em = E.Emitter("FS01", "x", None, None, sensor_ip="10.0.0.1", data_dir=d, stdout=False, start=False,
                           gate=E.FloodGate(), clock=lambda: clock[0], sleep=lambda s: clock.__setitem__(0, clock[0] + s),
                           retry_window=5)
            em.client = C503()
            em.emit("honeytoken.attempt", src=(ATT, 1), dst_port=88, proto="kerberos", token="t", username="u")
            for _ in range(20):
                em._step()
                if em.down:
                    break
            self.assertTrue(em.down)
            self.assertEqual(em.undelivered, 1)
            self.assertTrue(os.path.getsize(em.local_log) > 0)


if __name__ == "__main__":
    unittest.main()
