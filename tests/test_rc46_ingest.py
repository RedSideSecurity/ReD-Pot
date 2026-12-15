"""CE 1.0.2 W4: batched ingest (per-batch incident/host caches, coalesced writes) and the emitter's adaptive drain."""
import json
import os
import random
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import engine_101_ref as ref  # noqa: E402
from rpot.common import events as E  # noqa: E402
from rpot.console import engine as eng_mod  # noqa: E402
from rpot.console.engine import Engine  # noqa: E402
from test_unit import mkcfg  # noqa: E402

SENSORS = {"FS01": "172.30.0.21", "WEB01": "172.30.0.22", "BKP01": "172.30.0.23"}


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def mk(t, src, sensor, ts, port=445, proto="smb", **data):
    return {"ts": ts, "sensor": sensor, "role": "x", "sensor_ip": SENSORS[sensor], "src_ip": src, "src_port": 50000,
            "dst_port": port, "proto": proto, "type": t, "session": "s", "data": data}


def corpus(cfg, seed=46, n=900):
    """A replayable attack corpus: scans (escalations), sprays, path brute force, bait use, logons, allow-listed and
    self traffic, several decoys per source, quiet gaps that split incidents (INCIDENT_GAP patched to 30 s)."""
    rng = random.Random(seed)
    toks = list(cfg["tokens"])
    srcs = ["172.30.0.%d" % i for i in (50, 51, 52, 60)] + ["10.9.9.9", "172.30.0.5", "203.0.113.%d" % 7,
                                                             "198.51.100.3", "45.1.1.1", "45.1.1.2"]
    start = datetime.now(timezone.utc) - timedelta(minutes=13)
    out = []
    for i in range(n):
        ts = iso(start + timedelta(seconds=i * 0.7 + 45 * (i // 150)))      # a 45 s quiet gap every 150 events
        src = rng.choice(srcs)
        sensor = rng.choice(list(SENSORS))
        k = rng.random()
        if k < 0.25:
            e = mk("tcp.connect", src, sensor, ts, port=rng.choice([21, 22, 80, 135, 139, 445, 3389, 8080]), proto="tcp")
        elif k < 0.4:
            e = mk("auth.failed", src, sensor, ts, username=rng.choice(["admin", "bob", "svc_sql", "root"]))
        elif k < 0.5:
            e = mk("http.notfound", src, "WEB01", ts, port=80, proto="http", path="/x%d" % rng.randint(0, 99),
                   ua=rng.choice(["curl/8", "Mozilla/5.0", "sqlmap"]))
        elif k < 0.58:
            e = mk("smb.auth", src, "FS01", ts, user=rng.choice(["anna", "j.smith"]), domain="CORP",
                   workstation=rng.choice(["ACC-PC-07", "WS-1"]))
        elif k < 0.62:
            e = mk("auth.success", src, sensor, ts, port=22, proto="ssh", username="deploy")
        elif k < 0.66:
            e = mk("honeytoken.used", src, sensor, ts, token=rng.choice(toks), username="u", success=rng.random() < .5)
        elif k < 0.72:
            e = mk("rdp.connect", src, "FS01", ts, port=3389, proto="rdp", cookie_user=rng.choice([None, "nmap", "bob"]))
        elif k < 0.8:
            e = mk("ssh.client", src, sensor, ts, port=22, proto="ssh", client_version="SSH-2.0-Go")
        elif k < 0.86:
            e = mk("file.read", src, "FS01", ts, path="\\\\fs\\a.xlsx", bait=rng.random() < .3)
        elif k < 0.9:
            e = mk("smb.tree", src, "FS01", ts, share=rng.choice(["IPC$", "Finance"]))
        elif k < 0.93:
            e = mk("auth.failed", SENSORS[sensor], sensor, ts)                  # a decoy talking to itself
        else:
            e = mk("http.request", src, "WEB01", ts, port=80, proto="http", ua="Mozilla/5.0", path="/")
        e["data"] = {k2: v for k2, v in e["data"].items() if v is not None}
        out.append(e)
    batches, i = [], 0
    while i < len(out):
        k = rng.choice([1, 2, 5, 17, 40, 120])
        batches.append(out[i:i + k])
        i += k
    return batches


def dump(db):
    q = lambda sql: [tuple(r) for r in db.execute(sql).fetchall()]    # noqa: E731
    return {"incidents": q("SELECT id, src_ip, first_ts, last_ts, level, title, status, sensors, count, alerted_level, "
                           "note, subject FROM incidents ORDER BY id"),    # the 1.0.1 columns (1.0.2 adds `touched`)
            "hosts": q("SELECT ip, first_ts, last_ts, max_level, internal, names FROM hosts ORDER BY ip"),
            "events": q("SELECT id, ts, sensor, src_ip, type, level, data, incident_id, allowlisted FROM events ORDER BY id"),
            "alerts": [(r[0], r[1], r[2], json.loads(r[3])) for r in db.execute(
                "SELECT ts, incident_id, level, record FROM alert_records ORDER BY id").fetchall()]}


class TestGoldenReplay(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = mkcfg(self.tmp.name)
        self._gaps = (eng_mod.INCIDENT_GAP, ref.INCIDENT_GAP)
        eng_mod.INCIDENT_GAP = ref.INCIDENT_GAP = 30

    def tearDown(self):
        eng_mod.INCIDENT_GAP, ref.INCIDENT_GAP = self._gaps
        self.tmp.cleanup()

    def test_batched_ingest_gives_the_101_incidents_hosts_alerts(self):
        batches = corpus(self.cfg)
        old = ref.Engine(self.cfg, os.path.join(self.tmp.name, "old.db"))
        new = Engine(self.cfg, os.path.join(self.tmp.name, "new.db"))
        for b in batches:
            n_old = old.ingest(json.loads(json.dumps(b)))
            n_new = new.ingest(json.loads(json.dumps(b)))
            self.assertEqual(n_old, n_new)
        a, b = dump(old.db), dump(new.db)
        self.assertGreater(len(a["incidents"]), 10)
        self.assertGreater(len(a["alerts"]), 5)
        self.assertGreater(len(a["incidents"]), len({r[1] for r in a["incidents"]}))  # gaps split incidents
        for k in ("incidents", "hosts", "events", "alerts"):
            self.assertEqual(a[k], b[k], k)
        self.assertTrue(any("scan.detected" == r[4] for r in a["events"]))           # escalations covered
        self.assertTrue(any(r[3] and json.loads(r[5]).get("logon") for r in a["hosts"]))
        old.db.close()
        new.db.close()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = mkcfg(self.tmp.name)
        self.e = Engine(self.cfg, os.path.join(self.tmp.name, "t.db"))

    def tearDown(self):
        self.e.db.close()
        self.tmp.cleanup()


class TestStatements(Base):
    def test_at_most_4_statements_per_stored_event(self):
        rng = random.Random(4)
        now = datetime.now(timezone.utc)
        srcs = ["45.2.%d.%d" % (i // 200, i % 200) for i in range(25)] + ["172.30.1.%d" % i for i in range(25)]
        for warm in (False, True):                      # first batch creates incidents/hosts, second extends them
            evs = []
            for i in range(500):
                src = srcs[i % 50]
                t = rng.choice(["smb.negotiate", "auth.failed", "http.request", "ssh.client", "rdp.connect"])
                evs.append(mk(t, src, rng.choice(list(SENSORS)), iso(now + timedelta(milliseconds=i)),
                              username="u%d" % rng.randint(0, 3), ua="ua%d" % rng.randint(0, 2)))
            seen = []
            before = self.e.db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            self.e.db.set_trace_callback(seen.append)
            self.e.ingest(evs)
            self.e.db.set_trace_callback(None)
            stored = self.e.db.execute("SELECT COUNT(*) FROM events").fetchone()[0] - before
            self.assertGreaterEqual(stored, 500)
            per = len(seen) / stored
            self.assertLessEqual(per, 4.0, (warm, len(seen), stored))
            # each touched incident / host row is read and written once per batch
            self.assertLessEqual(len([x for x in seen if x.startswith("SELECT * FROM hosts WHERE ip=")]), 50)
            self.assertLessEqual(len([x for x in seen if x.startswith("UPDATE hosts")]), 50)
            self.assertLessEqual(len([x for x in seen if x.startswith("UPDATE incidents")]), 50)
            print(f"\n[W4] warm={warm}: {len(seen)} statements for {stored} stored events = {per:.2f} per event")


class TestAtomicity(Base):
    def test_failed_batch_leaves_no_incident_or_host_change_and_no_stale_cache(self):
        self.e.ingest([mk("auth.failed", "45.3.3.3", "FS01", E.now_iso())])
        before = dump(self.e.db)
        orig, calls = self.e._one, []

        def boom(ev):                       # the 1.0.1 shape of _one: ingest still calls _one(ev)
            calls.append(1)
            if len(calls) == 4:
                raise RuntimeError("disk")
            return orig(ev)
        self.e._one = boom
        with self.assertRaises(RuntimeError):
            self.e.ingest([mk("file.read", "45.3.3.3", "FS01", E.now_iso()),
                           mk("smb.auth", "45.3.3.3", "FS01", E.now_iso(), workstation="X"),
                           mk("auth.failed", "45.3.3.4", "WEB01", E.now_iso()), mk("tcp.connect", "45.3.3.5", "FS01",
                                                                                   E.now_iso())])
        self.e._one = orig
        self.assertEqual(dump(self.e.db), before)
        self.assertIsNone(self.e._ctx)
        self.e.ingest([mk("auth.failed", "45.3.3.3", "FS01", E.now_iso())])
        inc = self.e.db.execute("SELECT count, level FROM incidents WHERE src_ip='45.3.3.3'").fetchall()
        self.assertEqual([tuple(r) for r in inc], [(2, 3)])


class TestIntake(Base):
    def test_lone_surrogate_from_a_modified_sensor_does_not_roll_back_the_batch(self):
        from rpot.console.app import create_app, create_sensor_app
        from test_unit import FS
        self.cfg["sensors"] = self.cfg["sensors"][:2]
        app = create_app(self.cfg, os.path.join(self.tmp.name, "a.db"))
        s = create_sensor_app(app.engine).test_client()
        bad = mk("auth.failed", "45.8.8.8", "FS01", E.now_iso(), username="ad\ud800min\x01")
        bad["session"] = "s\ud801"
        body = json.dumps({"events": [mk("tcp.connect", "45.8.8.9", "FS01", E.now_iso()), bad]})
        r = s.post("/api/ingest", data=body, headers=dict(FS, **{"Content-Type": "application/json"}))
        self.assertEqual(r.status_code, 200, r.data[:300])
        rows = app.engine.db.execute("SELECT data, session, sensor FROM events WHERE src_ip='45.8.8.8'").fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(json.loads(rows[0][0])["username"], "ad\ufffdmin ")
        self.assertEqual((rows[0][1], rows[0][2]), ("s\ufffd", "FS01"))
        app.engine.db.close()

    def test_decoy_health_lookup_uses_an_index(self):
        sql = "SELECT * FROM incidents WHERE src_ip IS NULL AND subject=? AND status IN ('open','ack') ORDER BY id DESC LIMIT 1"
        plan = " ".join(r[3] for r in self.e.db.execute("EXPLAIN QUERY PLAN " + sql, ("sensor:FS01",)))
        self.assertIn("USING INDEX", plan)
        self.assertNotIn("SCAN incidents", plan.replace("SCAN incidents USING", "x"))


class Fake:
    def __init__(self, fail=False):
        self.bodies, self.fail = [], fail

    def request(self, method, path, body):
        self.bodies.append(json.dumps(body, separators=(",", ":")).encode())
        return (503, None) if self.fail else (200, {"version": "v1"})


def events_of(bodies):
    return [e for b in bodies for e in json.loads(b)["events"] if e["type"] != E.HEARTBEAT]


class PassAll(E.FloodGate):
    """The decoy flood gate wide open: these tests are about the drain, not the gate (tests/test_rc48_noise.py)."""
    def allow(self, type_, src=None, **kw):
        return True


class TestDrain(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def em(self, **kw):
        em = E.Emitter("FS01", "x", None, "k", sensor_ip="10.0.0.1", data_dir=self.tmp.name, stdout=False,
                       start=False, gate=PassAll(), **kw)
        em.client = Fake()
        return em

    def test_2000_queued_go_as_4_posts_of_500_in_order(self):
        em = self.em(interval=0.01)
        for i in range(2000):
            em.emit("smb.negotiate", ("45.0.0.1", 1), 445, "smb", seq=i)
        for _ in range(4):
            em._step()
        self.assertEqual(len(em.client.bodies), 4)
        sizes = [len([e for e in json.loads(b)["events"] if e["type"] != E.HEARTBEAT]) for b in em.client.bodies]
        self.assertEqual(sizes, [500] * 4)
        self.assertEqual([e["data"]["seq"] for e in events_of(em.client.bodies)], list(range(2000)))
        em._step()                                                  # nothing left: no POST
        self.assertEqual(len(em.client.bodies), 4)

    def test_one_event_is_posted_within_interval(self):
        em = E.Emitter("FS01", "x", None, "k", sensor_ip="10.0.0.1", data_dir=self.tmp.name, stdout=False,
                       interval=1.0, start=False, gate=PassAll())
        em.client = Fake()
        em._last_hb = time.monotonic()                              # no heartbeat in the way
        em.thread.start()
        try:
            time.sleep(0.05)
            t0 = time.monotonic()
            em.emit("smb.negotiate", ("45.0.0.1", 1), 445, "smb")
            while not em.client.bodies and time.monotonic() - t0 < 5:
                time.sleep(0.005)
            took = time.monotonic() - t0
        finally:
            em.close()
        self.assertEqual(len(events_of(em.client.bodies[:1])), 1)
        self.assertLess(took, 1.0)                                  # sent on arrival, not after a batch fills

    def test_500_big_events_bodies_capped_no_loss_no_reorder(self):
        em = self.em(interval=0.01)
        blob = "z" * 2000
        for i in range(500):
            em.emit("http.request", ("45.0.0.1", 1), 80, "http", seq=i, a=blob, b=blob, c=blob, d=blob, e=blob[:200])
        one = len(json.dumps(em.q.queue[0]))
        self.assertGreater(one, 8 * 1024)
        for _ in range(10):
            em._step()
        self.assertTrue(em.q.empty() and em._carry is None)
        self.assertGreaterEqual(len(em.client.bodies), 3)
        self.assertTrue(all(len(b) <= E.DRAIN_MAX_BYTES for b in em.client.bodies), [len(b) for b in em.client.bodies])
        self.assertEqual([e["data"]["seq"] for e in events_of(em.client.bodies)], list(range(500)))

    def test_carry_goes_to_the_local_log_in_order_when_the_manager_stays_down(self):
        em = self.em(interval=0.01, retry_window=0.0)
        em.client = Fake(fail=True)
        blob = "z" * 2000
        for i in range(400):
            em.emit("http.request", ("45.0.0.1", 1), 80, "http", seq=i, a=blob, b=blob, c=blob, d=blob)
        em._step()                                                  # POST fails, window 0 → batch + rest to the log
        self.assertTrue(em.down)
        self.assertIsNone(em._carry)
        with open(em.local_log) as fh:
            seqs = [json.loads(ln)["data"]["seq"] for ln in fh]
        self.assertEqual(seqs, list(range(400)))


if __name__ == "__main__":
    unittest.main()
