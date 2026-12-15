"""CE 1.0.2 W5 retention / purge (design-1.0.2 §2.5, §8 W5, D-232 Q1a, D-234): policy, one bounded statement per
lock hold, incidents with their events + alert records in one transaction, the low-level 'touched' rule, hosts,
rollups, backlog mode, clock-sanity pause with skip-once / resume, the rowid walk before inc_lvl exists."""
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rpot.console import retention as R  # noqa: E402
from rpot.console.engine import Engine  # noqa: E402
from test_unit import ev, mkcfg  # noqa: E402

DAY = 86400.0


def iso_ago(now, days):
    return R.iso(now - days * DAY)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "rpot.db")
        self.cfg = mkcfg(self.tmp.name)
        with mock.patch("builtins.print"):
            self.e = Engine(self.cfg, self.path)
        self.now = time.time()
        self.p_print = mock.patch("builtins.print")
        self.p_print.start()
        mock.patch.object(R, "PAUSE", 0).start()
        self.addCleanup(mock.patch.stopall)

    def tearDown(self):
        self.e.db.close()
        self.tmp.cleanup()

    def sql(self, q, *a):
        c = sqlite3.connect(self.path, isolation_level=None)
        try:
            return c.execute(q, a).fetchall()
        finally:
            c.close()

    def n(self, table, where="1", *a):
        return self.sql(f"SELECT COUNT(*) FROM {table} WHERE {where}", *a)[0][0]

    def add_events(self, days, n, incident=None, src="45.1.1.1"):
        c = sqlite3.connect(self.path, isolation_level=None)
        c.execute("BEGIN")
        c.executemany("INSERT INTO events(ts, sensor, src_ip, type, level, data, incident_id, allowlisted) "
                      "VALUES(?, 'FS01', ?, 'tcp.connect', 1, '{}', ?, 0)",
                      ((iso_ago(self.now, days - i * 1e-6), src, incident) for i in range(n)))
        c.execute("COMMIT")
        c.close()

    def add_incident(self, days, level, src="45.9.9.9", note=None, status="open", touched=None, alerted=0):
        c = sqlite3.connect(self.path, isolation_level=None)
        iid = c.execute("INSERT INTO incidents(src_ip, first_ts, last_ts, level, title, status, sensors, count, note, "
                        "touched, alerted_level) VALUES(?,?,?,?,'t',?,'[]',1,?,?,?)",
                        (src, iso_ago(self.now, days + 1), iso_ago(self.now, days), level, status, note, touched,
                         alerted)).lastrowid
        c.close()
        return iid

    def add_alert(self, days, iid):
        self.sql("INSERT INTO alert_records(ts, incident_id, level, record) VALUES(?,?,3,'{}')",
                 iso_ago(self.now, days), iid)

    def add_host(self, ip, days):
        self.sql("INSERT INTO hosts(ip, first_ts, last_ts, max_level, internal, names) VALUES(?,?,?,1,0,'{}')",
                 ip, iso_ago(self.now, days + 1), iso_ago(self.now, days))

    def run_all(self, now=None):
        out = []
        for _ in range(50):
            r = R.purge_step(self.e, now or self.now)
            out.append(r)
            if not r["backlog"]:
                break
        return out


class TestPolicy(unittest.TestCase):
    def test_defaults_and_knob(self):
        self.assertEqual(R.Policy.from_cfg({}), (30, 90, 365))
        self.assertEqual(R.Policy.from_cfg({"console": {"retention": {"events": 7}}}), (7, 90, 365))
        self.assertEqual(R.Policy.from_cfg({"console": {"retention_days": 60}}), (60, 90, 365))
        lines = []
        self.assertEqual(R.Policy.from_cfg({"console": {"retention": {"events": 400, "incidents": 5}}}, lines.append),
                         (30, 90, 365))
        self.assertEqual(len(lines), 2)
        self.assertNotEqual(R.Policy(7, 90, 365).digest(), R.Policy(30, 90, 365).digest())


class TestPurgeRules(Base):
    def test_what_goes_and_what_stays(self):
        self.add_events(40, 30)                                   # older than 30 d: gone
        self.add_events(10, 20)                                   # kept
        old_l3 = self.add_incident(400, 3, src="45.0.0.1")        # past the incident retention: gone
        kept_l3 = self.add_incident(100, 3, src="45.0.0.2")
        self.add_alert(100, kept_l3)                              # alert record < 90 d? no: 100 d -> gone
        self.add_alert(10, kept_l3)                               # kept
        low = self.add_incident(40, 2, src="45.0.0.3")            # untouched L2 past the event retention: gone
        self.add_events(5, 3, incident=low)                       # its (newer) events go with it
        noted = self.add_incident(40, 2, src="45.0.0.4", note="looked at this")
        closed = self.add_incident(40, 1, src="45.0.0.5", status="closed")
        alerted = self.add_incident(40, 2, src="45.0.0.6")
        self.add_alert(10, alerted)
        self.add_host("45.0.0.2", 400)                            # last seen long ago but its incident stays
        self.add_host("45.0.0.7", 400)                            # nothing refers to it: gone
        self.add_host("45.0.0.8", 10)
        self.sql("INSERT INTO ru_pair_h(h, src_ip, sensor, n) VALUES(?, 'x', 'FS01', 1)", int(self.now - 10 * DAY))
        r = self.run_all()
        self.assertFalse(r[-1]["backlog"] or r[-1]["paused"])
        self.assertEqual(self.n("events"), 20)
        left = {x[0] for x in self.sql("SELECT id FROM incidents")}
        self.assertEqual(left, {kept_l3, noted, closed, alerted})
        self.assertNotIn(old_l3, left)
        self.assertEqual(self.n("events", "incident_id = ?", low), 0)
        self.assertEqual(self.n("alert_records"), 2)
        self.assertEqual({x[0] for x in self.sql("SELECT ip FROM hosts")}, {"45.0.0.2", "45.0.0.8"})
        self.assertEqual(self.n("ru_pair_h"), 0)

    def test_set_status_touches(self):
        iid = self.add_incident(40, 2, src="45.0.0.9")
        self.e.set_status(iid, "open")                            # status unchanged, but an analyst acted on it
        self.assertEqual(self.sql("SELECT touched FROM incidents WHERE id=?", iid)[0][0], 1)
        self.run_all()
        self.assertEqual(self.n("incidents", "id = ?", iid), 1)

    def test_incident_and_its_rows_in_one_transaction_and_bounded_statements(self):
        for i in range(30):
            iid = self.add_incident(400, 3, src=f"45.5.0.{i}")
            self.add_events(5, 40, incident=iid)                  # newer rows of an expired incident
            self.add_alert(10, iid)
        self.add_events(40, 12000)
        log, cur = [], {"txn": None}
        real = self.e.db.execute

        def spy(sql, params=()):
            res = real(sql, params)
            word = sql.lstrip().split(" ", 1)[0].upper()
            if word == "BEGIN":
                cur["txn"] = []
            elif word in ("COMMIT", "ROLLBACK"):
                log.append(("txn", cur["txn"]))
                cur["txn"] = None
            elif word == "DELETE":
                (cur["txn"] if cur["txn"] is not None else log).append((sql, res.rowcount))
            return res
        with mock.patch.object(self.e.db, "execute", spy):
            self.run_all()
        # RC-59: a single DELETE runs in its own transaction with the id high-water mark (store.raise_hi)
        singles = [x for x in log if x[0] != "txn"] + [x[1][0] for x in log if x[0] == "txn" and len(x[1] or ()) == 1]
        txns = [x[1] for x in log if x[0] == "txn" and x[1] and len(x[1]) > 1]
        self.assertTrue(singles and txns)
        self.assertTrue(all(n <= R.BATCH for _s, n in singles))
        for t in txns:
            kinds = [s.split("WHERE")[0].strip() for s, _n in t]
            self.assertEqual(kinds, ["DELETE FROM events", "DELETE FROM alert_records", "DELETE FROM incidents"])
            self.assertLessEqual(t[0][1] + t[1][1], R.BATCH)
        self.assertEqual(self.n("incidents"), 0)
        self.assertEqual((self.n("events"), self.n("alert_records")), (0, 0))

    def test_incident_with_too_many_rows_loses_them_in_batches_first(self):
        iid = self.add_incident(400, 3, src="45.6.0.1")
        self.add_events(1, 12000, incident=iid)
        seen = []
        real = R._delete_incidents

        def spy(eng, ids, cuts, recheck, cap=R.BATCH):
            r = real(eng, ids, cuts, recheck, cap)
            seen.append(r)
            return r
        # fixed full-size steps here (the time-bounded sizing: test_rc81_purge_pace.py)
        with mock.patch.object(R, "_delete_incidents", spy), mock.patch.object(R, "START_BATCH", R.BATCH), \
                mock.patch.object(R, "HOLD_TARGET", 1e9):
            self.run_all()
        self.assertEqual([n for n, _m in seen[:3]], [5000, 5000, 2000 + 1])
        self.assertEqual(self.n("incidents"), 0)

    def test_without_inc_lvl_the_rowid_walk_finds_the_same(self):
        ids = {}
        for k, (days, lvl, note) in enumerate(((400, 4, None), (40, 2, None), (40, 2, "n"), (10, 1, None),
                                               (100, 5, None))):
            ids[k] = self.add_incident(days, lvl, src=f"45.7.0.{k}", note=note)
        self.e.db.execute("DROP INDEX inc_lvl")
        with mock.patch.object(R, "WALK_ROWS", 2):
            self.run_all()
        self.assertEqual({x[0] for x in self.sql("SELECT id FROM incidents")}, {ids[2], ids[3], ids[4]})

    def test_recheck_in_the_walk_and_new_event_opens_a_new_incident(self):
        iid = self.add_incident(40, 2, src="45.8.0.1")
        self.e.db.execute("DROP INDEX inc_lvl")
        real = R._delete_incidents

        def busy(eng, ids, cuts, recheck, cap=R.BATCH):           # the incident became active after it was read
            eng.db.execute("UPDATE incidents SET last_ts=? WHERE id=?", (R.iso(time.time()), iid))
            return real(eng, ids, cuts, recheck, cap)
        with mock.patch.object(R, "_delete_incidents", busy):
            self.run_all()
        self.assertEqual(self.n("incidents", "id = ?", iid), 1)   # re-decided inside the transaction: kept
        self.e.db.execute("UPDATE incidents SET last_ts=? WHERE id=?", (iso_ago(self.now, 40), iid))
        self.run_all()
        self.assertEqual(self.n("incidents", "id = ?", iid), 0)
        self.e.ingest([ev("smb.negotiate", src="45.8.0.1")])
        new = self.sql("SELECT id, first_ts, count FROM incidents WHERE src_ip='45.8.0.1'")
        self.assertEqual(len(new), 1)                             # a NEW incident (SQLite may reuse the rowid)
        self.assertGreater(new[0][1], iso_ago(self.now, 1))
        self.assertEqual(new[0][2], 1)
        self.assertEqual(self.n("events", "incident_id = ?", new[0][0]), 1)


class TestBacklogAndClock(Base):
    def test_backlog_engages_and_clears(self):
        self.add_events(40, 12000)
        self.add_events(1, 100)
        with mock.patch.object(R, "RUN_ROWS", 3000), mock.patch.object(R, "BACKLOG_ROWS", 2500):
            r1 = R.purge_step(self.e, self.now)
            self.assertTrue(r1["backlog"])
            self.assertTrue(self.e.purge_state()["backlog"])
            rest = self.run_all()
        self.assertFalse(rest[-1]["backlog"])
        self.assertGreater(len(rest), 1)
        self.assertEqual(self.n("events"), 100)
        self.assertFalse(self.e.purge_state()["backlog"])

    def test_first_run_after_update_may_purge_most(self):
        self.add_events(60, 700)                                  # a 1.0.1 install with 90 d retention
        self.add_events(5, 300)
        r = R.purge_step(self.e, self.now)
        self.assertFalse(r["paused"])
        self.assertEqual(self.n("events"), 300)

    def setup_calm(self):
        self.add_events(20, 600)
        self.add_events(1, 400)
        iid = self.add_incident(100, 3, src="45.9.0.1")
        self.assertFalse(R.purge_step(self.e, self.now)["paused"])   # calm: nothing eligible
        return iid

    def test_clock_jump_pauses_and_deletes_nothing(self):
        self.setup_calm()
        before = (self.n("events"), self.n("incidents"), self.n("alert_records"))
        r = R.purge_step(self.e, self.now + 365 * DAY)
        self.assertTrue(r["paused"])
        self.assertTrue(self.e.purge_state()["paused"])
        self.assertEqual(self.n("events"), before[0])
        inc = self.sql("SELECT level, title, src_ip FROM incidents WHERE subject = ?", R.MANAGER_SUBJECT)
        self.assertEqual(len(inc), 1)
        self.assertEqual((inc[0][0], inc[0][2]), (4, None))
        self.assertIn("Retention paused", inc[0][1])
        self.assertEqual(self.n("alert_records"), before[2] + 1)
        R.purge_step(self.e, self.now + 366 * DAY)                  # still paused: still one incident
        self.assertEqual(self.n("incidents", "subject = ?", R.MANAGER_SUBJECT), 1)
        self.assertEqual(self.n("events"), before[0])
        row = [i for i in self.e.incidents(24 * 400, 4) if i.get("subject") == R.MANAGER_SUBJECT][0]
        self.assertEqual((row["kind"], row["host"]), ("sensor", "manager"))
        self.assertTrue(R.purge_step(self.e, self.now)["paused"])    # RC-59 M2: clock back does NOT resume it
        self.assertEqual(self.n("events"), before[0])

    def test_policy_change_skips_the_check_once(self):
        self.setup_calm()
        self.e.retention = R.Policy(3, 90, 365)                     # operator: install.sh retention --events-days 3
        r = R.purge_step(self.e, self.now)
        self.assertFalse(r["paused"])                                   # 60 % eligible at once, but asked for
        self.assertEqual(self.n("events"), 400)
        self.e.retention = R.Policy(30, 90, 365)
        R.purge_step(self.e, self.now)                                  # a change again: skip once (calm anyway)
        self.assertTrue(R.purge_step(self.e, self.now + 365 * DAY)["paused"])   # unchanged policy: checked again

    def test_resume_once(self):
        self.setup_calm()
        self.assertTrue(R.purge_step(self.e, self.now + 365 * DAY)["paused"])
        self.e.cfg["console"]["retention"] = {"events": 30, "resume": int(self.now)}
        r = R.purge_step(self.e, self.now + 365 * DAY)
        self.assertFalse(r["paused"])
        self.assertEqual(self.n("events"), 0)
        self.add_events(1, 50)
        R.purge_step(self.e, self.now)                               # calm again
        self.assertTrue(R.purge_step(self.e, self.now + 400 * DAY)["paused"])   # the same resume value: not again


class TestEngineWiring(Base):
    def test_summary_fields(self):
        from rpot.console.app import create_app
        with mock.patch("builtins.print"):
            app = create_app(self.cfg, os.path.join(self.tmp.name, "a.db"))
        self.addCleanup(app.engine.db.close)
        c = app.test_client()
        c.post("/login", data={"token": "at"})
        d = c.get("/api/summary").get_json()
        self.assertEqual(d["retention"], {"events": 30, "alerts": 90, "incidents": 365})
        self.assertEqual(d["purge"], {"backlog": False, "paused": False})

    def test_rollup_days_follow_the_policy(self):
        self.e.retention = R.Policy(7, 90, 365)
        self.assertEqual(self.e.ru_days(), (7, 365))

    def test_retention_thread_cadence(self):
        sleeps = []

        class Stop(Exception):
            pass

        def sleep(s):
            sleeps.append(s)
            if len(sleeps) >= 3:
                raise Stop()
        res = iter([{"backlog": True}, {"backlog": False}])
        with mock.patch("rpot.console.engine.time.sleep", sleep), \
                mock.patch.object(R, "purge_step", lambda *a, **k: next(res)):
            with self.assertRaises(Stop):
                self.e._retention()
        self.assertEqual(sleeps, [300.0, R.BACKLOG_EVERY, R.NORMAL_EVERY])

    def test_ingest_keeps_committing_during_a_long_purge(self):
        mock.patch.object(R, "PAUSE", 0.005).start()
        self.add_events(40, 40000)
        stop, done = threading.Event(), []

        def ingest():
            while not stop.is_set():
                self.e.ingest([ev("tcp.connect", src="45.10.0.1")])
                done.append(time.monotonic())
        t = threading.Thread(target=ingest, daemon=True)
        t.start()
        t0 = time.monotonic()
        self.run_all()
        t1 = time.monotonic()
        stop.set()
        t.join(10)
        during = [x for x in done if t0 < x < t1]
        self.assertGreater(len(during), 3)                           # batches committed between purge statements
        self.assertEqual(self.n("events", "ts < ?", iso_ago(self.now, 30)), 0)


if __name__ == "__main__":
    unittest.main()
