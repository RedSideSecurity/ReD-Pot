"""CE 1.0.2 W1 store foundation (design-1.0.2 §2.1, §8 W1): ce_meta, additive schema, inline / deferred index plan,
bounded start, backfill walk (kill -9 resume), 1.0.1 compatibility of a migrated DB, read budget, read slots,
connection settings, write-lock hold log, clean() lone surrogates."""
import json
import os
import random
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rpot.common import events as EV  # noqa: E402
from rpot.console import dbconn, store  # noqa: E402
from rpot.console.dbconn import Busy, ReadSlots, SharedDB  # noqa: E402
from rpot.console.engine import Engine  # noqa: E402
from test_unit import ev, mkcfg  # noqa: E402

# ------------------------------------------------------------------------------------ vendored 1.0.1 SQL
# The CE 1.0.1 schema and statements (rpot/console/engine.py at 1.0.1), kept here verbatim so a 1.0.1 console can be
# replayed against a DB that 1.0.2 migrated (automatic rollback, design §3.5).
SCHEMA_101 = """
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, ts TEXT, sensor TEXT, role TEXT, sensor_ip TEXT, src_ip TEXT, src_port INT,
  dst_port INT, proto TEXT, type TEXT, session TEXT, level INT, data TEXT, incident_id INT, allowlisted INT DEFAULT 0);
CREATE INDEX IF NOT EXISTS ev_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ev_src ON events(src_ip, ts);
CREATE INDEX IF NOT EXISTS ev_inc ON events(incident_id);
CREATE TABLE IF NOT EXISTS incidents(
  id INTEGER PRIMARY KEY, src_ip TEXT, first_ts TEXT, last_ts TEXT, level INT, title TEXT,
  status TEXT DEFAULT 'open', sensors TEXT, count INT DEFAULT 0, alerted_level INT DEFAULT 0, note TEXT);
CREATE INDEX IF NOT EXISTS inc_src ON incidents(src_ip, last_ts);
CREATE TABLE IF NOT EXISTS hosts(
  ip TEXT PRIMARY KEY, first_ts TEXT, last_ts TEXT, max_level INT DEFAULT 0, internal INT,
  names TEXT DEFAULT '{}', rdns TEXT);
CREATE TABLE IF NOT EXISTS sensors(
  name TEXT PRIMARY KEY, role TEXT, ip TEXT, title TEXT, os TEXT, version TEXT, services TEXT,
  last_seen TEXT, started TEXT);
CREATE TABLE IF NOT EXISTS alert_records(
  id INTEGER PRIMARY KEY, ts TEXT, incident_id INT, level INT, record TEXT);
CREATE INDEX IF NOT EXISTS ar_ts ON alert_records(ts);
"""
MIGRATE_101 = ("ALTER TABLE incidents ADD COLUMN subject TEXT", "ALTER TABLE sensors ADD COLUMN health TEXT")
INS_EVENT_101 = ("INSERT INTO events(ts,sensor,role,sensor_ip,src_ip,src_port,dst_port,proto,type,session,level,data,"
                 "incident_id,allowlisted) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
T0 = "2026-12-01T00:00:00.000Z"


def ts_at(sec):
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(1764547200 + sec))


def make_101_db(path, events=2000, incidents=300, hosts=100, alerts=50, health=2, seed=1):
    """A DB as CE 1.0.1 leaves it (schema + _migrate), filled with plain inserts (fast)."""
    rnd = random.Random(seed)
    c = sqlite3.connect(path, isolation_level=None)
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript(SCHEMA_101)
    for s in MIGRATE_101:
        c.execute(s)
    c.execute("BEGIN")
    c.executemany("INSERT INTO incidents(id, src_ip, first_ts, last_ts, level, title, status, sensors, count) "
                  "VALUES(?,?,?,?,?,?,?,?,1)",
                  ((i, f"45.{i % 250}.{i // 250 % 250}.{i % 7 + 1}", ts_at(i), ts_at(i + 5), 1 + i % 5, "t",
                    "open" if i % 3 else "closed", '["FS01"]') for i in range(1, incidents + 1)))
    for k in range(health):                 # decoy-health incidents: no source address
        c.execute("INSERT INTO incidents(src_ip, subject, first_ts, last_ts, level, title, status, sensors, count) "
                  "VALUES(NULL,?,?,?,4,'Decoy down','open','[]',1)", (f"sensor:FS0{k + 1}", ts_at(k), ts_at(k)))
    types = ("tcp.connect", "smb.negotiate", "auth.failed", "http.request", "honeytoken.used")
    c.executemany(INS_EVENT_101, ((ts_at(i // 3), "FS01", "x", "172.30.0.21", f"45.{i % 250}.1.{i % 200 + 1}", 5,
                                   445, "smb", types[i % 5], "s", 1 + i % 5, "{}", 1 + i % max(1, incidents), 0)
                                  for i in range(events)))
    c.executemany("INSERT INTO hosts(ip, first_ts, last_ts, max_level, internal, names) VALUES(?,?,?,?,0,'{}')",
                  ((f"45.{i % 250}.{i // 250}.9", ts_at(i), ts_at(i + rnd.randint(0, 99)), 1 + i % 5)
                   for i in range(hosts)))
    c.executemany("INSERT INTO alert_records(ts, incident_id, level, record) VALUES(?,?,?,'{}')",
                  ((ts_at(i), 1 + i % max(1, incidents), 3) for i in range(alerts)))
    c.execute("COMMIT")
    c.close()


def raw_shared(path):
    c = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    lock = threading.RLock()
    return SimpleNamespace(db=SharedDB(c, lock, path), lock=lock)


def indexes(path):
    c = sqlite3.connect(path)
    try:
        return {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%'")}
    finally:
        c.close()


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "rpot.db")
        self._open = []

    def tearDown(self):
        for x in self._open:
            try:
                x.close()
            except Exception:
                pass
        self.tmp.cleanup()

    def shared(self):
        e = raw_shared(self.path)
        self._open.append(e.db)
        return e


# ------------------------------------------------------------------------------------ ce_meta
class TestMeta(Tmp):
    def setUp(self):
        super().setUp()
        make_101_db(self.path, events=0, incidents=0, hosts=0, alerts=0, health=0)
        self.e = self.shared()
        store.init(self.e.db)

    def test_roundtrip_and_default(self):
        db = self.e.db
        self.assertEqual(store.meta_get(db, "nope", 7), 7)
        store.meta_set(db, "purge", {"backlog": True, "paused": None})
        self.assertEqual(store.meta_get(db, "purge"), {"backlog": True, "paused": None})
        self.assertEqual(store.meta_get(db, "store_schema"), store.STORE_SCHEMA)

    def test_value_bound_on_write(self):
        with self.assertRaises(ValueError):
            store.meta_set(self.e.db, "purge", "x" * store.META_MAX)
        with self.assertRaises(ValueError):
            store.meta_set(self.e.db, "walk", [[5, 1]])          # lo > hi
        with self.assertRaises(ValueError):
            store.meta_set(self.e.db, "ru_hi", -1)

    def test_bad_values_reset_with_one_line(self):
        db = self.e.db
        for k, raw in (("purge", "{not json"), ("purge", '"' + "a" * 5000 + '"'), ("walk", '[[1,2,3]]'),
                       ("walk", json.dumps([[i, i] for i in range(17)])), ("ru_hi", '"12"'),
                       ("walk", "[" * 5000 + "]" * 5000)):
            db.execute("INSERT OR REPLACE INTO ce_meta(k, v) VALUES(?, ?)", (k, raw))
            with mock.patch("builtins.print") as p:
                self.assertEqual(store.meta_get(db, k, "dflt"), "dflt", raw[:20])
            self.assertEqual(p.call_count, 1)
            self.assertNotIn("aaaa", str(p.call_args))                     # value never echoed
            self.assertIsNone(db.execute("SELECT v FROM ce_meta WHERE k=?", (k,)).fetchone())


# ------------------------------------------------------------------------------------ init / plan
class TestInitPlan(Tmp):
    def test_fresh_db_everything_inline(self):
        make_101_db(self.path, events=0, incidents=0, hosts=0, alerts=0, health=0)
        e = self.shared()
        plan = store.init(e.db)
        self.assertEqual(plan, store.StartPlan([], []))
        names = indexes(self.path)
        for _t, n, _s in store.INDEXES:
            self.assertIn(n, names)
            self.assertTrue(store.has_index(e.db, n))
        cols = {r[1] for r in e.db.execute("PRAGMA table_info(incidents)")}
        self.assertIn("touched", cols)
        self.assertEqual(store.meta_get(e.db, "ru_hi"), 0)
        self.assertEqual(store.init(e.db), store.StartPlan([], []))      # idempotent restart

    def test_first_start_on_filled_db_plans_the_whole_range(self):
        make_101_db(self.path, events=500)
        e = self.shared()
        plan = store.init(e.db)
        self.assertEqual(plan.walk, [(1, 500)])
        self.assertEqual(store.meta_get(e.db, "ru_hi"), 500)
        self.assertEqual(store.init(e.db).walk, [(1, 500)])               # restart before the walk: unchanged

    def test_rows_written_by_older_console_after_rollback_are_prepended(self):
        make_101_db(self.path, events=500)
        e = self.shared()
        store.init(e.db)
        store.meta_set(e.db, "walk", [[1, 200]])                          # walk half done
        c = sqlite3.connect(self.path, isolation_level=None)              # 1.0.1 console after a rollback
        c.executemany(INS_EVENT_101, ((T0, "FS01", "x", None, "45.1.1.1", 1, 1, "tcp", "tcp.connect", None, 1, "{}",
                                       None, 0) for _ in range(30)))
        c.close()
        plan = store.init(e.db)
        self.assertEqual(plan.walk, [(501, 530), (1, 200)])
        self.assertEqual(store.meta_get(e.db, "ru_hi"), 530)

    def test_more_than_16_ranges_keeps_the_newest(self):
        make_101_db(self.path, events=40)
        e = self.shared()
        store.init(e.db)
        store.meta_set(e.db, "walk", [[i, i] for i in range(16, 0, -1)])
        store.meta_set(e.db, "ru_hi", 30)
        with mock.patch("builtins.print"):
            plan = store.init(e.db)
        self.assertEqual(len(plan.walk), store.WALK_RANGES_MAX)
        self.assertEqual(plan.walk[0], (31, 40))
        self.assertNotIn((1, 1), plan.walk)

    def test_big_tables_are_deferred_small_ones_inline(self):
        make_101_db(self.path, events=200, incidents=300, hosts=50, alerts=20)
        e = self.shared()
        with mock.patch.object(store, "INDEX_INLINE_MAX", 100), mock.patch("builtins.print"):
            plan = store.init(e.db)
        self.assertEqual(sorted(plan.deferred), ["inc_lvl", "inc_open", "inc_span"])
        names = indexes(self.path)
        self.assertTrue({"hosts_last", "ar_inc"} <= names)
        self.assertFalse({"inc_lvl", "inc_span", "inc_open"} & names)


class TestDeferredBuild(Tmp):
    def setUp(self):
        super().setUp()
        make_101_db(self.path, events=100, incidents=400, hosts=10, alerts=10)
        self.e = self.shared()
        with mock.patch.object(store, "INDEX_INLINE_MAX", 100), mock.patch("builtins.print"):
            self.plan = store.init(self.e.db)

    def test_thread_waits_defer_delay_then_builds_one_at_a_time(self):
        slept = []
        w = store.Walk(self.e, self.plan, sleep=slept.append)
        with mock.patch("builtins.print"):
            w.run()
        self.assertEqual(slept[0], store.DEFER_DELAY)
        self.assertGreaterEqual(store.DEFER_DELAY, 120)
        self.assertEqual(slept.count(store.DEFER_PAUSE), 3)
        self.assertTrue({"inc_lvl", "inc_span", "inc_open"} <= indexes(self.path))
        self.assertEqual(w.pending, [])

    def test_too_big_estimate_waits_for_a_smaller_table(self):
        w = store.Walk(self.e, self.plan, sleep=lambda s: None)
        with mock.patch.object(store, "_rate", [1.0]), mock.patch("builtins.print") as p:   # 400 rows -> 400 s
            self.assertEqual(w.build_deferred(), [])
            self.assertEqual(w.build_deferred(), [])
        self.assertEqual(sorted(w.pending), ["inc_lvl", "inc_open", "inc_span"])
        self.assertEqual(sum("estimated" in str(c) for c in p.call_args_list), 3)     # told once per index
        c = sqlite3.connect(self.path, isolation_level=None)
        c.execute("DELETE FROM incidents WHERE id > 5")                   # retention shrank the table
        c.close()
        with mock.patch.object(store, "_rate", [1.0]), mock.patch("builtins.print"):
            self.assertEqual(sorted(w.build_deferred()), ["inc_lvl", "inc_open", "inc_span"])

    def test_estimate_uses_count_when_span_is_misleading(self):
        c = sqlite3.connect(self.path, isolation_level=None)
        c.execute("DELETE FROM incidents WHERE id > 3 AND id < 400")      # scattered deletes: span still ~400
        c.close()
        w = store.Walk(self.e, self.plan, sleep=lambda s: None)
        with mock.patch.object(store, "_rate", [1.0]), mock.patch("builtins.print"):
            self.assertEqual(len(w.build_deferred()), 3)                 # COUNT(*) = ~6 rows -> fits


# ------------------------------------------------------------------------------------ bounded start
class StepCounter:
    """Counts SQLite VM steps per statement on every connection opened while installed (write + read-only)."""
    N = 100

    def __init__(self):
        self.stats, self._real, self._cur = [], sqlite3.connect, []

    def connect(self, *a, **k):
        c = self._real(*a, **k)
        cur = {"sql": None, "n": 0}
        self._cur.append(cur)

        def trace(sql):
            if cur["sql"] is not None:
                self.stats.append((cur["sql"], cur["n"]))
            cur["sql"], cur["n"] = sql, 0

        def prog():
            cur["n"] += self.N
            return 0
        c.set_trace_callback(trace)
        c.set_progress_handler(prog, self.N)
        return c

    def done(self):
        for cur in self._cur:
            if cur["sql"] is not None:
                self.stats.append((cur["sql"], cur["n"]))
                cur["sql"] = None
        return self.stats


def scan_steps(path, rows):
    """VM steps of reading `rows` incident rows with a residual filter (the 'reads N rows' yardstick)."""
    c = sqlite3.connect(path)
    n = [0]

    def prog():
        n[0] += StepCounter.N
        return 0
    c.set_progress_handler(prog, StepCounter.N)
    c.execute("SELECT COUNT(*) FROM (SELECT title FROM incidents NOT INDEXED LIMIT ?) WHERE title LIKE '%zz%'",
              (rows,)).fetchone()
    c.close()
    return n[0]


@pytest.mark.slow
class TestBoundedStart(Tmp):
    """§8 W1 AC: start on a big DB performs no statement that reads > 10k rows before the listener (scaled: the
    inline limit is scaled down with the fixture, so the incident indexes are deferred as on a 1.2M-incident DB)."""
    EVENTS, INCIDENTS, HOSTS, INLINE = 150_000, 40_000, 8_000, 20_000

    def run_start(self):
        make_101_db(self.path, events=self.EVENTS, incidents=self.INCIDENTS, hosts=self.HOSTS, alerts=3000)
        limit = scan_steps(self.path, 10_000)
        self.assertGreater(scan_steps(self.path, self.INCIDENTS), 3 * limit)      # the yardstick can see a scan
        sc = StepCounter()
        cfg = mkcfg(self.tmp.name)
        from rpot.console.app import create_app
        with mock.patch.object(sqlite3, "connect", sc.connect), \
                mock.patch.object(store, "INDEX_INLINE_MAX", self.INLINE), mock.patch("builtins.print"):
            app = create_app(cfg, self.path)
        self._open.append(app.engine.db)
        stats = sc.done()
        self.assertTrue(stats)
        built = [s for s, _n in stats if s.startswith("CREATE INDEX IF NOT EXISTS")
                 and s.split()[5] in {n for _t, n, _s in store.INDEXES}]
        self.assertEqual(sorted(x.split()[5] for x in built), ["ar_inc", "hosts_last"])   # small tables only
        big = [(s[:90], n) for s, n in stats if n > limit and s not in built]
        self.assertEqual(big, [], f"statements over the 10k-row yardstick ({limit} steps)")
        self.assertEqual(sorted(app.engine.store_plan.deferred), ["inc_lvl", "inc_open", "inc_span"])
        self.assertEqual(app.engine.store_plan.walk, [(1, self.EVENTS)])
        return app

    def test_start_reads_no_big_table(self):
        app = self.run_start()
        # the decoy-health lookup at start is an inc_src range, never a scan of every incident
        plan = " ".join(str(r[3]) for r in app.engine.db.execute(
            "EXPLAIN QUERY PLAN SELECT i.subject FROM incidents i INDEXED BY inc_src WHERE i.src_ip IS NULL "
            "AND i.subject LIKE 'sensor:%' AND i.status IN ('open','ack')"))
        self.assertIn("inc_src", plan)
        self.assertNotIn("SCAN i", plan.replace("USING INDEX", ""))


class TestOfflineAtStart(Tmp):
    def test_offline_set_restored_from_health_incidents(self):
        make_101_db(self.path, events=10, incidents=10, hosts=1, alerts=0, health=1)
        c = sqlite3.connect(self.path, isolation_level=None)
        iid = c.execute("SELECT id FROM incidents WHERE subject='sensor:FS01'").fetchone()[0]
        c.execute(INS_EVENT_101, (T0, "FS01", "x", None, None, None, None, None, "sensor.offline", None, 4, "{}", iid, 0))
        c.close()
        with mock.patch("builtins.print"):
            e = Engine(mkcfg(self.tmp.name), self.path)
        self._open.append(e.db)
        self.assertEqual(e._offline, {"FS01"})


@pytest.mark.slow
class TestBoundedStartBig(TestBoundedStart):
    EVENTS, INCIDENTS, HOSTS, INLINE = 400_000, 120_000, 30_000, 60_000


# ------------------------------------------------------------------------------------ walk
def count_consumer(table="t_counts"):
    def fn(rows):
        d = {}
        for r in rows:
            d[r["type"]] = d.get(r["type"], 0) + 1
        return d

    def apply(db, delta):
        db.executemany(f"INSERT INTO {table}(type, n) VALUES(?, ?) ON CONFLICT(type) DO UPDATE SET n = n + excluded.n",
                       list(delta.items()))
    return fn, apply


def counts_table(db, table="t_counts"):
    db.execute(f"CREATE TABLE IF NOT EXISTS {table}(type TEXT PRIMARY KEY, n INT)")


class TestWalk(Tmp):
    def setUp(self):
        super().setUp()
        make_101_db(self.path, events=5000)
        self.e = self.shared()
        self.plan = store.init(self.e.db)
        counts_table(self.e.db)

    def got(self):
        return {r[0]: r[1] for r in self.e.db.execute("SELECT type, n FROM t_counts")}

    def want(self, hi=5000, since=None):
        sql, a = "SELECT type, COUNT(*) FROM events WHERE id <= ?", [hi]
        if since:
            sql += " AND ts >= ?"
            a.append(since)
        return {r[0]: r[1] for r in self.e.db.execute(sql + " GROUP BY type", a)}

    def test_no_consumer_keeps_the_ranges(self):
        w = store.Walk(self.e, self.plan)
        self.assertFalse(w.step())
        self.assertEqual(store.meta_get(self.e.db, "walk"), [[1, 5000]])

    def test_full_walk_equals_recompute_and_ignores_live_rows(self):
        w = store.Walk(self.e, self.plan)
        w.register("t", *count_consumer())
        self.e.db.executemany(INS_EVENT_101, ((T0, "FS01", "x", None, "45.1.1.1", 1, 1, "tcp", "live.row", None, 1,
                                               "{}", None, 0) for _ in range(50)))     # ingest after start (> hi0)
        self.assertIsNotNone(store.walk_from_ts(self.e.db))
        steps = 0
        while w.step():
            steps += 1
        self.assertEqual(steps, 3)                                       # 5000 rows / 2000 per step
        self.assertEqual(self.got(), self.want())
        self.assertNotIn("live.row", self.got())
        self.assertEqual(store.meta_get(self.e.db, "walk"), [])
        self.assertIsNone(store.walk_from_ts(self.e.db))
        self.assertEqual(w.status()["indexes_pending"], [])

    def test_step_returns_rows_read_and_cols(self):
        seen = []
        fn, apply = count_consumer()

        def spy(rows):
            seen.append(set(rows[0].keys()))
            return fn(rows)
        w = store.Walk(self.e, self.plan)
        with self.assertRaises(ValueError):
            w.register("t", spy, apply, cols="type, level")
        w.register("t", spy, apply, cols="id, ts, type, CASE WHEN level >= 5 THEN data END AS data")
        self.assertEqual([w.step(), w.step(), w.step(), w.step()], [2000, 2000, 1000, 0])
        self.assertEqual(seen[0], {"id", "ts", "type", "data"})
        self.assertEqual(self.got(), self.want())
        w.register("u", spy, lambda db, d: None, cols="id, ts, level")       # different lists: every column
        self.assertEqual(w._cols(), "*")

    def test_failed_apply_changes_nothing_and_resumes(self):
        fn, apply = count_consumer()
        boom = {"n": 0}

        def flaky(db, delta):
            apply(db, delta)
            boom["n"] += 1
            if boom["n"] == 2:
                raise sqlite3.OperationalError("disk I/O error")
        w = store.Walk(self.e, self.plan)
        w.register("t", fn, flaky)
        self.assertTrue(w.step())
        with self.assertRaises(sqlite3.OperationalError):
            w.step()
        self.assertEqual(store.meta_get(self.e.db, "walk"), [[1, 3000]])
        while w.step():
            pass
        self.assertEqual(self.got(), self.want())

    def test_cutoff_skips_old_rows(self):
        w = store.Walk(self.e, self.plan)
        w.register("t", *count_consumer())
        cut = ts_at(1000)
        w.cutoff = lambda: cut
        while w.step():
            pass
        self.assertEqual(self.got(), self.want(since=cut))

    def test_batch_shrinks_when_a_hold_is_long(self):
        t = [0.0]
        w = store.Walk(self.e, self.plan, clock=lambda: t[0])
        fn, apply = count_consumer()

        def slow(db, delta):
            apply(db, delta)
            t[0] += 0.5
        w.register("t", fn, slow)
        w.step()
        self.assertEqual(w.rows, store.WALK_ROWS // 2)
        while w.step():
            pass
        self.assertEqual(self.got(), self.want())

    def test_thread_runs_to_the_end(self):
        w = store.Walk(self.e, self.plan)
        w.register("t", *count_consumer())
        with mock.patch.object(store, "WALK_PAUSE", 0):
            w.start()
            w.thread.join(20)
        self.assertFalse(w.thread.is_alive())
        self.assertEqual(self.got(), self.want())


CHILD = r"""
import sys, time, threading, sqlite3
sys.path.insert(0, sys.argv[1]); sys.path.insert(0, sys.argv[1] + "/tests")
from types import SimpleNamespace
from rpot.console import store
from test_ce102_store import raw_shared, count_consumer
e = raw_shared(sys.argv[2])
plan = store.init(e.db)
fn, apply = count_consumer()
def slow(db, delta):
    apply(db, delta)
    time.sleep(0.05)
w = store.Walk(e, plan)
w.rows = 100
store.WALK_ROWS = 100
w.register("t", fn, slow)
while w.step():
    print("step", flush=True)
print("end", flush=True)
"""


@pytest.mark.slow
class TestWalkKill9(Tmp):
    def test_kill9_mid_walk_resumes_exactly(self):
        make_101_db(self.path, events=6000)
        e = self.shared()
        store.init(e.db)
        counts_table(e.db)
        p = subprocess.Popen([sys.executable, "-c", CHILD, ROOT, self.path], stdout=subprocess.PIPE, text=True)
        try:
            n = 0
            while n < 5:
                line = p.stdout.readline()
                self.assertTrue(line, "child ended early")
                n += line.strip() == "step"
            time.sleep(0.02)                                             # most likely inside apply's transaction
            os.kill(p.pid, signal.SIGKILL)
        finally:
            p.wait(10)
            p.stdout.close()
        self.assertEqual(p.returncode, -signal.SIGKILL)
        left = store.meta_get(e.db, "walk")
        self.assertTrue(left and left[0][0] == 1 and left[0][1] < 6000)  # stopped part way
        e2 = self.shared()
        plan = store.init(e2.db)                                         # restart
        self.assertEqual([list(r) for r in plan.walk], left)
        w = store.Walk(e2, plan)
        w.register("t", *count_consumer())
        while w.step():
            pass
        got = {r[0]: r[1] for r in e2.db.execute("SELECT type, n FROM t_counts")}
        want = {r[0]: r[1] for r in e2.db.execute("SELECT type, COUNT(*) FROM events GROUP BY type")}
        self.assertEqual(got, want)


# ------------------------------------------------------------------------------------ 1.0.1 on a migrated DB
class TestOlderConsoleOnMigratedDb(Tmp):
    """§3.5 / §8 W1 AC: a 1.0.1 console (its SQL, vendored above) runs ingest and every read on a DB 1.0.2 migrated."""

    def migrate(self):
        make_101_db(self.path, events=3000, incidents=400, hosts=60, alerts=40, health=1)
        with mock.patch("builtins.print"):
            e = Engine(mkcfg(self.tmp.name), self.path)
            e.ingest([ev("smb.negotiate", src="45.9.9.9"), ev("auth.failed", src="10.1.1.1"),
                      ev("honeytoken.used", src="45.9.9.9", token="t1")])
        e.db.close()
        self.assertTrue({n for _t, n, _s in store.INDEXES} <= indexes(self.path))

    def test_101_ingest_and_reads(self):
        self.migrate()
        c = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)   # the 1.0.1 console start
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.executescript(SCHEMA_101)
        cols = {r[1] for r in c.execute("PRAGMA table_info(incidents)")}
        self.assertIn("subject", cols)
        q = lambda sql, *a: c.execute(sql, a).fetchall()   # noqa: E731
        since = "2000-01-01T00:00:00.000Z"
        # ---- ingest of one batch, as 1.0.1 does it
        c.execute("BEGIN")
        c.execute("INSERT OR IGNORE INTO sensors(name, role, ip) VALUES(?,?,?)", ("FS01", "x", "172.30.0.21"))
        c.execute("UPDATE sensors SET last_seen=?, role=COALESCE(role, ?) WHERE name=?", (T0, "x", "FS01"))
        c.execute("UPDATE sensors SET version=?, services=?, os=?, title=?, started=?, health=NULL WHERE name=?",
                  ("1.0.1", "[]", "w", "t", T0, "FS01"))
        c.execute("SELECT health, ip, role FROM sensors WHERE name=?", ("FS01",)).fetchone()
        c.execute("UPDATE sensors SET health=? WHERE name=?", ("{}", "FS01"))
        row = c.execute("SELECT * FROM incidents WHERE src_ip=? AND status='open' ORDER BY id DESC LIMIT 1",
                        ("45.77.1.1",)).fetchone()
        self.assertIsNone(row)
        iid = c.execute("INSERT INTO incidents(src_ip, first_ts, last_ts, level, title, sensors, count) "
                        "VALUES(?,?,?,?,?,?,1)", ("45.77.1.1", T0, T0, 3, "t", '["FS01"]')).lastrowid
        c.execute("UPDATE incidents SET last_ts=?, level=?, title=?, sensors=?, count=count+1 WHERE id=?",
                  (T0, 4, "t2", '["FS01"]', iid))
        c.execute("UPDATE incidents SET alerted_level=? WHERE id=?", (4, iid))
        c.execute("SELECT title, sensors, count, first_ts FROM incidents WHERE id=?", (iid,)).fetchone()
        c.execute("INSERT INTO alert_records(ts, incident_id, level, record) VALUES(?,?,?,?)", (T0, iid, 4, "{}"))
        eid = c.execute(INS_EVENT_101, (T0, "FS01", "x", "172.30.0.21", "45.77.1.1", 1, 445, "smb", "auth.failed",
                                        "s", 4, "{}", iid, 0)).lastrowid
        c.execute("SELECT * FROM hosts WHERE ip=?", ("45.77.1.1",)).fetchone()
        c.execute("INSERT INTO hosts(ip, first_ts, last_ts, max_level, internal, names) VALUES(?,?,?,?,?,?)",
                  ("45.77.1.1", T0, T0, 4, 0, "{}"))
        c.execute("UPDATE hosts SET last_ts=?, max_level=MAX(max_level, ?), names=? WHERE ip=?",
                  (T0, 4, "{}", "45.77.1.1"))
        subj = "sensor:FS01"
        inc = c.execute("SELECT * FROM incidents WHERE subject=? AND status IN ('open','ack') ORDER BY id DESC LIMIT 1",
                        (subj,)).fetchone()
        c.execute("UPDATE incidents SET last_ts=?, level=MAX(level, ?), title=?, count=count+1, note=?, "
                  "alerted_level=MAX(alerted_level, ?) WHERE id=?", (T0, 4, "t", "n", 4, inc["id"]))
        c.execute("UPDATE incidents SET last_ts=?, count=count+1, note=? WHERE id=?", (T0, "n2", inc["id"]))
        c.execute("INSERT INTO incidents(src_ip, subject, first_ts, last_ts, level, title, sensors, count, "
                  "alerted_level, note) VALUES(NULL,?,?,?,?,?,?,1,?,?)", ("sensor:WEB01", T0, T0, 4, "t", "[]", 4, "n"))
        c.execute("INSERT INTO incidents(src_ip, subject, first_ts, last_ts, level, title, sensors, count, note) "
                  "VALUES(NULL,?,?,?,1,?,?,1,?)", ("sensor:BKP01", T0, T0, "gap", "[]", "n"))
        c.execute("UPDATE events SET data=? WHERE id=? AND type='sensor.gap' AND sensor=?", ("{}", eid, "FS01"))
        c.execute("COMMIT")
        c.execute("UPDATE hosts SET rdns=? WHERE ip=?", ("h", "45.77.1.1"))
        c.execute("UPDATE incidents SET status=?, note=COALESCE(?, note) WHERE id=?", ("closed", "x", iid))
        # ---- every 1.0.1 read
        self.assertTrue(q("SELECT i.subject FROM incidents i WHERE i.subject LIKE 'sensor:%' AND i.status IN "
                          "('open','ack') AND (SELECT e.type FROM events e WHERE e.incident_id = i.id ORDER BY e.id "
                          "DESC LIMIT 1) IS NOT NULL") is not None)
        lv = q("SELECT level, COUNT(*) FROM incidents WHERE last_ts>=? GROUP BY level", since)
        self.assertGreater(sum(r[1] for r in lv), 400)
        q("SELECT COUNT(DISTINCT src_ip) FROM events WHERE ts>=? AND level>=3 AND allowlisted=0", since)
        self.assertGreater(q("SELECT COUNT(*) FROM events WHERE ts>=?", since)[0][0], 3000)
        q("SELECT name FROM fleet WHERE revoked=1")
        q("SELECT * FROM sensors ORDER BY name")
        rows = q("SELECT * FROM incidents WHERE last_ts>=? AND level>=? ORDER BY level DESC, last_ts DESC LIMIT ?",
                 since, 1, 300)
        self.assertEqual(len(rows), 300)
        self.assertIn("touched", rows[0].keys())                         # extra column: ignored by 1.0.1
        q("SELECT * FROM incidents WHERE last_ts>=? AND level>=? AND status=? ORDER BY level DESC, last_ts DESC "
          "LIMIT ?", since, 1, "open", 300)
        q("SELECT * FROM incidents WHERE id=?", iid)
        ev_sql = ("SELECT * FROM events WHERE (type NOT LIKE 'sensor.%' OR type IN ('sensor.offline','sensor.online',"
                  "'sensor.gap'))")
        self.assertTrue(q(ev_sql + " AND incident_id=? ORDER BY id ASC LIMIT ?", iid, 2000))
        self.assertEqual(len(q(ev_sql + " AND ts>=? AND level>=? AND id<? ORDER BY id DESC LIMIT ?",
                               since, 1, 10 ** 9, 500)), 500)
        q(ev_sql + " AND ts>=? AND src_ip=? ORDER BY id ASC LIMIT ?", since, "45.77.1.1", 1000)
        self.assertGreater(len(q("SELECT * FROM hosts WHERE last_ts>=? ORDER BY max_level DESC, last_ts DESC", since)), 60)
        q("SELECT * FROM hosts WHERE ip=?", "45.77.1.1")
        q("SELECT sensor, MIN(ts) first, MAX(level) lvl, GROUP_CONCAT(DISTINCT proto) protos FROM events "
          "WHERE src_ip=? AND ts>=? AND sensor IS NOT NULL GROUP BY sensor ORDER BY first", "45.77.1.1", since)
        q("SELECT src_ip, sensor, MAX(level) lvl, COUNT(*) n, GROUP_CONCAT(DISTINCT proto) protos, MIN(ts) first, "
          "MAX(ts) last FROM events WHERE ts>=? AND src_ip IS NOT NULL AND sensor IS NOT NULL AND allowlisted=0"
          " GROUP BY src_ip, sensor HAVING lvl>=? ORDER BY last DESC LIMIT ?", since, 1, 20001)
        q("SELECT src_ip, MAX(level) lvl, COUNT(*) n, MIN(ts) first, MAX(ts) last, GROUP_CONCAT(DISTINCT sensor) "
          "sensors, GROUP_CONCAT(DISTINCT proto) protos FROM events WHERE ts>=? AND src_ip IS NOT NULL AND "
          "allowlisted=0 GROUP BY src_ip HAVING lvl>=? ORDER BY last DESC LIMIT 5000", since, 1)
        lo = q("SELECT MIN(id) FROM events INDEXED BY ev_ts WHERE ts>=?", since)[0][0]
        q("SELECT * FROM events WHERE id>=? AND ts>=? AND level>=? AND allowlisted=0 AND src_ip IS NOT NULL"
          " AND id<? ORDER BY id DESC LIMIT ?", lo, since, 1, 10 ** 9, 500)
        q("SELECT name, ip, info FROM fleet")
        q("SELECT COUNT(DISTINCT src_ip) FROM events WHERE ts>=? AND src_ip IS NOT NULL AND level>=2 AND "
          "allowlisted=0", since)
        q("SELECT data FROM events WHERE ts>=? AND level>=5 AND allowlisted=0 AND type IN "
          "('honeytoken.used','canary.hit')", since)
        q("SELECT data, ts, src_ip, level FROM events WHERE type IN ('honeytoken.used','canary.hit')")
        # ---- 1.0.1 retention
        c.execute("DELETE FROM events WHERE ts < ?", (ts_at(100),))
        c.execute("DELETE FROM alert_records WHERE ts < ?", (ts_at(100),))
        c.execute("PRAGMA incremental_vacuum")
        # the 1.0.2 indexes stayed consistent with every 1.0.1 write
        self.assertEqual(c.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        opn = lambda hint: [r[0] for r in c.execute(   # noqa: E731
            f"SELECT id FROM incidents {hint} WHERE src_ip=? AND status='open' ORDER BY id DESC", ("45.77.1.1",))]
        self.assertEqual(opn("INDEXED BY inc_open"), opn("NOT INDEXED"))
        c.close()
        # ---- 1.0.2 again: the rows 1.0.1 wrote are planned for the backfill
        e = raw_shared(self.path)
        hi = e.db.execute("SELECT MAX(id) FROM events").fetchone()[0]
        ru_hi = store.meta_get(e.db, "ru_hi")
        plan = store.init(e.db)
        self.assertEqual(plan.walk[0], (ru_hi + 1, hi))
        e.db.close()


# ------------------------------------------------------------------------------------ read budget / slots
class TestReadBudget(Tmp):
    ROWS = 30_000

    @classmethod
    def setUpClass(cls):
        cls.ctmp = tempfile.TemporaryDirectory()
        cls.cpath = os.path.join(cls.ctmp.name, "b.db")
        c = sqlite3.connect(cls.cpath, isolation_level=None)
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, data TEXT)")
        c.execute("BEGIN")
        c.executemany("INSERT INTO t(data) VALUES(?)", (("x" * 100,) for _ in range(cls.ROWS)))
        c.execute("COMMIT")
        c.close()

    @classmethod
    def tearDownClass(cls):
        cls.ctmp.cleanup()

    def setUp(self):
        super().setUp()
        self.path = self.cpath                      # read-only use of the shared fixture
        self.e = self.shared()

    def seen_fn(self):
        seen = [0]

        def f(_x):
            seen[0] += 1
            return 0
        self.e.db._reader().create_function("seen", 1, f)
        return seen

    def test_stops_after_about_n_rows(self):
        seen = self.seen_fn()
        with self.e.db.read_budget(rows=500, seconds=60, nbytes=1 << 30) as b:
            self.e.db.execute("SELECT id FROM t WHERE seen(id)").fetchall()
            self.fail("not interrupted")
        self.assertTrue(b.hit and b.partial)
        self.assertGreaterEqual(b.used, 500 * dbconn.OPS_PER_ROW)
        self.assertLess(b.used, 500 * dbconn.OPS_PER_ROW + 2 * dbconn.PROGRESS_N)
        self.assertGreater(seen[0], 0)
        self.assertLess(seen[0], 500 * dbconn.OPS_PER_ROW)             # far below the table
        with self.e.db.read_budget(rows=10 ** 6, seconds=60, nbytes=1 << 30) as b2:
            n = self.e.db.execute("SELECT COUNT(*) FROM t").fetchone()[0]
        self.assertFalse(b2.hit)
        self.assertEqual(n, self.ROWS)
        self.assertEqual(self.e.db.execute("SELECT COUNT(*) FROM t WHERE seen(id) = 0").fetchone()[0], self.ROWS)

    def test_streamed_rows_survive_the_cut(self):
        got = []
        with self.e.db.read_budget(rows=300, seconds=60, nbytes=1 << 30) as b:
            for r in self.e.db.iter_rows("SELECT id, data FROM t ORDER BY id"):
                got.append(r["id"])
        self.assertTrue(b.hit)
        self.assertTrue(0 < len(got) < self.ROWS)
        self.assertEqual(got, list(range(1, len(got) + 1)))

    def test_time_budget(self):
        t = [0.0]

        def clock():
            t[0] += 0.01
            return t[0]
        with self.e.db.read_budget(rows=10 ** 9, seconds=0.5, nbytes=1 << 30, clock=clock) as b:
            self.e.db.execute("SELECT COUNT(*) FROM t WHERE data LIKE '%y%'").fetchone()
        self.assertTrue(b.hit)

    def test_byte_budget(self):
        got = []
        with self.e.db.read_budget(rows=10 ** 9, seconds=60, nbytes=1000) as b:
            for r in self.e.db.iter_rows("SELECT id, data FROM t ORDER BY id"):
                got.append(r["id"])
                b.take(len(r["data"]))
        self.assertTrue(b.hit)
        self.assertEqual(len(got), 10)

    def test_other_errors_pass_and_no_nesting(self):
        with self.assertRaises(sqlite3.OperationalError):
            with self.e.db.read_budget(rows=10, seconds=1, nbytes=10):
                self.e.db.execute("SELECT nope FROM t").fetchall()
        with self.e.db.read_budget(rows=10, seconds=1, nbytes=10):
            with self.assertRaises(RuntimeError):
                with self.e.db.read_budget(rows=10, seconds=1, nbytes=10):
                    pass
        with self.e.db.read_budget(rows=10 ** 6, seconds=60, nbytes=1 << 30) as b:   # handler removed afterwards
            pass
        self.assertEqual(self.e.db.execute("SELECT COUNT(*) FROM t").fetchone()[0], self.ROWS)
        self.assertFalse(b.hit)

    def test_without_read_only_connection(self):
        c = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
        c.execute("CREATE TABLE t(id INTEGER PRIMARY KEY)")
        c.executemany("INSERT INTO t VALUES(?)", ((i,) for i in range(5000)))
        db = SharedDB(c, threading.RLock(), ":memory:")
        with db.read_budget(rows=50, seconds=60, nbytes=1 << 30) as b:
            db.execute("SELECT COUNT(*) FROM t a, t b WHERE a.id = b.id + 1").fetchone()
        self.assertTrue(b.hit)
        db.close()


class TestReadSlots(unittest.TestCase):
    def test_per_ip_and_total(self):
        s = ReadSlots(per_ip=2, total=6)
        with s.acquire("1.1.1.1"), s.acquire("1.1.1.1"):
            with self.assertRaises(Busy):
                with s.acquire("1.1.1.1"):
                    pass
            with s.acquire("2.2.2.2"), s.acquire("2.2.2.2"), s.acquire("3.3.3.3"), s.acquire("3.3.3.3"):
                with self.assertRaises(Busy):
                    with s.acquire("4.4.4.4"):
                        pass
            self.assertEqual(s.in_use(), 2)
        self.assertEqual(s.in_use(), 0)
        with s.acquire("1.1.1.1"), s.acquire("1.1.1.1"):                 # released: usable again
            pass

    def test_released_on_error(self):
        s = ReadSlots()
        for _ in range(5):
            with self.assertRaises(ValueError):
                with s.acquire("1.1.1.1"):
                    raise ValueError()
        self.assertEqual(s.in_use(), 0)

    def test_third_concurrent_request_gets_429(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        from rpot.console.app import create_app
        with mock.patch("builtins.print"):
            app = create_app(mkcfg(tmp.name), os.path.join(tmp.name, "t.db"))
        self.addCleanup(app.engine.db.close)

        def heavy():
            with app.engine.slots.acquire("127.0.0.1"):
                return "ok"
        app.add_url_rule("/t/heavy", "t_heavy", heavy)
        cl = app.test_client()
        self.assertEqual(cl.get("/t/heavy").status_code, 200)
        with app.engine.slots.acquire("127.0.0.1"), app.engine.slots.acquire("127.0.0.1"):
            r = cl.get("/t/heavy")
        self.assertEqual(r.status_code, 429)
        self.assertEqual(r.headers.get("Retry-After"), "2")
        self.assertEqual(r.get_json(), {"error": "busy"})
        self.assertEqual(cl.get("/t/heavy").status_code, 200)


# ------------------------------------------------------------------------------------ settings / hold log
class TestConnectionSettings(Tmp):
    def test_pragmas(self):
        make_101_db(self.path, events=1)
        with mock.patch("builtins.print"):
            e = Engine(mkcfg(self.tmp.name), self.path)
        self._open.append(e.db)
        w = e.db._conn
        self.assertEqual(w.execute("PRAGMA journal_size_limit").fetchone()[0], 64 * 1024 * 1024)
        self.assertEqual(w.execute("PRAGMA cache_size").fetchone()[0], -16384)
        r = e.db._reader()
        self.assertEqual(r.execute("PRAGMA cache_size").fetchone()[0], -4096)
        self.assertEqual(r.execute("PRAGMA mmap_size").fetchone()[0], 0)
        self.assertEqual(r.execute("PRAGMA temp_store").fetchone()[0], 1)
        self.assertEqual(r.execute("PRAGMA query_only").fetchone()[0], 1)
        self.assertEqual(w.execute("PRAGMA auto_vacuum").fetchone()[0], 0)

    def test_no_incremental_vacuum_in_tree(self):
        hits = []
        for d, _s, files in os.walk(os.path.join(ROOT, "rpot")):
            for f in files:
                if f.endswith(".py"):
                    with open(os.path.join(d, f), encoding="utf-8") as fh:
                        if "incremental_vacuum" in fh.read():
                            hits.append(f)
        self.assertEqual(hits, [])

    def test_retention_first_run_is_delayed(self):
        make_101_db(self.path, events=1)
        with mock.patch("builtins.print"):
            e = Engine(mkcfg(self.tmp.name), self.path)
        self._open.append(e.db)
        calls = []

        class Stop(Exception):
            pass

        def sleep(s):
            calls.append(("sleep", s))
            raise Stop()
        with mock.patch("rpot.console.engine.time.sleep", sleep), \
                mock.patch("rpot.console.retention.purge_step", lambda *a, **k: calls.append(("purge",))):
            with self.assertRaises(Stop):
                e._retention()
        self.assertEqual(calls, [("sleep", store.PURGE_DELAY)])
        self.assertGreaterEqual(store.PURGE_DELAY, 300)

    def test_walk_thread_only_with_background_jobs(self):
        make_101_db(self.path, events=1)
        with mock.patch("builtins.print"):
            e = Engine(mkcfg(self.tmp.name), self.path)
        self._open.append(e.db)
        self.assertIsNone(e.walk.thread)                                 # tests run without background threads


class TestHoldLog(unittest.TestCase):
    def test_one_line_per_minute_class_only(self):
        t, lines = [0.0], []
        c = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
        db = SharedDB(c, threading.RLock(), ":memory:", clock=lambda: t[0], log=lines.append)
        db.execute("CREATE TABLE x(a)")
        for i in range(3):
            db.execute("BEGIN")
            db.execute("INSERT INTO x VALUES(?)", ("secret-attacker-value",))
            t[0] += 1.5
            db.execute("COMMIT")
        self.assertEqual(len(lines), 1)
        self.assertIn("INSERT x", lines[0])
        self.assertNotIn("secret", lines[0])
        t[0] += 61
        db.execute("BEGIN")
        db.execute("UPDATE x SET a = 1")
        t[0] += 2
        db.execute("COMMIT")
        self.assertEqual(len(lines), 2)
        self.assertIn("+2 more", lines[1])
        db.execute("INSERT INTO x VALUES(1)")                            # short: nothing
        self.assertEqual(len(lines), 2)
        db.close()


# ------------------------------------------------------------------------------------ clean(): lone surrogates
R = "�"


class TestCleanSurrogates(unittest.TestCase):
    def test_values_and_keys(self):
        self.assertEqual(EV.clean({"a\ud800b": "x\udfff"}), {"a" + R + "b": "x" + R})
        self.assertEqual(EV.clean("ab\ud83dcd"), "ab" + R + "cd")
        self.assertEqual(EV.clean("\udc80\udc81"), R + R)
        self.assertEqual(EV.clean_key("k\ud800" * 40), ("k" + R) * 32)

    def test_valid_text_kept_and_controls_stripped(self):
        s = "Ārmen \U0001F600 ü"
        self.assertEqual(EV.clean({s: s}), {s: s})
        self.assertEqual(EV.clean({"a\nb": "c\rd"}), {"a b": "c d"})

    def test_nested_and_beyond_depth(self):
        out = EV.clean({"a": {"b\udfff": ["x\ud800", {"c\ud801": "y\udc00"}]}})
        self.assertEqual(out, {"a": {"b" + R: ["x" + R, {"c" + R: "y" + R}]}})
        deep = EV.clean({"l1": {"l2": {"l3": {"l4": {"k\ud800": "v\udfff"}}}}})
        leaf = deep["l1"]["l2"]["l3"]["l4"]
        self.assertIsInstance(leaf, str)
        self.assertTrue(leaf.isascii())
        json.dumps(deep, ensure_ascii=False).encode("utf-8")
        self.assertEqual(EV.clean([[[["a"]]]]), [[[["a"]]]])

    def test_cleaned_batch_is_stored(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        with mock.patch("builtins.print"):
            e = Engine(mkcfg(tmp.name), os.path.join(tmp.name, "t.db"))
        self.addCleanup(e.db.close)
        bad = ev("smb.negotiate", src="45.1.2.3")
        bad["data"] = EV.clean({"user\ud800": "j\udfffs", "ok": 1})
        self.assertEqual(e.ingest([ev("tcp.connect", src="45.1.2.3"), bad]), 2)
        self.assertEqual(e.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 2)


if __name__ == "__main__":
    unittest.main()
