"""RC-66 (QA RC-57 M3): the first 1.0.2 start on a big 1.0.1 DB spent ~61 s building the new indexes before the
console listened (update health limit 90 s). The start now spends at most store.START_INDEX_S on inline builds (each
one has a deadline; a stopped build is rolled back by SQLite and deferred), deferred builds are stopped at
store.DEFER_HARD_S (the engine lock is held; sensors retry 60 s), and the build rate is kept per table."""
import os
import sqlite3
import sys
import threading
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rpot.console import store  # noqa: E402
from test_ce102_store import INS_EVENT_101, T0, Tmp, indexes, make_101_db  # noqa: E402
from test_unit import mkcfg  # noqa: E402

NEW = {n for _t, n, _s in store.INDEXES}


class StepClock:
    """A clock that moves `step` s every time it is read: a build that is checked often is a slow build."""

    def __init__(self, step=1.0):
        self.t, self.step = 0.0, step

    def __call__(self):
        self.t += self.step
        return self.t


def integrity(path):
    c = sqlite3.connect(path)
    try:
        return c.execute("PRAGMA integrity_check").fetchone()[0]
    finally:
        c.close()


class RateIsolated(Tmp):
    def setUp(self):
        super().setUp()
        p = mock.patch.dict(store._rate_t, clear=True)        # measurements of other tests do not leak in
        p.start()
        self.addCleanup(p.stop)


class TestBuildBounded(RateIsolated):
    def setUp(self):
        super().setUp()
        make_101_db(self.path, events=0, incidents=20_000, hosts=0, alerts=0, health=0)
        self.e = self.shared()

    def test_deadline_interrupts_and_rolls_back(self):
        sql = dict((n, s) for _t, n, s in store.INDEXES)["inc_lvl"]
        self.assertFalse(store.build_bounded(self.e.db, sql, 0.0))
        self.assertFalse(store.has_index(self.e.db, "inc_lvl"))
        self.assertNotIn("inc_lvl", indexes(self.path))
        self.assertFalse(self.e.db.in_transaction)
        self.assertEqual(integrity(self.path), "ok")
        # the connection is usable for writes and no deadline is left behind on it
        self.e.db.execute("INSERT INTO incidents(src_ip, first_ts, last_ts, level, title, status, sensors, count) "
                          "VALUES('45.9.9.9', ?, ?, 3, 't', 'open', '[]', 1)", (T0, T0))
        self.assertEqual(self.e.db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0], 20_001)
        self.assertTrue(store.build_bounded(self.e.db, sql, 60.0))
        self.assertTrue(store.has_index(self.e.db, "inc_lvl"))
        self.assertEqual(integrity(self.path), "ok")

    def test_other_errors_are_raised(self):
        with self.assertRaises(sqlite3.OperationalError):
            store.build_bounded(self.e.db, "CREATE INDEX nope ON no_such_table(x)", 60.0)


class TestStartBudget(RateIsolated):
    def fill(self):
        make_101_db(self.path, events=500, incidents=20_000, hosts=20_000, alerts=20_000)

    def test_slow_disk_start_is_bounded_and_defers_the_rest(self):
        self.fill()
        e = self.shared()
        clock = StepClock()
        with mock.patch.object(store, "START_INDEX_S", 5.0), mock.patch("builtins.print"):
            plan = store.init(e.db, clock=clock)
        # each inline build: 2 reads around it + 1 for its deadline + at most one check past it
        self.assertLessEqual(clock.t, store.START_INDEX_S + 4 * len(store.INDEXES))
        self.assertTrue(plan.deferred)
        names = indexes(self.path)
        self.assertFalse(set(plan.deferred) & names)                # no half-built index
        self.assertEqual(NEW - set(plan.deferred), NEW & names)     # everything else was built
        self.assertEqual(integrity(self.path), "ok")
        self.assertFalse(e.db.in_transaction)
        self.assertEqual(plan.walk, [(1, 500)])                     # the backfill plan is unchanged
        self.assertEqual(store.meta_get(e.db, "ru_hi"), 500)
        # the walk builds the deferred ones later (real clock), then a restart has nothing left to do
        w = store.Walk(e, plan, sleep=lambda s: None)
        with mock.patch("builtins.print"):
            self.assertEqual(sorted(w.build_deferred()), sorted(plan.deferred))
        self.assertTrue(NEW <= indexes(self.path))
        self.assertEqual(store.init(e.db).deferred, [])

    def test_start_log_says_a_stopped_build_was_stopped(self):
        """RC-73 (QA I-1): the lab VM logged 'index build of nothing done inline in 10.0 s' when its one inline build was
        stopped at the limit. The line now names the stopped build and the deferred count."""
        self.fill()
        e = self.shared()
        clock = StepClock()
        with mock.patch.object(store, "START_INDEX_S", 5.0), mock.patch("builtins.print") as pr:
            plan = store.init(e.db, clock=clock)
        lines = [c.args[0] for c in pr.call_args_list if "start: inline index build" in c.args[0]]
        self.assertEqual(len(lines), 1, pr.call_args_list)
        line = lines[0]
        self.assertNotIn("of nothing", line)
        self.assertNotIn("done inline", line)
        self.assertIn("stopped at ", line)
        self.assertIn("(start limit 5 s; rolled back, nothing half-built)", line)
        self.assertTrue(line.endswith(f", {len(plan.deferred)} deferred to the background"), line)
        self.assertNotIn(" done in ", line)
        stopped = line.split(" of ")[-1].split(" stopped at ")[0].split(", ")
        self.assertTrue(set(stopped) <= set(plan.deferred), line)

    def test_start_log_line_texts(self):
        self.assertEqual(store.start_index_line([], ["inc_lvl"], 5, 10.0),
                         "start: inline index build of inc_lvl stopped at 10.0 s (start limit 10 s; rolled back, "
                         "nothing half-built), 5 deferred to the background")
        self.assertEqual(store.start_index_line(["inc_open", "hosts_last"], ["inc_lvl"], 3, 10.04),
                         "start: inline index build of inc_open, hosts_last done, of inc_lvl stopped at 10.0 s "
                         "(start limit 10 s; rolled back, nothing half-built), 3 deferred to the background")
        self.assertEqual(store.start_index_line(["inc_open"], [], 0, 3.21),
                         "start: inline index build of inc_open done in 3.2 s (start limit 10 s)")

    def test_estimate_over_the_budget_is_not_even_tried(self):
        self.fill()
        e = self.shared()
        store._rate_t["alert_records"] = 100.0                      # measured: 20k rows -> 200 s
        seen = []
        e.db.set_trace_callback(seen.append)
        with mock.patch("builtins.print"):
            plan = store.init(e.db)
        e.db.set_trace_callback(None)
        self.assertEqual(plan.deferred, ["ar_inc"])
        self.assertFalse([s for s in seen if s.startswith("CREATE INDEX") and "ar_inc" in s])
        self.assertTrue(NEW - {"ar_inc"} <= indexes(self.path))

    def test_zero_budget_defers_every_filled_table_but_builds_empty_ones(self):
        make_101_db(self.path, events=10, incidents=50, hosts=0, alerts=0, health=0)
        e = self.shared()
        with mock.patch.object(store, "START_INDEX_S", 0.0), mock.patch("builtins.print"):
            plan = store.init(e.db)
        self.assertEqual(sorted(plan.deferred), ["inc_lvl", "inc_open", "inc_span"])
        self.assertTrue({"ar_inc", "hosts_last"} <= indexes(self.path))

    def test_fresh_install_builds_everything_inline(self):
        make_101_db(self.path, events=0, incidents=0, hosts=0, alerts=0, health=0)
        e = self.shared()
        self.assertEqual(store.init(e.db, clock=StepClock(100.0)), store.StartPlan([], []))
        self.assertTrue(NEW <= indexes(self.path))


class TestRatePerTable(RateIsolated):
    def test_rates(self):
        self.assertEqual(store.build_rate("alert_records"), store.INDEX_RATE)
        store._note_rate("alert_records", 330_000, 39.0)            # lab 4-week shape: ~8.5k rows/s
        self.assertAlmostEqual(store.build_rate("alert_records"), 330_000 / 39.0)
        self.assertEqual(store.build_rate("incidents"), store.INDEX_RATE)     # other tables keep the default
        store._note_rate("hosts", 1_000_000, 1.0)                   # faster than the default: default stays
        self.assertEqual(store.build_rate("hosts"), store.INDEX_RATE)
        store._note_rate("hosts", 10, 1.0)                          # too small to measure
        self.assertEqual(store.build_rate("hosts"), store.INDEX_RATE)
        store._note_slow("incidents", 100_000, 10.0)                # not done in 10 s: below 10k rows/s
        self.assertEqual(store.build_rate("incidents"), 10_000.0)
        store._note_slow("incidents", 100_000, 5.0)                 # a weaker bound never raises it
        self.assertEqual(store.build_rate("incidents"), 10_000.0)


class TestDeferredHardLimit(RateIsolated):
    def setUp(self):
        super().setUp()
        make_101_db(self.path, events=100, incidents=20_000, hosts=10, alerts=10)
        self.e = self.shared()
        with mock.patch.object(store, "INDEX_INLINE_MAX", 100), mock.patch("builtins.print"):
            self.plan = store.init(self.e.db)
        self.assertEqual(sorted(self.plan.deferred), ["inc_lvl", "inc_open", "inc_span"])

    def test_stopped_build_releases_the_lock_and_waits_for_a_smaller_table(self):
        slept = []
        w = store.Walk(self.e, self.plan, clock=StepClock(), sleep=slept.append)
        with mock.patch.object(store, "DEFER_HARD_S", 3.0), mock.patch("builtins.print") as p:
            self.assertEqual(w.build_deferred(), [])
        self.assertIn("inc_lvl", w.pending)
        self.assertFalse({"inc_lvl", "inc_span", "inc_open"} & indexes(self.path))
        self.assertIn(store.DEFER_PAUSE, slept)
        self.assertTrue(any("build stopped" in str(c) for c in p.call_args_list))
        self.assertLess(store.build_rate("incidents"), store.INDEX_RATE)
        self.assertEqual(integrity(self.path), "ok")
        # the engine lock is free again: another thread (ingest) gets it and writes
        got = []

        def ingest():
            if self.e.lock.acquire(timeout=5):
                try:
                    self.e.db.execute(INS_EVENT_101, (T0, "FS01", "x", None, "45.1.1.1", 1, 1, "tcp", "tcp.connect",
                                                      None, 1, "{}", None, 0))
                    got.append(True)
                finally:
                    self.e.lock.release()
        t = threading.Thread(target=ingest)
        t.start()
        t.join(10)
        self.assertEqual(got, [True])
        # the lowered rate keeps it waiting (estimate over DEFER_MAX_S) until retention shrank the table (or the
        # DEFER_RETRY_S retry, RC-75: the new clock is far before it)
        store._rate_t["incidents"] = 100.0                          # 20k rows -> 200 s
        w.clock = StepClock(0.0)
        with mock.patch("builtins.print"):
            self.assertEqual(w.build_deferred(), [])
        c = sqlite3.connect(self.path, isolation_level=None)
        c.execute("DELETE FROM incidents WHERE id > 50")
        c.close()
        with mock.patch("builtins.print"):
            self.assertEqual(sorted(w.build_deferred()), ["inc_lvl", "inc_open", "inc_span"])
        self.assertEqual(w.pending, [])


class TestConsoleUpWhileIndexesPending(RateIsolated):
    """Update path: the console answers /healthz while the new indexes are still pending, and says so."""

    def test_healthz_and_status(self):
        make_101_db(self.path, events=300, incidents=2000, hosts=50, alerts=50)
        from rpot.console.app import create_app
        with mock.patch.object(store, "START_INDEX_S", 0.0), mock.patch("builtins.print"):
            app = create_app(mkcfg(self.tmp.name), self.path)
        self._open.append(app.engine.db)
        self.assertTrue(app.engine.store_plan.deferred)
        c = app.test_client()
        r = c.get("/healthz")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json(), {"ok": True})                # unchanged, nothing about the DB for anyone
        c.post("/login", data={"token": "at"})
        s = c.get("/api/summary").get_json()
        self.assertEqual(sorted(s["rebuilding"]["indexes_pending"]), sorted(app.engine.store_plan.deferred))
        self.assertEqual(c.get("/api/incidents").status_code, 200)  # reads work without the new indexes
