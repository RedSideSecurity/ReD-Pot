"""RC-75 (QA I-3, D-276): after the 1.0.1 -> 1.0.2 update on a 4-week DB (568,965 incidents) inc_first and inc_open
were never built: inc_lvl went first with the default rate (estimate 2 s, real 27.2 s on a cold cache), its measured
rate became the incidents rate, so the 1-column inc_first / inc_open were estimated at 27 s > DEFER_MAX_S (20 s)
and left "until retention has made the table smaller", which for incidents (kept 365 days) means months. Real time
on the warm cache was 8-12 s. Now DEFER_MAX_S is 35 s (below the DEFER_HARD_S stop that bounds every deferred build)
and a build over it, or one stopped at DEFER_HARD_S, is tried again every DEFER_RETRY_S instead of never."""
import os
import sys
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rpot.console import store  # noqa: E402
from test_ce102_store import indexes, make_101_db  # noqa: E402
from test_rc66_startup_index import RateIsolated, integrity  # noqa: E402

INC = ("inc_lvl", "inc_span", "inc_open")
N_INC = 5_000


class FakeClock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


class TimedBuilds:
    """Stands in for store.build_bounded: runs the real build without a deadline, then moves the clock by the
    build time of that index (lab 4-week numbers) or, when that is over the limit, stops at the limit (no build)."""

    def __init__(self, clock, seconds):
        self.clock, self.seconds, self.calls = clock, dict(seconds), []
        self.real = store.build_bounded

    def __call__(self, db, sql, limit, clock=None):
        name = next(n for _t, n, s in store.INDEXES if s == sql)
        self.calls.append((name, limit))
        dt = self.seconds[name]
        if dt > limit:
            self.clock.t += limit
            return False
        self.clock.t += dt
        return self.real(db, sql, 3600.0)


class Base(RateIsolated):
    def setUp(self):
        super().setUp()
        make_101_db(self.path, events=50, incidents=N_INC, hosts=10, alerts=10)
        self.e = self.shared()
        with mock.patch.object(store, "INDEX_INLINE_MAX", 100), mock.patch("builtins.print"):
            self.plan = store.init(self.e.db)
        self.assertEqual(sorted(self.plan.deferred), sorted(INC))
        for p in (mock.patch.object(store, "RATE_MIN_ROWS", 1000),      # the 5k-row table stands for 569k rows
                  mock.patch.object(store, "DEFER_PAUSE", 0.0)):
            p.start()
            self.addCleanup(p.stop)
        self.clock = FakeClock()
        self.w = store.Walk(self.e, self.plan, clock=self.clock, sleep=lambda s: None)

    def run_builds(self, seconds):
        tb = TimedBuilds(self.clock, seconds)
        with mock.patch.object(store, "build_bounded", tb), mock.patch("builtins.print") as pr:
            built = self.w.build_deferred()
        return built, tb.calls, [c.args[0].replace("[ReD-Pot manager] ", "", 1) for c in pr.call_args_list]


class TestQaShape(Base):
    """Lab numbers: inc_lvl 27.2 s (cold cache), inc_first 11.8 s (inc_span, RC-84, takes its place), inc_open 8.0 s."""
    LAB = {"inc_lvl": 27.2, "inc_span": 11.8, "inc_open": 8.0}

    def test_sibling_estimate_is_the_cause_and_is_now_within_the_cap(self):
        built, calls, lines = self.run_builds(self.LAB)
        self.assertEqual(built, list(INC))
        self.assertEqual([c[0] for c in calls], list(INC))
        self.assertTrue(all(lim == store.DEFER_HARD_S for _n, lim in calls))
        self.assertTrue(set(INC) <= indexes(self.path))
        self.assertEqual(self.w.pending, [])
        self.assertEqual(integrity(self.path), "ok")
        # the estimate the QA run logged: rows / rate measured by inc_lvl = inc_lvl's time, over the old 20 s
        est = [ln for ln in lines if ln.startswith("building index inc_span ")]
        self.assertEqual(len(est), 1, lines)
        self.assertIn("estimated 27 s (limit 45 s; new events wait)", est[0])
        self.assertLess(27.0, store.DEFER_MAX_S)
        self.assertLess(store.DEFER_MAX_S, store.DEFER_HARD_S)
        self.assertFalse(any("retention has made" in ln for ln in lines), lines)

    def test_old_limit_would_have_left_them(self):
        """Documents the bug: with the 1.0.2 RC limit of 20 s the same run leaves inc_first / inc_open pending,
        and now says when they are tried again instead of 'once retention has made the table smaller'."""
        with mock.patch.object(store, "DEFER_MAX_S", 20.0):
            built, calls, lines = self.run_builds(self.LAB)
        self.assertEqual(built, ["inc_lvl"])
        self.assertEqual(sorted(self.w.pending), ["inc_open", "inc_span"])
        told = [ln for ln in lines if ln.startswith("index inc_span: ")]
        self.assertEqual(len(told), 1, lines)
        self.assertIn("build estimated 27 s > 20 s; it is tried in 6 h (stopped at 45 s if not done)", told[0])
        # ... and they do get built at the retry (still bounded by DEFER_HARD_S)
        self.clock.t += store.DEFER_RETRY_S
        with mock.patch.object(store, "DEFER_MAX_S", 20.0):
            built, calls, _l = self.run_builds(self.LAB)
        self.assertEqual(built, ["inc_span", "inc_open"])
        self.assertEqual(self.w.pending, [])


class TestOverCapRetry(Base):
    def setUp(self):
        super().setUp()
        store._rate_t["incidents"] = N_INC / 200.0                  # measured: 200 s per build, far over the cap

    def test_over_cap_is_deferred_with_a_retry_not_never(self):
        slow = {n: 200.0 for n in INC}
        built, calls, lines = self.run_builds(slow)
        self.assertEqual((built, calls), ([], []))                  # not even tried at first
        told = [ln for ln in lines if ln.startswith("index inc_lvl: ")]
        self.assertEqual(len(told), 1, lines)
        self.assertIn("> 35 s; it is tried in 6 h", told[0])
        self.assertIn("sooner if retention makes the table smaller", told[0])
        # rechecks before the retry time: nothing tried, nothing logged again
        self.clock.t += store.DEFER_RETRY_S - 1
        built, calls, lines = self.run_builds(slow)
        self.assertEqual((built, calls, lines), ([], [], []))
        # retry time: tried once each, stopped at DEFER_HARD_S, nothing half-built, next retry 6 h later
        self.clock.t += 1
        built, calls, lines = self.run_builds(slow)
        self.assertEqual(built, [])
        self.assertEqual(calls, [(n, store.DEFER_HARD_S) for n in INC])
        self.assertFalse(set(INC) & indexes(self.path))
        self.assertEqual(integrity(self.path), "ok")
        self.assertTrue(any("build stopped after 45 s" in ln and "tried again in 6 h" in ln for ln in lines), lines)
        built, calls, _l = self.run_builds(slow)
        self.assertEqual(calls, [])                                 # not again right away
        # a later retry that fits (warm cache, quiet server) builds them
        self.clock.t += store.DEFER_RETRY_S
        built, calls, _l = self.run_builds({n: 9.0 for n in INC})
        self.assertEqual(built, list(INC))
        self.assertEqual(self.w.pending, [])
        self.assertTrue(set(INC) <= indexes(self.path))

    def test_smaller_table_builds_before_the_retry_time(self):
        self.run_builds({n: 200.0 for n in INC})
        self.assertEqual(sorted(self.w.pending), sorted(INC))
        self.e.db.execute("DELETE FROM incidents WHERE id > 500")   # retention: 500 rows -> 20 s estimate
        built, calls, _l = self.run_builds({n: 1.0 for n in INC})
        self.assertEqual(built, list(INC))
