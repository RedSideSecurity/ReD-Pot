"""Time-bounded retention purge steps: each step is sized from the measured write-lock hold of the last one (Pace),
not a fixed 5,000 rows. A fixed step held the lock 1.3-3.3 s on a large database with a cold page cache.

A fake clock that advances with every deleted row stands in for a slow disk, so the hold times are deterministic:
the holds stay under the target, no orphan rows appear at any commit, and the catch-up finishes at about the rate
the "disk" allows."""
import os
import random
import sqlite3
import sys
import unittest
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rpot.console import retention as R  # noqa: E402
from test_ce102_retention import Base, iso_ago  # noqa: E402


class FakeDisk:
    """Clock + sleep of a slow disk: every DELETE on the write connection costs `cost(rows)` seconds."""

    def __init__(self, eng, per_row, fixed=0.002, jitter=None, seed=7):
        self.t, self.per_row, self.fixed, self.jitter = 1000.0, per_row, fixed, jitter
        self.rnd = random.Random(seed)
        self.slept = 0.0
        real = eng.db.execute

        def execute(sql, params=()):
            res = real(sql, params)
            if sql.lstrip()[:6].upper() == "DELETE":
                k = self.rnd.uniform(*self.jitter) if self.jitter else 1.0
                self.t += self.fixed + res.rowcount * self.per_row * k
            return res
        self.patch = mock.patch.object(eng.db, "execute", execute)

    def clock(self):
        return self.t

    def sleep(self, s):
        self.slept += s
        self.t += s


class Recorder(R.Pace):
    holds = []

    def done(self, kind, rows, dt):
        Recorder.holds.append((kind, rows, dt))
        super().done(kind, rows, dt)


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(p / 100.0 * len(xs)))]


class PaceBase(Base):
    def setUp(self):
        super().setUp()
        Recorder.holds = []
        mock.patch.object(R, "Pace", Recorder).start()

    def run_disk(self, disk, now=None):
        out = []
        with disk.patch:
            for _ in range(200):
                r = R.purge_step(self.e, now or self.now, clock=disk.clock, sleep=disk.sleep)
                out.append(r)
                if not r["backlog"]:
                    break
        return out

    def orphans(self, c):
        return c.execute("SELECT (SELECT COUNT(*) FROM events e WHERE e.incident_id IS NOT NULL AND NOT EXISTS "
                         "(SELECT 1 FROM incidents i WHERE i.id = e.incident_id)) + (SELECT COUNT(*) FROM "
                         "alert_records a WHERE a.incident_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM incidents i "
                         "WHERE i.id = a.incident_id))").fetchone()[0]


class TestPaceUnit(unittest.TestCase):
    def test_aimd_sizing(self):
        p = R.Pace(target=0.25)
        self.assertEqual(p.limit("events"), R.START_BATCH)
        p.done("events", 200, 0.05)                       # fast: grows by GROW
        self.assertEqual(p.limit("events"), 251)
        p.done("events", 251, 0.2)                        # under the target but no headroom: kept
        self.assertEqual(p.limit("events"), 251)
        p.done("events", 251, 2.0)                        # slow: down to the fit (at least halved), ceiling 251
        self.assertEqual(p.limit("events"), 31 if 31 >= R.MIN_BATCH else R.MIN_BATCH)
        for _ in range(30):
            p.done("events", p.limit("events"), 0.01)
        self.assertLessEqual(p.limit("events"), int(251 * R.CEIL_KEEP * R.CEIL_RELAX ** 30) + 1)   # stays under it
        p.done("events", 10, 0.001)                       # the end of the backlog says nothing about the rate
        size = p.limit("events")
        p.done("events", 10, 0.001)
        self.assertEqual(p.limit("events"), size)
        q = R.Pace(target=0.25)
        for _ in range(40):
            q.done("events", q.limit("events"), 1e-4)
        self.assertEqual(q.limit("events"), R.BATCH)      # never above the old fixed step
        self.assertEqual(q.limit("rollups"), R.START_BATCH)   # per kind
        q.done("rollups", 200, 9.0)
        self.assertEqual(q.limit("rollups"), R.MIN_BATCH)

    def test_yield_follows_the_hold(self):
        slept = []
        p = R.Pace(sleep=slept.append)
        p.done("events", 100, 0.2)
        p.yield_()
        p.done("events", 100, 5.0)
        p.yield_()
        p.done("events", 100, 0.0)
        p.yield_()
        self.assertEqual([round(x, 6) for x in slept], [max(R.PAUSE, 0.02), R.YIELD_MAX, R.PAUSE])


class TestHoldsUnderTarget(PaceBase):
    def check_holds(self, per_row, jitter=None):
        self.add_events(40, 15000)
        self.add_events(1, 100)
        disk = FakeDisk(self.e, per_row, jitter=jitter)
        r = self.run_disk(disk)
        self.assertFalse(r[-1]["backlog"])
        self.assertEqual(self.n("events"), 100)
        ev = [dt for k, n, dt in Recorder.holds if k == "events" and n > 0]
        self.assertGreater(len(ev), 10)
        self.assertLessEqual(max(ev), 1.0)
        self.assertLessEqual(pct(ev, 99), 0.5)
        return ev, disk

    def test_slow_disk(self):
        # 1 ms per row (QA's vm1 measured 0.26-0.66 ms): a fixed 5,000-row step would hold 5 s
        ev, _disk = self.check_holds(0.001)
        self.assertTrue(all(dt <= R.HOLD_TARGET * 1.2 for dt in ev[3:]))

    def test_slow_disk_with_cold_cache_spikes(self):
        self.check_holds(0.0004, jitter=(0.5, 2.5))

    @pytest.mark.slow
    def test_superlinear_cliff(self):
        # lab (1M events, 512 MiB): 200 rows 25 ms, 1,000 rows 1.2 s. Here: 0.1 ms a row, +0.6 s past 400 rows
        self.add_events(40, 40000)
        disk = FakeDisk(self.e, 0.0001)
        base = disk.patch.new

        def execute(sql, params=()):
            res = base(sql, params)
            if sql.lstrip()[:6].upper() == "DELETE" and res.rowcount > 400:
                disk.t += 0.6
            return res
        disk.patch = mock.patch.object(self.e.db, "execute", execute)
        t0 = disk.t
        self.run_disk(disk)
        self.assertEqual(self.n("events"), 0)
        ev = [dt for k, n, dt in Recorder.holds if k == "events" and n > 0]
        self.assertLessEqual(max(ev), 1.0)
        self.assertLessEqual(sum(1 for dt in ev if dt > R.HOLD_TARGET), max(3, len(ev) // 100))   # rare probes
        self.assertGreater(40000 / (disk.t - t0), 0.5 / 0.0001 / 1.3)   # >= half the rate under the cliff

    def test_fast_disk_reaches_the_cap(self):
        self.add_events(40, 30000)
        disk = FakeDisk(self.e, 1e-6)
        self.run_disk(disk)
        self.assertEqual(self.n("events"), 0)
        sizes = [n for k, n, _dt in Recorder.holds if k == "events"]
        self.assertIn(R.BATCH, sizes)
        self.assertLessEqual(len(sizes), 25)                  # 200 x 1.25^n up to 5,000, then 5,000 a step

    def test_lock_wait_is_not_counted(self):
        self.add_events(40, 3000)
        disk = FakeDisk(self.e, 1e-5)
        lock = self.e.lock

        class Slow:                                           # ingest holds the lock for 3 s before each step
            depth = 0

            def __enter__(s):
                if not Slow.depth:
                    disk.t += 3.0
                Slow.depth += 1
                return lock.__enter__()

            def __exit__(s, *a):
                Slow.depth -= 1
                return lock.__exit__(*a)
        with mock.patch.object(self.e, "lock", Slow()):
            self.run_disk(disk)
        self.assertEqual(self.n("events"), 0)
        self.assertTrue(all(dt < 0.1 for k, _n, dt in Recorder.holds))


class TestConsistency(PaceBase):
    @pytest.mark.slow
    def test_no_orphans_at_any_commit(self):
        for i in range(60):
            iid = self.add_incident(400, 3, src=f"45.5.0.{i}")
            self.add_events(5, 40 + (1500 if i % 20 == 0 else 0), incident=iid)   # some exceed a step
            self.add_alert(10, iid)
            self.add_alert(5, iid)
        for i in range(40):
            iid = self.add_incident(40, 2, src=f"45.6.0.{i}")                       # untouched low level
            self.add_events(40, 30, incident=iid)
        kept = self.add_incident(10, 4, src="45.7.0.1")
        self.add_events(10, 50, incident=kept)
        self.add_alert(10, kept)
        self.add_events(40, 2000)
        reader = sqlite3.connect(self.path, isolation_level=None)
        self.addCleanup(reader.close)
        seen = []
        disk = FakeDisk(self.e, 0.0008, jitter=(0.5, 2.0))
        inner = disk.patch.new

        def execute(sql, params=()):
            res = inner(sql, params)
            if sql.strip().upper() == "COMMIT":
                seen.append(self.orphans(reader))
            return res
        disk.patch = mock.patch.object(self.e.db, "execute", execute)
        self.run_disk(disk)
        self.assertGreater(len(seen), 20)
        self.assertEqual(set(seen), {0})
        self.assertEqual({x[0] for x in self.sql("SELECT id FROM incidents")}, {kept})
        self.assertEqual((self.n("events"), self.n("alert_records")), (50, 1))
        self.assertLessEqual(max(dt for _k, _n, dt in Recorder.holds), 1.0)

    def test_set_over_the_cap_whose_first_incident_is_empty_still_progresses(self):
        cuts = R.Policy(30, 90, 365).cuts(self.now)
        empty = self.add_incident(400, 3, src="45.9.0.1")         # no rows left
        full = []
        for i in range(3):
            full.append(self.add_incident(400, 3, src=f"45.9.1.{i}"))
            self.add_events(5, 40, incident=full[-1])
        ids, out = [empty] + full, []
        for _ in range(20):                                       # before the fix: (0, True) forever
            out.append(R._delete_incidents(self.e, ids, cuts, True, 50))
            if out[-1] == (0, False):
                break
        self.assertEqual(out[-1], (0, False))
        self.assertTrue(all(n > 0 for n, _m in out[:-1]))
        self.assertTrue(all(n <= 50 + 3 for n, _m in out))       # never more than the cap of rows (+ incidents)
        self.assertEqual((self.n("incidents"), self.n("events")), (0, 0))

    def test_walk_without_inc_lvl_is_paced_too(self):
        for i in range(30):
            iid = self.add_incident(400, 3, src=f"45.8.0.{i}")
            self.add_events(5, 200, incident=iid)
        self.e.db.execute("DROP INDEX inc_lvl")
        disk = FakeDisk(self.e, 0.002)
        self.run_disk(disk)
        self.assertEqual((self.n("incidents"), self.n("events")), (0, 0))
        inc = [(n, dt) for k, n, dt in Recorder.holds if k == "incidents" and n > 0]
        self.assertGreater(len(inc), 5)
        self.assertLessEqual(max(dt for _n, dt in inc), 1.0)
        self.assertGreater(disk.slept, 0)                     # the walk yields between its transactions


class TestCatchUp(PaceBase):
    def test_catch_up_completes_at_the_disk_rate(self):
        per_row = 0.0005
        self.add_events(40, 20000)
        self.add_events(1, 200)
        disk = FakeDisk(self.e, per_row)
        t0 = disk.t
        with mock.patch.object(R, "RUN_ROWS", 7000):        # several runs: backlog mode engages and clears
            r = self.run_disk(disk)
        self.assertTrue(r[0]["backlog"])
        self.assertFalse(r[-1]["backlog"])
        self.assertEqual(self.n("events", "ts < ?", iso_ago(self.now, 30)), 0)
        self.assertEqual(self.n("events"), 200)
        busy = disk.t - t0
        ideal = 20000 * per_row
        self.assertLess(busy, ideal * 1.35)                   # step overhead + lock yields <= 35 %
        self.assertGreater(disk.slept, 0)


class TestQueryPlans(Base):
    """The paced statements seek an index; none scans events / incidents / alert_records / hosts per step."""

    def plan(self, sql, args):
        return " | ".join(r[3] for r in self.e.db.execute("EXPLAIN QUERY PLAN " + sql, args).fetchall())

    def test_plans(self):
        cuts = R.Policy(7, 90, 365).cuts(self.now)
        checks = [
            ("DELETE FROM events WHERE id IN (SELECT id FROM events INDEXED BY ev_ts WHERE ts < ? LIMIT ?)",
             (cuts["events"], 10), "ev_ts"),
            ("DELETE FROM alert_records WHERE id IN (SELECT id FROM alert_records INDEXED BY ar_ts WHERE ts < ? "
             "LIMIT ?)", (cuts["alerts"], 10), "ar_ts"),
            ("DELETE FROM events WHERE id IN (SELECT id FROM events WHERE incident_id = ? LIMIT ?)", (1, 10), "ev_inc"),
            ("DELETE FROM events WHERE incident_id IN (?,?)", (1, 2), "ev_inc"),
            ("DELETE FROM alert_records WHERE incident_id IN (?,?)", (1, 2), "ar_inc"),
            ("DELETE FROM hosts WHERE rowid IN (SELECT rowid FROM hosts INDEXED BY hosts_last WHERE last_ts < ? AND "
             "NOT EXISTS (SELECT 1 FROM incidents i WHERE i.src_ip = hosts.ip) LIMIT ?)", (cuts["incidents"], 10),
             "hosts_last"),
        ]
        from rpot.console import rollup
        for t, sql, args in rollup.purge_statements(R.rollup.cuts_for(self.now, 7, 365), 10):
            if t != "bait_use":                               # (token, d) key: a small table, read whole
                checks.append((sql, args, f"SEARCH {t} USING PRIMARY KEY"))
        for sql, args, idx in checks:
            p = self.plan(sql, args)
            self.assertIn(idx, p, sql)
            for t in ("events", "incidents", "alert_records", "hosts", "i"):
                self.assertNotRegex(p, rf"\bSCAN {t}\b", sql)


if __name__ == "__main__":
    unittest.main()
