"""RC-84 (QA N-5, D-294): a one-day export on a 4-week DB (545k incidents) took 43-48 s, also for an empty day.

The incident range of the export is `first_ts < end AND last_ts >= start` (overlap with the day). Until RC-75 the
deferred inc_first(first_ts) was never built on a big DB, so the statement was one sequential table scan (5-7 s).
Once RC-75 built it, SQLite chose `SEARCH USING INDEX inc_first (first_ts<?)`: for a recent day that range is every
incident, each read as a random table row. Now the range is read on inc_span(last_ts, first_ts) (last_ts >= start
bounds the scan, first_ts < end is tested on the index entry) and first_ts is kept out of the index choice, so an
existing inc_first is never used and, before inc_span is built, the statement is the 1.0.1 table scan again.
"""
import os
import sqlite3
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rpot.console import export as X  # noqa: E402
from rpot.console import store  # noqa: E402
from test_ce102_store import Tmp, indexes, make_101_db  # noqa: E402

DAYS = 28
END = datetime(2026, 12, 14, tzinfo=timezone.utc)
N_INC = 6000


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


class Recorder:
    """Read connection proxy that records every statement export.stats / export._pieces run."""

    def __init__(self, conn):
        self.conn, self.sql = conn, []

    def execute(self, sql, params=()):
        self.sql.append((sql, params))
        return self.conn.execute(sql, params)


def export_statements(conn, d):
    rng = X.day_range(d, d)
    rec = Recorder(conn)
    st = X.stats(rec, rng)
    body = "".join(X._pieces(rec, rng, X.build_meta(d, d, st)))
    return [(s, p) for s, p in rec.sql if "FROM incidents" in s], st, body


def plan(conn, sql, params):
    return [r[-1] for r in conn.execute("EXPLAIN QUERY PLAN " + sql, params)]


def vm_steps(conn, sql, params, n=100):
    """SQLite VM steps (in units of n) of one statement: an operation count, not a wall-clock time."""
    steps = [0]

    def tick():
        steps[0] += 1
        return 0
    conn.set_progress_handler(tick, n)
    try:
        conn.execute(sql, params).fetchall()
    finally:
        conn.set_progress_handler(None, n)
    return steps[0] * n


class Seeded(Tmp):
    """A 1.0.1 DB (update path) with N_INC incidents spread over DAYS days ending at END: most short, some spanning
    days, a few open for weeks; the last day before END has no incident (the QA 'empty recent day')."""

    def seed(self):
        make_101_db(self.path, events=0, incidents=0, hosts=0, alerts=0, health=0)
        c = sqlite3.connect(self.path, isolation_level=None)
        t0 = END - timedelta(days=DAYS)
        quiet = END - timedelta(days=1)
        rows = []
        for i in range(N_INC):
            first = t0 + timedelta(seconds=i * (DAYS - 1) * 86400 // N_INC)
            span = timedelta(minutes=i % 50) if i % 97 else timedelta(days=i % 9)
            last = min(first + span, quiet - timedelta(seconds=1))
            rows.append((f"45.{i % 250}.{i // 250 % 250}.1", iso(first), iso(last), 1 + i % 5))
        rows.append(("203.0.113.9", iso(t0), iso(quiet - timedelta(hours=2)), 4))      # open for ~4 weeks
        c.execute("BEGIN")
        c.executemany("INSERT INTO incidents(src_ip, first_ts, last_ts, level, title, sensors, count) "
                      "VALUES(?,?,?,?,'t','[\"FS01\"]',1)", rows)
        c.execute("COMMIT")
        c.close()

    def init_store(self, inline_max=None):
        e = self.shared()
        p = [mock.patch("builtins.print")]
        if inline_max is not None:
            p.append(mock.patch.object(store, "INDEX_INLINE_MAX", inline_max))
        for x in p:
            x.start()
        try:
            plan_ = store.init(e.db)
        finally:
            for x in p:
                x.stop()
        return e, plan_

    def snapshot(self):
        conn = X.open_snapshot(self.path)
        self._open.append(conn)
        return conn


class TestPlan(Seeded):
    def setUp(self):
        super().setUp()
        self.seed()

    def test_update_from_101_builds_inc_span_and_export_uses_it(self):
        _e, p = self.init_store()
        self.assertEqual(p.deferred, [])
        names = indexes(self.path)
        self.assertIn("inc_span", names)
        self.assertNotIn("inc_first", names)
        conn = self.snapshot()
        stmts, _st, _b = export_statements(conn, END.date() - timedelta(days=1))
        self.assertEqual(len(stmts), 2, stmts)                  # stats count + the incident rows
        for sql, params in stmts:
            self.assertEqual(plan(conn, sql, params)[0], "SEARCH incidents USING INDEX inc_span (last_ts>?)", sql)

    def test_existing_inc_first_is_not_chosen(self):
        """A DB that already has the 1.0.2 RC inc_first (lab / QA installs): the export still reads inc_span."""
        self.init_store()
        c = sqlite3.connect(self.path)
        c.execute("CREATE INDEX inc_first ON incidents(first_ts)")
        c.close()
        conn = self.snapshot()
        for d in (END.date() - timedelta(days=1), END.date() - timedelta(days=DAYS)):
            stmts, _st, _b = export_statements(conn, d)
            for sql, params in stmts:
                pl = " ".join(plan(conn, sql, params))
                self.assertIn("USING INDEX inc_span (last_ts>?)", pl, sql)
                self.assertNotIn("inc_first", pl, sql)

    def test_before_the_deferred_build_it_is_one_table_scan(self):
        """Big DB right after the update: inc_span is deferred. The export is the 1.0.1 table scan, never an
        index range that reads every row at random (the N-5 plan), even when inc_first exists."""
        _e, p = self.init_store(inline_max=100)
        self.assertIn("inc_span", p.deferred)
        c = sqlite3.connect(self.path)
        c.execute("CREATE INDEX inc_first ON incidents(first_ts)")
        c.close()
        conn = self.snapshot()
        stmts, _st, _b = export_statements(conn, END.date() - timedelta(days=1))
        for sql, params in stmts:
            pl = plan(conn, sql, params)
            self.assertEqual(pl[0], "SCAN incidents", (sql, pl))

    def test_empty_recent_day_reads_a_bounded_range(self):
        """Operation count, not time: the empty last day reads only the index entries with last_ts >= start
        (here: the one long incident ending in the window is excluded, none qualify), not the N_INC incidents."""
        self.init_store()
        conn = self.snapshot()
        d = END.date() - timedelta(days=1)
        stmts, st, body = export_statements(conn, d)
        self.assertEqual(st["incidents"], 0)
        self.assertIn('"incidents":[]', body)
        steps = [vm_steps(conn, s, p) for s, p in stmts]
        self.assertTrue(all(s < 500 for s in steps), steps)
        # the same statements on the old index choice visit every incident: >= 10x more work (here ~100x)
        c = sqlite3.connect(self.path)
        c.execute("CREATE INDEX inc_first ON incidents(first_ts)")
        c.close()
        raw = sqlite3.connect(X.ro_uri(self.path), uri=True)
        self._open.append(raw)
        start, end = X.day_range(d, d)
        old = vm_steps(raw, "SELECT * FROM incidents WHERE first_ts < ? AND last_ts >= ? ORDER BY first_ts, id",
                       (end, start))
        self.assertIn("inc_first", " ".join(plan(raw, "SELECT * FROM incidents WHERE first_ts < ? AND last_ts >= ? "
                                                      "ORDER BY first_ts, id", (end, start))))
        self.assertGreater(old, 10 * max(steps), (old, steps))
        self.assertGreater(old, N_INC)


class TestOtherReadersKeepTheirPlans(Seeded):
    """inc_span adds a last_ts index: the purge and the 1.0.1 incident list must keep their index (no plan change)."""

    def test_no_other_statement_moves_to_inc_span(self):
        from rpot.console import retention
        self.seed()
        self.init_store()
        conn = self.snapshot()
        ids = (1, 2, 3, 4, 5)
        q = ",".join("?" * len(ids))
        stmts = [(f"SELECT id FROM incidents WHERE level = ? AND {retention._expired_sql(lvl)[0]} AND id IN ({q})",
                  (lvl,) + ("2026-11-20T00:00:00.000Z",) * (2 if lvl <= retention.LOW_LEVEL else 1) + ids)
                 for lvl in (1, 4)]
        stmts.append(("SELECT * FROM incidents WHERE last_ts>=? AND level>=? ORDER BY level DESC, last_ts DESC LIMIT ?",
                      ("2026-12-01T00:00:00.000Z", 1, 300)))
        for sql, params in stmts:
            pl = " ".join(plan(conn, sql, params))
            self.assertIn("inc_lvl", pl, sql)
            self.assertNotIn("inc_span", pl, sql)


class TestOverlapSemantics(Seeded):
    """Day boundaries: an incident belongs to day [start, end) when first_ts < end and last_ts >= start."""
    D = date(2026, 12, 10)

    def setUp(self):
        super().setUp()
        self.seed()
        start, end = X.day_range(self.D, self.D)
        self.start, self.end = start, end
        s = datetime.fromisoformat(start.replace("Z", "+00:00"))
        e = datetime.fromisoformat(end.replace("Z", "+00:00"))
        ms = timedelta(milliseconds=1)
        self.cases = {          # src -> (first, last, expected in the day)
            "192.0.2.1": (s - timedelta(hours=3), s - ms, False),       # ends 1 ms before the day
            "192.0.2.2": (s - timedelta(hours=3), s, True),             # ends exactly at start
            "192.0.2.3": (s, s, True),                                  # single instant at start
            "192.0.2.4": (e - ms, e + timedelta(hours=1), True),        # starts 1 ms before end
            "192.0.2.5": (e, e + timedelta(hours=1), False),            # starts exactly at end
            "192.0.2.6": (s - timedelta(days=20), e + timedelta(days=2), True),   # spans the whole day
            "192.0.2.7": (s + timedelta(hours=5), s + timedelta(hours=6), True),  # inside
            "192.0.2.8": (e + ms, e + timedelta(days=1), False),        # after
            "192.0.2.9": (s + timedelta(hours=5), s + timedelta(hours=5), True),  # same first_ts as .7, higher id
        }
        c = sqlite3.connect(self.path, isolation_level=None)
        for src, (f, la, _x) in self.cases.items():
            c.execute("INSERT INTO incidents(src_ip, first_ts, last_ts, level, title, sensors, count) "
                      "VALUES(?,?,?,3,'t','[]',1)", (src, iso(f), iso(la)))
        c.close()

    def expected(self):
        """Brute force in Python over every row, ordered by (first_ts, id)."""
        c = sqlite3.connect(self.path)
        try:
            rows = c.execute("SELECT id, src_ip, first_ts, last_ts FROM incidents").fetchall()
        finally:
            c.close()
        return [r[0] for r in sorted((r for r in rows if r[2] < self.end and r[3] >= self.start),
                                     key=lambda r: (r[2], r[0]))]

    def check(self):
        conn = self.snapshot()
        stmts, st, body = export_statements(conn, self.D)
        got = [r["id"] for r in conn.execute(*stmts[1])]
        want = self.expected()
        self.assertEqual(got, want)
        self.assertEqual(st["incidents"], len(want))
        srcs = {r["src_ip"] for r in conn.execute(*stmts[1])}
        for src, (_f, _l, inside) in self.cases.items():
            self.assertEqual(src in srcs, inside, src)
        self.assertIn('"complete":true', body)
        self.assertGreater(len(want), len(self.cases) - 3)      # the seeded rows of that day are there too
        return stmts, conn

    def test_with_inc_span(self):
        self.init_store()
        stmts, conn = self.check()
        self.assertIn("inc_span", plan(conn, *stmts[1])[0])

    def test_without_inc_span(self):
        self.init_store(inline_max=100)
        stmts, conn = self.check()
        self.assertEqual(plan(conn, *stmts[1])[0], "SCAN incidents")

    def test_multi_day_range(self):
        self.init_store()
        conn = self.snapshot()
        d1, d2 = self.D - timedelta(days=6), self.D
        rng = X.day_range(d1, d2)
        rec = Recorder(conn)
        st = X.stats(rec, rng)
        list(X._pieces(rec, rng, X.build_meta(d1, d2, st)))
        sql, params = [x for x in rec.sql if "FROM incidents" in x[0]][1]
        got = [r["id"] for r in conn.execute(sql, params)]
        c = sqlite3.connect(self.path)
        rows = c.execute("SELECT id, first_ts, last_ts FROM incidents").fetchall()
        c.close()
        want = [r[0] for r in sorted((r for r in rows if r[1] < rng[1] and r[2] >= rng[0]), key=lambda r: (r[1], r[0]))]
        self.assertEqual(got, want)
        self.assertEqual(st["incidents"], len(want))


if __name__ == "__main__":
    unittest.main()
