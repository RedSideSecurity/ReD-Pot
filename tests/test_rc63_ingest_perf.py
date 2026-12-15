"""RC-63 (D-257): ingest cost on a big database. Operation counts only (statements, WAL frames), no wall-clock asserts.

F5  id high-water marks cached (store.next_id): no ce_meta / MAX(rowid) probe per insert
F4  rollups: pair-key sets (a new key = one INSERT), ru_pair_d folded hourly (compact_step) instead of per commit
F3  incidents / hosts last_ts written at most every LTS_EVERY s per row (deferred values, flushed + at shutdown)
F1  console group commit: one transaction for many decoy batches, one SAVEPOINT per request (all or nothing each)
"""
import json
import os
import sqlite3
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
from rpot.console import engine as eng_mod, rollup, store  # noqa: E402
from rpot.console.engine import Engine  # noqa: E402
from rpot.console.groupcommit import GroupCommit, _Req  # noqa: E402
from test_rc46_ingest import corpus, dump, mk, SENSORS  # noqa: E402
from test_unit import mkcfg, FS  # noqa: E402


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


_BASE = []


def at(sec):
    """ISO ts `sec` (0..200) seconds after a base about 10 min ago: inside the console's accepted clock window (15 min
    past) and inside one UTC hour, so every test event of a run falls in the same hourly bucket."""
    if not _BASE:
        b = (datetime.now(timezone.utc) - timedelta(seconds=600)).replace(microsecond=0)     # stored to the second
        nxt = (b + timedelta(seconds=200)).replace(minute=0, second=0, microsecond=0)
        _BASE.append(nxt if nxt > b else b)
    return iso(_BASE[0] + timedelta(seconds=sec))


def wal_frames(path):
    try:
        return max(0, (os.path.getsize(path + "-wal") - 32) // (4096 + 24))
    except OSError:
        return 0


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = mkcfg(self.tmp.name)
        self.path = os.path.join(self.tmp.name, "t.db")
        self.e = Engine(self.cfg, self.path)

    def tearDown(self):
        self.e.committer.stop(wait=2)
        self.e.db.close()
        self.tmp.cleanup()

    def trace(self, fn):
        seen = []
        self.e.db.set_trace_callback(seen.append)
        try:
            r = fn()
        finally:
            self.e.db.set_trace_callback(None)
        return r, seen

    def q(self, sql, *a):
        return self.e.db.execute(sql, a).fetchall()


# ---------------------------------------------------------------------------------------------- F5
class TestHiCache(Base):
    def test_no_probe_per_insert_after_the_first(self):
        self.e.ingest([mk("auth.failed", "45.1.0.1", "FS01", at(1))])
        _, seen = self.trace(lambda: self.e.ingest([mk("auth.failed", "45.1.0.%d" % i, "FS01", at(2)) for i in range(2, 12)]))
        self.assertFalse([x for x in seen if "FROM ce_meta" in x], seen)
        self.assertFalse([x for x in seen if "MAX(rowid)" in x], seen)

    def test_purge_and_rollback_drop_the_cache_no_id_reuse(self):
        self.e.ingest([mk("auth.failed", "45.1.1.%d" % i, "FS01", at(1)) for i in range(3)])
        top = self.q("SELECT MAX(id) FROM incidents")[0][0]
        with self.e.lock:                                   # retention: raise the mark, delete the newest incident
            self.e.db.execute("BEGIN")
            store.raise_hi(self.e.db, "incidents")
            self.e.db.execute("DELETE FROM incidents WHERE id=?", (top,))
            self.e.db.execute("COMMIT")
        with self.e.lock:                                   # an insert that is rolled back
            self.e.db.execute("BEGIN")
            nid = store.next_id(self.e.db, "incidents")
            self.assertEqual(nid, top + 1)
            self.e.db.execute("INSERT INTO incidents(id, src_ip) VALUES(?, 'x')", (nid,))
            self.assertIsNone(store.next_id(self.e.db, "incidents"))     # MAX(id) is above the mark now ...
            self.e.db.execute("ROLLBACK")                                 # ... until the rollback
            self.assertEqual(self.e.db.hi_cache, {})
        self.e.ingest([mk("auth.failed", "45.1.2.1", "FS01", at(2))])
        new = self.q("SELECT id FROM incidents WHERE src_ip='45.1.2.1'")[0][0]
        self.assertEqual(new, top + 1)                      # the purged id is never handed out again

    def test_delete_by_another_connection_drops_the_cache(self):
        self.e.ingest([mk("auth.failed", "45.1.3.%d" % i, "FS01", at(1)) for i in range(3)])
        top = self.q("SELECT MAX(id) FROM incidents")[0][0]
        with self.e.lock:
            self.e.db.execute("BEGIN")
            store.raise_hi(self.e.db, "incidents")
            self.e.db.execute("COMMIT")
        self.e.ingest([mk("auth.failed", "45.1.3.9", "FS01", at(2))])          # cache: MAX(id) >= mark
        self.assertTrue(self.e.db.hi_cache.get("incidents"))
        c = sqlite3.connect(self.path, isolation_level=None)                  # a tool deletes the newest rows
        c.execute("DELETE FROM incidents WHERE id > ?", (top - 1,))
        c.close()
        self.e.ingest([mk("auth.failed", "45.1.4.1", "FS01", at(3))])
        # the marked id `top` is not handed out again (a stale cache would let SQLite pick MAX(id) + 1 = top)
        self.assertEqual(self.q("SELECT id FROM incidents WHERE src_ip='45.1.4.1'")[0][0], top + 1)


# ---------------------------------------------------------------------------------------------- F4
class TestPairs(Base):
    def test_new_key_one_insert_known_key_one_update_no_daily_write(self):
        st = self.e.ru_state
        h = rollup.ts_hour(at(0))
        with self.e.lock:
            store.meta_set(self.e.db, "ru_pd_mark", h)      # this hour is folded later by the compaction
        st.reset()
        self.e.ingest([mk("auth.failed", "45.2.0.1", "FS01", at(1))])          # loads the hour's keys
        _, seen = self.trace(lambda: self.e.ingest([mk("auth.failed", "45.2.0.2", "FS01", at(2)),
                                                    mk("auth.failed", "45.2.0.1", "FS01", at(3))]))
        upd = [x for x in seen if x.startswith("UPDATE ru_pair_h")]
        ins = [x for x in seen if x.startswith("INSERT INTO ru_pair_h")]
        self.assertEqual((len(upd), len(ins)), (1, 1), seen)                 # no UPDATE miss for the new key
        self.assertFalse([x for x in seen if "ru_pair_d" in x], seen)
        self.assertEqual(self.q("SELECT COUNT(*) FROM ru_pair_d")[0][0], 0)

    def _daily(self, now):
        return {(r["src_ip"], r["n"]) for r in rollup.sources(self.e.db, int(now - 7 * 86400), now, 1)[0]}

    def test_compaction_moves_the_hour_once_readers_see_the_same(self):
        now = time.time()
        h = int(now) - int(now) % 3600 - 3 * 3600                    # three hours ago: complete
        with self.e.lock:
            store.meta_set(self.e.db, "ru_pd_mark", h)
        self.e.ru_state.reset()
        old = lambda s: rollup.iso(h + s)                             # noqa: E731

        def add(evs):           # rows of an old hour (ingest would restamp them): the rollup writer directly
            acc = rollup.Acc(self.e.ru_state)
            for src, sensor, ts in evs:
                acc.add({"ts": ts, "sensor": sensor, "type": "auth.failed", "src_ip": src}, 3, True)
            with self.e.lock:
                self.e.db.execute("BEGIN")
                acc.flush(self.e.db)
                self.e.db.execute("COMMIT")
        add([("45.3.0.1", "FS01", old(10)), ("45.3.0.1", "FS01", old(20)), ("45.3.0.2", "WEB01", old(30))])
        add([("45.3.0.1", "FS01", rollup.iso(int(now) - int(now) % 3600 + 1))])      # this hour (never due yet)
        self.assertEqual(self.q("SELECT COUNT(*) FROM ru_pair_d")[0][0], 0)
        before = self._daily(now)
        self.assertEqual(before, {("45.3.0.1", 3), ("45.3.0.2", 1)})          # union of daily + unfolded hours
        with self.e.lock:
            moved = sum(rollup.compact_step(self.e.db, self.e.ru_state, now) for _ in range(5))
        self.assertGreaterEqual(moved, 1)
        mark = store.meta_get(self.e.db, "ru_pd_mark")
        self.assertEqual(mark, int(now - rollup.COMPACT_GRACE_S) - int(now - rollup.COMPACT_GRACE_S) % 3600)
        self.assertEqual(self._daily(now), before)                            # nothing counted twice or lost
        self.assertEqual(self.q("SELECT SUM(n) FROM ru_pair_d")[0][0], 3)    # the old hour only
        # a late event in the folded hour goes to the daily row at once
        add([("45.3.0.2", "WEB01", old(40))])
        self.assertEqual(self._daily(now), {("45.3.0.1", 3), ("45.3.0.2", 2)})
        with self.e.lock:                                                     # compaction again: no double count
            rollup.compact_step(self.e.db, self.e.ru_state, now + 3600)
        self.assertEqual(self._daily(now + 3600), {("45.3.0.1", 3), ("45.3.0.2", 2)})
        path = self.e.attack_path("45.3.0.1", hours=24 * 7)
        self.assertEqual([p["sensor"] for p in path], ["FS01"])

    def test_purge_keeps_unfolded_hours(self):
        h = int(time.time()) // 3600 * 3600 - 60 * 3600                     # past the 49 h hourly retention
        with self.e.lock:
            store.meta_set(self.e.db, "ru_pd_mark", h)
            self.e.db.execute("INSERT INTO ru_pair_h(h, src_ip, sensor, n) VALUES(?, '45.4.0.1', 'FS01', 1)", (h,))
            self.e.db.execute("INSERT INTO ru_pair_h(h, src_ip, sensor, n) VALUES(?, '45.4.0.2', 'FS01', 1)", (h - 3600,))
        self.e.ru_state.reset()
        with self.e.lock:
            while rollup.purge(self.e.db, self.e.ru_cuts(), 100):
                pass
        self.assertEqual([r[0] for r in self.q("SELECT src_ip FROM ru_pair_h")], ["45.4.0.1"])
        with self.e.lock:
            while rollup.compact_step(self.e.db, self.e.ru_state):
                pass
        self.assertEqual([tuple(r) for r in self.q("SELECT src_ip, n FROM ru_pair_d")], [("45.4.0.1", 1)])

    def test_init_mark(self):
        db = sqlite3.connect(":memory:")
        db.executescript(store.SCHEMA)
        rollup.init_schema(db)
        now = 1_700_000_000 + 1800
        h0 = now - now % 3600
        rollup.init_mark(db, now)
        self.assertEqual(store.meta_get(db, "ru_pd_mark"), h0)               # fresh: this hour is compacted later
        db.execute("DELETE FROM ce_meta")
        db.execute("INSERT INTO ru_pair_h(h, src_ip, sensor, n) VALUES(?, 'x', 'y', 1)", (h0,))
        rollup.init_mark(db, now)
        self.assertEqual(store.meta_get(db, "ru_pd_mark"), h0 + 3600)        # an older build wrote it daily too


# ---------------------------------------------------------------------------------------------- F3
class TestLastTs(Base):
    def setUp(self):
        super().setUp()
        self.e.lts.on = True                    # as while the writer thread runs

    def test_within_60s_last_ts_not_written_exact_value_kept_and_flushed(self):
        src = "10.5.0.1"
        self.e.ingest([mk("auth.failed", src, "FS01", at(0))])
        _, seen = self.trace(lambda: self.e.ingest([mk("auth.failed", src, "FS01", at(20))]))
        upd = [x for x in seen if x.startswith("UPDATE incidents")]
        self.assertEqual(len(upd), 1)
        self.assertNotIn("last_ts", upd[0])
        self.assertNotRegex(upd[0], r"[ ,]level=")
        self.assertFalse([x for x in seen if x.startswith("UPDATE hosts")], seen)     # nothing else changed
        self.assertEqual(self.q("SELECT last_ts FROM incidents WHERE src_ip=?", src)[0][0], at(0))
        self.assertEqual(self.q("SELECT count FROM incidents WHERE src_ip=?", src)[0][0], 2)
        self.assertEqual(self.e.lts.get(("h", src)), at(20))
        # the next batch sees the exact value (incident gap rule) and a value >= 60 s newer is written at once
        _, seen = self.trace(lambda: self.e.ingest([mk("auth.failed", src, "FS01", at(70))]))
        upd = [x for x in seen if x.startswith("UPDATE incidents")]
        self.assertIn("last_ts", upd[0])
        self.assertEqual(self.q("SELECT last_ts FROM incidents WHERE src_ip=?", src)[0][0], at(70))
        self.assertIsNone(self.e.lts.get(("i", self.q("SELECT id FROM incidents WHERE src_ip=?", src)[0][0])))
        self.e.ingest([mk("auth.failed", src, "FS01", at(80))])
        self.assertEqual(self.e.flush_all_last_ts(), 2)                    # incident + host
        self.assertEqual(self.q("SELECT last_ts FROM incidents WHERE src_ip=?", src)[0][0], at(80))
        self.assertEqual(self.q("SELECT last_ts FROM hosts WHERE ip=?", src)[0][0], at(80))
        self.assertEqual(self.e.lts.committed, {})

    def test_flush_never_moves_last_ts_back(self):
        src = "10.5.0.2"
        self.e.ingest([mk("auth.failed", src, "FS01", at(0))])
        self.e.ingest([mk("auth.failed", src, "FS01", at(10))])
        with self.e.lock:
            self.e.db.execute("UPDATE incidents SET last_ts=? WHERE src_ip=?", (at(30), src))
        self.e.flush_all_last_ts()
        self.assertEqual(self.q("SELECT last_ts FROM incidents WHERE src_ip=?", src)[0][0], at(30))

    def test_index_pages_saved(self):
        """WAL frames of 40 one-event batches on 20 hot sources: deferral writes fewer pages (no wall clock)."""
        def run(on):
            tmp = tempfile.mkdtemp(dir=self.tmp.name)
            e = Engine(self.cfg, os.path.join(tmp, "p.db"))
            e.lts.on = on
            with e.lock:
                e.db.execute("PRAGMA wal_autocheckpoint=0")
            # a filled incidents / hosts table so the hot rows sit in different index leaves
            with e.lock:
                e.db.execute("BEGIN")
                e.db.executemany("INSERT INTO hosts(ip, first_ts, last_ts, max_level, internal, names) "
                                 "VALUES(?,?,?,3,1,'{}')", [("10.9.%d.%d" % (i // 250, i % 250), at(0), at(90))
                                                           for i in range(5000)])
                e.db.executemany("INSERT INTO incidents(src_ip, first_ts, last_ts, level, title, status, sensors, "
                                 "count) VALUES(?,?,?,3,'t','open','[\"FS01\"]',1)",
                                 [("10.9.%d.%d" % (i // 250, i % 250), at(0), at(90)) for i in range(5000)])
                e.db.execute("COMMIT")
                e.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            srcs = ["10.9.%d.%d" % (i * 13 // 250, i * 13 % 250) for i in range(20)]
            f0 = wal_frames(e.db_path)
            for k in range(40):
                e.ingest([mk("auth.failed", srcs[k % 20], "FS01", at(100 + k))])
            n = wal_frames(e.db_path) - f0
            e.db.close()
            return n
        off, on = run(False), run(True)
        print(f"\n[RC-63 F3] WAL frames for 40 one-event batches: last_ts written {off}, deferred {on}")
        self.assertLessEqual(on, off - 2 * 40)          # at least two index pages less per batch

    def test_golden_replay_with_deferral_matches_101_after_flush(self):
        self._gap = (eng_mod.INCIDENT_GAP, ref.INCIDENT_GAP)
        eng_mod.INCIDENT_GAP = ref.INCIDENT_GAP = 30
        try:
            batches = corpus(self.cfg)
            old = ref.Engine(self.cfg, os.path.join(self.tmp.name, "old.db"))
            new = Engine(self.cfg, os.path.join(self.tmp.name, "new.db"))
            new.lts.on = True
            deferred = 0
            for b in batches:
                self.assertEqual(old.ingest(json.loads(json.dumps(b))), new.ingest(json.loads(json.dumps(b))))
                deferred = max(deferred, len(new.lts.committed))
            self.assertGreater(deferred, 0)                         # the deferral was really used
            new.shutdown()                                          # writes every deferred value
            a, b = dump(old.db), dump(new.db)
            for k in ("incidents", "hosts", "events", "alerts"):
                self.assertEqual(a[k], b[k], k)
            old.db.close()
            new.db.close()
        finally:
            eng_mod.INCIDENT_GAP, ref.INCIDENT_GAP = self._gap


# ---------------------------------------------------------------------------------------------- F1
class TestGroupCommit(Base):
    def reqs(self, *batches):
        return [_Req(b, [], time.monotonic()) for b in batches]

    def test_one_commit_one_savepoint_per_request(self):
        gc = GroupCommit(self.e, window=0)
        rs = self.reqs(*[[mk("auth.failed", "45.6.%d.%d" % (k, i), "FS01", at(k)) for i in range(5)] for k in range(8)])
        _, seen = self.trace(lambda: gc.commit_group(rs))
        self.assertEqual([r.n for r in rs], [5] * 8)
        self.assertTrue(all(r.done.is_set() and r.error is None for r in rs))
        self.assertEqual(len([x for x in seen if x == "COMMIT"]), 1)
        self.assertEqual(len([x for x in seen if x == "SAVEPOINT rq"]), 8)
        self.assertEqual(len([x for x in seen if x.startswith("INSERT INTO ce_meta")]), 1)    # ru_hi once
        self.assertEqual(self.q("SELECT COUNT(*) FROM events")[0][0], 40)
        self.assertEqual(store.meta_get(self.e.db, "ru_hi"), self.q("SELECT MAX(id) FROM events")[0][0])
        self.assertEqual(rollup.counts(self.e.db, 0)["events"], 40)

    def test_failed_request_rolled_back_alone(self):
        gc = GroupCommit(self.e, window=0)
        self.e.ingest([mk("auth.failed", "45.7.0.2", "FS01", at(0))])
        orig = self.e._one

        def boom(ev):
            if (ev.get("data") or {}).get("boom"):
                raise RuntimeError("disk")
            return orig(ev)
        self.e._one = boom
        rs = self.reqs([mk("auth.failed", "45.7.0.1", "FS01", at(1))],
                       [mk("auth.failed", "45.7.0.2", "FS01", at(2)), mk("smb.auth", "45.7.0.9", "FS01", at(2)),
                        mk("auth.failed", "45.7.0.2", "FS01", at(3), boom=1)],
                       [mk("auth.failed", "45.7.0.3", "WEB01", at(4))])
        gc.commit_group(rs)
        self.e._one = orig
        self.assertEqual([type(r.error).__name__ if r.error else None for r in rs], [None, "RuntimeError", None])
        self.assertEqual({r[0] for r in self.q("SELECT src_ip FROM events")}, {"45.7.0.1", "45.7.0.2", "45.7.0.3"})
        self.assertEqual(self.q("SELECT COUNT(*) FROM events WHERE src_ip='45.7.0.2'")[0][0], 1)   # the old one
        self.assertEqual(self.q("SELECT count FROM incidents WHERE src_ip='45.7.0.2'")[0][0], 1)
        self.assertEqual(self.q("SELECT COUNT(*) FROM hosts WHERE ip='45.7.0.9'")[0][0], 0)
        self.assertEqual(rollup.counts(self.e.db, 0)["events"], 3)        # rollups: kept requests only
        self.assertIsNone(self.e._ctx)
        # the decoy retries the failed batch: counted once
        self.e.ingest(rs[1].events[:2])
        self.assertEqual(self.q("SELECT count FROM incidents WHERE src_ip='45.7.0.2'")[0][0], 2)

    def test_commit_failure_fails_every_request(self):
        gc = GroupCommit(self.e, window=0)
        orig = self.e._ru_flush

        def bad(acc):
            orig(acc)
            raise sqlite3.OperationalError("disk I/O error")
        self.e._ru_flush = bad
        rs = self.reqs([mk("auth.failed", "45.8.0.1", "FS01", at(1))], [mk("auth.failed", "45.8.0.2", "FS01", at(1))])
        gc.commit_group(rs)
        self.e._ru_flush = orig
        self.assertTrue(all(isinstance(r.error, sqlite3.OperationalError) for r in rs))
        self.assertEqual(self.q("SELECT COUNT(*) FROM events")[0][0], 0)
        self.assertFalse(self.e.db.in_transaction)

    def test_wal_frames_and_statements_per_event_group_vs_direct(self):
        def run(group):
            tmp = tempfile.mkdtemp(dir=self.tmp.name)
            e = Engine(self.cfg, os.path.join(tmp, "g.db"))
            with e.lock:
                e.db.execute("PRAGMA wal_autocheckpoint=0")
            batches = [[mk("auth.failed", "45.9.%d.%d" % (k % 6, i), "FS01", at(k)) for i in range(5)]
                       for k in range(24)]
            seen = []
            e.db.set_trace_callback(seen.append)
            f0 = wal_frames(e.db_path)
            if group:
                gc = GroupCommit(e, window=0)
                for k in range(0, 24, 8):
                    gc.commit_group([_Req(b, [], 0) for b in batches[k:k + 8]])
            else:
                for b in batches:
                    e.ingest(b)
            e.db.set_trace_callback(None)
            frames, n = wal_frames(e.db_path) - f0, e.db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            e.db.close()
            return frames, len(seen) / n, n
        (fd, sd, nd), (fg, sg, ng) = run(False), run(True)
        print(f"\n[RC-63 F1] 24 batches of 5: direct {fd} WAL frames, {sd:.2f} stmts/event; "
              f"groups of 8: {fg} frames, {sg:.2f} stmts/event")
        self.assertEqual(nd, ng)
        self.assertLess(fg * 2, fd)                     # pages per event at least halved
        self.assertLess(sg, sd)


class TestSensorApiE2E(Base):
    """End to end through POST /api/ingest: concurrent decoys share commits, each answer comes after its commit,
    a failing batch is answered 500 alone, shutdown flushes."""

    def setUp(self):
        super().setUp()
        from rpot.console.app import create_app, create_sensor_app
        self.cfg["console"]["ingest_window_ms"] = 200
        self.app = create_app(self.cfg, os.path.join(self.tmp.name, "a.db"))
        self.eng = self.app.engine
        self.client = create_sensor_app(self.eng).test_client

    def tearDown(self):
        self.eng.committer.stop(wait=2)
        self.eng.db.close()
        super().tearDown()

    def post(self, evs):
        return self.client().post("/api/ingest", data=json.dumps({"events": evs}),
                                  headers=dict(FS, **{"Content-Type": "application/json"}))

    def test_concurrent_posts_grouped_atomic_and_flushed_at_shutdown(self):
        eng = self.eng
        orig = eng._one

        def boom(ev):
            if (ev.get("data") or {}).get("boom"):
                raise RuntimeError("bad batch")
            return orig(ev)
        eng._one = boom
        codes, lock = {}, threading.Lock()
        go = threading.Barrier(9)

        def worker(k):
            evs = [mk("auth.failed", "10.7.%d.%d" % (k, i), "FS01", at(k)) for i in range(4)]
            if k == 4:
                evs.append(mk("auth.failed", "10.7.4.9", "FS01", at(k), boom=1))
            go.wait()
            r = self.post(evs)
            with lock:
                codes[k] = (r.status_code, (r.get_json(silent=True) or {}).get("stored"))
        # hold the writer back so the requests pile up: they must not be answered before their commit
        gate, first = threading.Event(), []
        cg = eng.committer.commit_group

        def held(group):
            first.append(len(group))
            gate.wait(20)
            return cg(group)
        eng.committer.commit_group = held
        ts = [threading.Thread(target=worker, args=(k,)) for k in range(8)]
        for t in ts:
            t.start()
        go.wait()
        deadline = time.monotonic() + 20
        while not (first and first[0] + len(eng.committer.q) == 8) and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(first[0] + len(eng.committer.q), 8)
        self.assertEqual(codes, {})                     # nobody answered while the commit cannot happen
        gate.set()
        for t in ts:
            t.join(30)
        eng._one = orig
        self.assertEqual(codes[4][0], 500)
        self.assertEqual({k: v for k, v in codes.items() if k != 4}, {k: (200, 4) for k in range(8) if k != 4})
        self.assertLess(eng.committer.stats["groups"], 8)                    # shared commits
        rows = eng.db.execute("SELECT src_ip FROM events").fetchall()
        self.assertEqual(len(rows), 28)
        self.assertFalse([r for r in rows if r[0].startswith("10.7.4.")])
        # same sources again within 60 s: last_ts deferred, written at shutdown
        r = self.post([mk("auth.failed", "10.7.1.0", "FS01", at(30))])
        self.assertEqual(r.status_code, 200)
        self.assertEqual(eng.db.execute("SELECT last_ts FROM hosts WHERE ip='10.7.1.0'").fetchone()[0], at(1))
        eng.shutdown()
        self.assertEqual(eng.db.execute("SELECT last_ts FROM hosts WHERE ip='10.7.1.0'").fetchone()[0], at(30))
        self.assertEqual(eng.db.execute("SELECT last_ts FROM incidents WHERE src_ip='10.7.1.0'").fetchone()[0], at(30))
        # after shutdown a late batch is still stored (direct transaction, last_ts written at once)
        r = self.post([mk("auth.failed", "10.7.1.0", "FS01", at(40))])
        self.assertEqual(r.status_code, 200)
        self.assertEqual(eng.db.execute("SELECT last_ts FROM hosts WHERE ip='10.7.1.0'").fetchone()[0], at(40))

    def test_single_decoy_is_not_delayed_by_the_window(self):
        """A lone request is committed at once (no linger): counted as groups, not timed."""
        for k in range(3):
            self.assertEqual(self.post([mk("auth.failed", "10.8.0.%d" % k, "FS01", at(k))]).status_code, 200)
        self.assertFalse(self.eng.committer.busy)
        self.assertEqual(self.eng.committer.stats["groups"], 3)


if __name__ == "__main__":
    unittest.main()
