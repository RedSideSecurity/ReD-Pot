"""RC-79 (QA N-1, D-287): console memory stays bounded and comes back down after load.

Root cause: every thread that ever read kept its own read-only SQLite connection with a full page cache for the life
of the process (2 cheroot pools x 24 workers + background threads, READER_CACHE_KIB each), so plain UI reads and
ingest pushed the console over its 384 MiB container limit and it never went back down.

Checks (operation counts / SQLite's own memory counter, no wall-clock asserts):
* a request on either listener gives its worker's page cache back (PRAGMA shrink_memory on its reader)
* the background world-map job does the same
* SQLite memory after many reads on many threads is back near the baseline once they are released, and it is
  NOT without release (the control proves the probe measures the caches)
* reader connections: at most one per reading thread, closed when the thread ends
* repeated requests over the map / summary / list APIs do not grow SQLite or Python memory without bound
* the API caches stay bounded (memo, geo LRU, internal-address LRU, rollup src-key cache)
* memtrim: free memory inside malloc goes back to the OS (malloc_trim) once enough is free; the image caps the
  glibc arenas (MALLOC_ARENA_MAX=2) and the production main() starts the trimmer
"""
import ctypes
import ctypes.util
import gc
import json
import os
import sqlite3
import sys
import tempfile
import threading
import unittest
from unittest import mock

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rpot.console import dbconn, geo, memo, memtrim, rollup  # noqa: E402
from rpot.console.app import create_app, create_sensor_app  # noqa: E402
from rpot.console.engine import Engine  # noqa: E402
from test_ce102_reads import fill  # noqa: E402
from test_unit import mkcfg  # noqa: E402

MIB = 1 << 20


def _sqlite_lib():
    """The libsqlite3 the sqlite3 module uses (same soname = same loaded library), or None."""
    for name in ("libsqlite3.so.0", ctypes.util.find_library("sqlite3")):
        if not name:
            continue
        try:
            lib = ctypes.CDLL(name)
            lib.sqlite3_memory_used.restype = ctypes.c_int64
            lib.sqlite3_libversion.restype = ctypes.c_char_p
        except (OSError, AttributeError):
            continue
        if lib.sqlite3_libversion().decode() == sqlite3.sqlite_version:
            return lib
    return None


LIB = _sqlite_lib()


def sqlite_mem():
    return LIB.sqlite3_memory_used()


def readers_alive():
    gc.collect()
    return sum(1 for o in gc.get_objects() if isinstance(o, sqlite3.Connection))


def big_db(path, rows=6000):
    """A DB whose table is far bigger than one reader cache (~6000 x 1 KiB rows ~ 7 MiB)."""
    c = sqlite3.connect(path, isolation_level=None)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, pad TEXT)")
    c.execute("BEGIN")
    c.executemany("INSERT INTO t(pad) VALUES(?)", (("x" * 1000 + str(i),) for i in range(rows)))
    c.execute("COMMIT")
    return c


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "rpot.db")

    def tearDown(self):
        self.tmp.cleanup()


# ---------------------------------------------------------------------------------------------- SharedDB.release
class TestRelease(Tmp):
    def shared(self):
        w = big_db(self.path)
        self.addCleanup(w.close)
        db = dbconn.SharedDB(w, threading.RLock(), self.path)
        self.addCleanup(db.close)
        return db

    def test_release_runs_shrink_memory_on_this_threads_reader(self):
        db = self.shared()
        seen = []
        db.set_trace_callback(seen.append)
        db.execute("SELECT COUNT(*) FROM t").fetchone()
        self.assertTrue(db.release())
        self.assertIn("PRAGMA shrink_memory", seen)

    def test_release_without_reader_or_inside_a_budget_is_a_no_op(self):
        db = self.shared()
        self.assertFalse(db.release())                      # this thread never read: nothing opened
        db.execute("SELECT 1").fetchone()
        with db.read_budget(rows=10 ** 6, seconds=60, nbytes=1 << 30):
            self.assertFalse(db.release())                  # a running budgeted read keeps its pages
        self.assertTrue(db.release())

    @pytest.mark.slow
    @unittest.skipIf(LIB is None, "libsqlite3 not loadable through ctypes")
    def test_many_threads_memory_comes_back_after_release(self):
        """8 threads each fill a reader cache with a full scan. Without release SQLite holds ~8 caches; with
        release (as at the end of every request) it is back near where it started."""
        db = self.shared()
        n = 8
        gate, done = threading.Barrier(n + 1, timeout=60), threading.Barrier(n + 1, timeout=60)

        def worker(release):
            db.execute("SELECT SUM(LENGTH(pad)) FROM t").fetchone()     # ~7 MiB of pages through the reader
            if release:
                db.release()
            gate.wait()
            done.wait()                                                 # keep the thread (and its reader) alive

        for release in (False, True):
            gc.collect()
            base = sqlite_mem()
            ts = [threading.Thread(target=worker, args=(release,), daemon=True) for _ in range(n)]
            for t in ts:
                t.start()
            gate.wait()
            held = sqlite_mem() - base
            done.wait()
            for t in ts:
                t.join(60)
            if release:
                self.assertLess(held, n * 512 * 1024, f"{held / MIB:.1f} MiB still held after release")
            else:
                cap = min(dbconn.READER_CACHE_KIB * 1024, 7 * MIB)
                self.assertGreater(held, n * cap // 2, "control: the reader caches were not measured")

    def test_reader_connections_one_per_thread_closed_with_the_thread(self):
        db = self.shared()
        before = readers_alive()
        gate, done = threading.Barrier(7, timeout=60), threading.Barrier(7, timeout=60)

        def worker():
            for _ in range(5):                                  # many reads, one connection
                db.execute("SELECT COUNT(*) FROM t").fetchone()
                list(db.iter_rows("SELECT id FROM t LIMIT 3"))
            gate.wait()
            done.wait()

        ts = [threading.Thread(target=worker, daemon=True) for _ in range(6)]
        for t in ts:
            t.start()
        gate.wait()
        try:
            self.assertEqual(readers_alive() - before, 6)
        finally:
            done.wait()
            for t in ts:
                t.join(60)
        self.assertEqual(readers_alive(), before)               # thread gone -> its reader closed

    def test_reader_settings(self):
        db = self.shared()
        r = db._reader()
        self.assertEqual(r.execute("PRAGMA cache_size").fetchone()[0], -dbconn.READER_CACHE_KIB)
        self.assertEqual(r.execute("PRAGMA mmap_size").fetchone()[0], 0)
        self.assertLessEqual(dbconn.READER_CACHE_KIB, 4096)     # one request's peak; 48 workers could each hold one


# ---------------------------------------------------------------------------------------------- the listeners
@pytest.mark.slow
class TestRequestsRelease(Tmp):
    def setUp(self):
        super().setUp()
        with mock.patch("builtins.print"):
            self.app = create_app(mkcfg(self.tmp.name), self.path)
        self.e = self.app.engine
        self.addCleanup(self.e.db.close)
        fill(self.path, events=600, incidents=150, hosts=100)
        self.c = self.app.test_client()
        self.c.post("/login", data={"token": "at"})

    def count_release(self):
        calls = []
        real = self.e.db.release

        def counted():
            calls.append(threading.get_ident())
            return real()
        self.e.db.release = counted
        return calls

    def test_ui_request_releases(self):
        calls = self.count_release()
        for path in ("/api/summary?hours=24", "/api/incidents?hours=24", "/api/graph?hours=24", "/healthz",
                     "/api/events?hours=24"):
            n = len(calls)
            self.assertEqual(self.c.get(path).status_code, 200, path)
            self.assertEqual(len(calls), n + 1, path)

    def test_failed_request_releases_too(self):
        calls = self.count_release()
        self.assertEqual(self.c.get("/api/incident/99999999").status_code, 404)
        self.assertEqual(len(calls), 1)
        self.assertIn(self.app.test_client().get("/api/summary").status_code, (302, 401, 403))   # not logged in
        self.assertEqual(len(calls), 2)

    def test_sensor_request_releases(self):
        calls = self.count_release()
        s = create_sensor_app(self.e).test_client()
        r = s.post("/api/ingest", data=json.dumps({"events": []}), content_type="application/json",
                   headers={"Authorization": "Bearer FS01:fs01-secret"})
        self.assertLess(r.status_code, 500)
        self.assertEqual(len(calls), 1)
        s.post("/api/ingest", data="{}", content_type="application/json")              # 401: still released
        self.assertEqual(len(calls), 2)

    def test_background_worldmap_job_releases(self):
        calls = self.count_release()
        self.e.MAP_WAIT = 5.0
        r = self.c.get("/api/worldmap?hours=720&min_level=1")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(self.e.memos.drain(10))
        worker = [t for t in calls if t != threading.get_ident()]
        self.assertTrue(worker, "the memo worker thread did not release its reader")

    @unittest.skipIf(LIB is None, "libsqlite3 not loadable through ctypes")
    def test_repeated_requests_do_not_grow(self):
        """3 worker threads x many rounds over the dashboard / map / list APIs (memo cleared each round, so every
        call computes). After the warm-up rounds SQLite memory and the Python object count stay flat."""
        paths = ("/api/summary?hours=720", "/api/graph?hours=24&min_level=1&scope=all", "/api/worldmap?hours=24",
                 "/api/incidents?hours=168&min_level=0&status=&limit=300", "/api/events?hours=24&min_level=0&limit=100")
        self.e.slots = dbconn.ReadSlots(per_ip=3, total=3)    # 3 clients share 127.0.0.1: no 429 here
        cookie = self.c.get_cookie("rpot_ui")
        clients = []
        for _ in range(3):
            cl = self.app.test_client()
            cl.set_cookie(cookie.key, cookie.value)
            clients.append(cl)

        def round_():
            self.e.memos.clear()
            errs = []

            def run(cl):
                for p in paths:
                    if cl.get(p).status_code != 200:
                        errs.append(p)
            ts = [threading.Thread(target=run, args=(cl,), daemon=True) for cl in clients]
            for t in ts:
                t.start()
            for t in ts:
                t.join(60)
            self.assertFalse(errs)

        for _ in range(2):                      # warm-up: imports, schema, statement caches, memo keys
            round_()
        gc.collect()
        s0, b0 = sqlite_mem(), sys.getallocatedblocks()
        for _ in range(8):
            round_()
        gc.collect()
        s1, b1 = sqlite_mem(), sys.getallocatedblocks()
        self.assertLess(s1 - s0, 2 * MIB, f"SQLite memory grew {(s1 - s0) / MIB:.1f} MiB over 8 rounds")
        self.assertLess(b1 - b0, 20000, f"{b1 - b0} more Python memory blocks after 8 rounds")


# ---------------------------------------------------------------------------------------------- bounded caches
class TestBoundedCaches(unittest.TestCase):
    """Worst case of the in-process caches together stays a small part of the 384 MiB container."""

    def test_budget(self):
        geo_max = geo.Geo.lookup.cache_info().maxsize
        budget = (memo.BYTES_MAX                                # kept API answers (JSON text)
                  + geo_max * 600                               # ~500 B per GeoIP answer dict + key (measured)
                  + Engine.INT_CACHE * 200                      # ip -> bool LRU
                  + rollup._IPC_MAX * 200                       # src-key cache
                  + dbconn.WRITER_CACHE_KIB * 1024)
        self.assertLessEqual(budget, 110 * MIB, f"{budget / MIB:.0f} MiB")
        self.assertLessEqual(geo_max, 20000)

    def test_memo_bytes_cap_holds(self):
        m = memo.Memo(ttl=60, max_entries=1000, value_max=1 << 20, bytes_max=3 << 20)
        for i in range(50):
            m.get(("k", i), lambda: {"pad": "x" * (512 * 1024)})
        self.assertLessEqual(sum(len(x.raw) for x in m.entries.values()), 3 << 20)

    def test_int_cache_is_lru_bounded(self):
        with tempfile.TemporaryDirectory() as d, mock.patch("builtins.print"):
            e = Engine(mkcfg(d), os.path.join(d, "t.db"))
            try:
                with mock.patch.object(Engine, "INT_CACHE", 100):
                    for i in range(1000):
                        e.is_internal(f"45.0.{i // 250}.{i % 250 + 1}")
                    self.assertLessEqual(len(e._int_cache), 100)
            finally:
                e.committer.stop(wait=2)
                e.db.close()


# ---------------------------------------------------------------------------------------------- memtrim
def rss_anon():
    with open("/proc/self/status") as f:
        for line in f:
            if line.startswith("RssAnon:"):
                return int(line.split()[1]) * 1024
    return None


class TestTrimmer(unittest.TestCase):
    def fake(self, free):
        t = memtrim.Trimmer(min_free=10 << 20)
        calls = []
        t._trim = lambda pad: calls.append(pad) or 1
        t._info = (lambda: type("I", (), {"fordblks": free})()) if free is not None else None
        return t, calls

    def test_trims_only_when_enough_is_free(self):
        t, calls = self.fake(9 << 20)
        self.assertFalse(t.check())
        t, calls = self.fake(10 << 20)
        self.assertTrue(t.check())
        self.assertEqual(calls, [0])
        self.assertEqual((t.trims, t.checks), (1, 1))

    def test_without_mallinfo2_it_trims_every_check(self):
        t, calls = self.fake(None)
        self.assertTrue(t.check())
        self.assertTrue(t.check())
        self.assertEqual(len(calls), 2)

    def test_not_glibc_is_a_no_op(self):
        t = memtrim.Trimmer()
        t._trim = t._info = None
        self.assertFalse(t.available)
        self.assertFalse(t.check())
        self.assertIsNone(t.start().thread)

    def test_thread_runs_and_stops(self):
        t, calls = self.fake(1 << 30)
        t.every = 0.01
        t.start()
        try:
            for _ in range(500):
                if calls:
                    break
                threading.Event().wait(0.01)
        finally:
            t.stop()
        self.assertTrue(calls)
        self.assertFalse(t.thread.is_alive())

    @unittest.skipIf(not memtrim.Trimmer().available or not os.path.exists("/proc/self/status"),
                     "glibc malloc_trim / procfs not available")
    def test_real_trim_gives_memory_back(self):
        """A thread allocates ~48 MiB in 16 KiB blocks and frees all but every 64th: the free memory stays in its
        malloc arena (RSS high, the kept blocks pin it). One check() returns most of it to the OS."""
        kept = []

        def churn():
            blocks = [bytearray(16384) for _ in range(3000)]
            kept.extend(blocks[::64])
            del blocks

        th = threading.Thread(target=churn)
        th.start()
        th.join()
        t = memtrim.Trimmer(min_free=1 << 20)
        before = rss_anon()
        self.assertTrue(t.check())
        after = rss_anon()
        self.assertGreater(before - after, 16 * MIB, f"RssAnon {before / MIB:.0f} -> {after / MIB:.0f} MiB")
        self.assertEqual(len(kept), 47)


class TestImageAndMain(unittest.TestCase):
    def test_dockerfile_caps_malloc_arenas(self):
        with open(os.path.join(ROOT, "Dockerfile")) as f:
            env = [x for x in f.read().splitlines() if x.startswith("ENV ")]
        self.assertTrue(any("MALLOC_ARENA_MAX=2" in x.split() for x in env), env)

    def test_main_starts_the_trimmer(self):
        import inspect
        from rpot.console import app as app_mod
        src = inspect.getsource(app_mod.main)
        self.assertIn("Trimmer().start()", src)


if __name__ == "__main__":
    unittest.main()
