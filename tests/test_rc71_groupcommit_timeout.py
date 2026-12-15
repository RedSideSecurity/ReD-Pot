"""RC-71 (sec N-L3, D-268): a group-commit request whose HTTP wait timed out must not be committed later.

The decoy gets an error and resends the batch, so the first copy may only be stored if the answer said so:
  queued   (not picked up)          timeout -> out of the queue, CommitTimeout, never stored
  taken    (writer waits for lock)  timeout -> cancelled, CommitTimeout, the writer skips it
  sealed   (inside the transaction) timeout -> the handler waits for that COMMIT and answers its real outcome
No wall-clock asserts: waits are bounded by events/joins; the only sleeps are >= 5x the shortened timeouts.
"""
import inspect
import json
import os
import sys
import tempfile
import threading
import time
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rpot.common.tlsutil import PinnedClient  # noqa: E402
from rpot.console import groupcommit, store  # noqa: E402
from rpot.console.engine import Engine  # noqa: E402
from rpot.console.groupcommit import CommitTimeout, GroupCommit  # noqa: E402
from rpot.sensor.relay import UnixClient  # noqa: E402
from test_rc46_ingest import mk  # noqa: E402
from test_rc63_ingest_perf import at  # noqa: E402
from test_unit import mkcfg, FS  # noqa: E402

SHORT = 0.1         # s: WAIT_S in these tests


def until(cond, limit=20.0):
    end = time.monotonic() + limit
    while not cond() and time.monotonic() < end:
        time.sleep(0.005)
    return cond()


def batch(tag, n=4, k=0):
    return [mk("auth.failed", "10.71.%d.%d" % (tag, i), "FS01", at(k)) for i in range(n)]


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.e = Engine(mkcfg(self.tmp.name), os.path.join(self.tmp.name, "t.db"))
        self._w = (groupcommit.WAIT_S, groupcommit.SEALED_WAIT_S)
        groupcommit.WAIT_S = SHORT
        self.gc = GroupCommit(self.e, window=0).start()

    def tearDown(self):
        groupcommit.WAIT_S, groupcommit.SEALED_WAIT_S = self._w
        self.gc.stop(wait=5)
        self.e.committer.stop(wait=2)
        self.e.db.close()
        self.tmp.cleanup()

    def events(self, tag=None):
        sql, a = "SELECT COUNT(*) FROM events", ()
        if tag is not None:
            sql, a = sql + " WHERE src_ip LIKE ?", ("10.71.%d.%%" % tag,)
        return self.e.db.execute(sql, a).fetchone()[0]

    def inc_count(self, tag):
        return self.e.db.execute("SELECT COALESCE(SUM(count), 0) FROM incidents WHERE src_ip LIKE ?",
                                 ("10.71.%d.%%" % tag,)).fetchone()[0]

    def submit_bg(self, evs, out, key):
        def run():
            try:
                out[key] = ("ok", self.gc.submit(evs, refused=[]))
            except Exception as e:      # noqa: BLE001
                out[key] = ("err", e)
        t = threading.Thread(target=run, daemon=True)
        t.start()
        return t


class TestTimeoutBeforeCommit(Base):
    def test_timeout_queued_and_taken_never_stored_resend_once(self):
        """Writer blocked on the engine lock: rq1 is taken (not sealed), rq2 queued. Both time out -> nothing of
        either is ever committed; the decoys' resends are stored exactly once."""
        out = {}
        self.e.lock.acquire()               # another long holder of the engine lock (purge, slow UI write ...)
        try:
            entered = self._watch_groups()
            t1 = self.submit_bg(batch(1), out, 1)
            self.assertTrue(entered.wait(10))               # rq1 taken by the writer, which waits for the lock
            t2 = self.submit_bg(batch(2), out, 2)
            t1.join(10)
            t2.join(10)
            self.assertIsInstance(out[1][1], CommitTimeout)
            self.assertIsInstance(out[2][1], CommitTimeout)
            self.assertEqual(self.gc.stats["cancelled"], 2)
            self.assertEqual(len(self.gc.q), 0)             # rq2 withdrawn from the queue
            self.assertEqual(self.gc.q_events, 0)
        finally:
            self.e.lock.release()
        # the writer gets the lock, skips the cancelled rq1; then the decoys resend
        self.assertEqual(self.gc.submit(batch(1), refused=[]), 4)
        self.assertEqual(self.gc.submit(batch(2), refused=[]), 4)
        self.assertEqual(self.events(1), 4)
        self.assertEqual(self.events(2), 4)
        self.assertEqual(self.inc_count(1), 4)
        self.assertEqual(self.inc_count(2), 4)
        self.assertEqual(self.gc.stats["requests"], 2)      # only the resends were committed

    def _watch_groups(self):
        entered, cg = threading.Event(), self.gc.commit_group

        def watched(group):
            entered.set()
            return cg(group)
        self.gc.commit_group = watched
        return entered

    def test_withdrawn_from_queue_by_stop_path_too(self):
        """stop() commits what is left in the queue: a withdrawn request is not part of it."""
        out = {}
        self.e.lock.acquire()
        try:
            entered = self._watch_groups()
            t1 = self.submit_bg(batch(3), out, 1)
            self.assertTrue(entered.wait(10))               # taken by the writer, blocked on the lock
            t2 = self.submit_bg(batch(4), out, 2)
            t1.join(10)
            t2.join(10)
        finally:
            self.e.lock.release()
        self.gc.stop(wait=5)
        self.assertEqual(self.events(), 0)


class TestTimeoutDuringCommit(Base):
    def _hold_ingest(self):
        gate, inside = threading.Event(), threading.Event()
        orig = self.e._ingest_req

        def held(events, refused=None):
            inside.set()
            gate.wait(20)
            return orig(events, refused)
        self.e._ingest_req = held
        return gate, inside, orig

    def test_sealed_request_waits_for_its_commit_then_200_no_duplicate(self):
        out = {}
        gate, inside, orig = self._hold_ingest()
        t = self.submit_bg(batch(5), out, 1)
        self.assertTrue(inside.wait(10))                    # inside the transaction (sealed)
        time.sleep(SHORT * 5)                               # well past WAIT_S
        self.assertNotIn(1, out)                            # no error answered while its COMMIT is pending
        self.assertTrue(t.is_alive())
        gate.set()
        t.join(10)
        self.e._ingest_req = orig
        self.assertEqual(out[1], ("ok", 4))                 # 200: stored, the decoy does not resend
        self.assertEqual(self.events(5), 4)
        self.assertEqual(self.gc.stats["cancelled"], 0)

    def test_sealed_request_commit_fails_error_then_resend_stored_once(self):
        out = {}
        gate, inside, orig = self._hold_ingest()
        db = self.e.db

        class FailCommit:
            def __init__(self, real):
                self.real = real

            def execute(self, sql, *a):
                if sql == "COMMIT":
                    raise OSError("disk I/O error")
                return self.real.execute(sql, *a)

            def __getattr__(self, k):
                return getattr(self.real, k)
        self.e.db = FailCommit(db)
        t = self.submit_bg(batch(6), out, 1)
        self.assertTrue(inside.wait(10))
        time.sleep(SHORT * 5)
        self.assertNotIn(1, out)
        gate.set()
        t.join(10)
        self.e.db, self.e._ingest_req = db, orig
        self.assertEqual(out[1][0], "err")
        self.assertIsInstance(out[1][1], OSError)           # the real outcome (rolled back), not a timeout
        self.assertEqual(self.events(6), 0)
        self.assertEqual(self.gc.submit(batch(6), refused=[]), 4)     # the decoy's resend
        self.assertEqual(self.events(6), 4)
        self.assertEqual(self.inc_count(6), 4)

    def test_sealed_wait_is_bounded(self):
        groupcommit.SEALED_WAIT_S = SHORT
        out = {}
        gate, inside, orig = self._hold_ingest()
        t = self.submit_bg(batch(7), out, 1)
        self.assertTrue(inside.wait(10))
        t.join(10)
        self.assertIsInstance(out[1][1], CommitTimeout)     # hung COMMIT: the handler still answers in the end
        gate.set()
        self.assertTrue(until(lambda: self.gc.stats["groups"] == 1))
        self.e._ingest_req = orig


class TestWaitBelowDecoyTimeout(Base):
    """D-269: the console answers before the decoy gives up, so a withdrawn request is never also stored."""

    def test_wait_s_below_both_decoy_client_timeouts_with_margin(self):
        wait_s = self._w[0]                                 # the module value (setUp shortened it)
        self.assertEqual(wait_s, 8.0)
        for cls in (PinnedClient, UnixClient):              # direct decoy -> console; decoy -> relay sidecar
            decoy_timeout = inspect.signature(cls.__init__).parameters["timeout"].default
            self.assertGreaterEqual(decoy_timeout - wait_s, 2.0, cls.__name__)

    def test_long_lock_hold_index_build_500_then_resend_stored_once(self):
        """An RC-66 deferred index build holds the engine lock far past WAIT_S: the waiting batch is answered with
        an error and never stored from that request; after the build, the decoy's resend is stored exactly once."""
        e = self.e
        e.db.execute("DROP INDEX IF EXISTS hosts_last")
        walk = store.Walk(e, store.StartPlan(["hosts_last"], []), sleep=lambda s: None)
        gate, holding = threading.Event(), threading.Event()
        real = store.build_bounded

        def slow_build(db, sql, seconds, clock=time.monotonic):     # the lock is held around this call
            holding.set()
            gate.wait(20)
            return real(db, sql, seconds, clock)
        built = {}
        store.build_bounded = slow_build
        try:
            bt = threading.Thread(target=lambda: built.setdefault("names", walk.build_deferred()), daemon=True)
            bt.start()
            self.assertTrue(holding.wait(10))
            with self.assertRaises(CommitTimeout):              # HTTP 500, the decoy keeps the batch
                self.gc.submit(batch(10), refused=[])
            gate.set()
            bt.join(10)
        finally:
            store.build_bounded = real
            gate.set()
        self.assertEqual(built.get("names"), ["hosts_last"])
        self.assertTrue(store.has_index(e.db, "hosts_last"))
        self.assertTrue(until(lambda: not self.gc.q and self.gc.stats["cancelled"] == 1))
        self.assertEqual(self.gc.submit(batch(10), refused=[]), 4)     # the decoy's resend
        self.gc.stop(wait=5)
        self.assertEqual(self.events(10), 4)
        self.assertEqual(self.inc_count(10), 4)


class TestNormalPathUnchanged(Base):
    def test_no_timeout_stored_once_nothing_cancelled(self):
        groupcommit.WAIT_S = 120.0
        for k in range(3):
            self.assertEqual(self.gc.submit(batch(8, k=k), refused=[]), 4)
        self.assertEqual(self.events(8), 12)
        self.assertEqual(self.gc.stats["cancelled"], 0)
        self.assertEqual(self.gc.stats["requests"], 3)

    def test_sensor_api_timeout_500_then_resend_200_once(self):
        """End to end: POST /api/ingest while the writer cannot get the engine lock -> 500, nothing stored later;
        the resend -> 200, stored once."""
        from rpot.console.app import create_app, create_sensor_app
        cfg = mkcfg(self.tmp.name)
        app = create_app(cfg, os.path.join(self.tmp.name, "a.db"))
        eng = app.engine
        client = create_sensor_app(eng).test_client
        try:
            def post(evs):
                return client().post("/api/ingest", data=json.dumps({"events": evs}),
                                     headers=dict(FS, **{"Content-Type": "application/json"}))
            evs = batch(9)
            eng.lock.acquire()
            try:
                r = post(evs)
            finally:
                eng.lock.release()
            self.assertEqual(r.status_code, 500)
            self.assertTrue(until(lambda: not eng.committer.q))
            r = post(evs)
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.get_json()["stored"], 4)
            eng.committer.stop(wait=5)
            n = eng.db.execute("SELECT COUNT(*) FROM events WHERE src_ip LIKE '10.71.9.%'").fetchone()[0]
            self.assertEqual(n, 4)
            self.assertEqual(eng.committer.stats["cancelled"], 1)
        finally:
            eng.committer.stop(wait=2)
            eng.db.close()


if __name__ == "__main__":
    unittest.main()
