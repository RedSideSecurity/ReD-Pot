"""Console group commit (RC-63 F1, D-257): decoy batches share one write transaction.

Every decoy POST /api/ingest used to be one transaction with its own COMMIT (an fsync with synchronous=FULL, plus
every touched B-tree page written to the WAL again). With many small batches the COMMIT was most of the cost.

GroupCommit: the HTTP thread hands its batch to submit() and waits. One writer thread takes the waiting batches as a
group and, under the engine lock:

    BEGIN
      per request: SAVEPOINT rq; Engine._ingest_req(events); RELEASE rq      (all or nothing per request, RC-35)
                   a request that fails: ROLLBACK TO rq; RELEASE rq; only that request gets the error (HTTP 500,
                   the decoy keeps its batch and retries, D-9); the others go on
      the rollup deltas of the kept requests, merged: written once (ce_meta ru_hi once)
    COMMIT                                       a failed COMMIT: ROLLBACK, every request of the group gets the error

A request's answer (HTTP 200) is sent only after the COMMIT that holds its batch. Alert lines (alerts.json) are
written after that COMMIT, as before.

Grouping: when the writer is idle and one request waits, it commits at once (a single decoy, tests: no added
latency). While requests overlap (the previous group had more than one, or more than one is waiting), the writer
waits up to WINDOW_S after the first waiting request arrived for more to join, at most MAX_EVENTS events or
MAX_REQS requests per group.

The writer thread also runs the engine's periodic store work (Engine.maintain): the deferred last_ts writes (F3) and
the hourly pair compaction (F4). stop() drains the queue, then the engine flushes the deferred last_ts values.

Timeouts (RC-71, sec N-L3, D-269): an HTTP thread that waited WAIT_S (8 s, under the decoy's 10 s HTTP timeout)
answers an error and the decoy resends the batch, so its first copy must then never be committed. A request has three states, all changed under cv:
    queued   in self.q            timeout: taken out of the queue -> CommitTimeout, nothing stored
    taken    in a writer group    timeout: marked cancelled -> CommitTimeout; the writer skips it (below)
    sealed   in the transaction   timeout: keep waiting (SEALED_WAIT_S more) for the COMMIT that decides it; the
                                  answer is then the real outcome (200 or that COMMIT's error)
The writer seals a group under cv once it holds the engine lock, right before BEGIN, and drops the cancelled
requests at that moment. The long waits (queue, engine lock held by other work) happen before sealing; after it,
only that group's own processing and COMMIT are left.
"""
import threading
import time
from collections import deque

WINDOW_S = 0.15         # s: the most a request waits for others to join its group (D-257: ~100-200 ms)
MAX_EVENTS = 5000       # events per group (one request may have up to 5000 on its own)
MAX_REQS = 64           # requests per group
WAIT_S = 8.0            # s: an HTTP thread gives up waiting for its commit: error (500), the decoy retries (D-269).
                        # Below the decoy's own HTTP timeout (10 s: PinnedClient / relay UnixClient), so a request
                        # still queued or waiting for the engine lock is withdrawn BEFORE the decoy gives up and
                        # resends; 2 s margin for TLS / the relay hop / body parsing before submit() and for the
                        # processing + COMMIT of a group sealed just before the deadline. Long lock holds (RC-66
                        # deferred index build, up to 45 s) answer 500 and the decoy retries within its 60 s window.
SEALED_WAIT_S = 600.0   # s: after WAIT_S, how much longer a request already inside the transaction waits for the
                        # COMMIT that decides it (RC-71); only a hung COMMIT / disk gets past this
TICK_S = 5.0            # s: an idle writer wakes up this often for the periodic store work


class CommitTimeout(Exception):
    pass


class _Req:
    __slots__ = ("events", "refused", "t", "done", "n", "error", "sealed", "cancelled")

    def __init__(self, events, refused, t):
        self.events, self.refused, self.t = events, refused, t
        self.done = threading.Event()
        self.n, self.error = 0, None
        self.sealed = False             # inside the writer's transaction: its COMMIT decides it (RC-71)
        self.cancelled = False          # its HTTP thread timed out before sealing: never stored (RC-71)


def _log(msg):
    print(f"[ReD-Pot manager] {msg}", flush=True)


class GroupCommit:
    def __init__(self, eng, window=WINDOW_S, clock=time.monotonic):
        self.eng = eng
        self.window = max(0.0, float(window))
        self.clock = clock
        self.cv = threading.Condition()
        self.q = deque()
        self.q_events = 0
        self.busy = False               # requests overlapped last time: linger for the window
        self.thread = None
        self.stopping = False
        self.stopped = False
        self._err_last = None
        self.stats = {"groups": 0, "requests": 0, "events": 0, "max_group": 0, "failed": 0, "cancelled": 0}

    # ------------------------------------------------------------------ HTTP side
    def submit(self, events, refused=None):
        """Store one decoy batch; returns after the COMMIT that holds it (-> events counted) or raises its error.
        After stop(): the engine's direct ingest (own transaction)."""
        rq = _Req(events, refused, self.clock())
        with self.cv:
            if self.stopping or self.stopped:
                rq = None
            else:
                self._start_locked()
                self.q.append(rq)
                self.q_events += len(events)
                self.cv.notify()
        if rq is None:
            return self.eng.ingest(events, refused)
        if not rq.done.wait(WAIT_S) and not self._withdraw(rq):
            # sealed: its group's COMMIT decides it; answering an error now and committing it later would make the
            # decoy resend a batch that is stored (N-L3 duplicates)
            if not rq.done.wait(SEALED_WAIT_S):
                self._note(CommitTimeout("ingest COMMIT still running after "
                                         f"{WAIT_S + SEALED_WAIT_S:.0f} s; outcome of one batch unknown"))
                raise CommitTimeout("ingest commit timed out")
        if rq.error is not None:
            raise rq.error
        return rq.n

    def _withdraw(self, rq):
        """Timed out (RC-71): take rq back unless the writer sealed it. -> False if sealed (wait for its COMMIT);
        else raises CommitTimeout (rq is out of the queue or cancelled: it is never stored)."""
        with self.cv:
            if rq.sealed or rq.done.is_set():
                return False
            try:
                self.q.remove(rq)
                self.q_events -= len(rq.events)
            except ValueError:              # taken by the writer, not sealed yet: it skips the request
                rq.cancelled = True
            self.stats["cancelled"] += 1
        if rq.refused is not None:
            del rq.refused[:]
        raise CommitTimeout("ingest commit timed out")

    def _seal(self, group):
        """Under the engine lock, right before BEGIN: drop the cancelled requests, seal the rest (RC-71)."""
        with self.cv:
            live = [rq for rq in group if not rq.cancelled]
            for rq in live:
                rq.sealed = True
        return live

    # ------------------------------------------------------------------ writer
    def start(self):
        with self.cv:
            self._start_locked()
        return self

    def _start_locked(self):
        if self.thread is None and not self.stopped:
            self.eng.lts.on = True          # F3: deferral only while this writer flushes the values
            self.thread = threading.Thread(target=self.run, daemon=True, name="ingest-writer")
            self.thread.start()

    def _take(self):
        """-> the next group (list), [] for a periodic tick, None when stopped and drained."""
        with self.cv:
            if not self.q:
                if self.stopping:
                    return None
                self.cv.wait(TICK_S)
                if not self.q:
                    return None if self.stopping else []
            if self.window and (self.busy or len(self.q) > 1) and not self.stopping:
                deadline = self.q[0].t + self.window
                while self.q_events < MAX_EVENTS and len(self.q) < MAX_REQS and not self.stopping:
                    left = deadline - self.clock()
                    if left <= 0:
                        break
                    self.cv.wait(left)
            group, n = [], 0
            while self.q and len(group) < MAX_REQS and (not group or n + len(self.q[0].events) <= MAX_EVENTS):
                rq = self.q.popleft()
                self.q_events -= len(rq.events)
                group.append(rq)
                n += len(rq.events)
            self.busy = len(group) > 1 or bool(self.q)
            return group

    def run(self):
        while True:
            group = self._take()
            if group is None:
                break
            if group:
                self.commit_group(group)
            self._guard(self.eng.maintain)

    def commit_group(self, group):
        """One transaction for `group` (module text). Every request is answered (done) when this returns."""
        eng, db = self.eng, self.eng.db
        kept = []
        try:
            with eng.lock:
                group = self._seal(group)
                if not group:
                    return
                db.execute("BEGIN")
                try:
                    acc = eng.new_acc()
                    for rq in group:
                        db.execute("SAVEPOINT rq")
                        try:
                            rq.n, lines, ctx = eng._ingest_req(rq.events, rq.refused)
                        except Exception as e:      # noqa: BLE001 - this request only
                            db.execute("ROLLBACK TO rq")
                            db.execute("RELEASE rq")
                            eng._rolled_back(rollups=False)
                            if rq.refused is not None:
                                del rq.refused[:]
                            rq.error = e
                            self.stats["failed"] += 1
                            continue
                        db.execute("RELEASE rq")
                        acc.merge(ctx.acc)
                        eng.lts.stage(ctx.lts)
                        kept.append((rq, lines))
                    eng._ru_flush(acc)
                    db.execute("COMMIT")
                except BaseException:
                    if db.in_transaction:
                        db.execute("ROLLBACK")
                    eng._rolled_back()
                    raise
                eng.lts.commit()
                for _rq, lines in kept:
                    for rec in lines:
                        eng._write_alert_line(rec)
            self.stats["groups"] += 1
            self.stats["requests"] += len(group)
            self.stats["events"] += sum(len(rq.events) for rq in group)
            self.stats["max_group"] = max(self.stats["max_group"], len(group))
        except BaseException as e:          # noqa: BLE001 - the whole group failed (COMMIT, savepoint, disk ...)
            for rq in group:
                if rq.error is None:
                    rq.error = e
                    rq.n = 0
                    if rq.refused is not None:
                        del rq.refused[:]
            self.stats["failed"] += len(group)
            self._note(e)
        finally:
            for rq in group:
                rq.done.set()

    def _guard(self, fn):
        try:
            fn()
        except Exception as e:              # noqa: BLE001 - periodic work never stops the writer
            self._note(e)

    def _note(self, e):
        now = self.clock()
        if self._err_last is None or now - self._err_last >= 60:
            self._err_last = now
            _log(f"WARNING: ingest writer: {type(e).__name__}: {str(e)[:200]}")

    def stop(self, wait=10.0):
        """Shutdown: requests already waiting are committed, later ones use the direct ingest; then the deferred
        last_ts values are written (Engine.shutdown)."""
        with self.cv:
            self.stopping = True
            self.cv.notify_all()
            t = self.thread
        if t is not None:
            t.join(wait)
        with self.cv:
            self.stopped = True
            left = list(self.q)
            self.q.clear()
            self.q_events = 0
        if left:                            # the writer did not finish in time: commit the rest here
            self.commit_group(left)
