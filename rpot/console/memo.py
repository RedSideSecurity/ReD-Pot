"""API result cache of the console (memo), CE 1.0.2 RC-64.

B7 follow-up (1.0.1): the map aggregates read a whole time range and every open browser / wall screen asks for them
every 5 s, so identical requests in flight share ONE computation (single flight) and a result is reused for its TTL.
Engine methods themselves are never cached; only the HTTP API goes through here.

RC-64 (long ranges on a busy 4-week database):
* A result is kept as its JSON text, serialised once when it is stored. The size check against VALUE_MAX is that same
  text (no extra dump), a hit is served without a new dump (get_raw), and get() hands out a fresh copy (json.loads).
  A result bigger than VALUE_MAX is served but not kept; all kept texts together stay under BYTES_MAX.
* get_raw(..., stale=S) for the 7 d / 30 d world map: stale-while-revalidate. Fresh for `ttl` s; after that the old
  answer is still served (flag `stale`) until it is `stale` s old, while ONE background worker recomputes it. A miss
  queues the job and waits at most `wait` s; if the answer is not ready by then the caller gets `placeholder()` with
  `pending` set (the UI says the map is being computed). One worker, one job at a time, jobs deduplicated per key: a
  slow range never runs twice in parallel, whatever the number of screens. The worker exits after IDLE_S idle.
* The answer's own "now" (when it was computed) is taken out of the kept text and returned as `as_of`; splice() puts
  the current server time back as "now" plus as_of / stale / pending (and live per-request keys) in front of it.
"""
import json
import threading
import time
from collections import deque
from datetime import datetime, timezone

from rpot.common.jsonsafe import dumps_safe

MAX = 64                    # kept results at most (final review R3-L3)
VALUE_MAX = 4 << 20         # bytes: a bigger result is served but not kept
BYTES_MAX = 48 << 20        # bytes of all kept results together (the console runs in a 384 MiB container)
IDLE_S = 60.0               # s: the background worker exits after this long without a job


def _iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def dumps(v):
    return dumps_safe(v, default=str, separators=(",", ":"))     # R-4: never a bare NaN (JSON.parse refuses it)


def splice(raw, head):
    """`raw` (a JSON object text) with the keys of `head` in front. The caller makes sure no key is in both."""
    h = dumps(head)
    if not raw.startswith("{"):
        raise ValueError("not a JSON object")
    body = raw[1:].lstrip()
    if body.startswith("}"):
        return h
    return h[:-1] + ("," if len(h) > 2 else "") + body


class _Entry:
    __slots__ = ("raw", "fresh", "until", "as_of")

    def __init__(self, raw, fresh, until, as_of):
        self.raw, self.fresh, self.until, self.as_of = raw, fresh, until, as_of


class _Job:
    __slots__ = ("fn", "ttl", "stale", "done", "raw", "as_of")

    def __init__(self, fn, ttl, stale):
        self.fn, self.ttl, self.stale = fn, ttl, stale
        self.done, self.raw, self.as_of = threading.Event(), None, None


class Memo:
    def __init__(self, ttl=5.0, max_entries=MAX, value_max=VALUE_MAX, bytes_max=BYTES_MAX, log=None,
                 clock=time.monotonic, wall=time.time):
        self.ttl, self.max, self.value_max, self.bytes_max = ttl, max_entries, value_max, bytes_max
        self.log = log or (lambda m: print(m, flush=True))
        self.clock, self.wall = clock, wall
        self.lock = threading.Lock()
        self.entries = {}                   # key -> _Entry
        self.flight = {}                    # key -> [lock, waiters] (synchronous single flight)
        self.jobs = {}                      # key -> _Job (queued or running background refresh)
        self._queue = deque()
        self._cv = threading.Condition(self.lock)
        self._worker = None
        self.runs = 0                       # background computations started (tests, diagnostics)

    # ------------------------------------------------------------------ store
    def _ser(self, v, take_now):
        """-> (raw JSON text, as_of ISO). take_now: the result's "now" (its computation time) becomes as_of."""
        as_of = None
        if take_now and isinstance(v, dict) and "now" in v:
            v = dict(v)
            as_of = v.pop("now")
        return dumps(v), (as_of if isinstance(as_of, str) else _iso(self.wall()))

    def _keep(self, key, raw, as_of, ttl, stale):
        """Keep `raw` under `key` unless it is too big (lock held). -> kept?"""
        if len(raw) > self.value_max:
            return False
        now = self.clock()
        self.entries = {k: x for k, x in self.entries.items() if x.until > now and k != key}
        self.entries[key] = _Entry(raw, now + ttl, now + max(ttl, stale), as_of)
        total = sum(len(x.raw) for x in self.entries.values())
        while len(self.entries) > self.max or total > self.bytes_max:     # drop the entry that expires first
            k = min(self.entries, key=lambda k: self.entries[k].until)
            total -= len(self.entries.pop(k).raw)
        return key in self.entries

    # ------------------------------------------------------------------ synchronous (single flight)
    def _sync(self, key, fn, ttl, take_now):
        """-> (raw, as_of). A fresh hit, else ONE computation shared by every caller of the key."""
        with self.lock:
            hit = self.entries.get(key)
            if hit and hit.fresh > self.clock():
                return hit.raw, hit.as_of
            ent = self.flight.get(key)
            if ent is None:
                ent = self.flight[key] = [threading.Lock(), 0]
            ent[1] += 1                            # final review R3-L3: refcounted, removed when nobody waits
        try:
            with ent[0]:
                with self.lock:
                    hit = self.entries.get(key)
                    if hit and hit.fresh > self.clock():
                        return hit.raw, hit.as_of
                raw, as_of = self._ser(fn(), take_now)
                with self.lock:
                    self._keep(key, raw, as_of, ttl, 0.0)
                return raw, as_of
        finally:
            with self.lock:
                ent[1] -= 1
                if ent[1] == 0 and self.flight.get(key) is ent:
                    del self.flight[key]

    def get(self, key, fn, ttl=None):
        """The result of fn() for `key`, computed at most once per `ttl` s (default self.ttl). A fresh copy."""
        raw, _as_of = self._sync(key, fn, self.ttl if ttl is None else ttl, False)
        return json.loads(raw)

    # ------------------------------------------------------------------ stale-while-revalidate
    def get_raw(self, key, fn, ttl=None, stale=0.0, wait=2.0, placeholder=None):
        """-> (raw JSON text without "now", meta {as_of, stale, pending}). stale == 0: as get() (synchronous,
        single flight). stale > 0: see the module text; `fn` then runs on the background worker (no request
        context: the caller passes a function that does not need one)."""
        ttl = self.ttl if ttl is None else ttl
        if stale <= 0:
            raw, as_of = self._sync(key, fn, ttl, True)
            return raw, {"as_of": as_of, "stale": False, "pending": False}
        with self.lock:
            now = self.clock()
            hit = self.entries.get(key)
            if hit and hit.fresh > now:
                return hit.raw, {"as_of": hit.as_of, "stale": False, "pending": False}
            job = self._kick(key, fn, ttl, stale)
            if hit and hit.until > now:
                return hit.raw, {"as_of": hit.as_of, "stale": True, "pending": False}
        if job is not None:
            job.done.wait(wait)
        with self.lock:
            hit = self.entries.get(key)
            if hit and hit.until > self.clock():
                return hit.raw, {"as_of": hit.as_of, "stale": hit.fresh <= self.clock(), "pending": False}
        if job is not None and job.done.is_set() and job.raw is not None:    # computed but too big to keep
            return job.raw, {"as_of": job.as_of, "stale": False, "pending": False}
        raw, _as_of = self._ser(placeholder() if placeholder else {}, True)
        return raw, {"as_of": None, "stale": False, "pending": True}

    def _kick(self, key, fn, ttl, stale):
        """Queue a background refresh of `key` unless one is queued / running (lock held). -> its _Job or None
        when the queue is full."""
        job = self.jobs.get(key)
        if job is not None:
            return job
        if len(self.jobs) >= self.max:
            return None
        job = self.jobs[key] = _Job(fn, ttl, stale)
        self._queue.append(key)
        if self._worker is None:
            self._worker = threading.Thread(target=self._work, daemon=True, name="memo-refresh")
            self._worker.start()
        else:
            self._cv.notify()
        return job

    def _work(self):
        while True:
            with self._cv:
                if not self._queue:
                    self._cv.wait(IDLE_S)
                if not self._queue:
                    self._worker = None
                    return
                key = self._queue.popleft()
                job = self.jobs[key]
                self.runs += 1
            try:
                raw, as_of = self._ser(job.fn(), True)
                with self.lock:
                    job.raw, job.as_of = raw, as_of
                    self._keep(key, raw, as_of, job.ttl, job.stale)
            except Exception as e:          # noqa: BLE001  a failed refresh keeps the old answer; one log line
                self.log(f"[ReD-Pot manager] background map refresh failed: {type(e).__name__}")
            finally:
                with self.lock:
                    self.jobs.pop(key, None)
                job.done.set()

    def drain(self, timeout=10.0):
        """Wait until no background job is queued or running (tests). -> True when idle."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            with self.lock:
                if not self.jobs:
                    return True
                job = next(iter(self.jobs.values()))
            job.done.wait(max(0.0, end - time.monotonic()))
        with self.lock:
            return not self.jobs

    def clear(self):
        with self.lock:
            self.entries.clear()
