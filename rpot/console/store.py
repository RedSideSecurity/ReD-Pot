"""Console store foundation (CE 1.0.2): small state table, additive schema, index plan, background walk.

    plan = store.init(db)          Engine.__init__, before the listeners: bounded, no step reads a whole big table
    eng.walk = store.Walk(eng)     deferred index builds + resumable backfill of registered consumers
    eng.walk.start()

ce_meta(k, v): JSON values of at most META_MAX bytes, parsed defensively (a bad value is removed, one log line, and
the caller's default applies). Keys: store_schema, ru_hi (highest event id whose rollup delta is committed), walk
(id ranges [lo, hi] still to backfill, newest first, at most WALK_RANGES_MAX), purge, retention_seen,
retention_clock, and the id high-water marks hi_events / hi_incidents / hi_alert_records (raise_hi / next_id).

Ids are never reused (RC-59 L1). The 1.0.1 tables are INTEGER PRIMARY KEY without AUTOINCREMENT, so SQLite gives a
new row MAX(id) + 1 and would hand out the id of a purged newest row again (alerts.json / SIEM lines and links then
point at a different incident). Every purge transaction first raises hi_<table> to MAX(id) (raise_hi), and every
insert of an incident / alert record / event uses next_id(): hi + 1 when the newest ids were deleted, else NULL (SQLite's
own MAX(id) + 1). Two O(1) probes, no table rebuild; a 1.0.1 console reads the rows unchanged after a rollback.

Start sequence of init():
1. additive DDL: ce_meta, the schema functions registered with add_schema() (rollup tables), incidents.touched;
2. index plan: each index of INDEXES is built inline when its table's row span (MAX(rowid) - MIN(rowid), two index
   probes) is at most INDEX_INLINE_MAX AND its estimate (span / build rate) fits what is left of START_INDEX_S, else
   it is left to the walk thread (deferred, DEFER_DELAY s after start). RC-66: the start spends at most START_INDEX_S
   on inline builds in total. A row count says little about the time on a slow disk with a cold cache (QA RC-57: ~61 s
   of inline builds on a 4-week DB, 90 s update health limit), so each inline build runs with a deadline (a SQLite
   progress handler): a build that reaches it is interrupted, SQLite rolls that one CREATE INDEX back (no partial
   index, nothing else changes) and the index is deferred instead. The console then listens with the 1.0.1 indexes
   (reads that would use the new ones are slower, never wrong) and the status reports the pending ones;
3. backfill plan: hi0 = MAX(events.id). No ru_hi yet (first start) -> walk = [[MIN(id), hi0]]; ru_hi < hi0 (an older
   console wrote rows after a rollback) -> [ru_hi + 1, hi0] goes first. Then ru_hi = hi0, in one transaction. From
   here every ingest transaction advances ru_hi, so live rows (> hi0) and walked rows (<= hi0) never overlap.

Walk thread: deferred index builds whose estimate (rows / build rate of that table) is at most DEFER_MAX_S, one per lock
hold, DEFER_PAUSE s apart. A deferred build holds the engine lock (ingest waits), so it is stopped the same way after
DEFER_HARD_S, below the sensors' 60 s in-memory retry (D-9): no event is pushed to a decoy's undelivered log by an
index build. DEFER_HARD_S is the real bound; DEFER_MAX_S only skips builds that would very likely hit it. The rate of
a table is the one measured by its last build, i.e. for incidents the 4-column inc_lvl on a cold cache, so the
smaller inc_span / inc_open that follow on a warm cache take about a third of their estimate (RC-75, QA I-3: 27 s
estimated, 8-12 s real). A build estimated over DEFER_MAX_S, or one stopped at DEFER_HARD_S (which lowers the measured
rate), is tried again every DEFER_RETRY_S, still stopped at DEFER_HARD_S, or sooner once the purge has shrunk the
table (checked every DEFER_RECHECK s): incidents are kept 365 days, so "until the table is smaller" can mean never.
Then the backfill: newest range first, WALK_ROWS rows by id DESC read on the read-only connection (no lock), each
consumer's delta built in memory, then ONE write transaction that applies every delta and shrinks the range. A kill
at any point resumes from ce_meta.walk; a range is never counted twice. Without a registered consumer the walk keeps
its ranges and does nothing.
"""
import json
import re
import sqlite3
import threading
import time
from collections import namedtuple

from rpot.console.dbconn import Budget, Busy, ReadSlots  # noqa: F401  (re-exported for the read paths)

STORE_SCHEMA = 1
META_MAX = 4096                 # bytes of one ce_meta value
INDEX_INLINE_MAX = 1_000_000    # rows: bigger tables get their new indexes from the walk thread
DEFER_DELAY = 120.0             # s after start before a deferred build (past the update's 90 s health check)
DEFER_PAUSE = 1.0               # s between two deferred builds (the engine lock is free in between)
DEFER_MAX_S = 35.0              # s: a deferred build estimated longer than this waits (RC-75: was 20 s, below
                                # the measured inc_lvl / ar_inc builds of 27 s / 33 s that DEFER_HARD_S allowed)
DEFER_RECHECK = 600.0           # s between two checks of a build that was too big
DEFER_RETRY_S = 6 * 3600.0      # s: a build over DEFER_MAX_S or stopped at DEFER_HARD_S is tried again after this
START_INDEX_S = 10.0            # s: all inline index builds of one start together (RC-66; update health limit 90 s)
DEFER_HARD_S = 45.0             # s: a deferred build (engine lock held) is stopped here (sensor retry window 60 s)
PROGRESS_N = 1000               # SQLite VM steps between two deadline checks of a bounded build
INDEX_RATE = 250_000.0          # rows/s of one index build before a real build was measured (~4 s per 1M rows)
RATE_MIN_ROWS = 50_000          # a build of at least this many rows updates the measured rate
COUNT_SECONDS = 5.0             # budget of the row count that refines a too-big span estimate
WALK_ROWS = 2000                # rows read per backfill step
WALK_ROWS_MIN = 100
WALK_HOLD_S = 0.2               # s: target for one backfill write transaction (the batch shrinks above it)
WALK_PAUSE = 0.05               # s between two backfill steps
WALK_RANGES_MAX = 16
WALK_ERR_PAUSE = 30.0           # s after a failed step
PROGRESS_WINDOW_S = 120.0       # s of step samples the rebuild rate (and so its time left) is measured over
PROGRESS_MIN_S = 10.0           # s of samples before a time left is given
PROGRESS_LOG_S = 300.0          # s between two "history rebuild" progress lines in the console log
PURGE_DELAY = 300.0             # s after start before the first retention run (past the health check and first load)

SCHEMA = "CREATE TABLE IF NOT EXISTS ce_meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);"
COLUMNS = (("incidents", "touched", "INT"),)      # 1 = an analyst changed status / note
INDEXES = (
    # RC-64: id and src_ip make inc_lvl covering for the summary counters (no table row per incident); same index,
    # so no extra write per incident update; (level, last_ts, id) keeps the incidents-page order
    ("incidents", "inc_lvl", "CREATE INDEX IF NOT EXISTS inc_lvl ON incidents(level, last_ts, id, src_ip)"),
    # RC-84 (QA N-5): the export's day range (first_ts < end AND last_ts >= start) as one bounded range on last_ts with
    # first_ts tested in the index entry. Replaces the 1.0.2 RC inc_first(first_ts), which bounded only the end and so
    # read nearly every incident row for a recent day; nothing else read inc_first (an existing one is left alone).
    ("incidents", "inc_span", "CREATE INDEX IF NOT EXISTS inc_span ON incidents(last_ts, first_ts)"),
    ("incidents", "inc_open", "CREATE INDEX IF NOT EXISTS inc_open ON incidents(src_ip, id) WHERE status = 'open'"),
    ("alert_records", "ar_inc", "CREATE INDEX IF NOT EXISTS ar_inc ON alert_records(incident_id)"),
    ("hosts", "hosts_last", "CREATE INDEX IF NOT EXISTS hosts_last ON hosts(last_ts)"),
)
_TABLES = {t for t, _n, _s in INDEXES} | {"events"}
_COL_ID = re.compile(r"(?<![\w.])id(?!\w)")
_COL_TS = re.compile(r"(?<![\w.])ts(?!\w)")

StartPlan = namedtuple("StartPlan", "deferred walk")

_schema_fns = []


def _log(msg):
    print(f"[ReD-Pot manager] {msg}", flush=True)


def add_schema(fn):
    """Register fn(db): additive DDL (CREATE ... IF NOT EXISTS) run by init() as start step 1. Idempotent."""
    if fn not in _schema_fns:
        _schema_fns.append(fn)
    return fn


# ---------------------------------------------------------------------------------------------- ce_meta
_VALID = {
    "store_schema": lambda v: type(v) is int and v >= 0,
    "ru_hi": lambda v: type(v) is int and v >= 0,
    "ru_pd_mark": lambda v: type(v) is int and v >= 0,
    "hi_events": lambda v: type(v) is int and v >= 0,
    "hi_incidents": lambda v: type(v) is int and v >= 0,
    "hi_alert_records": lambda v: type(v) is int and v >= 0,
    "walk": lambda v: isinstance(v, list) and len(v) <= WALK_RANGES_MAX and all(
        isinstance(r, list) and len(r) == 2 and all(type(x) is int and x >= 0 for x in r) and r[0] <= r[1]
        for r in v),
}


def meta_get(db, k, default=None):
    """JSON value of key k, or `default`. A value that is too big, does not parse or has the wrong shape for a known
    key is removed (one log line) and `default` is returned."""
    row = db.execute("SELECT v FROM ce_meta WHERE k=?", (k,)).fetchone()
    if row is None:
        return default
    raw = row[0]
    try:
        if not isinstance(raw, str) or len(raw.encode("utf-8", "replace")) > META_MAX:
            raise ValueError("size")
        v = json.loads(raw)
        if k in _VALID and not _VALID[k](v):
            raise ValueError("shape")
    except (ValueError, TypeError, RecursionError):
        _log(f"WARNING: store state {str(k)[:32]!r} was unreadable and has been reset")
        db.execute("DELETE FROM ce_meta WHERE k=?", (k,))
        return default
    return v


def meta_set(db, k, v):
    """Store v (JSON) under k. ValueError when the text is over META_MAX bytes or has the wrong shape."""
    raw = json.dumps(v, separators=(",", ":"))
    if len(raw.encode("utf-8")) > META_MAX:
        raise ValueError(f"ce_meta {k}: value over {META_MAX} bytes")
    if k in _VALID and not _VALID[k](v):
        raise ValueError(f"ce_meta {k}: bad value")
    db.execute("INSERT INTO ce_meta(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, raw))


# ---------------------------------------------------------------------------------------------- id high-water marks
HI_TABLES = ("events", "incidents", "alert_records")


def _max_id(db, table):
    if table not in HI_TABLES:
        raise ValueError(table)
    return db.execute(f"SELECT MAX(rowid) FROM {table}").fetchone()[0]     # table: a constant of this module


def _hi_cache(db):
    """RC-63 F5: the per-connection cache of next_id (dbconn.SharedDB.hi_cache, a dict table -> True once MAX(id) was
    seen at or above the mark), or None for a plain sqlite3 connection (no cache: two probes per call). SharedDB
    clears it on every ROLLBACK / ROLLBACK TO (an insert that lifted MAX(id) above the mark may be undone) and every
    DELETE (rows under an older mark may go)."""
    c = getattr(db, "hi_cache", None)
    return c if isinstance(c, dict) and db.in_transaction else None     # only inside a write transaction


def raise_hi(db, table):
    """Inside the caller's DELETE transaction, before the delete: ce_meta hi_<table> = max(hi, MAX(id)). Every id that
    is deleted later in it is then covered by the mark. O(1); writes only when the mark moves. Drops the next_id
    cache of the table (the delete may remove the newest ids)."""
    cache = _hi_cache(db)
    if cache is not None:
        cache.pop(table, None)
    top = _max_id(db, table)
    if top is not None and top > meta_get(db, "hi_" + table, 0):
        meta_set(db, "hi_" + table, int(top))


def next_id(db, table):
    """Id for the next INSERT into `table`, inside the caller's write transaction: hi_<table> + 1 when the mark is
    above MAX(id) (the newest ids were purged), else None (SQLite's own MAX(id) + 1, then above the mark too).

    RC-63 F5: once MAX(id) >= the mark was seen (or there is no mark), every later insert gets None without a
    statement until raise_hi() or a rollback drops the cache entry (_hi_cache)."""
    if table not in HI_TABLES:
        raise ValueError(table)
    cache = _hi_cache(db)
    if cache is not None and cache.get(table):
        return None
    hi = meta_get(db, "hi_" + table, 0)
    if not hi:
        if cache is not None:
            cache[table] = True
        return None
    top = _max_id(db, table)
    if top is None or top < hi:
        return hi + 1
    if cache is not None:
        cache[table] = True
    return None


# ---------------------------------------------------------------------------------------------- schema / plan
def has_index(db, name):
    return db.execute("SELECT 1 FROM sqlite_master WHERE type='index' AND name=?", (name,)).fetchone() is not None


def row_span(db, table):
    """MAX(rowid) - MIN(rowid) + 1 (0 when empty): two separate probes. (MIN and MAX in ONE statement is not
    optimised by SQLite and reads the whole table.) An upper bound of the rows."""
    lo, hi = id_bounds(db, table)
    return 0 if lo is None else hi - lo + 1


def id_bounds(db, table):
    """(MIN(rowid), MAX(rowid)) of a store table, each an O(1) b-tree probe; (None, None) when empty."""
    if table not in _TABLES:
        raise ValueError(table)
    lo = db.execute(f"SELECT MIN(rowid) FROM {table}").fetchone()[0]       # table: a constant of this module
    hi = db.execute(f"SELECT MAX(rowid) FROM {table}").fetchone()[0]
    return lo, hi


def _ensure_columns(db):
    for table, col, typ in COLUMNS:
        if col not in {r[1] for r in db.execute(f"PRAGMA table_info({table})")}:
            db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {typ}")


def _trim(ranges):
    if len(ranges) > WALK_RANGES_MAX:
        lost = ranges[WALK_RANGES_MAX:]
        _log(f"WARNING: rollup history rebuild: {len(lost)} oldest id range(s) dropped "
             f"(ids {lost[-1][0]}..{lost[0][1]}); dashboard history before them stays incomplete")
        ranges = ranges[:WALK_RANGES_MAX]
    return ranges


def build_bounded(db, sql, seconds, clock=time.monotonic):
    """Run one CREATE INDEX on the write connection with a deadline. -> True when built, False when the deadline
    interrupted it: SQLite then rolls back that statement's own (autocommit) transaction, so there is no partial
    index and nothing else changed. The caller holds the engine lock (or nothing else writes yet: start)."""
    deadline = clock() + max(0.0, float(seconds))
    hit = [False]

    def check():                        # SQLite progress handler: a true return interrupts the statement
        if clock() >= deadline:
            hit[0] = True
        return hit[0]

    db.set_progress_handler(check, PROGRESS_N)
    try:
        db.execute(sql)
        return True
    except sqlite3.OperationalError as e:
        if not (hit[0] and "interrupt" in str(e).lower()):
            raise
        if db.in_transaction:           # autocommit statement: SQLite has rolled it back already; be sure
            db.execute("ROLLBACK")
        return False
    finally:
        db.set_progress_handler(None, PROGRESS_N)


def start_index_line(built, stopped, n_deferred, spent):
    """The start log line of the inline index builds (RC-73, QA I-1): what was built, which build the start limit
    stopped (rolled back, nothing half-built) and how many builds the walk thread does later."""
    head = f"start: inline index build of {', '.join(built)} done" if built else "start: inline index build"
    if not stopped:
        return f"{head} in {spent:.1f} s (start limit {START_INDEX_S:g} s)"
    head = f"{head}, of {', '.join(stopped)}" if built else f"{head} of {', '.join(stopped)}"
    return (f"{head} stopped at {spent:.1f} s (start limit {START_INDEX_S:g} s; rolled back, nothing half-built), "
            f"{n_deferred} deferred to the background")


def init(db, clock=time.monotonic):
    """Start steps 1-3 (module text). -> StartPlan(deferred=[index names], walk=[(lo, hi), ...])."""
    db.executescript(SCHEMA)
    for fn in list(_schema_fns):
        fn(db)
    _ensure_columns(db)
    deferred, span, built, stopped, spent = [], {}, [], [], 0.0
    for table, name, sql in INDEXES:
        if has_index(db, name):
            continue
        if table not in span:
            span[table] = row_span(db, table)
        left = START_INDEX_S - spent
        if span[table] > INDEX_INLINE_MAX or (span[table] and span[table] / build_rate(table) > left):
            deferred.append(name)
            continue
        t0 = clock()
        ok = build_bounded(db, sql, left, clock)
        dt = clock() - t0
        spent += dt
        if ok:
            _note_rate(table, span[table], dt)
            built.append(name)
        else:
            _note_slow(table, span[table], dt)
            stopped.append(name)
            deferred.append(name)
    if spent >= 1.0 and (built or stopped):
        _log(start_index_line(built, stopped, len(deferred), spent))
    if deferred:
        _log(f"large tables: index build of {', '.join(deferred)} deferred to {int(DEFER_DELAY)} s after start "
             "(the console works meanwhile; views that need them are slower until then)")
    lo0, hi0 = id_bounds(db, "events")
    hi0 = hi0 or 0
    ru_hi = meta_get(db, "ru_hi")
    walk = meta_get(db, "walk", [])
    if ru_hi is None:
        walk = [[lo0, hi0]] if hi0 else []
    elif ru_hi < hi0:
        walk = [[ru_hi + 1, hi0]] + walk
    walk = _trim(walk)
    db.execute("BEGIN IMMEDIATE")
    try:
        meta_set(db, "store_schema", STORE_SCHEMA)
        meta_set(db, "walk", walk)
        meta_set(db, "ru_hi", hi0)
        db.execute("COMMIT")
    except BaseException:
        db.execute("ROLLBACK")
        raise
    return StartPlan(deferred, [tuple(r) for r in walk])


_rate = [INDEX_RATE]       # default rate of a table without a measurement
_rate_t = {}                # table -> rows/s measured on this machine (RC-66: per table, the row width differs a lot)


def _note_rate(table, rows, seconds):
    if rows >= RATE_MIN_ROWS and seconds > 0:
        _rate_t[table] = rows / seconds


def _note_slow(table, rows, seconds):
    """A build of `rows` rows did not finish in `seconds`: the real rate is below rows / seconds."""
    if rows > 0 and seconds > 0:
        _rate_t[table] = min(_rate_t.get(table, _rate[0]), rows / seconds)


def build_rate(table=None):
    """Rows per second of an index build on `table`: the slower of the default (INDEX_RATE) and the rate measured on
    this table. RC-66 (QA RC-57, lab 4-week shape): 67k rows/s for incidents but 8k rows/s for alert_records (wide
    rows), so one rate for every table under-estimated a build 30x."""
    return min(_rate[0], _rate_t.get(table, _rate[0]))


def ids_left(walk):
    """Event ids still to walk (sum of the ranges' spans): an upper bound of the rows (purged ids count too)."""
    try:
        return sum(max(0, int(hi) - int(lo) + 1) for lo, hi in walk or [])
    except (TypeError, ValueError):
        return 0


def _fmt_left(sec):
    if sec >= 5400:
        h, m = divmod(round(sec / 60), 60)
        return f"{h} h {m} min" if m else f"{h} h"
    return f"{max(1, round(sec / 60))} min"


def walk_from_ts(db):
    """ISO ts of the oldest event whose rollups are complete while the backfill runs (= the event right above the
    newest range still to walk), or None when nothing is left. One rowid probe."""
    walk = meta_get(db, "walk", [])
    if not walk:
        return None
    row = db.execute("SELECT ts FROM events WHERE id > ? ORDER BY id LIMIT 1", (walk[0][1],)).fetchone()
    return row[0] if row else ""


# ---------------------------------------------------------------------------------------------- walk thread
class Walk:
    """Background walk of one engine (module text). register() consumers before start()."""

    def __init__(self, eng, plan=None, clock=time.monotonic, sleep=None):
        self.eng, self.db, self.lock = eng, eng.db, eng.lock
        self.plan = plan if plan is not None else getattr(eng, "store_plan", None) or StartPlan([], [])
        self.pending = [n for n in self.plan.deferred if not has_index(self.db, n)]
        self._consumers = []
        self.cutoff = None              # optional callable -> ISO ts: rows older than it are not walked
        self.rows = WALK_ROWS
        self.clock = clock
        self._stop = threading.Event()
        self.sleep = sleep or (lambda s: self._stop.wait(s))
        self._retry_at = {}             # index name -> clock time of its next try although over DEFER_MAX_S
        self._err_last = None
        self.thread = None
        self._samples = []              # (clock, ids left) after each step, PROGRESS_WINDOW_S kept (progress())
        self._t0 = self._left0 = self._logged = None

    def register(self, name, fn, apply, cols="*"):
        """fn(rows) -> delta (rows: sqlite3.Row of events, newest first); apply(db, delta) runs inside the step's
        write transaction under the engine lock. `cols`: the SELECT column list of the id-range read (a code
        constant; it must name `id` and `ts`), e.g. to leave out the data blob of most rows. Several consumers with
        different lists read every column."""
        cols = str(cols)
        if cols != "*" and not (_COL_ID.search(cols) and _COL_TS.search(cols)):
            raise ValueError("walk cols must include id and ts")
        self._consumers = [c for c in self._consumers if c[0] != name] + [(str(name), fn, apply, cols)]

    def _cols(self):
        cs = {c[3] for c in self._consumers}
        return cs.pop() if len(cs) == 1 else "*"

    # ------------------------------------------------------------------ deferred indexes
    def _estimate(self, table):
        """Seconds a build on `table` would hold the lock (rows / measured rate). The span is an upper bound; when
        it says too big, a budgeted COUNT(*) on the read-only connection refines it (scattered deletes)."""
        n = row_span(self.db, table)
        est = n / build_rate(table)
        if est <= DEFER_MAX_S:
            return n, est
        got = None
        with self.db.read_budget(rows=10 ** 9, seconds=COUNT_SECONDS, nbytes=1 << 30) as b:
            got = self.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]   # table: INDEXES constant
        if got is not None and not b.hit:
            n = got
        return n, n / build_rate(table)

    def build_deferred(self):
        """Build the pending indexes that fit DEFER_MAX_S, or whose retry time (DEFER_RETRY_S) has come, one per
        lock hold. -> names built."""
        built = []
        for table, name, sql in INDEXES:
            if name not in self.pending or self._stop.is_set():
                continue
            if has_index(self.db, name):
                self.pending.remove(name)
                continue
            n, est = self._estimate(table)
            if est > DEFER_MAX_S:
                due = self._retry_at.get(name)
                if due is None:
                    self._retry_at[name] = self.clock() + DEFER_RETRY_S
                    _log(f"index {name}: {n} {table} rows, build estimated {est:.0f} s > {DEFER_MAX_S:g} s; "
                         f"it is tried in {_fmt_left(DEFER_RETRY_S)} (stopped at {DEFER_HARD_S:g} s if not done), "
                         "sooner if retention makes the table smaller")
                    continue
                if self.clock() < due:
                    continue
            _log(f"building index {name} on {n} {table} rows, estimated {est:.0f} s "
                 f"(limit {DEFER_HARD_S:g} s; new events wait)")
            t0 = self.clock()
            with self.lock:
                ok = build_bounded(self.db, sql, DEFER_HARD_S, self.clock)
            dt = self.clock() - t0
            if not ok:
                _note_slow(table, n, dt)
                self._retry_at[name] = self.clock() + DEFER_RETRY_S
                _log(f"index {name}: build stopped after {dt:.0f} s (limit {DEFER_HARD_S:g} s, new events were "
                     f"waiting); nothing changed, it is tried again in {_fmt_left(DEFER_RETRY_S)}, sooner if "
                     "retention makes the table smaller")
                if DEFER_PAUSE:
                    self.sleep(DEFER_PAUSE)
                continue
            _note_rate(table, n, dt)
            _log(f"index {name} built in {dt:.1f} s")
            self.pending.remove(name)
            built.append(name)
            if DEFER_PAUSE:
                self.sleep(DEFER_PAUSE)
        return built

    # ------------------------------------------------------------------ backfill
    def step(self):
        """One backfill step. -> rows read by it; 0 only when nothing is left to do (no consumer, no range). A step
        that only closes an empty range (ids purged meanwhile) counts as 1."""
        if not self._consumers:
            return 0
        walk = meta_get(self.db, "walk", [])
        if not walk:
            return 0
        lo, hi = walk[0]
        n = self.rows
        rows = self.db.execute(f"SELECT {self._cols()} FROM events WHERE id >= ? AND id <= ? ORDER BY id DESC "
                               "LIMIT ?", (lo, hi, n)).fetchall()     # cols: code constants (register)
        nread = max(1, len(rows))
        cut = self.cutoff() if self.cutoff else None
        done = len(rows) < n
        if cut is not None and rows and str(rows[0]["ts"] or "") < cut:
            rows, done = [], True       # the newest row of the batch is already past retention: rest of range too
        elif cut is not None:
            rows = [r for r in rows if str(r["ts"] or "") >= cut]
        new_hi = lo - 1 if done else rows[-1]["id"] - 1 if rows else lo - 1
        deltas = [(name, apply, fn(rows)) for name, fn, apply, _c in self._consumers] if rows else []
        with self.lock:
            t0 = self.clock()
            self.db.execute("BEGIN IMMEDIATE")
            try:
                cur = meta_get(self.db, "walk", [])
                if not cur or cur[0] != [lo, hi]:       # changed under us (never by design): redo from the state
                    self.db.execute("ROLLBACK")
                    return nread
                for _name, apply, delta in deltas:
                    apply(self.db, delta)
                rest = cur[1:] if new_hi < lo else [[lo, new_hi]] + cur[1:]
                meta_set(self.db, "walk", rest)
                self.db.execute("COMMIT")
            except BaseException:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise
            dt = self.clock() - t0
        self._sample(ids_left(rest))
        if dt > WALK_HOLD_S:
            self.rows = max(WALK_ROWS_MIN, self.rows // 2)
        elif dt < WALK_HOLD_S / 4:
            self.rows = min(WALK_ROWS, self.rows * 2)
        return nread

    def status(self):
        return {"indexes_pending": list(self.pending), "rollups_from": walk_from_ts(self.db)}

    # ------------------------------------------------------------------ progress (RC-65)
    def _sample(self, left):
        now = self.clock()
        if self._t0 is None:
            self._t0, self._left0 = now, left
        s = self._samples + [(now, left)]
        while len(s) > 2 and now - s[1][0] >= PROGRESS_WINDOW_S:
            s.pop(0)
        self._samples = s               # replaced, not changed in place: progress() reads it from other threads

    def progress(self):
        """While the backfill has ids left: {"events_left": ids left (upper bound), "eta_s": seconds left at the rate
        of the last PROGRESS_WINDOW_S, None until PROGRESS_MIN_S of steps were measured}; None when done / idle.
        No database read (the walk thread's own samples)."""
        s = self._samples
        if not s or not s[-1][1] or not self._consumers:
            return None
        (t1, l1), (t2, l2) = s[0], s[-1]
        eta = None
        if t2 - t1 >= PROGRESS_MIN_S and l1 > l2:
            eta = int(l2 / ((l1 - l2) / (t2 - t1)))
        return {"events_left": int(l2), "eta_s": eta}

    def _log_progress(self, final=False):
        now = self.clock()
        if final:
            if self._t0 is not None and self._left0:
                _log(f"history rebuild: complete ({self._left0} event ids in {_fmt_left(now - self._t0)})")
            return
        if self._logged is not None and now - self._logged < PROGRESS_LOG_S:
            return
        p = self.progress()
        if p is None:
            return
        first = self._logged is None
        self._logged = now
        _log(f"history rebuild: about {p['events_left']} events left"
             + (f", about {_fmt_left(p['eta_s'])} to go" if p["eta_s"] is not None else
                (" (time left measured in the next minutes)" if first else "")))

    # ------------------------------------------------------------------ thread
    def run(self):
        if self.pending:
            self.sleep(DEFER_DELAY)
            self._guard(self.build_deferred)
        while not self._stop.is_set():
            more = self._guard(self.step)
            if more is None:
                self.sleep(WALK_ERR_PAUSE)
            elif more:
                self._log_progress()
                self.sleep(WALK_PAUSE)
            else:
                self._log_progress(final=True)
                break
        while self.pending and not self._stop.is_set():
            self.sleep(DEFER_RECHECK)
            self._guard(self.build_deferred)

    def _guard(self, fn):
        try:
            return fn()
        except (sqlite3.Error, ValueError, TypeError, KeyError) as e:
            now = self.clock()
            if self._err_last is None or now - self._err_last >= 60:
                self._err_last = now
                _log(f"WARNING: background store walk: {type(e).__name__}: {str(e)[:200]}")
            return None

    def start(self):
        if self.thread is None:
            self.thread = threading.Thread(target=self.run, daemon=True, name="store-walk")
            self.thread.start()
        return self

    def stop(self, wait=5.0):
        self._stop.set()
        if self.thread is not None:
            self.thread.join(wait)
