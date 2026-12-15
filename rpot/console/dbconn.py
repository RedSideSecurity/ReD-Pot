"""Thread-safe access to the console database (B7, CE 1.0.1).

The console used ONE sqlite3 connection for every thread (check_same_thread=False). Ingest held the engine lock
and an explicit BEGIN/COMMIT, but the API read paths (graph, world map, summary, incidents ...) ran on the same
connection without it. Concurrent use of one connection gives sqlite3.InterfaceError "bad parameter or other API
misuse", half-read rows (IndexError), reads inside another thread's open transaction, and failed ingest batches
(UNIQUE constraint, rolled back).

SharedDB wraps that connection; Engine.db and Fleet use it unchanged (execute / executemany / executescript,
iteration, fetchone / fetchall, lastrowid, rowcount):

* Every statement that may write (and BEGIN / COMMIT / PRAGMA / EXPLAIN ...) runs on the single write connection
  under the engine's RLock, and its rows are fetched completely inside the lock, so no cursor is ever stepped by
  two threads. Ingest holds the same RLock for its whole transaction, so nothing else touches the connection
  between its BEGIN and COMMIT.
* SELECT / WITH statements run on a per-thread READ-ONLY connection (mode=ro, query_only) without the lock — the
  database is in WAL mode, so readers see the latest committed state and never block the writer. Exception: while
  the write connection has an open transaction (the thread inside ingest, which must see its own uncommitted rows),
  SELECTs of the thread holding that transaction take the locked write connection too.

CE 1.0.2 (store foundation):
* Connection settings: the write connection keeps the WAL at most JOURNAL_SIZE_LIMIT after a checkpoint and has a
  WRITER_CACHE_KIB page cache; every read-only connection has READER_CACHE_KIB and no memory map (the console runs in
  a 384 MiB container). Temporary B-trees go to files (SQLITE_TMPDIR on the data volume, B8).
* RC-79 (QA N-1): there is one read-only connection per thread that reads (2 x 24 cheroot workers plus background
  threads), so release() gives its page cache back when a request / background map job ends. Without it the caches
  of every worker stayed for the life of the process (192 MiB after a read-only bench on a 4-week lab DB).
* read_budget(rows, seconds, nbytes): a bounded read on THIS thread's read-only connection. A SQLite progress
  handler (every PROGRESS_N VM steps) stops the running statement when about `rows` rows were examined
  (rows x OPS_PER_ROW VM steps) or `seconds` passed; the caller counts the bytes it keeps with take(). Either way the
  block ends quietly with .hit set (the page is "partial"); rows read before the cut stay with the caller when the
  read is streamed (iter_rows).
* ReadSlots: at most `per_ip` heavy reads per client address and `total` overall at the same time; one more raises
  Busy (HTTP 429, Retry-After 2).
* Write-lock holds are measured: a write transaction (BEGIN .. COMMIT/ROLLBACK) or a single autocommit write that
  keeps the write connection longer than LOCK_WARN_S is logged, at most one line per LOCK_LOG_EVERY s, with the
  statement class only ("INSERT events", "DELETE alert_records" ...), never parameters or event data.
"""
import os
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

_READ = re.compile(r"\s*(SELECT|WITH)\b", re.IGNORECASE)
_DROPS_IDS = re.compile(r"\s*(ROLLBACK|DELETE)\b", re.IGNORECASE)     # may lower MAX(id): store.next_id cache
_BEGIN = re.compile(r"\s*BEGIN\b", re.IGNORECASE)
_WORD = re.compile(r"\s*([A-Za-z]+)")
# the target table of a write: an identifier from OUR statement text, never a parameter
_TARGET = re.compile(r"\b(?:INTO|FROM|UPDATE|TABLE|INDEX|ON)\s+(?:OR\s+\w+\s+)?(?:IF\s+(?:NOT\s+)?EXISTS\s+)?"
                     r"[\"`\[]?([A-Za-z_][A-Za-z0-9_]{0,40})", re.IGNORECASE)
_WRITES = {"INSERT", "REPLACE", "UPDATE", "DELETE", "CREATE", "DROP", "ALTER", "PRAGMA", "VACUUM", "REINDEX",
           "ANALYZE"}

JOURNAL_SIZE_LIMIT = 64 * 1024 * 1024  # bytes: the WAL file is truncated back to this after a checkpoint
WRITER_CACHE_KIB = 16384               # page cache of the write connection
READER_CACHE_KIB = 4096                # page cache of each read-only connection (RC-79: released after each request)
PROGRESS_N = 1000                      # VM steps between two budget checks
OPS_PER_ROW = 20                       # VM steps counted as one examined row (read_budget `rows`)


def stmt_class(sql):
    """'INSERT events', 'DELETE alert_records', 'BEGIN' ...: verb and target table of OUR statement text (bounded;
    parameters and literals are never part of it)."""
    m = _WORD.match(sql or "")
    verb = m.group(1).upper()[:16] if m else "?"
    if verb in ("INSERT", "REPLACE", "UPDATE", "DELETE", "CREATE", "DROP", "ALTER"):
        t = _TARGET.search(sql[:400])
        if t:
            return f"{verb} {t.group(1)}"
    return verb


def _env_int(name, default, lo, hi):
    """RC-63 F6: an integer tuning knob from the environment, clamped to [lo, hi]; `default` when unset or bad."""
    try:
        v = int(os.environ.get(name, ""))
    except ValueError:
        return default
    return max(lo, min(hi, v))


def tune_writer(conn):
    """Writer connection tuning. RC-63 F6 (measured tuning only, defaults unchanged): RPOT_WRITER_CACHE_KIB (2048..131072) and
    RPOT_WAL_AUTOCHECKPOINT (pages, 100..20000; SQLite default 1000) let QA measure on a copy without a rebuild."""
    conn.execute(f"PRAGMA journal_size_limit={JOURNAL_SIZE_LIMIT}")
    conn.execute(f"PRAGMA cache_size=-{_env_int('RPOT_WRITER_CACHE_KIB', WRITER_CACHE_KIB, 2048, 131072)}")
    conn.execute("PRAGMA temp_store=FILE")
    ckpt = _env_int("RPOT_WAL_AUTOCHECKPOINT", 0, 100, 20000) if os.environ.get("RPOT_WAL_AUTOCHECKPOINT") else 0
    if ckpt:
        conn.execute(f"PRAGMA wal_autocheckpoint={ckpt}")


def tune_reader(conn):
    conn.execute(f"PRAGMA cache_size=-{READER_CACHE_KIB}")
    conn.execute("PRAGMA mmap_size=0")
    conn.execute("PRAGMA temp_store=FILE")


class Budget(Exception):
    """Raised inside a read_budget block when the byte budget is used up (take()); the block swallows it."""


class Busy(Exception):
    """No read slot free for this client (ReadSlots): HTTP 429, Retry-After 2."""


class ReadBudget:
    """State of one read_budget block. `hit` = the budget ended the read (the answer is partial)."""

    def __init__(self, rows, seconds, nbytes, clock=time.monotonic):
        self.ops, self.seconds, self.nbytes, self.clock = int(rows) * OPS_PER_ROW, float(seconds), int(nbytes), clock
        self.t0 = clock()
        self.used = 0           # VM steps seen by the progress handler (multiples of PROGRESS_N)
        self.taken = 0          # bytes the caller kept (take)
        self.hit = False

    @property
    def partial(self):
        return self.hit

    def __call__(self):                     # SQLite progress handler: a true return interrupts the statement
        self.used += PROGRESS_N
        if self.used >= self.ops or self.clock() - self.t0 >= self.seconds:
            self.hit = True
        return self.hit

    def over(self):
        return self.hit or self.used >= self.ops or self.clock() - self.t0 >= self.seconds or \
            self.taken >= self.nbytes

    def take(self, n):
        """Count `n` bytes of a row the caller keeps. Raises Budget when the byte budget is reached (the row that
        reached it is already counted: keep it, then the block ends)."""
        self.taken += int(n)
        if self.taken >= self.nbytes:
            self.hit = True
            raise Budget()


class ReadSlots:
    """At most `per_ip` concurrent heavy reads per client address and `total` overall (events, incidents, hosts,
    drawers, map memo misses). Never waits: a request over the limit gets Busy (HTTP 429, fixed text)."""

    def __init__(self, per_ip=2, total=6):
        self.per_ip, self.total = int(per_ip), int(total)
        self._lock, self._by_ip, self._n = threading.Lock(), {}, 0

    @contextmanager
    def acquire(self, ip):
        ip = str(ip or "-")[:64]
        with self._lock:
            if self._n >= self.total or self._by_ip.get(ip, 0) >= self.per_ip:
                raise Busy()
            self._n += 1
            self._by_ip[ip] = self._by_ip.get(ip, 0) + 1
        try:
            yield
        finally:
            with self._lock:
                self._n -= 1
                left = self._by_ip.get(ip, 1) - 1
                if left > 0:
                    self._by_ip[ip] = left
                else:
                    self._by_ip.pop(ip, None)

    def in_use(self):
        with self._lock:
            return self._n


class Result:
    """Fully fetched result of one statement: iterable like a cursor."""
    __slots__ = ("rows", "lastrowid", "rowcount", "description", "_i")

    def __init__(self, rows, lastrowid=None, rowcount=-1, description=None):
        self.rows, self.lastrowid, self.rowcount, self.description, self._i = rows, lastrowid, rowcount, description, 0

    def __iter__(self):
        while self._i < len(self.rows):
            self._i += 1
            yield self.rows[self._i - 1]

    def fetchone(self):
        if self._i >= len(self.rows):
            return None
        self._i += 1
        return self.rows[self._i - 1]

    def fetchall(self):
        out, self._i = self.rows[self._i:], len(self.rows)
        return out

    def fetchmany(self, n=1):
        out = self.rows[self._i:self._i + n]
        self._i += len(out)
        return out


def _run(conn, sql, params):
    cur = conn.execute(sql, params)
    return Result(cur.fetchall() if cur.description else [], cur.lastrowid, cur.rowcount, cur.description)


class SharedDB:
    LOCK_WARN_S = 1.0       # s: a write hold longer than this is logged ...
    LOCK_LOG_EVERY = 60.0   # ... at most once per this many seconds

    def __init__(self, conn, lock, path, clock=time.monotonic, log=None):
        self._conn, self._lock, self._tl, self._trace = conn, lock, threading.local(), None
        self.clock, self.log = clock, log or (lambda m: print(m, flush=True))
        self._hold, self._hold_last_log, self._hold_quiet = None, None, 0
        self.hi_cache = {}      # RC-63 F5: store.next_id cache; cleared by every ROLLBACK / DELETE statement and
        self._dv = None         # at a BEGIN when another connection changed the file (PRAGMA data_version)
        try:
            tune_writer(conn)
        except sqlite3.Error:
            pass
        self._ro_uri = None
        if path and path != ":memory:" and not str(path).startswith("file:"):
            # percent-quoted like export.ro_uri (no urllib import in the console: test_rc7_no_outbound)
            self._ro_uri = Path(os.path.abspath(str(path))).as_uri() + "?mode=ro"

    # ------------------------------------------------------------------ read-only connections
    def _reader(self):
        c = getattr(self._tl, "conn", None)
        if c is None:
            if self._ro_uri is None:
                return None
            try:
                c = sqlite3.connect(self._ro_uri, uri=True, isolation_level=None, check_same_thread=False, timeout=10)
                c.row_factory = self._conn.row_factory
                c.execute("PRAGMA query_only=ON")
                tune_reader(c)
            except sqlite3.Error:
                return None
            self._tl.conn, self._tl.trace = c, None
        if self._tl.trace is not self._trace:
            c.set_trace_callback(self._trace)
            self._tl.trace = self._trace
        return c

    # ------------------------------------------------------------------ cursor-like API
    def _mine(self):
        """Does THIS thread hold the engine lock with a transaction open (i.e. it is inside ingest)? Then its reads
        must see its own uncommitted rows (write connection). Other threads' transactions do not matter: a
        read-only connection sees the last committed state (WAL)."""
        if not self._conn.in_transaction:
            return False
        owned = getattr(self._lock, "_is_owned", None)
        return owned() if owned else True

    def execute(self, sql, params=()):
        if _READ.match(sql) and not self._mine():
            c = self._reader()
            if c is not None:
                return _run(c, sql, params)
        with self._lock:
            t0 = self.clock()
            if _DROPS_IDS.match(sql):
                self.hi_cache.clear()
            try:
                res = _run(self._conn, sql, params)
                if _BEGIN.match(sql):
                    self._check_external()
                return res
            finally:
                self._held(t0, sql)

    def _check_external(self):
        """Inside a just-opened transaction: drop the next_id cache when another connection (a sqlite3 shell, a tool)
        committed since the last check. One PRAGMA per write transaction (no page read)."""
        try:
            dv = self._conn.execute("PRAGMA data_version").fetchone()[0]
        except sqlite3.Error:
            dv = None
        if dv is None or dv != self._dv:
            self.hi_cache.clear()
        self._dv = dv

    def release(self):
        """RC-79 (QA N-1): give back the page cache of THIS thread's read-only connection (PRAGMA shrink_memory:
        sqlite3_db_release_memory, frees every cached page no statement is using). Called when an HTTP request ends
        (both listeners) and after a background map job. Without it every worker thread that ever read kept a full
        reader cache for the life of the process (48 cheroot workers x READER_CACHE_KIB), the console went over its
        384 MiB limit and never came back down. The OS page cache still holds the file pages, so the next read
        on this thread costs a pread() per page instead of a memcpy. Not inside a read_budget block. -> released?"""
        c = getattr(self._tl, "conn", None)
        if c is None or getattr(self._tl, "budget", None) is not None:
            return False
        try:
            c.execute("PRAGMA shrink_memory")
        except sqlite3.Error:
            return False
        return True

    def iter_read(self, sql, params=()):
        """B8: a large read STREAMED as plain tuples from this thread's read-only connection (nothing held in memory
        but the current row). Falls back to the locked write connection (materialised) inside this thread's own
        transaction or without a read-only connection."""
        if not self._mine():
            c = self._reader()
            if c is not None:
                cur = c.cursor()
                cur.row_factory = None
                yield from cur.execute(sql, params)
                return
        with self._lock:
            cur = self._conn.cursor()
            cur.row_factory = None
            rows = cur.execute(sql, params).fetchall()
        yield from rows

    def iter_rows(self, sql, params=()):
        """A read STREAMED row by row with the normal row factory from this thread's read-only connection, so a
        read_budget interrupt keeps the rows already yielded. Inside this thread's own transaction (or without a
        read-only connection) it runs on the write connection under the lock, still streamed."""
        if not self._mine():
            c = self._reader()
            if c is not None:
                yield from c.execute(sql, params)
                return
        with self._lock:
            yield from self._conn.execute(sql, params)

    @contextmanager
    def read_budget(self, rows, seconds, nbytes, clock=None):
        """Bounded read block (see the module text). Yields a ReadBudget; after the block `.hit` tells whether the
        budget ended it. The handler is set on the connection this thread's reads use (its read-only connection, or
        the write connection under the lock inside its own transaction / without a read-only one). Not nestable."""
        if getattr(self._tl, "budget", None) is not None:
            raise RuntimeError("read_budget blocks do not nest")
        b = ReadBudget(rows, seconds, nbytes, clock or time.monotonic)
        c = None if self._mine() else self._reader()
        held = c is None
        if held:
            self._lock.acquire()
            c = self._conn
        self._tl.budget = b
        c.set_progress_handler(b, PROGRESS_N)
        try:
            yield b
        except Budget:
            b.hit = True
        except sqlite3.OperationalError as e:
            if not (b.hit and "interrupt" in str(e).lower()):
                raise
        finally:
            c.set_progress_handler(None, PROGRESS_N)
            self._tl.budget = None
            if held:
                self._lock.release()

    def executemany(self, sql, seq):
        with self._lock:
            t0 = self.clock()
            try:
                cur = self._conn.executemany(sql, seq)
                return Result([], cur.lastrowid, cur.rowcount)
            finally:
                self._held(t0, sql)

    def executescript(self, script):
        with self._lock:
            self.hi_cache.clear()           # a script may roll back or delete anything
            t0 = self.clock()
            try:
                self._conn.executescript(script)
                return Result([])
            finally:
                self._held(t0, "SCRIPT")

    def commit(self):
        with self._lock:
            t0 = self.clock()
            try:
                self._conn.commit()
            finally:
                self._held(t0, "COMMIT")

    def rollback(self):
        with self._lock:
            self.hi_cache.clear()
            t0 = self.clock()
            try:
                self._conn.rollback()
            finally:
                self._held(t0, "ROLLBACK")

    # ------------------------------------------------------------------ write-lock hold log
    def _held(self, t0, sql):
        """After a statement on the write connection (caller holds the lock). A transaction is timed from the
        statement that opened it to the one that ended it; an autocommit write on its own."""
        try:
            now = self.clock()
            cls = stmt_class(sql)
            h = self._hold
            if self._conn.in_transaction:
                if h is None:
                    self._hold = h = [t0, None, 0]
                h[2] += 1
                if h[1] is None and cls.split(" ")[0] in _WRITES:
                    h[1] = cls
                return
            if h is not None:                       # COMMIT / ROLLBACK (or an error) ended the transaction
                self._hold = None
                self._hold_note(now - h[0], f"transaction {h[1] or 'read-only'}, {h[2] + 1} statements, "
                                            f"ended by {cls}")
            elif cls.split(" ")[0] in _WRITES:
                self._hold_note(now - t0, cls)
        except Exception:                           # instrumentation never breaks a statement
            pass

    def _hold_note(self, dt, what):
        if dt <= self.LOCK_WARN_S:
            return
        now = self.clock()
        if self._hold_last_log is not None and now - self._hold_last_log < self.LOCK_LOG_EVERY:
            self._hold_quiet += 1
            return
        more = f" (+{self._hold_quiet} more over {self.LOCK_WARN_S:g} s since the last line)" if self._hold_quiet else ""
        self._hold_last_log, self._hold_quiet = now, 0
        self.log(f"[ReD-Pot manager] WARNING: database write lock held {dt:.2f} s: {what}{more}")

    def set_trace_callback(self, cb):
        """Applies to the write connection and to every read-only connection (tests count statements)."""
        self._trace = cb
        with self._lock:
            self._conn.set_trace_callback(cb)

    def close(self):
        with self._lock:
            self._conn.close()
        c = getattr(self._tl, "conn", None)
        if c is not None:
            c.close()
            self._tl.conn = None

    @property
    def in_transaction(self):
        return self._conn.in_transaction

    @property
    def row_factory(self):
        return self._conn.row_factory

    @row_factory.setter
    def row_factory(self, f):
        self._conn.row_factory = f

    def __getattr__(self, name):          # anything else (rare): the write connection, under the lock
        attr = getattr(self._conn, name)
        if not callable(attr):
            return attr

        def locked(*a, **k):
            with self._lock:
                return attr(*a, **k)
        return locked
