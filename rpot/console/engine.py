"""Console engine: SQLite storage, ingest pipeline (score → escalate → incident → alert record),
host attribution and query helpers for the UI/API.

Alerts never leave the manager: each one is a line in alerts.json (if enabled) and a row in the
alert_records table (the source for Export). There is no outbound delivery of any kind."""
import ipaddress
import itertools
import os
import json
import re
import socket
import sqlite3
import threading
import time
from collections import OrderedDict
from datetime import datetime, timedelta, timezone

from rpot.console.scoring import Scorer, score, describe, top_holders, LEVEL_NAMES, gate_level, sampled_data
from rpot.console import noise
from rpot.console.geo import Geo
from rpot.console.logfile import JsonlLog
from rpot.console.fleet import Fleet
from rpot.console.dbconn import ReadSlots, SharedDB
from rpot.console import rollup, store
from rpot.console.groupcommit import GroupCommit, WINDOW_S
from rpot.console.reads import EvFilter, ReadsMixin
from rpot.console import retention
from rpot.console import memo
from rpot.common.edition import MAX_DECOYS
from rpot.common.iputil import ip_obj, norm_ip
from rpot.common.jsonsafe import dumps_safe, loads_lenient

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, ts TEXT, sensor TEXT, role TEXT, sensor_ip TEXT, src_ip TEXT, src_port INT,
  dst_port INT, proto TEXT, type TEXT, session TEXT, level INT, data TEXT, incident_id INT, allowlisted INT DEFAULT 0);
CREATE INDEX IF NOT EXISTS ev_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ev_src ON events(src_ip, ts);
CREATE INDEX IF NOT EXISTS ev_inc ON events(incident_id);
CREATE TABLE IF NOT EXISTS incidents(
  id INTEGER PRIMARY KEY, src_ip TEXT, first_ts TEXT, last_ts TEXT, level INT, title TEXT,
  status TEXT DEFAULT 'open', sensors TEXT, count INT DEFAULT 0, alerted_level INT DEFAULT 0, note TEXT);
-- incidents.alerted_level: highest level already written as an alert record for this incident (dedupe
-- watermark, so a new record is written only when the incident's level rises). Not a delivery status.
CREATE INDEX IF NOT EXISTS inc_src ON incidents(src_ip, last_ts);
CREATE TABLE IF NOT EXISTS hosts(
  ip TEXT PRIMARY KEY, first_ts TEXT, last_ts TEXT, max_level INT DEFAULT 0, internal INT,
  names TEXT DEFAULT '{}', rdns TEXT);
CREATE TABLE IF NOT EXISTS sensors(
  name TEXT PRIMARY KEY, role TEXT, ip TEXT, title TEXT, os TEXT, version TEXT, services TEXT,
  last_seen TEXT, started TEXT);
CREATE TABLE IF NOT EXISTS alert_records(
  id INTEGER PRIMARY KEY, ts TEXT, incident_id INT, level INT, record TEXT);
CREATE INDEX IF NOT EXISTS ar_ts ON alert_records(ts);
"""



def ce_limit_sql(max_decoys=MAX_DECOYS):
    """D-6 layer 6: the decoy cap inside the database. ce_local(n) = local decoys in rpot.json (written at
    every start). A remote row that would exceed the cap, an un-revoke and any change of `remote` abort,
    whoever writes the row (console code, rpotctl, a hand-run sqlite3 shell)."""
    m = int(max_decoys)
    return f"""
CREATE TABLE IF NOT EXISTS ce_local(id INTEGER PRIMARY KEY CHECK (id = 1), n INT NOT NULL);
DROP TRIGGER IF EXISTS ce_limit_insert;
DROP TRIGGER IF EXISTS ce_no_unrevoke;
DROP TRIGGER IF EXISTS ce_no_remote_flip;
CREATE TRIGGER ce_limit_insert BEFORE INSERT ON fleet
WHEN NEW.remote = 1 AND NEW.revoked = 0
 AND (SELECT COUNT(*) FROM fleet WHERE remote = 1 AND revoked = 0 AND name <> NEW.name)
   + COALESCE((SELECT n FROM ce_local WHERE id = 1), {m}) >= {m}
BEGIN SELECT RAISE(ABORT, 'decoy limit'); END;
CREATE TRIGGER ce_no_unrevoke BEFORE UPDATE OF revoked ON fleet
WHEN OLD.revoked = 1 AND NEW.revoked = 0
BEGIN SELECT RAISE(ABORT, 'decoy limit: a revoked sensor cannot be restored'); END;
CREATE TRIGGER ce_no_remote_flip BEFORE UPDATE OF remote ON fleet
WHEN OLD.remote IS NOT NEW.remote
BEGIN SELECT RAISE(ABORT, 'decoy limit: remote flag is immutable'); END;
"""


INCIDENT_GAP = 3600  # seconds: same source quiet for longer → new incident
TS_PAST = timedelta(minutes=15)     # sensor timestamps older than this are restamped (CE never replays old events)
TS_FUTURE = timedelta(minutes=5)
SKEW_WARN_MAX = 1000                # bound on the "already warned" set of decoy names
GAP_WINDOW = 300                    # s: at most one sensor.gap note per decoy per window; extras are merged
GAP_STATE_MAX = 1000                # bound on the per-decoy gap-window state
NOTE_MAX_LINES = 20                 # decoy-health incident notes keep only their newest lines ...
NOTE_MAX_BYTES = 4096               # ... and at most this many characters
GAP_TS_PAST = timedelta(days=30)    # sensor.gap first_ts/last_ts outside [now-30d, now+5min] are dropped
GAP_TS_FMT = "%Y-%m-%d %H:%M:%S"
SERVICE_ALERT_WINDOW = 300          # s: at most one "decoy service down" alert record per decoy per window (F-02)
HEALTH_MAX = 64                     # bound on the per-decoy service health map
GAP_TS_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}")


def _stored_data(text):
    """An events.data cell as a dict. R-4: rows stored before 1.0.2 may hold NaN / Infinity (shown as text) or text
    that is not a JSON object; one such row must never break a drawer or the live feed."""
    try:
        v = loads_lenient(text or "{}")
    except (ValueError, TypeError, RecursionError):
        return {}
    return v if isinstance(v, dict) else {"value": v}


def cap_note(old, line):
    """Append `line` to an incident note and keep only the newest NOTE_MAX_LINES lines / NOTE_MAX_BYTES chars.
    O(1) in the size of `old` (only its tail is looked at), so a note can never grow without bound."""
    tail = (old or "")[-(NOTE_MAX_BYTES + 1):]
    lines = [x for x in tail.split("\n") if x]
    if old and len(old) > NOTE_MAX_BYTES and lines:
        lines = lines[1:]                   # the first piece of a cut tail is a partial line
    lines = (lines + [line])[-NOTE_MAX_LINES:]
    while len(lines) > 1 and len("\n".join(lines)) > NOTE_MAX_BYTES:
        lines = lines[1:]
    return "\n".join(lines)[-NOTE_MAX_BYTES:]


def parse_ts(s):
    try:
        return datetime.strptime(str(s)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return datetime.now(timezone.utc)


def check_ts(ts, now):
    """Sensor clocks are not trusted. Returns (timestamp to store, restamped, skew): malformed timestamps and
    ones more than 5 min in the future or 15 min in the past become server time (restamped=True). `skew` is
    the sensor-minus-server offset in seconds when a parseable timestamp was out of that window, else None."""
    try:
        t = datetime.strptime(str(ts)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError, OverflowError):
        return iso(now), True, None
    if t > now + TS_FUTURE or t < now - TS_PAST:
        return iso(now), True, (t - now).total_seconds()
    return iso(t), False, None


def sane_ts(ts, now):
    return check_ts(ts, now)[0]


def sensor_subject_label(name):
    return f"decoy {name}"


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class BatchCtx:
    """State of one write transaction (an ingest batch, or one watchdog write). Ingest reads each source's open
    incident and host row once per batch, applies every event's change in memory and writes each touched row once
    at the end of the batch (Engine._flush_ctx, just before COMMIT). A rolled-back batch just drops the object.

        acc    rollup accumulator (rollup.Acc)
        inc    src -> open incident (dict, '_sensors' = parsed path list) or None (no open incident)
        dirty  incident id -> the dict to write back
        host   src -> host row (dict, 'names' parsed) or None (no row yet)
        hdirty src -> True (new host: INSERT) / False (UPDATE)
        lts    RC-63 F3: ("i", incident id) / ("h", ip) -> last_ts NOT written by this batch (deferred), or None (the
               batch wrote it): merged into Engine.lts when the batch's transaction (or savepoint) is kept
    """
    __slots__ = ("acc", "inc", "dirty", "host", "hdirty", "id_checked", "lts")

    def __init__(self, acc):
        self.acc, self.inc, self.dirty, self.host, self.hdirty = acc, {}, {}, {}, {}
        self.id_checked = False         # the event id high-water mark was checked in this transaction (store.next_id)
        self.lts = {}


LTS_EVERY = 60.0        # s: incidents / hosts last_ts written at most this often per row while ingest runs (D-257 F3)
LTS_MAX = 50_000        # deferred rows at most; beyond, last_ts is written at once


class LastTs:
    """RC-63 F3 (D-257): incidents.last_ts and hosts.last_ts are in indexes (inc_lvl, inc_src, hosts_last); rewriting
    them for every batch moved a random index leaf per row and batch. While `on` (the group-commit writer runs), an
    ingest batch writes last_ts only when it is LTS_EVERY s or more past the stored value; the exact newer value is
    kept here and written by flush() (every LTS_EVERY s by the writer thread, and at shutdown). Readers of the UI see
    last_ts up to LTS_EVERY s old; ingest itself reads the exact value (Engine overlays it on the rows it loads).

        staged     values of the open group transaction (kept only if it commits)
        committed  values of committed transactions that are not yet in the database
    Keys: ("i", incident id) / ("h", ip). A None value = written to the database (drops the deferred value)."""

    def __init__(self):
        self.on = False
        self.staged, self.committed = {}, {}

    def get(self, key, ctx=None):
        for layer in ((ctx.lts if ctx is not None else None), self.staged, self.committed):
            if layer and key in layer:
                return layer[key]
        return None

    def defer_ok(self):
        return self.on and len(self.committed) + len(self.staged) < LTS_MAX

    def stage(self, lts):
        self.staged.update(lts)

    def commit(self, lts=None):
        """The transaction holding `staged` (and `lts`, a direct batch's own entries) committed."""
        if lts:
            self.staged.update(lts)
        for k, v in self.staged.items():
            if v is None:
                self.committed.pop(k, None)
            else:
                self.committed[k] = v
        self.staged = {}

    def drop(self):
        self.staged = {}

    def take(self, limit):
        return list(itertools.islice(self.committed.items(), limit))

    def written(self, items):
        for k, v in items:
            if self.committed.get(k) == v:
                del self.committed[k]


class Engine(ReadsMixin):
    def __init__(self, cfg, db_path, geo_dir=None, log_dir=None):
        self.cfg = cfg
        self.db_path = db_path
        self.db = sqlite3.connect(db_path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        self._migrate()
        self.lock = threading.RLock()
        # B7 (1.0.1): every thread used this one connection; reads now use per-thread read-only connections (WAL),
        # everything else runs on it under self.lock (rpot/console/dbconn.py). Fleet gets the same wrapper.
        self.db = SharedDB(self.db, self.lock, db_path)
        # rollups (CE 1.0.2): written in every ingest transaction, backfilled for older rows by the store walk
        self.ru_state = rollup.State()
        self._ctx = None                # BatchCtx of the open write transaction (ingest / watchdog)
        with self.lock:
            rollup.init_schema(self.db)     # additive DDL of the rollup tables (before the store start plan)
        tmpd = os.environ.get("SQLITE_TMPDIR")   # B8: the image points SQLite's temp files at the data volume
        if tmpd:
            try:
                os.makedirs(tmpd, mode=0o700, exist_ok=True)
            except OSError as e:
                print(f"[ReD-Pot manager] WARNING: SQLITE_TMPDIR {tmpd} cannot be created ({e}); big queries may fail",
                      flush=True)
        # CE 1.0.2 store foundation (store.py): additive schema, inline / deferred indexes, backfill plan. Bounded:
        # nothing here reads a whole big table; big work runs on the walk thread after the listeners are up.
        self.retention = retention.Policy.from_cfg(cfg)    # D-234: events 3..90 d; alert records 90, incidents 365
        self.store_plan = store.init(self.db)
        rollup.init_mark(self.db)           # RC-63 F4: first hour whose daily pair rows come from the compaction
        self.lts = LastTs()                 # RC-63 F3: deferred last_ts values (on while the writer runs)
        try:
            win = float((cfg.get("console") or {}).get("ingest_window_ms", WINDOW_S * 1000)) / 1000.0
        except (TypeError, ValueError):
            win = WINDOW_S
        self.committer = GroupCommit(self, window=min(max(win, 0.0), 1.0))     # RC-63 F1: decoy batches
        self._maint_next = {"lts": time.monotonic() + LTS_EVERY, "compact": 0.0}
        self.walk = store.Walk(self, self.store_plan)
        self.walk.register("rollup", self._ru_backfill, self._ru_apply, rollup.WALK_COLS)
        self.slots = ReadSlots()            # heavy reads per client address / overall (Busy -> HTTP 429)
        self.scorer = Scorer()
        self._skew_warned = set()
        self._gap_state = {}            # decoy name -> [monotonic start, events.id, undelivered sum, first, last, reports]
        self._svc_alerted = {}          # decoy name -> monotonic time of its last "service down" alert record
        self._pending_lines = []        # alerts.json lines of the open ingest transaction (written after COMMIT)
        self.geo = Geo(geo_dir)
        lc = cfg.get("logs") or {}
        ldir = lc.get("dir") or log_dir
        self.alert_log = JsonlLog(ldir, "alerts", lc.get("max_mb", 50), lc.get("keep", 90)) if ldir and lc.get("alerts", True) else None
        self.event_log = JsonlLog(ldir, "events", lc.get("max_mb", 50), lc.get("keep", 90)) if ldir and lc.get("events", False) else None
        self.allow = [ipaddress.ip_network(c, strict=False) for c in cfg.get("allowlist", [])]
        self.internal = [ipaddress.ip_network(c, strict=False) for c in cfg.get("internal_nets", [])]
        self.memos = memo.Memo(self.MEMO_TTL, self.MEMO_MAX, self.MEMO_VALUE_MAX)   # API result cache (memo.py)
        self._int_lock = threading.Lock()   # is_internal LRU (created here: no first-call race between threads)
        self._int_nets, self._int_cache = tuple(self.internal), OrderedDict()
        self.fleet = Fleet(cfg, self.db, self.lock)
        self.fleet.is_internal = self.is_internal       # Fleet.exposed_names(): internet-facing decoys
        self.noise = noise.Gate(cfg, self.fleet, self.is_internal)
        self.disk = noise.Disk(os.path.dirname(os.path.abspath(db_path)) if db_path and db_path != ":memory:" else ".",
                               on_change=self._disk_changed)
        self.lowdisk = noise.LowDiskCaps()      # RC-58: what a low state still turns into new rows
        self.db.executescript(ce_limit_sql())
        self.db.execute("INSERT OR REPLACE INTO ce_local(id, n) VALUES(1, ?)", (len(self.fleet.local_names()),))
        self.sensor_ips = self.fleet.sensor_ips() | {cfg.get("network", {}).get("console_ip")}
        # decoys with an open tamper incident are still "offline" after a console restart — otherwise the
        # watchdog would never note their return (the in-memory set used to start empty)
        # Decoy-health incidents are the only ones without a source address: the inc_src range on src_ip IS NULL
        # reads just them (never a scan of every incident; 1.0.2 start bound).
        self._offline = {r[0][7:] for r in self.db.execute(
            "SELECT i.subject FROM incidents i INDEXED BY inc_src WHERE i.src_ip IS NULL AND i.subject LIKE 'sensor:%' "
            "AND i.status IN ('open','ack') AND "
            "(SELECT e.type FROM events e WHERE e.incident_id = i.id ORDER BY e.id DESC LIMIT 1) = 'sensor.offline'")}
        self._seen_mono = {}            # decoy name -> time.monotonic() of its last report (B6: silence ignores clock jumps)
        self._wd_clock = (time.time(), time.monotonic())   # (wall s, monotonic s) of the watchdog's previous check
        if cfg.get("console", {}).get("watch_offline", True):
            threading.Thread(target=self._watch_sensors, daemon=True, name="sensor-watch").start()
            threading.Thread(target=self._retention, daemon=True, name="retention").start()
            threading.Thread(target=self.disk.run, daemon=True, name="disk-watch").start()
            self.walk.start()
            self.committer.start()
        self._rdns_q = set()
        for s in cfg.get("sensors", []):
            self.db.execute("INSERT OR IGNORE INTO sensors(name, role, ip) VALUES(?,?,?)", (s["name"], s["role"], s["ip"]))

    def _migrate(self):
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(incidents)")}
        if "subject" not in cols:      # 'sensor:<NAME>' for decoy-health incidents (no attacker IP)
            self.db.execute("ALTER TABLE incidents ADD COLUMN subject TEXT")
        if "health" not in {r[1] for r in self.db.execute("PRAGMA table_info(sensors)")}:
            self.db.execute("ALTER TABLE sensors ADD COLUMN health TEXT")   # per-service listener health (F-02)

    # ------------------------------------------------------------------ ingest
    def ingest(self, events, refused=None):
        """Store a batch in its own transaction (direct path: UI canary beacons, tools, tests). Decoy batches go
        through self.committer (group commit, RC-63 F1) which runs the same _ingest_req per request in a savepoint.
        Disk state low2 (RC-58): only the events _low2_keep() takes are processed; the indexes of the others are
        appended to `refused` (the sensor API answers them, the decoy logs them locally). Disk state stop (RC-70):
        every event is refused (the sensor API answers 503 before this; this covers the race and direct callers)."""
        with self.lock:
            self.db.execute("BEGIN")
            try:
                n, lines, ctx = self._ingest_req(events, refused)
                self._ru_flush(ctx.acc)
                self.db.execute("COMMIT")
            except BaseException:               # final review: also KeyboardInterrupt / SystemExit → roll back, re-raise
                self.db.execute("ROLLBACK")
                self._rolled_back()
                raise
            self.lts.commit(ctx.lts)
            for rec in lines:
                self._write_alert_line(rec)
        return n

    def _ingest_req(self, events, refused=None):
        """One decoy batch inside the caller's open transaction (or savepoint), under the lock: every event, then
        each touched incident / host row written once. Rollups are NOT written (the caller flushes ctx.acc, merged
        over a group). -> (events counted, alerts.json lines to write after COMMIT, the batch context)."""
        n = 0
        state = self.disk.state()
        low2, stop = state == "low2", state == "stop"
        self._pending_lines = []
        ctx = self._ctx = BatchCtx(self.new_acc())
        try:
            for i, ev in enumerate(events):
                if stop or (low2 and not self._low2_keep(ev)):
                    if refused is not None:
                        refused.append(i)
                    continue
                n += self._one(ev)          # the batch context is self._ctx (tests may wrap _one(ev))
            self._flush_ctx(ctx, rollups=False, defer=True)
        finally:
            self._ctx = None
        lines, self._pending_lines = self._pending_lines, []
        return n, lines, ctx

    # ------------------------------------------------------------------ writer-thread store work (RC-63)
    def flush_last_ts(self, limit=2000):
        """F3: write the deferred last_ts values, at most `limit` rows in one transaction. -> rows written."""
        with self.lock:
            if self.db.in_transaction:
                return 0
            items = self.lts.take(limit)
            if not items:
                return 0
            self.db.execute("BEGIN")
            try:
                for (kind, key), ts in items:
                    if kind == "i":
                        self.db.execute("UPDATE incidents SET last_ts=? WHERE id=? AND last_ts<?", (ts, key, ts))
                    else:
                        self.db.execute("UPDATE hosts SET last_ts=? WHERE ip=? AND last_ts<?", (ts, key, ts))
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            self.lts.written(items)
        return len(items)

    def flush_all_last_ts(self):
        n = 0
        while True:
            k = self.flush_last_ts()
            n += k
            if not k:
                return n

    def maintain(self, mono=None, now=None):
        """Periodic store work of the ingest writer thread: deferred last_ts every LTS_EVERY s (F3); the hourly
        pair compaction (F4), a few hours per call, each in its own lock hold."""
        mono = time.monotonic() if mono is None else mono
        if mono >= self._maint_next["lts"]:
            self._maint_next["lts"] = mono + LTS_EVERY
            self.flush_all_last_ts()
        if mono >= self._maint_next["compact"]:
            moved = 0
            for _ in range(4):
                with self.lock:
                    k = rollup.compact_step(self.db, self.ru_state, now)
                if not k:
                    break
                moved += k
            self._maint_next["compact"] = mono + (1.0 if moved == 4 else 60.0)

    def shutdown(self):
        """Process end (SIGTERM / SIGINT): commit the waiting decoy batches, then write every deferred last_ts. Later
        batches are written directly with last_ts (no deferral)."""
        self.committer.stop()
        self.lts.on = False
        try:
            self.flush_all_last_ts()
        except sqlite3.Error as e:
            print(f"[ReD-Pot manager] WARNING: last-seen times of some incidents / hosts were not saved: {e}",
                  flush=True)

    def _rolled_back(self, rollups=True):
        """In-memory state after a ROLLBACK (or ROLLBACK TO a request's savepoint, rollups=False)."""
        self._gap_state = {}            # may point at rolled-back sensor.gap rows
        self._pending_lines = []        # their alert_records rows were rolled back too
        if rollups:
            self.ru_state.reset()       # the rollup delta went with the batch; reload the fold counts
            self.lts.drop()

    def _lts_write(self, ctx, key, new, stored, defer):
        """F3: write last_ts in this batch? True when it changed and deferral is off / full or the stored value is
        LTS_EVERY s or more older; else the value goes to ctx.lts (deferred). A written value clears a deferred one."""
        if new == stored:
            return False
        if defer and self.lts.defer_ok() and stored and new > stored:
            try:
                if (parse_ts(new) - parse_ts(stored)).total_seconds() < LTS_EVERY:
                    ctx.lts[key] = new
                    return False
            except (TypeError, ValueError):
                pass
        ctx.lts[key] = None
        return True

    def _flush_ctx(self, ctx, rollups=True, defer=False):
        """End of a write transaction: each touched incident and host row written once, then the rollups. RC-63 F3
        (`defer`, ingest only): last_ts / level are in the SET list only when written (an indexed column that is
        not in the SET list does not move its index entry); a host row whose names / max_level did not change and
        whose last_ts is deferred is not written at all."""
        for iid, r in ctx.dirty.items():
            sets = "title=?, sensors=?, count=?, alerted_level=?"
            args = [r["title"], json.dumps(r["_sensors"]), r["count"], r["alerted_level"]]
            if r.get("_db_level", -1) != r["level"]:
                sets += ", level=?"
                args.append(r["level"])
                r["_db_level"] = r["level"]
            if "_db_last" not in r or self._lts_write(ctx, ("i", iid), r["last_ts"], r["_db_last"], defer):
                sets += ", last_ts=?"
                args.append(r["last_ts"])
                r["_db_last"] = r["last_ts"]
            self.db.execute(f"UPDATE incidents SET {sets} WHERE id=?", args + [iid])    # sets: fixed column names
        for src, new in ctx.hdirty.items():
            h = ctx.host[src]
            names = json.dumps(h["names"])
            if new:
                self.db.execute("INSERT INTO hosts(ip, first_ts, last_ts, max_level, internal, names) VALUES(?,?,?,?,?,?)",
                                (src, h["first_ts"], h["last_ts"], h["max_level"], h["internal"], names))
                h["_db"] = (h["last_ts"], h["max_level"], names)
                continue
            db_last, db_max, db_names = h.get("_db") or (None, None, None)
            put_ts = db_last is None or self._lts_write(ctx, ("h", src), h["last_ts"], db_last, defer)
            if put_ts:
                self.db.execute("UPDATE hosts SET last_ts=?, max_level=?, names=? WHERE ip=?",
                                (h["last_ts"], h["max_level"], names, src))
            elif db_max != h["max_level"] or db_names != names:
                self.db.execute("UPDATE hosts SET max_level=?, names=? WHERE ip=?", (h["max_level"], names, src))
            else:
                continue
            h["_db"] = (h["last_ts"] if put_ts else db_last, h["max_level"], names)
        ctx.dirty, ctx.hdirty = {}, {}
        if rollups:
            self._ru_flush(ctx.acc)

    def _one(self, ev):
        if not isinstance(ev.get("type"), str) or not isinstance(ev.get("data", {}), dict):
            return 0
        now = datetime.now(timezone.utc)
        orig = ev.get("ts")
        ev["ts"], restamped, skew = check_ts(orig, now)
        if restamped and orig not in (None, ""):
            ev["data"] = dict(ev.get("data") or {}, sensor_ts=str(orig)[:64])   # restamped: keep the sensor's value
        if skew is not None:
            self._warn_skew(ev.get("sensor"), skew)
        for k in ("src_ip", "sensor_ip", "proto", "session", "role"):
            if ev.get(k) is not None and not isinstance(ev[k], str):
                ev[k] = str(ev[k])[:64]
        for k in ("src_ip", "sensor_ip"):           # ::ffff:a.b.c.d (dual-stack socket) → a.b.c.d, stored plain
            if ev.get(k):
                ev[k] = norm_ip(ev[k])
        for k in ("src_port", "dst_port"):
            if ev.get(k) is not None and not isinstance(ev[k], int):
                ev[k] = None
        t = ev.get("type", "")
        if t.startswith("sensor."):
            ev["ts"] = iso(now)               # liveness uses the manager clock, never the sensor's
            self._sensor_status(ev)
            if t == "sensor.gap":
                return self._sensor_gap(ev)
            if t in ("sensor.service_down", "sensor.service_up"):
                return self._service_health(ev)
            if t == "sensor.sampled":         # decoy FloodGate counts: fixed shape, level 0, no source
                ev["data"] = sampled_data(ev.get("data"))
                ev["src_ip"] = ev["src_port"] = ev["dst_port"] = None
                if ev["data"]["type"] in noise.SECRET_TYPES and ev["data"]["suppressed"] > 0:
                    return self._sampled_secret(ev)     # RC-89: a suppressed bait secret is never silent
            if t != "sensor.heartbeat":
                self._store(ev, 0, None, 0)
            if t == "sensor.sampled" and ev["data"].get("l3"):
                self._sampled_l3(ev)
            return 1
        if t == "conn.flood" and (ev.get("data") or {}).get("reason") in ("global", "threads"):
            return self._saturation(ev)
        src = ev.get("src_ip")
        if src and src == ev.get("sensor_ip"):  # a decoy talking to itself — ignore (other decoys are NOT exempt:
            return 0                            # a hijacked decoy attacking its neighbours must be seen)
        d = ev.get("data") or {}
        tok = self.fleet.all_tokens().get(d.get("token")) if d.get("token") else None
        if tok:                                 # sensors only know token ids; the manager adds what/where
            d["desc"], d["planted"] = tok.get("desc"), tok.get("planted")
            ev["data"] = d
        if t == "canary.hit":                # beacon received by the web decoy → show as "Bait docs"
            ev.setdefault("data", {})["via"] = ev.get("sensor")
            ev["sensor"] = "CANARY"
        out = [ev] + (self.scorer.escalations(ev) if src else [])
        # re-review R2-L4: a source taken from X-Forwarded-For is a claim, not a TCP peer — never allow-listed
        via_proxy = ev.get("src_via_proxy") is True
        state = self.disk.state()
        for e in out:
            if via_proxy:
                e["src_via_proxy"] = True       # escalations of a claimed source stay claimed (noise / alert level)
            lvl = score(e)
            allow = 1 if src and not via_proxy and self._allowed(src) else 0
            kind = self.noise.classify(e, lvl, allow) if src else "normal"
            if kind != "normal":                # public noise: no incident, no host row, no alert; counted
                if kind == "row":
                    self._store(e, lvl, None, 0, noise=True)
                else:
                    self._count_only(e, lvl, 0, noise=True)
                continue
            low = self._low_disk(state, e, lvl, src) if state != "ok" else "store"
            if low == "drop":                   # low disk, a source over the new-source caps: hourly counts only
                self._count_only(dict(e, src_ip=None), lvl, allow)      # (no per-source map row either)
                continue
            inc = None
            if src and not allow and lvl >= 1:
                inc = self._incident(e, lvl)    # 1.0.1 call shapes (tests wrap them); they use self._ctx
            if low == "count":                  # low disk: the row is counted, not stored
                self._count_only(e, lvl, allow)
            else:
                self._store(e, lvl, inc, allow)
            if src:
                self._host(e, lvl)
        return len(out)

    @staticmethod
    def _critical(e, lvl):
        """Honeytoken / bait / decoy-health events and L4+: what a low disk state always takes (RC-58)."""
        t = e.get("type")
        d = e.get("data") if isinstance(e.get("data"), dict) else {}
        return t in noise.HONEY_TYPES or t in noise.HEALTH_TYPES or bool(d.get("honey") or d.get("bait")) or lvl >= 4

    def _low2_keep(self, ev):
        """low2: process this decoy event? sensor.* (not the gate summaries) and _critical() events."""
        t = ev.get("type")
        if not isinstance(t, str) or not isinstance(ev.get("data", {}), dict):
            return True                         # _one() drops it without a write
        if t.startswith("sensor."):             # RC-89: a summary of suppressed bait secrets is critical too
            return t != "sensor.sampled" or (ev.get("data") or {}).get("type") in noise.SECRET_TYPES
        return self._critical(ev, score(ev))

    @staticmethod
    def _forgeable_honey(e):
        """RC-70: a honeytoken event that is not proof of the secret (honeytoken.attempt, or a bait-flagged event of
        another non-health type) and that its decoy did not mark as received over TCP (transport "tcp": a finished
        handshake, a real source). Unmarked = a decoy before RC-70: treated as possibly forged."""
        t = e.get("type")
        d = e.get("data") if isinstance(e.get("data"), dict) else {}
        if t in noise.SECRET_TYPES or t in noise.HEALTH_TYPES or d.get("synthetic"):
            return False
        if t != "honeytoken.attempt" and not (d.get("honey") or d.get("bait")):
            return False
        return d.get("transport") != "tcp"

    def _low_disk(self, state, e, lvl, src):
        """Low disk (RC-58, security review 1.0.2 M1): -> "store" | "count" (row counted only; incident and host row
        still updated) | "drop" (counted only: no incident, no host row). See noise.py (module doc).
        RC-70 (N-M1): a possibly forged honeytoken event of a source without a host row needs the honey new-source
        budget; in low2 honeytoken.attempt rows are capped per source like L4+ (the source's incident still updates).
        honeytoken.used / canary.hit / decoy-health events are always stored."""
        t = e.get("type")
        if self._critical(e, lvl):
            if src and self._forgeable_honey(e) and self._host_row(src, self._ctx) is None \
                    and not self.lowdisk.new_source(e.get("sensor"), t, src, pool="honey"):
                return "drop"
            if state == "low2" and lvl >= 4 and t not in noise.UNCAPPED_HONEY and t not in noise.HEALTH_TYPES \
                    and not self.lowdisk.l4_row(e.get("sensor"), t, src):
                return "count"
            return "store"
        if state == "low2":                     # escalations of a kept event (L3 synthetic): counted only
            return "drop"
        if src and self._host_row(src, self._ctx) is None and not self.lowdisk.new_source(e.get("sensor"), t, src):
            return "drop"
        if lvl <= 2:
            return "count"
        return "store" if self.lowdisk.l3_row(e.get("sensor")) else "count"

    DISK_TEXT = {
        "low1": "Manager disk almost full: {free} free of {total}; low-level events (L0-L2) are counted, not stored, "
                "and new sources and L3 rows are sampled per decoy and hour",
        "low2": "Manager disk full: {free} free of {total}; only L4+, honeytoken and decoy-health reports are stored, "
                "the rest is kept in each decoy's local undelivered log",
        "stop": "Manager disk critically full: {free} free of {total}; the manager refuses all decoy events (503) so "
                "the disk never fills up, decoys keep them in their local undelivered log",
        "ok": "Manager disk space recovered: {free} free of {total}; events are stored again",
    }

    def _disk_changed(self, old, new, free, total):
        """Low-disk state change (noise.Disk): one console line; entering low1/low2/stop opens or raises the L4 manager
        incident "manager:disk" with an alert record; leaving it adds a note to that incident."""
        size = (lambda b: f"{b / (1 << 30):.1f} GiB")
        text = self.DISK_TEXT[new].format(free=size(free), total=size(total))
        print(f"[ReD-Pot manager] {text}", flush=True)
        now = iso(datetime.now(timezone.utc))
        note = f"{now[:19].replace('T', ' ')} UTC: {text}"
        subj, level = "manager:disk", 4
        with self.lock:
            rec = None
            self.db.execute("BEGIN")
            try:
                row = self.db.execute("SELECT * FROM incidents WHERE src_ip IS NULL AND subject=? AND status IN "
                                      "('open','ack') ORDER BY id DESC LIMIT 1", (subj,)).fetchone()
                if new == "ok":
                    if row:
                        self.db.execute("UPDATE incidents SET last_ts=?, count=count+1, note=? WHERE id=?",
                                        (max(now, row["last_ts"]), cap_note(row["note"], note), row["id"]))
                else:
                    title = text[:300]
                    if row:
                        iid = row["id"]
                        self.db.execute("UPDATE incidents SET last_ts=?, level=MAX(level, ?), title=?, count=count+1, "
                                        "alerted_level=MAX(alerted_level, ?), note=? WHERE id=?",
                                        (max(now, row["last_ts"]), level, title, level, cap_note(row["note"], note), iid))
                    else:
                        iid = self.db.execute("INSERT INTO incidents(id, src_ip, subject, first_ts, last_ts, level, title, "
                                              "sensors, count, alerted_level, note) VALUES(?,NULL,?,?,?,?,?,'[]',1,?,?)",
                                              (store.next_id(self.db, "incidents"), subj, now, now, level, title, level,
                                               cap_note(None, note))).lastrowid
                    rec = {"timestamp": now, "product": "ReD-Pot", "company": self.cfg.get("company", {}).get("name"),
                           "src_ip": None, "level": level,
                           "alert": {"incident_id": iid, "type": "manager.disk_" + new, "level": level,
                                     "level_name": LEVEL_NAMES.get(level), "summary": text,
                                     "free_bytes": free, "total_bytes": total},
                           "source": {"label": "manager", "internal": True}, "target": {"sensor": None}}
                    self._record_alert(rec, iid, level)
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            if rec:
                self._write_alert_line(rec)

    def _count_only(self, ev, lvl, allow, noise=False):
        """An event counted in the rollups without an events row (noise beyond the sample, low disk)."""
        ctx = self._ctx
        acc = ctx.acc if ctx is not None else self.new_acc()
        acc.add(dict(ev, allowlisted=allow), lvl, False, noise=noise)
        if ctx is None:
            with self.lock:
                self._ru_flush(acc)

    def _sampled_l3(self, ev):
        """A decoy FloodGate summary of an L3+ type lists the source blocks whose events of that type it counted but
        did not send (`l3`, <= SAMPLED_L3). Each one opens or extends that source's incident at the type's level (at
        most 4: a count is never honeytoken proof), titled "... counted, not stored". The summary row itself stays
        level 0. Skipped: the decoy itself, allow-listed sources, a block that is not an address or IPv6 /64.
        O(SAMPLED_L3) incident updates per summary; alerts follow the alert levels as usual."""
        d = ev["data"]
        t = d.get("type")
        lvl = min(gate_level(t), 4)
        if lvl < 3:
            return
        for blk, n in d["l3"]:
            a = ip_obj(blk[:-3] if blk.endswith("/64") else blk)
            if a is None or (blk.endswith("/64") and a.version != 6):
                continue
            src = str(a)
            if src == ev.get("sensor_ip") or self._allowed(src):
                continue
            if self.disk.state() != "ok" and self._host_row(src, self._ctx) is None \
                    and not self.lowdisk.new_source(ev.get("sensor"), t, src):
                continue                        # low disk: new sources capped per decoy and hour (RC-58)
            syn = {"ts": ev["ts"], "sensor": ev.get("sensor"), "role": ev.get("role"), "sensor_ip": ev.get("sensor_ip"),
                   "src_ip": src, "src_port": None, "dst_port": None, "proto": None, "type": "sensor.sampled",
                   "session": None, "data": {"type": t, "suppressed": n, "source_block": blk}}
            self._incident(syn, lvl)

    def _store(self, ev, lvl, inc, allow, ctx=None, noise=False):
        if self.event_log and not str(ev.get("type", "")).startswith("sensor."):
            try:
                self.event_log.write(dict(ev, level=lvl, incident=inc, allowlisted=bool(allow)))
            except OSError:
                pass
        ctx = ctx or self._ctx
        # RC-59 L1: never reuse a purged event id; checked once per write transaction (after the first row of the
        # transaction, MAX(id) is above the mark anyway)
        if ctx is None or not ctx.id_checked:
            eid = store.next_id(self.db, "events")
            if ctx is not None:
                ctx.id_checked = True
        else:
            eid = None
        cur = self.db.execute(
            "INSERT INTO events(id,ts,sensor,role,sensor_ip,src_ip,src_port,dst_port,proto,type,session,level,data,"
            "incident_id,allowlisted) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (eid, ev.get("ts"), ev.get("sensor"), ev.get("role"), ev.get("sensor_ip"), ev.get("src_ip"), ev.get("src_port"),
             ev.get("dst_port"), ev.get("proto"), ev.get("type"), ev.get("session"), lvl,
             dumps_safe(ev.get("data") or {}, ensure_ascii=False), inc, allow))
        row = dict(ev, allowlisted=allow)
        if ctx is not None:
            ctx.acc.add(row, lvl, True, noise=noise, eid=cur.lastrowid)
        else:                                   # a write outside a transaction of ours: count it at once
            acc = self.new_acc()
            acc.add(row, lvl, True, noise=noise, eid=cur.lastrowid)
            with self.lock:
                self._ru_flush(acc)
        return cur

    # ------------------------------------------------------------------ rollups
    def new_acc(self):
        """A rollup accumulator for one write transaction (shares this engine's fold state)."""
        return rollup.Acc(self.ru_state)

    def _ru_flush(self, acc):
        """Write `acc` (inside the caller's transaction, just before COMMIT) and advance ce_meta ru_hi to the newest
        event id it counted, in the same transaction."""
        acc.flush(self.db)
        if acc.hi is not None:
            store.meta_set(self.db, "ru_hi", acc.hi)

    def ru_days(self):
        """(events, incidents) retention days for the rollups: the retention policy (retention.Policy)."""
        return self.retention.events, self.retention.incidents

    def ru_cuts(self, now=None):
        return rollup.cuts_for(time.time() if now is None else now, *self.ru_days())

    def _ru_backfill(self, rows):
        return rollup.backfill_delta(rows, self.ru_cuts())

    def _ru_apply(self, db, delta):
        rollup.apply(db, delta, self.ru_state)

    def _allowed(self, ip):
        a = ip_obj(ip)
        if a is None:
            return False
        return any(a in n for n in self.allow)

    ALWAYS_INTERNAL = [ipaddress.ip_network(n) for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10")]

    def is_internal(self, ip):
        """Private / CGNAT / link-local are ALWAYS internal; internal_nets adds the organisation's
        own public ranges (it never removes the private ones). IPv4-mapped IPv6 is classified as IPv4.
        Results are kept in a bounded LRU (INT_CACHE entries, least recently used evicted first); it is emptied only
        when internal_nets itself changes."""
        nets = tuple(self.internal)
        with self._int_lock:
            if self._int_nets != nets:
                self._int_nets, self._int_cache = nets, OrderedDict()
            hit = self._int_cache.get(ip)
            if hit is not None:
                self._int_cache.move_to_end(ip)
                return hit
        a = ip_obj(ip)
        v = a is not None and (any(a in n for n in self.ALWAYS_INTERNAL) or any(a in n for n in nets))
        if isinstance(ip, str):
            with self._int_lock:
                self._int_cache[ip] = v
                while len(self._int_cache) > self.INT_CACHE:
                    self._int_cache.popitem(last=False)
        return v

    INT_CACHE = 50000

    def _sensor_status(self, ev):
        d = ev.get("data") or {}
        name = ev.get("sensor")
        self.db.execute("INSERT OR IGNORE INTO sensors(name, role, ip) VALUES(?,?,?)", (name, ev.get("role"), ev.get("sensor_ip")))
        self.db.execute("UPDATE sensors SET last_seen=?, role=COALESCE(role, ?) WHERE name=?", (ev["ts"], ev.get("role"), name))
        self._seen_mono[name] = time.monotonic()
        if ev["type"] == "sensor.start":
            self.db.execute("UPDATE sensors SET version=?, services=?, os=?, title=?, started=?, health=NULL WHERE name=?",
                            (d.get("version"), json.dumps(d.get("services") or []), d.get("os"), d.get("title"), ev["ts"], name))

    def _service_health(self, ev):
        """F-02 (RC-28): the decoy's self-check found a listener dead / unbound (sensor.service_down) or serving
        again (sensor.service_up, usually after its own restart). Down → L4 decoy-health incident "service down —
        possible DoS" (alert record at most once per decoy per SERVICE_ALERT_WINDOW); up → note on that incident.
        The per-service state is kept in sensors.health for /api/sensors (reset when the decoy process starts)."""
        d = ev.get("data") or {}
        name, ts = ev.get("sensor"), ev["ts"]
        sname = str(name)[:64]
        svc = str(d.get("service") or f"{ev.get('proto')}/{ev.get('dst_port')}")[:64]
        lst = str(d.get("listener") or svc)[:64]
        down = ev["type"] == "sensor.service_down"
        reason = str(d.get("reason") or "")[:120] if down else None
        row = self.db.execute("SELECT health, ip, role FROM sensors WHERE name=?", (name,)).fetchone()
        try:
            health = json.loads(row["health"] or "{}") if row else {}
        except (TypeError, ValueError):
            health = {}
        health = health if isinstance(health, dict) else {}
        h = health.get(svc) if isinstance(health.get(svc), dict) else {}
        listeners = {str(x)[:64] for x in (h.get("down") or []) if isinstance(x, str)}
        if down:
            listeners.add(lst)
        else:
            listeners.discard(lst)
        if svc in health or len(health) < HEALTH_MAX:
            ok = not listeners
            since = ts if h.get("ok", True) != ok or not h.get("since") else h["since"]    # time of the last change
            health[svc] = {"ok": ok, "down": sorted(listeners)[:16], "since": since,
                           "reason": reason if listeners else None, "checked": ts}
            self.db.execute("UPDATE sensors SET health=? WHERE name=?", (json.dumps(health), name))
        bad = sorted(k for k, v in health.items() if isinstance(v, dict) and not v.get("ok", True))
        subj = "sensor:" + sname
        when = ts[:19].replace("T", " ")
        inc = self.db.execute("SELECT * FROM incidents WHERE src_ip IS NULL AND subject=? AND status IN ('open','ack') ORDER BY id DESC LIMIT 1",
                              (subj,)).fetchone()
        if not down:
            note = f"{when} UTC: service {svc} ({lst}) is serving again" + (
                " (restarted by the decoy self-check)" if d.get("restarted") else "")
            iid = None
            if inc:
                iid = inc["id"]
                self.db.execute("UPDATE incidents SET last_ts=?, count=count+1, note=? WHERE id=?",
                                (max(ts, inc["last_ts"]), cap_note(inc["note"], note), iid))
            self._store(ev, 1, iid, 0)
            return 1
        level = 4
        title = f"Decoy {sname}: service {', '.join(bad or [svc])[:120]} down - possible DoS"
        note = f"{when} UTC: service {svc} ({lst}) stopped: {reason or 'unknown'}; the decoy tries to restart it"
        if inc:
            iid = inc["id"]
            keep = inc["level"] >= level and not str(inc["title"] or "").startswith(f"Decoy {sname}: service ")
            self.db.execute("UPDATE incidents SET last_ts=?, level=MAX(level, ?), title=?, count=count+1, note=?, "
                            "alerted_level=MAX(alerted_level, ?) WHERE id=?",
                            (max(ts, inc["last_ts"]), level, inc["title"] if keep else title, cap_note(inc["note"], note),
                             level, iid))
        else:
            iid = self.db.execute("INSERT INTO incidents(id, src_ip, subject, first_ts, last_ts, level, title, sensors, count, "
                                  "alerted_level, note) VALUES(?,NULL,?,?,?,?,?,?,1,?,?)",
                                  (store.next_id(self.db, "incidents"), subj, ts, ts, level, title, json.dumps([sname]),
                                   level, cap_note(None, note))).lastrowid
        self._store(ev, level, iid, 0)
        mono = time.monotonic()
        last = self._svc_alerted.get(sname)
        if last is None or mono - last >= SERVICE_ALERT_WINDOW:
            if len(self._svc_alerted) >= GAP_STATE_MAX:
                self._svc_alerted = {k: v for k, v in self._svc_alerted.items() if mono - v < SERVICE_ALERT_WINDOW}
            self._svc_alerted[sname] = mono
            summary = (f"Decoy {sname}: service {svc} ({lst}) stopped ({reason or 'unknown'}) - possible DoS; "
                       "the decoy restarts it")
            rec = {"timestamp": ts, "product": "ReD-Pot", "company": self.cfg.get("company", {}).get("name"),
                   "src_ip": None, "dest_ip": ev.get("sensor_ip"), "dest_port": ev.get("dst_port"), "level": level,
                   "alert": {"incident_id": iid, "type": ev["type"], "level": level,
                             "level_name": LEVEL_NAMES.get(level), "summary": summary},
                   "source": {"label": sensor_subject_label(sname), "internal": True},
                   "target": {"sensor": sname, "role": ev.get("role"), "ip": ev.get("sensor_ip"),
                              "port": ev.get("dst_port"), "proto": ev.get("proto"), "service": svc}}
            self._record_alert(rec, iid, level)
            self._pending_lines.append(rec)
        return 1

    def _sampled_secret(self, ev):
        """RC-89 (pentest 1.0.2 P-1): a decoy FloodGate summary says it counted, but did not send, events that prove
        the bait secret was used (honeytoken.used / canary.hit / auth.success; over UDP from unconfirmed sources,
        over the per-bait-account cap). Somebody holds the secret even if every listed address is forged, so this
        raises the decoy incident (subject sensor:<NAME>, no attacker IP: the addresses are unverified) to the
        type's level (5; auth.success 4) with an alert record + alerts.json line when it is new or its level
        rises, else at most once per decoy and type per SERVICE_ALERT_WINDOW. One incident update per summary
        (a decoy sends one per type per minute): a flood cannot make more rows than that."""
        d = ev["data"] = dict(ev["data"], secret=True)
        t = d["type"]
        sname, ts = str(ev.get("sensor"))[:64], ev["ts"]
        subj, level = "sensor:" + sname, gate_level(t)
        title = describe(ev)[:300]
        note = f"{ts[:19].replace('T', ' ')} UTC: {title}"
        inc = self.db.execute("SELECT * FROM incidents WHERE src_ip IS NULL AND subject=? AND status IN ('open','ack') "
                              "ORDER BY id DESC LIMIT 1", (subj,)).fetchone()
        if inc:
            iid, rise = inc["id"], level > (inc["alerted_level"] or 0)
            keep = inc["level"] > level
            self.db.execute("UPDATE incidents SET last_ts=?, level=MAX(level, ?), title=?, count=count+1, note=?, "
                            "alerted_level=MAX(alerted_level, ?) WHERE id=?",
                            (max(ts, inc["last_ts"]), level, inc["title"] if keep else title, cap_note(inc["note"], note),
                             level, iid))
        else:
            rise = True
            iid = self.db.execute("INSERT INTO incidents(id, src_ip, subject, first_ts, last_ts, level, title, sensors, count, "
                                  "alerted_level, note) VALUES(?,NULL,?,?,?,?,?,?,1,?,?)",
                                  (store.next_id(self.db, "incidents"), subj, ts, ts, level, title, json.dumps([sname]),
                                   level, cap_note(None, note))).lastrowid
        self._store(ev, 0, iid, 0)             # the summary row stays level 0 (counts only), linked to the incident
        mono, key = time.monotonic(), (sname, "secret:" + t)
        last = self._svc_alerted.get(key)
        if rise or last is None or mono - last >= SERVICE_ALERT_WINDOW:
            if len(self._svc_alerted) >= GAP_STATE_MAX:
                self._svc_alerted = {k: v for k, v in self._svc_alerted.items() if mono - v < SERVICE_ALERT_WINDOW}
            self._svc_alerted[key] = mono
            rec = {"timestamp": ts, "product": "ReD-Pot", "company": self.cfg.get("company", {}).get("name"),
                   "src_ip": None, "dest_ip": ev.get("sensor_ip"), "level": level,
                   "alert": {"incident_id": iid, "type": "honeytoken.suppressed", "level": level,
                             "level_name": LEVEL_NAMES.get(level), "summary": title, "event_type": t,
                             "suppressed": d.get("suppressed"), "top_sources": d.get("top"),
                             "sources_verified": False},
                   "source": {"label": sensor_subject_label(sname), "internal": True},
                   "target": {"sensor": sname, "role": ev.get("role"), "ip": ev.get("sensor_ip")},
                   "event": {"type": ev.get("type"), "data": d}}
            self._record_alert(rec, iid, level)
            self._pending_lines.append(rec)
        return 1

    def _saturation(self, ev):
        """RC-31 (threat-hunt C1): a decoy-wide cap (thread ceiling / global connection cap) refused a client. That
        client may be innocent, so this is a decoy-health incident (subject sensor:<NAME>, L4, "saturated - possible
        DoS") naming the top holders the decoy reported (data.top_sources), never an incident against the refused
        source. Alert record + alerts.json line when the incident is new or its level rises, else at most once per
        decoy per SERVICE_ALERT_WINDOW."""
        d = ev.get("data") or {}
        sname, ts = str(ev.get("sensor"))[:64], ev["ts"]
        subj, level = "sensor:" + sname, 4
        title = describe(ev)[:300]
        when = ts[:19].replace("T", " ")
        note = (f"{when} UTC: {d.get('reason')} cap {d.get('limit')} reached on {ev.get('proto')}/{ev.get('dst_port')}, "
                f"{d.get('refused', 1)} client(s) refused so far (last refused: {str(ev.get('src_ip'))[:45]}); "
                f"top holders: {top_holders(d)}")
        inc = self.db.execute("SELECT * FROM incidents WHERE src_ip IS NULL AND subject=? AND status IN ('open','ack') ORDER BY id DESC LIMIT 1",
                              (subj,)).fetchone()
        if inc:
            iid, rise = inc["id"], level > (inc["alerted_level"] or 0)
            keep = inc["level"] > level
            self.db.execute("UPDATE incidents SET last_ts=?, level=MAX(level, ?), title=?, count=count+1, note=?, "
                            "alerted_level=MAX(alerted_level, ?) WHERE id=?",
                            (max(ts, inc["last_ts"]), level, inc["title"] if keep else title, cap_note(inc["note"], note),
                             level, iid))
        else:
            rise = True
            iid = self.db.execute("INSERT INTO incidents(id, src_ip, subject, first_ts, last_ts, level, title, sensors, count, "
                                  "alerted_level, note) VALUES(?,NULL,?,?,?,?,?,?,1,?,?)",
                                  (store.next_id(self.db, "incidents"), subj, ts, ts, level, title, json.dumps([sname]),
                                   level, cap_note(None, note))).lastrowid
        self._store(ev, level, iid, 0)
        mono, key = time.monotonic(), (sname, "saturated")
        last = self._svc_alerted.get(key)
        if rise or last is None or mono - last >= SERVICE_ALERT_WINDOW:
            if len(self._svc_alerted) >= GAP_STATE_MAX:
                self._svc_alerted = {k: v for k, v in self._svc_alerted.items() if mono - v < SERVICE_ALERT_WINDOW}
            self._svc_alerted[key] = mono
            rec = {"timestamp": ts, "product": "ReD-Pot", "company": self.cfg.get("company", {}).get("name"),
                   "src_ip": None, "dest_ip": ev.get("sensor_ip"), "dest_port": ev.get("dst_port"), "level": level,
                   "alert": {"incident_id": iid, "type": "decoy.saturated", "level": level,
                             "level_name": LEVEL_NAMES.get(level), "summary": title,
                             "top_sources": [r for r in (d.get("top_sources") or []) if isinstance(r, dict)][:5],
                             "refused": d.get("refused"), "last_refused_ip": ev.get("src_ip")},
                   "source": {"label": sensor_subject_label(sname), "internal": True},
                   "target": {"sensor": sname, "role": ev.get("role"), "ip": ev.get("sensor_ip"),
                              "port": ev.get("dst_port"), "proto": ev.get("proto")},
                   "event": {"type": ev.get("type"), "data": d}}
            self._record_alert(rec, iid, level)
            self._pending_lines.append(rec)
        return 1

    def _open_incident(self, src, ctx):
        """The source's open incident for this batch: read once (one SELECT per source per batch), then kept in
        ctx.inc and changed in memory."""
        if src in ctx.inc:
            return ctx.inc[src]
        row = self.db.execute("SELECT * FROM incidents WHERE src_ip=? AND status='open' ORDER BY id DESC LIMIT 1",
                              (src,)).fetchone()
        d = None
        if row:
            d = dict(row)
            d["_sensors"] = json.loads(d["sensors"] or "[]")   # kept in first-touch order = attack path
            d["_db_last"], d["_db_level"] = d["last_ts"], d["level"]
            v = self.lts.get(("i", d["id"]), ctx)              # F3: the exact last_ts when a newer one is deferred
            if v and (not d["last_ts"] or v > d["last_ts"]):
                d["last_ts"] = v
        ctx.inc[src] = d
        return d

    def _incident(self, ev, lvl, ctx=None):
        """Open or extend the source's incident (1.0.1 rules). Changes stay in ctx until _flush_ctx: one UPDATE per
        touched incident per batch. A new incident is INSERTed at once (its id goes into the event rows)."""
        ctx = ctx or self._ctx
        if ctx is None:                         # outside an ingest transaction: a one-event batch of our own
            ctx = BatchCtx(self.new_acc())
            iid = self._incident(ev, lvl, ctx)
            self._flush_ctx(ctx)
            return iid
        src, ts = ev["src_ip"], ev["ts"]
        row = self._open_incident(src, ctx)
        if row and (parse_ts(ts) - parse_ts(row["last_ts"])).total_seconds() <= INCIDENT_GAP:
            sensors = row["_sensors"]
            if ev.get("sensor") and ev["sensor"] not in sensors:
                sensors.append(ev["sensor"])
            title, level = row["title"], row["level"]
            synthetic = (ev.get("data") or {}).get("synthetic")
            if lvl > level or (lvl == level and (synthetic or (lvl >= 4 and ev["type"] == "honeytoken.used"))):
                title, level = describe(ev), max(lvl, level)
            row.update(last_ts=max(ts, row["last_ts"]), level=level, title=title, count=(row["count"] or 0) + 1)
            ctx.dirty[row["id"]] = row
            iid, prev_alerted = row["id"], row["alerted_level"]
        else:
            title, first = describe(ev), [ev.get("sensor")]
            cur = self.db.execute("INSERT INTO incidents(id, src_ip, first_ts, last_ts, level, title, sensors, count) "
                                  "VALUES(?,?,?,?,?,?,?,1)",
                                  (store.next_id(self.db, "incidents"), src, ts, ts, lvl, title, json.dumps(first)))
            iid, level, prev_alerted = cur.lastrowid, lvl, 0
            row = ctx.inc[src] = {"id": iid, "src_ip": src, "first_ts": ts, "last_ts": ts, "level": lvl, "title": title,
                                  "status": "open", "sensors": None, "_sensors": first, "count": 1, "alerted_level": 0,
                                  "note": None, "subject": None, "_db_last": ts, "_db_level": lvl}
        min_level = self.cfg.get("alerts", {}).get("min_level", 3)
        if self.noise.public_event(ev):         # D-232 Q3a: public sources on internet-facing decoys
            min_level = max(min_level, self.noise.public_min_level())
        if level >= min_level and level > (prev_alerted or 0):
            row["alerted_level"] = level
            ctx.dirty[iid] = row
            host = self.host_label(src, ctx=ctx)
            self._log_alert(iid, level, ev, host, inc=row)
        return iid

    def _warn_skew(self, sensor, skew):
        """Once per decoy (per manager run): its clock is outside the accepted window, so its events are
        stored with manager time. The name is the authenticated sensor name; repr() keeps the line inert."""
        if sensor in self._skew_warned or len(self._skew_warned) >= SKEW_WARN_MAX:
            return
        self._skew_warned.add(sensor)
        side = "ahead of" if skew > 0 else "behind"
        print(f"[ReD-Pot manager] WARNING: decoy {str(sensor)[:64]!r} clock is {abs(int(skew))} s {side} the manager; "
              "its events are stored with manager time (original kept as data.sensor_ts). Check NTP on that host.",
              flush=True)

    def _retention(self):
        """Retention thread (retention.py): first run PURGE_DELAY s after start (past the update health check and
        the first UI load), then every NORMAL_EVERY, or BACKLOG_EVERY while old rows are still left."""
        time.sleep(store.PURGE_DELAY)
        last_err = None
        while True:
            try:
                r = retention.purge_step(self, time.time())
            except Exception as e:                  # noqa: BLE001  (the thread must survive; one line per run)
                r = {"backlog": False}
                msg = f"{type(e).__name__}: {str(e)[:200]}"
                if msg != last_err:
                    print(f"[ReD-Pot manager] WARNING: retention purge failed: {msg}", flush=True)
                last_err = msg
            time.sleep(retention.BACKLOG_EVERY if r.get("backlog") else retention.NORMAL_EVERY)

    def purge_state(self):
        """{backlog, paused, last_run} of the retention purge (ce_meta), for the summary."""
        st = retention.load_state(self.db)
        return {"backlog": bool(st.get("backlog")), "paused": bool(st.get("paused")),
                "last_run": st.get("last_run") if isinstance(st.get("last_run"), str) else None}

    def _watch_sensors(self, every=30, grace=120):
        """A decoy that stops reporting is suspicious (someone may be disabling it) → alert once,
        and log when it comes back."""
        while True:
            time.sleep(every)
            try:
                self._check_sensors(grace=grace)
            except Exception:
                pass

    CLOCK_JUMP = 60     # s: wall clock and monotonic clock disagree by more than this between two checks = a jump

    def _check_sensors(self, now=None, mono=None, grace=120):
        """One watchdog pass. B6 (1.0.1): silence is measured on the MONOTONIC clock (time since the decoy's last
        report as seen by this process), so a wall-clock jump (NTP step after a snapshot restore, `date -s`, RTC
        fault) never looks like every decoy going silent at once. A decoy not seen since this process started gets
        its baseline from the stored last_seen (wall clock) once; when a jump is detected that baseline restarts
        now (grace period). The jump itself is logged once on the console output."""
        now = now or datetime.now(timezone.utc)
        mono = time.monotonic() if mono is None else mono
        wall = now.timestamp()
        jump = 0.0
        if self._wd_clock is not None:
            jump = (wall - self._wd_clock[0]) - (mono - self._wd_clock[1])
        self._wd_clock = (wall, mono)
        jumped = abs(jump) > self.CLOCK_JUMP
        if jumped:
            print(f"[ReD-Pot manager] system clock jumped {'forward' if jump > 0 else 'back'} by {abs(int(jump))} s; "
                  "decoy silence is measured on the monotonic clock, so no tamper alerts are raised for the jump",
                  flush=True)
        for s in self.sensors():
            if not s.get("last_seen"):
                continue
            name = s["name"]
            if name not in self._seen_mono:
                if jumped:
                    self._seen_mono[name] = mono                      # restart the baseline: grace from now
                else:
                    wall_silent = max(0.0, (now - parse_ts(s["last_seen"])).total_seconds())
                    self._seen_mono[name] = mono - wall_silent
            silent = mono - self._seen_mono[name]
            if silent > grace and name not in self._offline:
                self._offline.add(name)
                hint = ""
                if name not in self.fleet.local_names():     # B5: a remote sensor on DHCP may just have a new address
                    hint = (" (remote sensor: if its address changed, e.g. a new DHCP lease, the manager's sensor-API "
                            "allow-list refuses it; allow the new address with: sudo ./install.sh set-access)")
                self._sensor_alert(s, "sensor.offline",
                                   f"Sensor {name} stopped reporting {int(silent)} s ago — possible tampering{hint}")
            elif silent <= grace and name in self._offline:
                self._offline.discard(name)
                self._sensor_alert(s, "sensor.online", f"Sensor {name} is reporting again")

    def _sensor_alert(self, s, type_, summary):
        ev = {"ts": iso(datetime.now(timezone.utc)), "sensor": s["name"], "role": s.get("role"), "sensor_ip": s.get("ip"),
              "src_ip": None, "src_port": None, "dst_port": None, "proto": None, "type": type_, "session": None,
              "data": {"summary": summary}}
        level = 4 if type_ == "sensor.offline" else 1
        label = sensor_subject_label(s["name"])
        with self.lock:
            # one transaction (incident, event row, its rollup counts, alert record), like an ingest batch
            ctx = self._ctx = BatchCtx(self.new_acc())
            self.db.execute("BEGIN")
            try:
                iid = self._sensor_incident(s, ev, level)
                self._store(ev, level, iid, 0)
                rec = {"timestamp": ev["ts"], "product": "ReD-Pot", "company": self.cfg.get("company", {}).get("name"),
                       "src_ip": None, "dest_ip": s.get("ip"), "level": level,
                       "alert": {"incident_id": iid, "type": type_, "level": level,
                                 "level_name": LEVEL_NAMES.get(level), "summary": summary},
                       "source": {"label": label, "internal": True},
                       "target": {"sensor": s["name"], "role": s.get("role"), "ip": s.get("ip")}}
                self._record_alert(rec, iid, level)
                self._flush_ctx(ctx)
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                self.ru_state.reset()
                raise
            finally:
                self._ctx = None
            self._write_alert_line(rec)

    def _sensor_incident(self, s, ev, level):
        """Decoy health is a first-class incident keyed by the decoy (no attacker IP), shown as 'decoy FS01'.
        offline → open (or update) the decoy's incident; back online → auto-note on that incident. It stays
        open: someone may have stopped the decoy on purpose — the analyst decides."""
        subj = "sensor:" + s["name"]
        ts = ev["ts"]
        row = self.db.execute("SELECT * FROM incidents WHERE src_ip IS NULL AND subject=? AND status IN ('open','ack') ORDER BY id DESC LIMIT 1",
                              (subj,)).fetchone()
        if ev["type"] == "sensor.online":
            if not row:
                return None
            note = f"{ts[:19].replace('T', ' ')} UTC: decoy is reporting again"
            self.db.execute("UPDATE incidents SET last_ts=?, count=count+1, note=? WHERE id=?",
                            (max(ts, row["last_ts"]), cap_note(row["note"], note), row["id"]))
            return row["id"]
        title = f"Decoy {s['name']} stopped reporting — possible tampering (stopped, isolated or unplugged)"
        if row:
            self.db.execute("UPDATE incidents SET last_ts=?, level=MAX(level, ?), title=?, count=count+1, "
                            "alerted_level=MAX(alerted_level, ?) WHERE id=?", (max(ts, row["last_ts"]), level, title, level, row["id"]))
            return row["id"]
        cur = self.db.execute("INSERT INTO incidents(id, src_ip, subject, first_ts, last_ts, level, title, sensors, count, alerted_level) "
                              "VALUES(?,NULL,?,?,?,?,?,?,1,?)", (store.next_id(self.db, "incidents"), subj, ts, ts, level,
                                                                  title, json.dumps([s["name"]]), level))
        return cur.lastrowid

    def _sensor_gap(self, ev):
        """D-5/D-9: after a manager outage a decoy reports, once, how many events it kept only in its local
        undelivered log (counts + timestamps, never content). Shown as a note on the decoy's open health
        incident (tamper / "reporting again"), else as a new low-level decoy incident.
        F3 (RC-18): a sensor key holder must not be able to stall ingest with a gap flood. At most one gap per
        decoy per GAP_WINDOW becomes a note line / event row; later ones inside the window are merged into that
        event row (counts summed, time span widened). The note is capped (cap_note). O(1) work per gap.
        F10: first_ts/last_ts are the SENSOR's clock (labelled so) and dropped when outside [now-30d, now+5min]."""
        d = ev.get("data") or {}
        n = d.get("undelivered")
        n = n if isinstance(n, int) and not isinstance(n, bool) and 0 <= n < 10 ** 12 else 0
        now = datetime.now(timezone.utc)
        lo, hi = (now - GAP_TS_PAST).strftime(GAP_TS_FMT), (now + TS_FUTURE).strftime(GAP_TS_FMT)

        def when(v):                        # -> "YYYY-MM-DD HH:MM:SS" (validated, re-built) or None
            if not isinstance(v, str) or not GAP_TS_RE.match(v):
                return None
            try:
                datetime.fromisoformat(v[:19])                  # real calendar date/time (cheap, C)
            except ValueError:
                return None
            t = v[:10] + " " + v[11:19]
            return t if lo <= t <= hi else None
        first, last = when(d.get("first_ts")), when(d.get("last_ts"))
        if first and last and first > last:
            first, last = last, first
        name, ts = str(ev.get("sensor"))[:64], ev["ts"]
        mono = time.monotonic()
        st = self._gap_state.get(name)
        if st and mono - st[0] < GAP_WINDOW:
            st[2] = min(st[2] + n, 10 ** 12)
            st[3] = min(x for x in (st[3], first) if x) if (st[3] or first) else None
            st[4] = max(x for x in (st[4], last) if x) if (st[4] or last) else None
            st[5] += 1
            data = {"undelivered": st[2], "first_ts": st[3], "last_ts": st[4], "reports": st[5],
                    "summary": self._gap_summary(name, st[2], st[3], st[4], st[5])}
            if self.db.execute("UPDATE events SET data=? WHERE id=? AND type='sensor.gap' AND sensor=?",
                               (json.dumps(data), st[1], ev.get("sensor"))).rowcount:
                return 1
            # the row is gone (rolled back batch / purge): fall through and start a new window
        ev["data"] = d = {"undelivered": n, "first_ts": first, "last_ts": last, "reports": 1}
        d["summary"] = self._gap_summary(name, n, first, last, 1)
        note = f"{ts[:19].replace('T', ' ')} UTC: {d['summary']}"
        subj = "sensor:" + name
        row = self.db.execute("SELECT * FROM incidents WHERE src_ip IS NULL AND subject=? AND status IN ('open','ack') ORDER BY id DESC LIMIT 1",
                              (subj,)).fetchone()
        if row:
            iid = row["id"]
            self.db.execute("UPDATE incidents SET last_ts=?, count=count+1, note=? WHERE id=?",
                            (max(ts, row["last_ts"]), cap_note(row["note"], note), iid))
        else:
            iid = self.db.execute("INSERT INTO incidents(id, src_ip, subject, first_ts, last_ts, level, title, sensors, count, note) "
                                  "VALUES(?,NULL,?,?,?,1,?,?,1,?)", (store.next_id(self.db, "incidents"), subj, ts, ts,
                                  f"Decoy {name}: events not delivered (manager unreachable)", json.dumps([name]),
                                  cap_note(None, note))).lastrowid
        eid = self._store(ev, 1, iid, 0).lastrowid
        if name not in self._gap_state and len(self._gap_state) >= GAP_STATE_MAX:
            self._gap_state = {k: v for k, v in self._gap_state.items() if mono - v[0] < GAP_WINDOW}
            if len(self._gap_state) >= GAP_STATE_MAX:
                self._gap_state.pop(next(iter(self._gap_state)))
        self._gap_state[name] = [mono, eid, n, first, last, 1]
        return 1

    @staticmethod
    def _gap_summary(name, n, first, last, reports):
        span = f" (decoy clock {first} to {last} UTC, as reported by the decoy)" if first and last else ""
        more = f" [{reports} reports within {GAP_WINDOW // 60} min merged]" if reports > 1 else ""
        return (f"Decoy {name} could not reach the manager: {n} event(s){span} were not delivered and are kept "
                f"only in the decoy's local undelivered log{more}")

    def _record_alert(self, rec, iid, level):
        """alert_records row = the same JSON as the alerts.json line. Written whether or not alerts.json is on."""
        self.db.execute("INSERT INTO alert_records(id, ts, incident_id, level, record) VALUES(?,?,?,?,?)",
                        (store.next_id(self.db, "alert_records"), rec["timestamp"], iid, level,
                         dumps_safe(rec, ensure_ascii=False)))

    def _write_alert_line(self, rec):
        if self.alert_log:
            try:
                self.alert_log.write(rec)
            except OSError:
                pass

    def _log_alert(self, iid, level, ev, host, inc=None):
        """One alert: a row in alert_records now (same transaction as the incident) and one line in alerts.json
        (JSON Lines, rotated + gzipped) after the ingest transaction commits."""
        src = ev.get("src_ip")
        internal = self.is_internal(src)
        if inc is not None:                     # the batch's in-memory incident (not written until _flush_ctx)
            inc = {"title": inc["title"], "sensors": json.dumps(inc["_sensors"]), "count": inc["count"],
                   "first_ts": inc["first_ts"]}
        else:
            inc = self.db.execute("SELECT title, sensors, count, first_ts FROM incidents WHERE id=?", (iid,)).fetchone()
        dst = ev.get("sensor_ip")
        where = f"{ev.get('sensor')} ({dst}:{ev.get('dst_port')})" if dst and ev.get("dst_port") else (
            f"{ev.get('sensor')} ({dst})" if dst else str(ev.get("sensor")))
        rec = {
            "timestamp": ev.get("ts"), "product": "ReD-Pot", "company": self.cfg.get("company", {}).get("name"),
            # flat, eve.json-style fields so SIEMs index them without custom parsing
            "src_ip": src, "src_port": ev.get("src_port"), "dest_ip": dst, "dest_port": ev.get("dst_port"),
            "proto": ev.get("proto"), "level": level,
            "alert": {"incident_id": iid, "level": level, "level_name": LEVEL_NAMES.get(level),
                      "summary": f"{src} → {where}: {describe(ev)}",
                      "incident_title": inc["title"] if inc else None, "incident_first_seen": inc["first_ts"] if inc else None,
                      "incident_events": inc["count"] if inc else None,
                      "path": json.loads(inc["sensors"]) if inc and inc["sensors"] else []},
            "source": {"ip": src, "port": ev.get("src_port"), "label": host, "internal": internal,
                       "geo": None if internal else self.geo.lookup(src)},
            "target": {"sensor": ev.get("sensor"), "role": ev.get("role"), "ip": ev.get("sensor_ip"),
                       "port": ev.get("dst_port"), "proto": ev.get("proto")},
            "event": {"type": ev.get("type"), "session": ev.get("session"), "data": ev.get("data") or {}},
        }
        self._record_alert(rec, iid, level)
        self._pending_lines.append(rec)

    def _host(self, ev, lvl, ctx=None):
        """Host row of the source: read once per batch (ctx.host), merged in memory, written once by _flush_ctx."""
        ctx = ctx or self._ctx
        if ctx is None:                         # outside an ingest transaction: a one-event batch of our own
            ctx = BatchCtx(self.new_acc())
            self._host(ev, lvl, ctx)
            self._flush_ctx(ctx)
            return
        src, ts = ev["src_ip"], ev["ts"]
        row = self._host_row(src, ctx)
        names = row["names"] if row else {}
        d = ev.get("data") or {}
        def add(k, v):
            if v:
                lst = names.setdefault(k, [])
                if v not in lst:
                    lst.append(v)
                    del lst[:-(30 if k == "tried" else 8)]
        t = ev["type"]
        # Everything below is SENT BY THE CLIENT. Only a successful login (the decoy accepted the secret) proves
        # an account → 'logon'; any other username is merely 'tried' (a sprayer can type ARAKSBANK\\j.smith).
        # The RDP mstshash cookie is free text (nmap sends "nmap") → a client trait, never an identity.
        if t in ("smb.auth", "rdp.ntlm"):
            add("workstation", d.get("workstation"))
        u = d.get("username") or d.get("user")
        if isinstance(u, str) and u.strip():
            u = ((f"{d['domain']}\\" if isinstance(d.get("domain"), str) and d.get("domain") and "\\" not in u else "") + u.strip())[:80]
            if t == "auth.success" or (t == "honeytoken.used" and d.get("success") is True):
                add("logon", u)
            elif t not in ("auth.bruteforce", "kerberos.enum"):
                add("tried", u)
        for x in (d.get("usernames") or [])[:20] if t == "auth.bruteforce" else []:
            if isinstance(x, str):
                add("tried", x[:80])
        if t == "kerberos.enum" and isinstance(d.get("last"), str):
            add("tried", d["last"][:80])
        if t == "rdp.connect" and d.get("cookie_user"):
            add("client", f"RDP cookie mstshash={str(d['cookie_user'])[:40]}")
        if ev["type"] in ("ssh.client",):
            add("client", d.get("client_version"))
        if ev["type"] in ("http.request", "http.scanner", "http.notfound") and d.get("ua"):
            add("client", d["ua"][:80])
        if row:
            row.update(last_ts=max(ts, row["last_ts"]), max_level=max(row["max_level"] or 0, lvl))
            ctx.hdirty.setdefault(src, False)
        else:
            internal = 1 if self.is_internal(src) else 0
            ctx.host[src] = {"ip": src, "first_ts": ts, "last_ts": ts, "max_level": lvl, "internal": internal,
                             "names": names, "rdns": None}
            ctx.hdirty[src] = True
            if internal:
                self._rdns(src)   # never reverse-resolve public attacker IPs: their DNS server would see us

    def _rdns(self, ip):
        if ip in self._rdns_q:
            return
        self._rdns_q.add(ip)

        def work():
            socket.setdefaulttimeout(2)
            try:
                name = socket.gethostbyaddr(ip)[0]
            except Exception:
                name = None
            if name:
                with self.lock:
                    self.db.execute("UPDATE hosts SET rdns=? WHERE ip=?", (name, ip))
        threading.Thread(target=work, daemon=True).start()

    def _host_row(self, src, ctx):
        """The source's host row for this batch (names parsed): read once per batch, then kept in ctx.host."""
        if src in ctx.host:
            return ctx.host[src]
        r = self.db.execute("SELECT * FROM hosts WHERE ip=?", (src,)).fetchone()
        row = ctx.host[src] = dict(r, names=json.loads(r["names"] or "{}")) if r else None
        if row is not None:
            row["_db"] = (row["last_ts"], row["max_level"], r["names"] or "{}")
            v = self.lts.get(("h", src), ctx)                  # F3: the exact last_ts when a newer one is deferred
            if v and (not row["last_ts"] or v > row["last_ts"]):
                row["last_ts"] = v
        return row

    def host_label(self, ip, row=None, ctx=None):
        """`row`: the hosts row of `ip` when the caller already has it (pages: no second read). `ctx`: inside an
        ingest batch, the row as this batch has changed it so far."""
        if ctx is not None:
            row = self._host_row(ip, ctx)
            if not row:
                return ip
            n = row["names"]
        else:
            if row is None:             # row=False: the caller knows there is none (host_labels)
                row = self.db.execute("SELECT * FROM hosts WHERE ip=?", (ip,)).fetchone()
            if not row:
                return ip
            n = json.loads(row["names"] or "{}")
        parts = [ip]
        if n.get("workstation"):
            parts.append(n["workstation"][-1])
        elif row["rdns"]:
            parts.append(row["rdns"].split(".")[0])
        if not row["internal"]:
            g = self.geo.lookup(ip)
            if g and g.get("cc"):
                parts.append(f"[{g['cc']}{' ' + g['org'][:24] if g.get('org') else ''}]")
        who = (n.get("logon") or [None])[0]   # proven accounts only — never a name that was merely tried
        if who:
            parts.append(f"({who})")
        return " ".join(parts)

    LABEL_CHUNK = 500       # hosts rows per IN (...) read of host_labels

    def host_labels(self, ips):
        """{ip: host_label(ip)} for many sources: the hosts rows read in chunks of LABEL_CHUNK (RC-64: the network
        map did one SELECT per host, ~20k on a busy 24 h map)."""
        ips = list(dict.fromkeys(ips))
        rows = {}
        for i in range(0, len(ips), self.LABEL_CHUNK):
            part = ips[i:i + self.LABEL_CHUNK]
            for r in self.db.execute(f"SELECT * FROM hosts WHERE ip IN ({','.join('?' * len(part))})", part):
                rows[r["ip"]] = r
        return {ip: self.host_label(ip, row=rows.get(ip, False)) for ip in ips}

    # ------------------------------------------------------------------ queries
    def _since(self, hours):
        return iso(datetime.now(timezone.utc) - timedelta(hours=hours))

    SUMMARY_RAW_HOURS = 1   # ranges up to this count raw rows (ev_ts, index only); longer ones the hourly rollup

    def summary(self, hours=24):
        """Dashboard counters: summary_counts(hours) (the range) + summary_live() (decoy state, noise)."""
        d = self.summary_counts(hours)
        d.update(self.summary_live())
        return d

    INC_LEVELS_SQL = ("SELECT level, COUNT(*) FROM incidents INDEXED BY inc_lvl WHERE level IN (0,1,2,3,4,5) AND "
                      "last_ts>=? GROUP BY level")
    INC_ATTACKERS_SQL = ("SELECT COUNT(DISTINCT src_ip) FROM incidents INDEXED BY inc_lvl WHERE level IN (3,4,5) AND "
                         "last_ts>=?")

    def _inc_levels(self, since):
        """{level: incidents active since `since`} and the distinct sources of the L3+ ones. On inc_lvl(level,
        last_ts, id, src_ip): one index range per level, covering (RC-64: no table row per incident). Without it
        (deferred build): the 1.0.1 statements."""
        if store.has_index(self.db, "inc_lvl"):
            lv = {r[0]: r[1] for r in self.db.execute(self.INC_LEVELS_SQL, (since,))}
            return lv, self.db.execute(self.INC_ATTACKERS_SQL, (since,)).fetchone()[0]
        lv = {r[0]: r[1] for r in self.db.execute(
            "SELECT level, COUNT(*) FROM incidents WHERE last_ts>=? GROUP BY level", (since,))}
        return lv, self.db.execute("SELECT COUNT(DISTINCT src_ip) FROM incidents WHERE level>=3 AND last_ts>=?",
                                   (since,)).fetchone()[0]

    def summary_counts(self, hours=24):
        """Range counters. Events: hourly rollup buckets overlapping the range (every received event, also the
        counted-only ones), or for ranges <= SUMMARY_RAW_HOURS the stored rows on the ts index. Attackers: distinct
        sources of L3+ incidents active in the range. Baits: bait_use. No read of the events table for ranges
        above SUMMARY_RAW_HOURS. The API keeps it summary_ttl(hours) s."""
        s = self._since(hours)
        q = lambda sql, *a: self.db.execute(sql, a).fetchone()[0]
        lv, attackers = self._inc_levels(s)
        used = self.tokens_used(s)
        if hours <= self.SUMMARY_RAW_HOURS:
            n_events = q("SELECT COUNT(*) FROM events WHERE ts>=?", s)
        else:
            n_events = rollup.counts(self.db, rollup.epoch(s))["events"]
        return {
            "hours": hours,
            "real_incidents": sum(v for k, v in lv.items() if k >= 3),
            "critical": sum(v for k, v in lv.items() if k >= 4),
            "honeytokens": len(used),              # DISTINCT baits really used (L5) in the window, not incidents
            "honeytokens_used": sorted(used),
            "honeytoken_incidents": lv.get(5, 0),
            "touches": sum(v for k, v in lv.items() if k < 3),
            "attackers": attackers,
            "events": n_events,
            "by_level": {LEVEL_NAMES[k]: v for k, v in sorted(lv.items())},
        }

    def summary_live(self):
        """Decoy state, rollup rebuild and 24 h noise of /api/summary: always MEMO_TTL fresh (offline banner)."""
        sensors = self.sensors()
        rb = rollup.rebuilding(self.db)
        return {
            "sensors_total": len(sensors), "sensors_online": sum(1 for x in sensors if x["online"]),
            "sensors_offline": [{"name": x["name"], "last_seen": x.get("last_seen"), "remote": x.get("remote")}
                                for x in sensors if not x["online"] and x.get("last_seen")],
            "rebuilding": {"rollups_from": rb["from_ts"]} if rb else None,
            "noise": self.noise_24h(),
        }

    def sensors(self):
        """Active decoys. Revoked ones are left out: they must not count as 'offline', keep the
        tamper banner on, or re-alert after a manager restart."""
        out = []
        now = datetime.now(timezone.utc)
        try:
            revoked = {r[0] for r in self.db.execute("SELECT name FROM fleet WHERE revoked=1")}
        except sqlite3.Error:
            revoked = set()
        for r in self.db.execute("SELECT * FROM sensors ORDER BY name"):
            d = dict(r)
            if d["name"] in revoked:
                continue
            d["services"] = json.loads(d["services"] or "[]")
            try:
                h = json.loads(d.get("health") or "{}")
            except (TypeError, ValueError):
                h = {}
            d["health"] = h if isinstance(h, dict) else {}
            # per-service health (F-02): "ok" / "down" (self-check found its listener dead) for every service
            d["service_health"] = [{"service": x, "status": "down" if not (d["health"].get(x) or {}).get("ok", True)
                                    else "ok", **({k: d["health"][x].get(k) for k in ("down", "since", "reason")}
                                                  if isinstance(d["health"].get(x), dict) else {})}
                                   for x in d["services"]]
            d["services_down"] = sorted(k for k, v in d["health"].items() if isinstance(v, dict) and not v.get("ok", True))
            d["online"] = bool(d["last_seen"]) and (now - parse_ts(d["last_seen"])).total_seconds() < 120
            out.append(d)
        nz = rollup.noise_by_sensor(self.db, int(time.time()) - 24 * 3600)
        for d in out:                           # public noise and decoy flood-gate counts of the last 24 h
            c = nz.get(d["name"]) or {}
            d["noise_24h"] = {"received": c.get("received", 0), "stored": c.get("stored", 0)}
            d["suppressed_24h"] = c.get("suppressed", 0)
        return out

    def noise_24h(self):
        """Public noise of the last 24 h (hourly buckets): {received_24h, stored_24h}."""
        nz = rollup.noise_by_sensor(self.db, int(time.time()) - 24 * 3600)
        return {"received_24h": sum(c["received"] for c in nz.values()),
                "stored_24h": sum(c["stored"] for c in nz.values())}

    def incidents(self, hours=24 * 7, min_level=1, status=None, limit=300):
        sql = "SELECT * FROM incidents WHERE last_ts>=? AND level>=?"
        a = [self._since(hours), min_level]
        if status:
            sql += " AND status=?"
            a.append(status)
        sql += " ORDER BY level DESC, last_ts DESC LIMIT ?"
        a.append(limit)
        res = []
        for r in self.db.execute(sql, a):
            res.append(self._inc_row(r))
        return res

    def _inc_row(self, r, labels=None):
        """`labels`: per-page cache source -> host label (host_label once per distinct source of a page)."""
        d = dict(r)
        d["sensors"] = json.loads(d["sensors"] or "[]")
        if d.get("subject", "") and str(d["subject"]).startswith("sensor:"):
            d["kind"], d["host"], d["internal"] = "sensor", sensor_subject_label(d["subject"][7:]), True
        elif d.get("subject", "") and str(d["subject"]).startswith("manager:"):
            d["kind"], d["host"], d["internal"] = "sensor", "manager", True     # manager health (low disk, retention pause)
        else:
            ip = d["src_ip"]
            if labels is None:
                label = self.host_label(ip)
            else:
                if ip not in labels:
                    labels[ip] = self.host_label(ip)
                label = labels[ip]
            d["kind"], d["host"], d["internal"] = "attack", label, self.is_internal(ip)
        return d

    DRAWER_HOURS = 2160         # the drawers' "More events" pages use the same window (UI)

    def incident(self, iid):
        """Incident drawer: the incident + its newest events (one page of 500, ev_inc) + `next` for more."""
        r = self.db.execute("SELECT * FROM incidents WHERE id=?", (iid,)).fetchone()
        if not r:
            return None
        d = self._inc_row(r)
        p = self.events_page(EvFilter(hours=self.DRAWER_HOURS, min_level=0, incident=iid), None, 500)
        d["events"], d["next"], d["events_partial"] = p.rows, p.next, p.partial
        return d

    def set_status(self, iid, status, note=None):
        with self.lock:
            # touched: an analyst looked at it, so a low-level incident keeps the incident retention
            self.db.execute("UPDATE incidents SET status=?, note=COALESCE(?, note), touched=1 WHERE id=?",
                            (status, note, iid))

    def events(self, incident=None, src=None, hours=24, min_level=0, limit=500, asc=False, before_id=None):
        # decoy lifecycle noise stays out; offline/online (tamper watchdog) and gap notes are shown, keyed to their incident
        sql, a = "SELECT * FROM events WHERE (type NOT LIKE 'sensor.%' OR type IN ('sensor.offline','sensor.online','sensor.gap'))", []
        if incident is not None:
            sql += " AND incident_id=?"; a.append(incident)
        else:
            sql += " AND ts>=?"; a.append(self._since(hours))
        if src:
            sql += " AND src_ip=?"; a.append(src)
        if min_level:
            sql += " AND level>=?"; a.append(min_level)
        if before_id:
            sql += " AND id<?"; a.append(before_id)
        sql += f" ORDER BY id {'ASC' if asc else 'DESC'} LIMIT ?"; a.append(limit)
        res = []
        for r in self.db.execute(sql, a):
            d = dict(r)
            d["data"] = _stored_data(d["data"])
            if d["type"] in ("sensor.offline", "sensor.online", "sensor.gap"):
                d["desc"] = str(d["data"].get("summary") or describe(d))
                d["source"] = sensor_subject_label(d["sensor"])
            else:
                d["desc"] = describe(d)
            res.append(d)
        return res

    def hosts(self, hours=24 * 7):
        res = []
        for r in self.db.execute("SELECT * FROM hosts WHERE last_ts>=? ORDER BY max_level DESC, last_ts DESC", (self._since(hours),)):
            d = dict(r)
            d["names"] = json.loads(d["names"] or "{}")
            d["label"] = self.host_label(d["ip"])
            d["allowlisted"] = self._allowed(d["ip"])
            res.append(d)
        return res

    def host(self, ip):
        r = self.db.execute("SELECT * FROM hosts WHERE ip=?", (ip,)).fetchone()
        if not r:
            return None
        d = dict(r)
        d["names"] = json.loads(d["names"] or "{}")
        d["label"] = self.host_label(ip, row=r)
        p = self.events_page(EvFilter(hours=self.DRAWER_HOURS, min_level=0, src=ip), None, 200)   # newest 200
        d["events"], d["next"], d["events_partial"] = p.rows, p.next, p.partial
        d["path"] = self.attack_path(ip)
        d["geo"] = None if d["internal"] else self.geo.lookup(ip)
        return d

    def attack_path(self, ip, hours=24 * 30):
        """Ordered list of (sensor, first_ts, max_level, services) = the path this host walked."""
        now = time.time()
        return rollup.path(self.db, ip, int(now - hours * 3600), now)

    STAT_TTL = 30.0

    def storage(self):
        """Database file size (main file + WAL) and free / total space of its file system; memoised STAT_TTL s.
        {} for an in-memory database."""
        def calc():
            path = str(self.db_path or "")
            if not path or path == ":memory:" or path.startswith("file:"):
                return {}
            size = 0
            for suffix in ("", "-wal"):
                try:
                    size += os.stat(path + suffix).st_size
                except OSError:
                    pass
            out = {"db": {"size_bytes": size}}
            try:
                v = os.statvfs(os.path.dirname(os.path.abspath(path)))
                out["disk"] = {"free_bytes": v.f_bavail * v.f_frsize, "total_bytes": v.f_blocks * v.f_frsize}
            except OSError:
                pass
            return out
        return self.memo(("storage",), calc, ttl=self.STAT_TTL)

    MEMO_TTL = 5.0      # s: the dashboard / wall refresh interval
    MEMO_MAX = memo.MAX                 # cached results at most (final review R3-L3)
    MEMO_VALUE_MAX = memo.VALUE_MAX     # bytes: a bigger result is served but not kept
    MAP_WAIT = 2.0      # s a world-map memo miss of a long range waits for the background job before "pending"

    @staticmethod
    def map_ttl(hours):
        """Memo TTL of a map answer: 5 s up to 24 h, 60 s up to 7 d, 300 s for longer ranges (the rollup buckets of
        long ranges change slowly)."""
        return 5.0 if hours <= 24 else (60.0 if hours <= 24 * 7 else 300.0)

    @staticmethod
    def map_stale(hours):
        """RC-64 / D-258: how old a 7 d / 30 d world map may get while the background worker recomputes it (s since
        it was computed; 0 = no stale answers, the request computes). 30 d and longer: <= 15 min, shown 'as of'."""
        return 0.0 if hours <= 24 else (300.0 if hours <= 24 * 7 else 900.0)

    @staticmethod
    def summary_ttl(hours):
        """Memo TTL of the range counters of /api/summary: 5 s up to 24 h, 60 s for longer ranges. The decoy
        state (summary_live) is always kept MEMO_TTL."""
        return 5.0 if hours <= 24 else 60.0

    def memo(self, key, fn, ttl=None):
        """API result cache (memo.py): single flight, reused for `ttl` s (default MEMO_TTL). A fresh copy."""
        return self.memos.get(key, fn, ttl)

    @property
    def _memo(self):                    # the kept results (tests, diagnostics)
        return self.memos.entries

    @property
    def _flight(self):
        return self.memos.flight

    GRAPH_MAX_GROUPS = 20000    # (source, decoy) pairs kept per network-map request (final review R4-L1)

    def _internal_globs(self):
        """GLOB patterns that COVER every internal network (each widened to whole octets: 172.16.0.0/12 → '172.*'),
        for a cheap SQL pre-filter of scope=internal; is_internal() then decides exactly on the few groups left.
        None = not expressible (an IPv6 internal_nets entry): no SQL pre-filter."""
        pats = ["fc*", "fd*", "fe8*", "fe9*", "fea*", "feb*"]           # fc00::/7, fe80::/10 (ALWAYS_INTERNAL)
        for n in self.ALWAYS_INTERNAL + list(self.internal):
            if n.version == 6:
                if n in self.ALWAYS_INTERNAL:
                    continue
                return None
            k = n.prefixlen // 8
            octets = str(n.network_address).split(".")[:k]
            pats.append(".".join(octets) + ("" if k == 4 else ("." if k else "") + "*"))
        return list(dict.fromkeys(pats))

    def _graph_edges(self, since, min_level, scope="all"):
        """Host→decoy pairs of the range from the pair rollups (hourly up to 48 h, else daily), bounded: at most
        GRAPH_MAX_GROUPS pairs, highest level first then newest, `truncated` when more exist. scope=internal is
        pre-filtered in SQL (_internal_globs) and decided exactly by is_internal(). Returns (rows, truncated,
        folded) where folded = pairs merged by the per-hour fold cap (rollup.folded)."""
        globs = self._internal_globs() if scope == "internal" else None
        rows, truncated, fold = rollup.pairs(self.db, rollup.epoch(since), time.time(), min_level, globs,
                                             self.GRAPH_MAX_GROUPS)
        if scope == "internal":
            rows = [r for r in rows if self.is_internal(r["src_ip"])]
        return rows, truncated, fold

    GRAPH_EXT_HOSTS = 300       # RC-64 / D-258: public sources drawn one by one on scope=all; the rest collapsed
    COLLAPSED_ID = "h:*internet"

    def graph(self, hours=24, min_level=1, scope="internal"):
        """Nodes: subnets, hosts, sensors (+ Internet cluster). Edges: host→sensor (max level, count, protos).

        scope=all (RC-64 / D-258): at most GRAPH_EXT_HOSTS public sources are drawn one by one (highest level first,
        then newest: the order of the pairs); every further public source is folded into ONE host node COLLAPSED_ID
        (`collapsed` = how many) with one edge per decoy (max level, summed count, protos, first / last). The answer
        stays far below the memo cap (a busy 24 h L1 map was ~5.7 MB and never cached) and labels are read for the
        drawn hosts only, in chunks (host_labels). Internal sources are never collapsed. The answer's `collapsed` /
        `collapsed_events` tell the UI."""
        s = self._since(hours)
        nodes, edges = [], []
        for x in self.sensors():
            nodes.append({"id": "s:" + x["name"], "kind": "sensor", "label": x["name"], "ip": x["ip"], "role": x["role"],
                          "title": x.get("title") or x["role"], "online": x["online"]})
        rows, truncated, fold = self._graph_edges(s, min_level, scope)
        hosts, subnets, n_ext, coll, cedges, pairs = {}, {}, 0, set(), {}, []
        known = {n["id"] for n in nodes}
        for r in rows:
            if "s:" + r["sensor"] not in known:
                known.add("s:" + r["sensor"])
                nodes.append({"id": "s:" + r["sensor"], "kind": "canary" if r["sensor"] == "CANARY" else "sensor",
                              "label": "Bait docs" if r["sensor"] == "CANARY" else r["sensor"], "role": "canary",
                              "title": "Canary beacons (opened bait documents)", "online": True})
            ip = r["src_ip"]
            if ip not in hosts and ip not in coll:
                internal = self.is_internal(ip)
                if not internal and scope == "all" and n_ext >= self.GRAPH_EXT_HOSTS:
                    coll.add(ip)
                else:
                    n_ext += 0 if internal else 1
                    net = str(ipaddress.ip_network(ip + "/24", strict=False)) if internal else "Internet"
                    hosts[ip] = {"id": "h:" + ip, "kind": "host", "ip": ip, "label": ip, "level": 0,
                                 "internal": internal, "subnet": net}
                    subnets[net] = subnets.get(net, 0) + 1
            if ip in coll:
                c = cedges.get(r["sensor"])
                if c is None:
                    c = cedges[r["sensor"]] = {"from": self.COLLAPSED_ID, "to": "s:" + r["sensor"], "level": 0,
                                               "count": 0, "protos": set(), "first": r["first"], "last": r["last"],
                                               "collapsed": 0}
                c["level"] = max(c["level"], r["lvl"])
                c["count"] += r["n"]
                c["collapsed"] += 1
                c["protos"].update(x for x in (r["protos"] or "").split(",") if x)
                c["first"], c["last"] = min(c["first"], r["first"]), max(c["last"], r["last"])
                continue
            hosts[ip]["level"] = max(hosts[ip]["level"], r["lvl"])
            pairs.append(r)
        labels = self.host_labels(list(hosts))
        for r in pairs:
            edges.append({"from": "h:" + r["src_ip"], "to": "s:" + r["sensor"], "level": r["lvl"], "count": r["n"],
                          "protos": r["protos"], "first": r["first"], "last": r["last"]})
        if coll:
            subnets["Internet"] = subnets.get("Internet", 0) + 1
            hosts[""] = {"id": self.COLLAPSED_ID, "kind": "host", "ip": "", "label": f"+{len(coll)} Internet sources",
                         "level": max(c["level"] for c in cedges.values()), "internal": False, "subnet": "Internet",
                         "collapsed": len(coll)}
            for c in cedges.values():
                c["protos"] = ",".join(sorted(c["protos"])) or None
                edges.append(c)
        for net, n in subnets.items():
            nodes.append({"id": "n:" + net, "kind": "subnet", "label": net, "hosts": n})
        for ip, h in hosts.items():
            if ip in labels:
                h["label"] = labels[ip]
            nodes.append(h)
            edges.append({"from": "n:" + h["subnet"], "to": h["id"], "kind": "member"})
        rb = rollup.rebuilding(self.db)
        return {"nodes": nodes, "edges": edges, "hours": hours, "now": iso(datetime.now(timezone.utc)),
                "truncated": truncated, "folded": fold["pairs"], "folded_events": fold["events"], "rebuilding": rb,
                "collapsed": len(coll), "collapsed_events": sum(c["count"] for c in cedges.values())}

    def worldmap(self, hours=24, min_level=1):
        """Public (non-internal) sources with GeoIP, for the T-Pot-style world attack map: worldmap_map (the range;
        the API may serve it up to map_stale(hours) old) + worldmap_live (feed, decoys: every request)."""
        d = self.worldmap_map(hours, min_level)
        d.update(self.worldmap_live(hours, min_level))
        return d

    def worldmap_map(self, hours=24, min_level=1):
        """The range part of the world map: sources, countries, organisations, notice, fold / truncation. "now" =
        when it was computed (the API turns it into `as_of`)."""
        s = self._since(hours)
        rows, truncated, fold = rollup.sources(self.db, rollup.epoch(s), time.time(), min_level, self.WORLDMAP_MAX)
        points, countries, orgs, nogeo = [], {}, {}, 0
        for r in rows:
            ip = r["src_ip"]
            if self.is_internal(ip):
                continue
            g = self.geo.lookup(ip) or {}
            p = {"ip": ip, "level": r["lvl"], "count": r["n"], "first": r["first"], "last": r["last"],
                 "sensors": r["sensors"], "protos": r["protos"], **g}
            if not g.get("cc"):
                nogeo += 1
            points.append(p)
            k = g.get("cc") or "??"
            c = countries.setdefault(k, {"cc": k, "country": g.get("country") or "Unknown", "ips": 0, "events": 0, "level": 0, "last": ""})
            c["ips"] += 1; c["events"] += r["n"]; c["level"] = max(c["level"], r["lvl"]); c["last"] = max(c["last"], r["last"])
            if g.get("org"):
                o = orgs.setdefault(g["org"], {"org": g["org"], "asn": g.get("asn"), "ips": 0, "events": 0})
                o["ips"] += 1; o["events"] += r["n"]
        return {"hours": hours, "now": iso(datetime.now(timezone.utc)), "points": points, "nogeo": nogeo, "geo_sources": self.geo.sources,
                "notice": self._worldmap_notice(points, s),
                "countries": sorted(countries.values(), key=lambda c: -c["events"])[:15],
                "orgs": sorted(orgs.values(), key=lambda o: -o["events"])[:10],
                "truncated": truncated, "folded": fold["pairs"], "folded_events": fold["events"]}

    def worldmap_pending(self, hours=24, min_level=1):
        """worldmap_map's shape without reading the range (the API's answer while a long range is computed)."""
        return {"hours": hours, "now": iso(datetime.now(timezone.utc)), "points": [], "nogeo": 0,
                "geo_sources": self.geo.sources, "notice": None, "countries": [], "orgs": [], "truncated": False,
                "folded": 0, "folded_events": 0}

    def worldmap_live(self, hours=24, min_level=1):
        """The per-request part of the world map: live feed, decoy places / online state, rollup rebuild."""
        site = self.site_place()
        return {"feed": self._worldmap_feed(self._since(hours), min_level), "feed_level": max(2, int(min_level or 0)),
                "site": site, "sensors": self.sensor_places(site), "rebuilding": rollup.rebuilding(self.db)}

    WORLDMAP_MAX = 5000     # sources per world-map answer (highest level first, then newest)
    FEED_SCAN_MAX = 25000   # hard cap of rows read per feed scan (each 5 s refresh runs at most two scans)

    FEED_FLOOR_ROWS = 100_000   # x OPS_PER_ROW VM steps for the range-start probe: a busy 24 h range fits, 7/30 d not
    FEED_FLOOR_SECONDS = 0.25

    def _range_start_id(self, since):
        """Re-review R2-L2 / final review R3-L2: the lowest id of any event in the time range, so a feed scan that
        finds fewer rows than it wants stops there instead of walking the whole table. MIN(id) over the ts index
        range (index-only, no table rows): a late event with an older timestamp (a sensor minutes behind) can no
        longer move the bound up and hide the rows stored before it.
        RC-64: that MIN reads EVERY index entry of the range (~9.8M on a busy 30 d map, seconds when cold), so it
        runs under its own small read budget. When the budget cuts it the answer is 0 (no lower bound): the feed
        scan is then bounded by FEED_SCAN_MAX alone, never wrong. None = no event in the range."""
        r = None
        with self.db.read_budget(rows=self.FEED_FLOOR_ROWS, seconds=self.FEED_FLOOR_SECONDS, nbytes=1 << 40) as b:
            r = self.db.execute("SELECT MIN(id) FROM events INDEXED BY ev_ts WHERE ts>=?", (since,)).fetchone()
        if b.hit:
            return 0
        return r[0] if r and r[0] is not None else None

    FEED_EXAMINE_MAX = 250_000  # rows one feed scan may EXAMINE (all its pages), besides FEED_SCAN_MAX matching rows
    FEED_SCAN_SECONDS = 1.0     # time budget of one feed scan

    def _scan_external(self, since, level, want, lo_id=None):
        """The newest `want` events (level >= `level`, not allow-listed) from external sources, newest first.
        Visits only ids in [lo_id, newest] (primary-key range), at most FEED_SCAN_MAX matching rows. RC-64: ONE
        statement read as a stream (was: pages of 500 rows) under a read budget of FEED_EXAMINE_MAX rows examined /
        FEED_SCAN_SECONDS. A level that matches rarely (no L4+ in 30 days) used to walk every event back to lo_id,
        and with the range-start probe cut (lo_id 0, long ranges) it could walk the table. The rows found before the
        budget ends are kept (streamed)."""
        if lo_id is None:
            lo_id = self._range_start_id(since)
            if lo_id is None:
                return []
        out = []
        with self.db.read_budget(rows=self.FEED_EXAMINE_MAX, seconds=self.FEED_SCAN_SECONDS, nbytes=1 << 40):
            it = self.db.iter_rows(
                "SELECT * FROM events WHERE id>=? AND ts>=? AND level>=? AND allowlisted=0 AND src_ip IS NOT NULL "
                "ORDER BY id DESC LIMIT ?", (lo_id, since, level, self.FEED_SCAN_MAX))
            try:
                for r in it:                    # streamed: a budget cut keeps the rows already found
                    if not self.is_internal(r["src_ip"]):
                        out.append(r)
                        if len(out) >= want:
                            break
            finally:
                it.close()
        return out

    FEED_SIZE = 40          # rows in "Live external activity"
    FEED_HIGH = 10          # of which reserved for the newest L4+ events (never pushed out by L2/L3 noise)

    def _worldmap_feed(self, since, min_level=1):
        """"Live external activity": the newest events from PUBLIC sources, newest first (B2, 1.0.1).

        - Internal sources are filtered out BEFORE the limit (paged scan below): internal noise can no longer use up
          a fixed window and empty the feed.
        - The map's level selector applies (never below L2: L1 is bare connection noise).
        - The newest FEED_HIGH L4+ events are always kept; the rest of the FEED_SIZE rows are the newest events
          of any level, so a burst of L2/L3 scanner traffic does not push an L4/L5 out.
        Cost (security review L4): bounded by the feed, not by the number of sources. Events are read newest first
        as one stream (primary-key order) and the scan stops as soon as the feed is full, after FEED_SCAN_MAX
        matching rows or FEED_EXAMINE_MAX rows examined (RC-64) (a hard cap per scan: an internal flood larger than that can still hide older external
        rows of that level, but never makes a refresh expensive). The L4+ reserve has its own scan, so L2/L3 noise
        cannot use up its budget. Sources are classified through the is_internal LRU."""
        lo = max(2, int(min_level or 0))
        lo_id = self._range_start_id(since)
        if lo_id is None:
            return []
        rows = {r["id"]: r for r in self._scan_external(since, lo, self.FEED_SIZE, lo_id)}
        if lo < 4:
            high = self._scan_external(since, 4, self.FEED_HIGH, lo_id)
            if any(r["id"] not in rows for r in high):
                keep = {r["id"] for r in high}
                rest = [i for i in sorted(rows, reverse=True) if i not in keep][:self.FEED_SIZE - len(keep)]
                rows = {r["id"]: r for r in high} | {i: rows[i] for i in rest}
        feed = []
        for i in sorted(rows, reverse=True):
            d = dict(rows[i]); d["data"] = _stored_data(d["data"]); d["desc"] = describe(d)
            g = self.geo.lookup(d["src_ip"]) or {}
            d["cc"], d["country"] = g.get("cc"), g.get("country")
            feed.append(d)
        return feed

    def site_place(self):
        """Where the protected network is: `rpotctl.py site` if set, else the GeoIP of the manager's public_ip,
        else unknown (lat/lon None → the map says 'site not set' instead of pinning a wrong country)."""
        site = self.cfg.get("site") or {}
        out = {"name": site.get("name") or self.cfg.get("company", {}).get("name", "ReD-Pot"), "lat": None, "lon": None, "from": None}
        try:
            lat, lon = float(site.get("lat")), float(site.get("lon"))
            if -90 <= lat <= 90 and -180 <= lon <= 180:
                out.update(lat=lat, lon=lon, **{"from": "site"})
                return out
        except (TypeError, ValueError):
            pass
        pub = (self.cfg.get("console") or {}).get("public_ip")
        g = self.geo.locate(pub) if pub else None
        if g:
            out.update(lat=g["lat"], lon=g["lon"], cc=g.get("cc"), approx=g.get("approx"), **{"from": "manager"})
        return out

    def sensor_places(self, site=None):
        """Each decoy at the GeoIP location of its OWN public address (city lat/lon, else the country centroid):
        the config IP / explicit public_ip of a local decoy (or the manager's public_ip when the decoy shares the
        manager's address), the enrolled / reported IP of a remote sensor, or the address it enrolled from.
        Decoys on private addresses sit at the site (see site_place); unknown → lat/lon None ('not placed')."""
        site = site or self.site_place()
        c = self.cfg.get("console") or {}
        pub, local = c.get("public_ip"), self.fleet.local_sensors()
        try:
            fl = {r["name"]: dict(r) for r in self.db.execute("SELECT name, ip, info FROM fleet")}
        except sqlite3.Error:
            fl = {}
        out = []
        for s in self.sensors():
            name, cand = s["name"], []
            if name in local:
                ls = local[name]
                cand += [ls.get("public_ip"), ls.get("ip"), s.get("ip")]
                if pub and ls.get("ip") and ls.get("ip") in (c.get("mgmt_ip"), pub):
                    cand.append(pub)               # decoy on the manager's own address (VPS): same public IP
            else:
                f = fl.get(name) or {}
                try:
                    info = json.loads(f.get("info") or "{}")
                except ValueError:
                    info = {}
                cand += [f.get("ip"), s.get("ip"), info.get("source_ip") if isinstance(info, dict) else None]
            p = {"name": name, "role": s.get("role"), "ip": s.get("ip"), "online": s.get("online"),
                 "lat": None, "lon": None, "from": None}
            for ip in dict.fromkeys(x for x in cand if isinstance(x, str) and x):
                g = self.geo.locate(ip)
                if g:
                    p.update(lat=g["lat"], lon=g["lon"], cc=g.get("cc"), country=g.get("country"), city=g.get("city"),
                             approx=g.get("approx"), geo_ip=ip, **{"from": "geoip"})
                    break
            else:
                if site.get("lat") is not None:
                    p.update(lat=site["lat"], lon=site["lon"], **{"from": site["from"]})
            out.append(p)
        return out

    def _worldmap_notice(self, points, since):
        """Why the world map is empty (or has no locations) — shown as a notice on the map / wall.
        The map only shows attackers with PUBLIC addresses; internal attacks live on the Overview map."""
        reasons = []
        if not self.geo.sources:
            reasons.append("nogeo")
        if not points:
            exposed = [ip for ip in self.fleet.sensor_ips() if ip and not self.is_internal(ip)]
            exposed += [s["public_ip"] for s in self.cfg.get("sensors", []) if s.get("public_ip")]   # NAT'd / VPS decoys
            if not exposed and not self.cfg.get("console", {}).get("public_ip"):
                reasons.append("internal_only")
            else:
                reasons.append("quiet")
        if not reasons:
            return None
        internal = rollup.distinct_sources(self.db, rollup.epoch(since), time.time(), 2)
        return {"reasons": reasons, "internal_sources": internal}

    def tokens_used(self, since):
        """Token ids of baits really used (L5) since `since` (allowlisted sources excluded), from bait_use."""
        cut = since if isinstance(since, str) else iso(since)
        return {k for k, v in rollup.bait_use(self.db, rollup.epoch(cut)).items() if v["last_na"] and v["last_na"] >= cut}

    def tokens(self):
        """Every bait with its use (bait_use, kept for the incidents retention): hits = real uses (L5), attempts =
        all events naming it (e.g. name-only), sources = up to 8 per day bucket of the hits."""
        hits = {k: {"hits": v["hits"], "attempts": v["attempts"], "last": v["last"], "sources": v["sources"]}
                for k, v in rollup.bait_use(self.db).items()}
        out = []
        for tid, t in self.fleet.all_tokens().items():
            h = hits.get(tid) or {"hits": 0, "attempts": 0, "last": None, "sources": []}
            out.append({"id": tid, "kind": t["kind"], "username": t.get("username"), "planted": t["planted"],
                        "desc": t["desc"], "valid_on": t.get("valid_on", []), "count": h["hits"], **h})
        return out
