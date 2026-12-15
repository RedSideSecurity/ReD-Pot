"""Retention and purge of the console database (CE 1.0.2).

Policy (rpot.json console.retention, read by config.retention_policy): events N days (3..90, default 30; the one CE
knob), alert records 90 days and incidents / hosts 365 days (fixed). Incidents of level <= 2 that nobody touched
(still open, no note, no status change, no alert record) follow the EVENT retention.

purge_step(eng, now) is one run of the retention thread. Every write is its own short transaction under the engine
lock, so ingest batches keep committing in between. A step is bounded by TIME, not by a fixed row count (Pace): the
rows of the next step of the same kind are sized from the measured lock hold of the last one to stay under HOLD_TARGET
(at most BATCH rows; slow growth, at least halved after a slow hold), and the lock is yielded between two steps for
PAUSE or YIELD_FRACTION of the last hold, whichever is longer (at most YIELD_MAX). A fixed 5,000-row step held the
lock 1.3-3.3 s on a large database with a cold page cache (the per-row cost is random index I/O):
1. events older than the events cut (ev_ts index);
2. alert records older than the alerts cut (ar_ts index);
3. expired incidents, at most INC_BATCH per transaction (and 1 per INC_RATIO rows of the step size), decided and
   deleted in ONE transaction together with their remaining events and alert records (never more than the step size
   of those: an incident with more events loses them in steps of that size first). Per level on inc_lvl; until that
   index exists, a walk over the incident ids (WALK_ROWS per step, read without the lock, re-checked inside the
   transaction);
4. hosts last seen before the incidents cut that no remaining incident refers to (hosts_last + inc_src);
5. rollup buckets past their retention (rollup.purge).
A normal run stops after RUN_ROWS rows / RUN_SECONDS. When rows are still eligible at its end the purge is in backlog
mode: runs every BACKLOG_EVERY with BACKLOG_ROWS / BACKLOG_SECONDS until it is clear.

Clock guard (RC-59 M2): every run records the wall clock against the kernel's boot clock (boot id + CLOCK_BOOTTIME,
which nobody can set) in ce_meta "retention_clock". In the same boot, when the wall clock ran more than CLOCK_SLACK
ahead of the real elapsed time (cumulative, from the lowest offset of the boot), nothing is deleted: the purge pauses
and an L4 manager incident says so. All cuts come from the same clock, so events, alert records, incidents and hosts
are all protected. After a reboot the downtime is unknown: an advance beyond the uptime of more than CLOCK_SLACK
pauses only when that part alone would make more than PAUSE_FRACTION of the events or of the L3+ incidents eligible
(clock_check). The first run (no record, the first purge after the update) is not checked. A pause never ends by
itself: only a retention change (the operator ran install.sh retention: the check is skipped once) or a newer
console.retention.resume from install.sh retention --resume ends it, and the current clock is then trusted.
State: ce_meta "purge", "retention_seen", "retention_clock".
Freed pages are reused by SQLite; the database file does not shrink.
"""
import hashlib
import json
import time
from collections import namedtuple
from contextlib import contextmanager
from datetime import datetime, timezone

from rpot.common import config as C
from rpot.console import rollup, store
from rpot.console.scoring import LEVEL_NAMES

BATCH = 5000                     # rows: upper bound of one step (Pace sizes it by time below that)
INC_BATCH = 500                  # incidents: upper bound of one incident transaction
INC_RATIO = 10                   # step rows per incident (the incident transaction also deletes its rows)
WALK_ROWS = 5000
PAUSE = 0.005                    # s: least lock yield between two steps
HOLD_TARGET = 0.25               # s: aim of one purge lock hold (QA target p99 <= 0.5 s, max <= 1 s)
MIN_BATCH, START_BATCH = 50, 200  # rows: smallest step, first step of each kind in a run
YIELD_FRACTION, YIELD_MAX = 0.1, 0.05   # lock yield after a hold: this share of it, at most YIELD_MAX s
GROW, GROW_BELOW = 1.25, 0.5      # a step grows by GROW after a hold under GROW_BELOW x HOLD_TARGET
CEIL_KEEP, CEIL_RELAX = 0.8, 1.002  # stay under CEIL_KEEP x the last too-slow size; it relaxes by CEIL_RELAX per step
RUN_ROWS, RUN_SECONDS = 500_000, 300.0
BACKLOG_ROWS, BACKLOG_SECONDS = 2_000_000, 600.0
NORMAL_EVERY, BACKLOG_EVERY = 6 * 3600.0, 15 * 60.0
PAUSE_FRACTION = 0.5             # after a restart: share of events / L3+ incidents an unverified advance may free
CLOCK_SLACK = 86400.0            # s the wall clock may run ahead of the real elapsed time (NTP steps, VM pauses)
SHARE_ROWS = 2_000_000           # bound of the L3+ incident counts of clock_check
CLOCK_KEY = "retention_clock"
LOW_LEVEL = 2
MANAGER_SUBJECT = "manager:retention"
# "nobody touched it": open, no note, no analyst change, no alert record (1.0.1 rows have touched NULL)
UNTOUCHED = ("status = 'open' AND note IS NULL AND COALESCE(touched, 0) = 0 AND COALESCE(alerted_level, 0) = 0 "
             "AND NOT EXISTS (SELECT 1 FROM alert_records a WHERE a.incident_id = incidents.id)")


def iso(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class Policy(namedtuple("Policy", "events alerts incidents")):
    @classmethod
    def from_cfg(cls, cfg, log=None):
        pol, problems = C.retention_policy(cfg)
        for p in problems:
            (log or _log)(f"WARNING: {p}")
        return cls(int(pol["events"]), int(pol["alerts"]), int(pol["incidents"]))

    def cuts(self, now):
        return {"events": iso(now - self.events * 86400), "alerts": iso(now - self.alerts * 86400),
                "incidents": iso(now - self.incidents * 86400)}

    def digest(self):
        return hashlib.sha256(json.dumps(list(self)).encode()).hexdigest()[:16]


def _log(msg):
    print(f"[ReD-Pot manager] {msg}", flush=True)


def load_state(db):
    st = store.meta_get(db, "purge", {})
    return st if isinstance(st, dict) else {}


def eligible_fraction(db, cut):
    """Share of the event rows older than `cut`, from the ids alone (ids grow with time): the id of the first row
    at or after the cut (one ev_ts seek) against MIN / MAX id. O(1); 0.0 when there are no events."""
    lo, hi = store.id_bounds(db, "events")
    if lo is None:
        return 0.0
    r = db.execute("SELECT id FROM events INDEXED BY ev_ts WHERE ts >= ? ORDER BY ts LIMIT 1", (cut,)).fetchone()
    first = r[0] if r else hi + 1
    return max(0.0, min(1.0, (first - lo) / float(hi - lo + 1)))


# ---------------------------------------------------------------------------------------------- pacing
class Pace:
    """Time-bounded purge steps. limit(kind) = rows for the next step of that kind; hold(eng, kind) takes the engine
    lock, times the hold from inside the lock (a wait for ingest is not counted) and sizes the next step of that kind
    (additive increase, multiplicative decrease):
    - a hold over HOLD_TARGET at least halves the size (to the rows that would have fitted, if fewer) and records the
      size as that kind's ceiling;
    - a hold under GROW_BELOW x HOLD_TARGET that used at least half its size grows it by GROW, but not past
      CEIL_KEEP x the ceiling; every such step lets the ceiling rise by CEIL_RELAX.
    The cost of a step is not linear in its rows: dirty pages, the WAL write at COMMIT and checkpoints make a step far
    slower per row past some size (lab, 1M-event database in 512 MiB: 200 rows 25 ms, 1,000 rows 1.2 s), so the
    size must approach that cliff slowly and stay under it once found. A step that found fewer than half its rows
    says little and does not grow the size. yield_() sleeps between two steps so waiting ingest gets the lock."""

    def __init__(self, clock=time.monotonic, sleep=time.sleep, target=None):
        self.clock, self.sleep = clock, sleep
        self.target = HOLD_TARGET if target is None else float(target)
        self.size = {}
        self.ceil = {}                      # kind -> size of the last step over the target (relaxed upwards)
        self.last = 0.0                     # s: the last hold

    def limit(self, kind):
        return self.size.get(kind, START_BATCH)

    def done(self, kind, rows, dt):
        self.last = dt
        if rows <= 0:
            return
        cur = self.limit(kind)
        if dt > self.target:
            self.ceil[kind] = cur
            new = min(cur // 2, int(rows * self.target / dt))
        elif dt < self.target * GROW_BELOW and rows >= cur // 2:
            new = int(cur * GROW) + 1
            if kind in self.ceil:
                self.ceil[kind] *= CEIL_RELAX
                new = min(new, max(cur, int(self.ceil[kind] * CEIL_KEEP)))
        else:
            return
        self.size[kind] = max(MIN_BATCH, min(BATCH, new))

    @contextmanager
    def hold(self, eng, kind):
        """with pace.hold(eng, kind) as box: ...; box[0] = rows deleted."""
        with eng.lock:
            t0 = self.clock()
            box = [0]
            try:
                yield box
            finally:
                self.done(kind, box[0], self.clock() - t0)

    def yield_(self):
        s = max(PAUSE, min(YIELD_MAX, YIELD_FRACTION * self.last))
        if s > 0:
            self.sleep(s)


# ---------------------------------------------------------------------------------------------- the steps
def _one(eng, sql, args, table):
    """One DELETE on `table` in its own transaction, with the id high-water mark raised first (store.raise_hi)."""
    db = eng.db
    with eng.lock:
        db.execute("BEGIN IMMEDIATE")
        try:
            store.raise_hi(db, table)
            n = db.execute(sql, args).rowcount
            db.execute("COMMIT")
            return n
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise


def step_events(eng, cuts, st, pace):
    lim = pace.limit("events")
    with pace.hold(eng, "events") as box:
        box[0] = n = _one(eng, "DELETE FROM events WHERE id IN (SELECT id FROM events INDEXED BY ev_ts WHERE ts < ? "
                               "LIMIT ?)", (cuts["events"], lim), "events")
    return n, n >= lim


def step_alerts(eng, cuts, st, pace):
    lim = pace.limit("alerts")
    with pace.hold(eng, "alerts") as box:
        box[0] = n = _one(eng, "DELETE FROM alert_records WHERE id IN (SELECT id FROM alert_records INDEXED BY ar_ts "
                               "WHERE ts < ? LIMIT ?)", (cuts["alerts"], lim), "alert_records")
    return n, n >= lim


def _expired_sql(level):
    if level <= LOW_LEVEL:
        return f"last_ts < ? AND (last_ts < ? OR ({UNTOUCHED}))", lambda c: (c["events"], c["incidents"])
    return "last_ts < ?", lambda c: (c["incidents"],)


def _recheck_sql(ids, cuts):
    """(sql, args) per level: which of `ids` are still expired (the same rule as the inc_lvl path)."""
    q = ",".join("?" * len(ids))
    out = []
    for lvl in range(0, 6):
        where, args = _expired_sql(lvl)
        out.append((f"SELECT id FROM incidents WHERE level = ? AND {where} AND id IN ({q})",
                    (lvl,) + args(cuts) + tuple(ids)))
    return out


def _inc_count(lim):
    """Incidents per transaction for a step of `lim` rows."""
    return max(1, min(INC_BATCH, lim // INC_RATIO))


def _delete_incidents(eng, ids, cuts, recheck, cap=BATCH):
    """ONE transaction under the lock: (recheck: re-decide which `ids` are still expired), then delete them with their
    events and alert records. When those exceed `cap` rows, the set is halved until they fit (each count is bounded
    by `cap` + 1 on ev_inc / ar_inc); a single incident over `cap` loses `cap` events (or alert records) instead, one
    statement, and reports more work. -> (rows deleted, more). (Before, a set over `cap` whose first incident had no
    rows left returned (0, more) again and again: the run never ended.)"""
    db = eng.db
    with eng.lock:
        db.execute("BEGIN IMMEDIATE")
        try:
            if recheck:
                keep = set()
                for sql, args in _recheck_sql(ids, cuts):
                    keep.update(r[0] for r in db.execute(sql, args))
                ids = [i for i in ids if i in keep]
            if not ids:
                db.execute("COMMIT")
                return 0, False
            for table in store.HI_TABLES:
                store.raise_hi(db, table)
            while True:                     # too many rows for the set: halve it (every step then makes progress)
                q = ",".join("?" * len(ids))
                dep = db.execute(f"SELECT (SELECT COUNT(*) FROM (SELECT 1 FROM events WHERE incident_id IN ({q}) "
                                 f"LIMIT ?)) + (SELECT COUNT(*) FROM (SELECT 1 FROM alert_records WHERE incident_id IN "
                                 f"({q}) LIMIT ?))", tuple(ids) + (cap + 1,) + tuple(ids) + (cap + 1,)).fetchone()[0]
                if dep <= cap or len(ids) == 1:
                    break
                ids = ids[:len(ids) // 2]
            if dep > cap:                   # one incident with more than `cap` rows
                n = db.execute("DELETE FROM events WHERE id IN (SELECT id FROM events WHERE incident_id = ? LIMIT ?)",
                               (ids[0], cap)).rowcount
                if not n:
                    n = db.execute("DELETE FROM alert_records WHERE id IN (SELECT id FROM alert_records WHERE "
                                   "incident_id = ? LIMIT ?)", (ids[0], cap)).rowcount
                db.execute("COMMIT")
                return n, True
            n = db.execute(f"DELETE FROM events WHERE incident_id IN ({q})", ids).rowcount
            n += db.execute(f"DELETE FROM alert_records WHERE incident_id IN ({q})", ids).rowcount
            n += db.execute(f"DELETE FROM incidents WHERE id IN ({q})", ids).rowcount
            db.execute("COMMIT")
            return n, True
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise


def step_incidents(eng, cuts, st, pace):
    db = eng.db
    if not store.has_index(db, "ar_inc"):
        return 0, False                     # the "has an alert record" check needs it (deferred build pending)
    lim = pace.limit("incidents")
    want = _inc_count(lim)
    if store.has_index(db, "inc_lvl"):
        with pace.hold(eng, "incidents") as box:    # decided and deleted under one lock hold: no ingest in between
            ids = []
            for lvl in range(0, 6):
                if len(ids) >= want:
                    break
                where, args = _expired_sql(lvl)
                ids += [r[0] for r in db.execute(
                    f"SELECT id FROM incidents INDEXED BY inc_lvl WHERE level = ? AND {where} LIMIT ?",
                    (lvl,) + args(cuts) + (want - len(ids),))]
            if not ids:
                return 0, False
            box[0], more = _delete_incidents(eng, ids, cuts, False, lim)
            return box[0], more
    # until inc_lvl exists: walk the incident ids, WALK_ROWS per step read without the lock; each batch of
    # candidates is re-decided inside its delete transaction
    pos = int(st.get("inc_walk") or 0)
    rows = db.execute("SELECT id, level, last_ts FROM incidents WHERE id > ? ORDER BY id LIMIT ?",
                      (pos, WALK_ROWS)).fetchall()
    if not rows:
        st["inc_walk"] = 0
        return 0, False
    st["inc_walk"] = rows[-1][0]
    cand = [r[0] for r in rows if (r[2] or "") < (cuts["events"] if (r[1] or 0) <= LOW_LEVEL else cuts["incidents"])]
    n, i = 0, 0
    while i < len(cand):
        lim = pace.limit("incidents")
        part = cand[i:i + _inc_count(lim)]
        with pace.hold(eng, "incidents") as box:
            box[0], more = _delete_incidents(eng, part, cuts, True, lim)
        n += box[0]
        if not more or box[0] == 0:
            i += len(part)
        pace.yield_()
    return n, True


def _hosts(eng, sql, args):
    with eng.lock:
        return eng.db.execute(sql, args).rowcount


def step_hosts(eng, cuts, st, pace):
    if not store.has_index(eng.db, "hosts_last"):
        return 0, False
    lim = pace.limit("hosts")
    with pace.hold(eng, "hosts") as box:
        box[0] = n = _hosts(eng, "DELETE FROM hosts WHERE rowid IN (SELECT rowid FROM hosts INDEXED BY hosts_last "
                                 "WHERE last_ts < ? AND NOT EXISTS (SELECT 1 FROM incidents i WHERE "
                                 "i.src_ip = hosts.ip) LIMIT ?)", (cuts["incidents"], lim))
    return n, n >= lim


def step_rollups(eng, cuts, st, pace):
    lim = pace.limit("rollups")
    with pace.hold(eng, "rollups") as box:
        box[0] = n = rollup.purge(eng.db, cuts["rollup"], lim)
    return n, n > 0


STEPS = (("events", step_events), ("alerts", step_alerts), ("incidents", step_incidents), ("hosts", step_hosts),
         ("rollups", step_rollups))


def _run(eng, cuts, st, max_rows, max_seconds, clock, sleep, pace=None):
    pace = pace or Pace(clock, sleep)
    rows, t0, per = 0, clock(), {}
    for name, fn in STEPS:
        while True:
            if rows >= max_rows or clock() - t0 >= max_seconds:
                return rows, True, per
            n, more = fn(eng, cuts, st, pace)
            rows += n
            per[name] = per.get(name, 0) + n
            if not more:
                break
            pace.yield_()
    return rows, False, per


# ---------------------------------------------------------------------------------------------- clock guard
def boot_clock():
    """(boot id, seconds since boot) of the kernel. CLOCK_BOOTTIME counts suspend and cannot be set by anyone (date,
    NTP); the boot id changes at each boot. Both are the host's, also inside the console container."""
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii", errors="replace") as f:
            bid = f.read(64).strip()[:40] or None
    except OSError:
        bid = None
    try:
        t = time.clock_gettime(time.CLOCK_BOOTTIME)
    except (AttributeError, OSError):
        t = time.monotonic()
    return bid, float(t)


def load_clock(db):
    cs = store.meta_get(db, CLOCK_KEY)
    if not (isinstance(cs, dict) and all(isinstance(cs.get(k), (int, float)) and not isinstance(cs.get(k), bool)
                                         for k in ("mono", "wall", "off"))):
        return None
    return cs


def _l3_share(db, lo, hi):
    """Share of the L3+ incidents whose last_ts is in [lo, hi): what an unverified clock advance would make eligible
    for the incidents cut. Index ranges on inc_lvl; before it exists one bounded pass over the table."""
    if store.has_index(db, "inc_lvl"):
        win = tot = 0
        for lvl in range(3, 6):
            win += db.execute("SELECT COUNT(*) FROM (SELECT 1 FROM incidents INDEXED BY inc_lvl WHERE level = ? AND "
                              "last_ts >= ? AND last_ts < ? LIMIT ?)", (lvl, lo, hi, SHARE_ROWS)).fetchone()[0]
            tot += db.execute("SELECT COUNT(*) FROM (SELECT 1 FROM incidents INDEXED BY inc_lvl WHERE level = ? LIMIT ?)",
                              (lvl, SHARE_ROWS)).fetchone()[0]
    else:
        win, tot = db.execute("SELECT COALESCE(SUM(last_ts >= ? AND last_ts < ?), 0), COUNT(*) FROM (SELECT last_ts "
                              "FROM incidents WHERE level >= 3 LIMIT ?)", (lo, hi, SHARE_ROWS)).fetchone()
    return win / float(tot) if tot else 0.0


def clock_check(db, pol, now, boot):
    """-> (unverified seconds, reason or None). reason set = do not purge.

    Same boot: the wall clock may run at most CLOCK_SLACK ahead of the real time that passed, counted from the lowest
    wall-minus-boottime offset seen in this boot (so small steps add up and cannot creep past the slack). Any excess
    refuses the purge, for every cut (events, alert records, incidents, hosts).
    New boot: the time the manager was off is unknown. An advance beyond this boot's uptime of more than CLOCK_SLACK
    refuses the purge only when that unverified part alone would make more than PAUSE_FRACTION of the events or of
    the L3+ incidents eligible (a legitimate short or medium downtime purges as usual).
    First run (no state, the first purge after the update): no check."""
    bid, mono = boot
    cs = load_clock(db)
    if cs is None:
        return 0.0, None
    if cs.get("boot") == bid and mono >= cs["mono"]:
        ahead = (now - mono) - cs["off"]
        if ahead > CLOCK_SLACK:
            return ahead, (f"the system clock moved {_days(ahead)} more than the time that really passed since the "
                           "last clean-up")
        return ahead, None
    ahead = (now - cs["wall"]) - mono
    if ahead <= CLOCK_SLACK:
        return ahead, None
    cuts, back = pol.cuts(now), pol.cuts(now - ahead)
    ev = eligible_fraction(db, cuts["events"]) - eligible_fraction(db, back["events"])
    inc = _l3_share(db, back["incidents"], cuts["incidents"])
    if ev > PAUSE_FRACTION or inc > PAUSE_FRACTION:
        return ahead, (f"after a restart the system clock is {_days(ahead)} later than the manager can account for "
                       f"({round(ev * 100)} % of the events and {round(inc * 100)} % of the L3+ incidents would be "
                       "deleted because of that alone)")
    return ahead, None


def _days(sec):
    return f"{sec / 86400.0:.1f} days" if sec >= 86400 else f"{sec / 3600.0:.1f} hours"


def _save_clock(db, now, boot, accept):
    """Record this run. accept: trust the current wall clock (new offset); else keep the lowest offset of this boot."""
    bid, mono = boot
    cs = load_clock(db)
    off = now - mono
    if not accept and cs is not None and cs.get("boot") == bid and mono >= cs["mono"]:
        off = min(off, cs["off"])
    store.meta_set(db, CLOCK_KEY, {"boot": bid, "mono": round(mono, 3), "wall": round(now, 3), "off": round(off, 3)})


# ---------------------------------------------------------------------------------------------- one run
def purge_step(eng, now, clock=time.monotonic, sleep=time.sleep, boot=None):
    """One retention run (module text). -> {"rows", "backlog", "paused", "steps"}. boot: callable -> (boot id, seconds
    since boot), default boot_clock."""
    db = eng.db
    pol = eng.retention
    boot = (boot or boot_clock)()
    st = load_state(db)
    digest = pol.digest()
    seen = store.meta_get(db, "retention_seen")
    changed = seen is not None and seen != digest
    resume = C.retention_resume(eng.cfg)
    # any NEW value acts once (not only a larger one: a resume written while the clock was ahead must not block the
    # next one, now that the operator's resume is the only way out of a pause)
    resumed = bool(resume and resume != int(st.get("resume_acted") or 0))
    if resumed:
        st["resume_acted"] = resume
    operator = resumed or changed
    cuts = pol.cuts(now)
    cuts["rollup"] = rollup.cuts_for(now, pol.events, pol.incidents)
    if st.get("paused") and operator:
        _log(f"retention purge resumed by the operator ({'install.sh retention --resume' if resumed else 'retention changed'})")
        st["paused"] = None
    elif not st.get("paused") and not operator:
        _ahead, why = clock_check(db, pol, now, boot)
        if why:
            frac = eligible_fraction(db, cuts["events"])
            st["paused"] = {"since": iso(now), "fraction": round(frac, 3)}
            _paused_incident(eng, now, frac, why)
    # a pause never ends by itself (RC-59 M2): only install.sh retention --resume or a retention change end it
    _save_clock(db, now, boot, accept=operator or load_clock(db) is None)
    st["last_run"] = iso(now)
    store.meta_set(db, "retention_seen", digest)
    if st.get("paused"):
        store.meta_set(db, "purge", st)
        return {"rows": 0, "backlog": bool(st.get("backlog")), "paused": True, "steps": {}}
    backlog = bool(st.get("backlog"))
    rows, more, per = _run(eng, cuts, st, BACKLOG_ROWS if backlog else RUN_ROWS,
                           BACKLOG_SECONDS if backlog else RUN_SECONDS, clock, sleep)
    if more != backlog:
        _log(f"retention purge {'in backlog mode: more old rows than one run removes' if more else 'caught up'}")
    st["backlog"] = more
    store.meta_set(db, "purge", st)
    return {"rows": rows, "backlog": more, "paused": False, "steps": per}


def _paused_incident(eng, now, frac, why):
    """L4 manager incident (+ alert record / alerts.json line), one open incident however often it pauses."""
    ts = iso(now)
    title = "Retention paused: the system clock jumped forward"
    note = (f"{ts[:19].replace('T', ' ')} UTC: {why}; {round(frac * 100)} % of all events would be deleted now. "
            "Nothing was deleted and the clean-up stays paused. Check the system clock (timedatectl). To purge "
            "anyway: sudo ./install.sh retention --resume")
    db = eng.db
    with eng.lock:
        row = db.execute("SELECT id, note FROM incidents WHERE src_ip IS NULL AND subject = ? AND status IN "
                         "('open','ack') ORDER BY id DESC LIMIT 1", (MANAGER_SUBJECT,)).fetchone()
        if row:
            iid = row[0]
            db.execute("UPDATE incidents SET last_ts=?, count=count+1, note=? WHERE id=?",
                       (ts, (str(row[1] or "") + "\n" + note)[-4096:], iid))
        else:
            iid = db.execute("INSERT INTO incidents(id, src_ip, subject, first_ts, last_ts, level, title, sensors, "
                             "count, alerted_level, note) VALUES(?,NULL,?,?,?,4,?,'[]',1,4,?)",
                             (store.next_id(db, "incidents"), MANAGER_SUBJECT, ts, ts, title, note)).lastrowid
        rec = {"timestamp": ts, "product": "ReD-Pot", "company": (eng.cfg.get("company") or {}).get("name"),
               "src_ip": None, "level": 4,
               "alert": {"incident_id": iid, "type": "manager.retention_paused", "level": 4, "level_name": LEVEL_NAMES.get(4),
                         "summary": title},
               "source": {"label": "manager", "internal": True}}
        eng._record_alert(rec, iid, 4)
    eng._write_alert_line(rec)
    _log("WARNING: " + title + f" ({why}); nothing deleted")
