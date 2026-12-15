"""Rollup tables: event counts per hour, source/decoy pairs per hour and per day, bait use per day.

They are written in the ingest transaction (Acc.flush, just before COMMIT; a rolled-back batch leaves no delta)
and backfilled from stored rows by the store walk (backfill_delta + apply). Dashboard counters, the network and
world maps, the Deception tab and a host's attack path read them instead of the raw events table.

Tables (buckets are UTC epoch seconds of the bucket start; text keys are normalised by this module):

    ru_hour   (h, sensor, type, level, allowlisted, noise) -> n, stored      events retention
    ru_pair_h (h, src_ip, sensor) -> n, max_level, proto_mask, first_ts, last_ts, folded     PAIR_H_KEEP_S
    ru_pair_d (d, src_ip, sensor) -> same per UTC day                                         events retention
    bait_use  (token, d) -> hits, hits_na, attempts, last_ts, last_na, sources (<= 8)        incidents retention

Every received event is counted (n), stored as a row or not (`stored` counts the rows). A decoy `sensor.sampled`
summary adds its `suppressed` count (capped 10^6) under the summarised type with stored 0. The `noise` column:
NOISE_NO 0 = a normal event, NOISE_PUBLIC 1 = public noise (console gate), NOISE_DECOY 2 = suppressed by the decoy's
flood gate (counted from its summary).

Normalisation: type outside KNOWN_TYPES -> "other"; a source that is not an IP address -> "*invalid"; sensor names
<= 64 chars; levels 0..5. Allow-listed events are counted in ru_hour / bait_use but never in the pair tables (the
maps never show them).

Pair fold cap (per hour, decided when a pair key is NEW in that hour; an existing row is always updated):
    < PAIR_CAP_H pair rows: kept as is;
    >= PAIR_CAP_H: pairs with max level <= 2 fold into (h, "*", sensor);
    >= PAIR_HARD_H: every pair below L4 folds.
L4+ and honeytoken pairs never fold. `folded` counts the pair keys merged into a fold row. The daily row of a
folded pair is the daily fold row of that decoy.

RC-63 F4 (ingest cost): ru_pair_d is no longer written per ingest transaction. ce_meta ru_pd_mark = the first hour
NOT yet folded into ru_pair_d: hours below it have their daily rows; hours at or above it live only in ru_pair_h.
compact_step() (the engine's writer thread, one hour per lock hold) folds each complete hour (COMPACT_GRACE_S after
its end) into ru_pair_d and moves the mark. A late write into an hour below the mark (an event stamped in an hour
that is already folded, a backfill of old rows) still upserts the daily row at once, so every hour is counted in
ru_pair_d exactly once. Readers of daily ranges add the ru_pair_h rows at or above the mark (_pair_from); the purge
never deletes an hourly row at or above the mark. The first mark (init_mark) is the current hour, or the next hour
when the current one already has hourly rows (written by an older 1.0.2 build that also wrote the daily rows).
State keeps the set of pair keys of the newest hours (KEY_HOURS, at most KEYS_MAX keys each) so a new key costs one
INSERT instead of an UPDATE miss plus an INSERT.
"""
import calendar
import ipaddress
import json
import sqlite3
import threading
import time

PAIR_CAP_H = 20_000
PAIR_HARD_H = 100_000
PAIR_H_KEEP_S = 49 * 3600           # hourly pairs: 48 h of map ranges + the bucket in progress
SUPPRESSED_MAX = 10 ** 6
BAIT_SOURCES = 8
NAME_MAX = 64
TOKEN_MAX = 128
FOLD, INVALID = "*", "*invalid"
NOISE_NO, NOISE_PUBLIC, NOISE_DECOY = 0, 1, 2
HOURLY_MAX_S = 48 * 3600            # map / path ranges up to this read the hourly pairs, longer ones the daily pairs
COMPACT_GRACE_S = 120               # an hour is folded into ru_pair_d this long after its end (late events)
KEYS_MAX = PAIR_CAP_H               # pair keys cached per hour (beyond: an UPDATE probe per new key, as before)
KEY_HOURS = 2                       # hours whose key sets are kept (the current and the previous one)

PROTO_NAMES = ("ssh", "http", "https", "smb", "rdp", "ftp", "telnet", "dns", "ldap", "ldaps", "gc", "kerberos",
               "kpasswd", "cldap", "nbns", "netbios", "ntp", "msrpc", "mssql", "mysql", "smtp", "winrm", "vnc",
               "other")
_PROTO_BIT = {p: 1 << i for i, p in enumerate(PROTO_NAMES)}
HONEY_TYPES = frozenset({"honeytoken.used", "honeytoken.attempt", "canary.hit"})
BAIT_TYPES = ("honeytoken.used", "canary.hit")
META_TYPES = frozenset({"sensor.error", "sensor.gap", "sensor.offline", "sensor.online", "sensor.sampled",
                        "sensor.service_down", "sensor.service_up", "sensor.start", "sensor.stop"})

# columns the store walk reads for a backfill step (data only where the rollups need it)
WALK_COLS = ("id, ts, sensor, type, level, src_ip, proto, allowlisted, CASE WHEN type IN "
             "('honeytoken.used', 'canary.hit', 'sensor.sampled') THEN data END AS data")

DDL = (
    ("ru_hour", "CREATE TABLE IF NOT EXISTS ru_hour(h INTEGER NOT NULL, sensor TEXT NOT NULL, type TEXT NOT NULL, "
                "level INTEGER NOT NULL, allowlisted INTEGER NOT NULL, noise INTEGER NOT NULL, "
                "n INTEGER NOT NULL DEFAULT 0, stored INTEGER NOT NULL DEFAULT 0, "
                "PRIMARY KEY(h, sensor, type, level, allowlisted, noise)) WITHOUT ROWID"),
    ("ru_pair_h", "CREATE TABLE IF NOT EXISTS ru_pair_h(h INTEGER NOT NULL, src_ip TEXT NOT NULL, "
                  "sensor TEXT NOT NULL, n INTEGER NOT NULL DEFAULT 0, max_level INTEGER NOT NULL DEFAULT 0, "
                  "proto_mask INTEGER NOT NULL DEFAULT 0, first_ts TEXT, last_ts TEXT, "
                  "folded INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(h, src_ip, sensor)) WITHOUT ROWID"),
    ("ru_pair_d", "CREATE TABLE IF NOT EXISTS ru_pair_d(d INTEGER NOT NULL, src_ip TEXT NOT NULL, "
                  "sensor TEXT NOT NULL, n INTEGER NOT NULL DEFAULT 0, max_level INTEGER NOT NULL DEFAULT 0, "
                  "proto_mask INTEGER NOT NULL DEFAULT 0, first_ts TEXT, last_ts TEXT, "
                  "folded INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(d, src_ip, sensor)) WITHOUT ROWID"),
    ("bait_use", "CREATE TABLE IF NOT EXISTS bait_use(token TEXT NOT NULL, d INTEGER NOT NULL, "
                 "hits INTEGER NOT NULL DEFAULT 0, hits_na INTEGER NOT NULL DEFAULT 0, "
                 "attempts INTEGER NOT NULL DEFAULT 0, last_ts TEXT, last_na TEXT, sources TEXT, "
                 "PRIMARY KEY(token, d)) WITHOUT ROWID"),
)
TABLES = tuple(n for n, _ in DDL)


def init_schema(db):
    """Additive, idempotent: the rollup tables."""
    for _n, sql in DDL:
        db.execute(sql)


# ---------------------------------------------------------------------------------------------- dimensions
_KNOWN = None


def known_types():
    """scoring.BASE + the console / decoy meta types. Built once (lazy: no import cycle)."""
    global _KNOWN
    if _KNOWN is None:
        from rpot.console.scoring import BASE
        _KNOWN = frozenset(set(BASE) | META_TYPES)
    return _KNOWN


class _Known:
    def __contains__(self, t):
        return t in known_types()

    def __iter__(self):
        return iter(known_types())


KNOWN_TYPES = _Known()


def norm_type(t):
    return t if isinstance(t, str) and t in known_types() else "other"


def norm_sensor(s):
    return s[:NAME_MAX] if isinstance(s, str) else ""


def norm_level(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 5 else 0


_IPC, _IPC_MAX, _IPC_LOCK = {}, 100_000, threading.Lock()


def src_key(src):
    """Pair key of a source: the address as stored (the engine already normalised it) when it parses as an IP
    address, "*invalid" when it does not, None for no source."""
    if not src:
        return None
    if not isinstance(src, str):
        return INVALID
    hit = _IPC.get(src)
    if hit is not None:
        return hit
    try:
        ipaddress.ip_address(src)
        v = src if len(src) <= NAME_MAX else INVALID
    except ValueError:
        v = INVALID
    with _IPC_LOCK:
        if len(_IPC) >= _IPC_MAX:
            _IPC.clear()
        _IPC[src] = v
    return v


def proto_bit(proto):
    if not isinstance(proto, str) or not proto:
        return 0
    return _PROTO_BIT.get(proto.lower()[:16], _PROTO_BIT["other"])


_NAMES = {}


def proto_names(mask):
    v = _NAMES.get(mask)
    if v is None:
        v = ",".join(p for p in PROTO_NAMES if mask & _PROTO_BIT[p])
        if len(_NAMES) < 4096:
            _NAMES[mask] = v
    return v


_HOURS = {}


def ts_hour(ts, now=None):
    """Engine ts ('YYYY-MM-DDTHH:MM:SS.mmmZ') -> epoch seconds of its UTC hour. Unparsable -> now's hour."""
    k = ts[:13] if isinstance(ts, str) else ""
    v = _HOURS.get(k)
    if v is None:
        try:
            if len(k) != 13 or k[4] != "-" or k[7] != "-" or k[10] != "T":
                raise ValueError
            v = calendar.timegm((int(k[0:4]), int(k[5:7]), int(k[8:10]), int(k[11:13]), 0, 0, 0, 0, 0))
        except ValueError:
            t = time.time() if now is None else now
            return int(t // 3600 * 3600)
        if len(_HOURS) > 8192:
            _HOURS.clear()
        _HOURS[k] = v
    return v


def epoch(ts):
    """Engine iso string / datetime / number -> epoch seconds (int). Unparsable string -> 0."""
    if hasattr(ts, "timestamp"):
        return int(ts.timestamp())
    if isinstance(ts, str):
        try:
            return calendar.timegm(time.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S"))
        except ValueError:
            return 0
    return int(ts)


def iso(e):
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(e))


# ---------------------------------------------------------------------------------------------- delta
class Delta:
    """One batch's rollup delta (or one backfill step's)."""
    __slots__ = ("hours", "pairs", "bait", "old_only")

    def __init__(self):
        self.hours = {}     # (h, sensor, type, level, allow, noise) -> [n, stored]
        self.pairs = {}     # (h, src key, sensor) -> [n, max_level, mask, first, last, protect]
        self.bait = {}      # (token, d) -> [hits, hits_na, attempts, last, last_na, set(sources)]
        self.old_only = False   # backfill: every row of the step was older than every rollup retention

    def empty(self):
        return not (self.hours or self.pairs or self.bait)

    def totals(self):
        return sum(v[0] for v in self.hours.values())


def _pair_merge(c, v):
    c[0] += v[0]
    c[1] = max(c[1], v[1])
    c[2] |= v[2]
    c[3] = min(c[3], v[3])
    c[4] = max(c[4], v[4])
    c[5] = c[5] or v[5]


def _bait_merge(c, v):
    c[0] += v[0]
    c[1] += v[1]
    c[2] += v[2]
    if v[3] and (not c[3] or v[3] > c[3]):
        c[3] = v[3]
    if v[4] and (not c[4] or v[4] > c[4]):
        c[4] = v[4]
    for s in sorted(v[5]):
        if len(c[5]) >= BAIT_SOURCES:
            break
        c[5].add(s)


def _add(d, ev, lvl, stored, n, noise, now, cuts=None):
    """Count one event into delta `d`. cuts (backfill only): {"ev", "pair_h", "bait"} epochs; a row older than a
    table's cut is not counted in that table."""
    t = norm_type(ev.get("type"))
    lvl = norm_level(lvl)
    sensor = norm_sensor(ev.get("sensor"))
    ts = ev.get("ts")
    h = ts_hour(ts, now)
    ts = ts if isinstance(ts, str) and len(ts) <= 32 else iso(h)
    allow = 1 if ev.get("allowlisted") else 0
    in_ev = cuts is None or h + 3600 > cuts["ev"]
    if in_ev:
        k = (h, sensor, t, lvl, allow, noise if noise in (NOISE_PUBLIC, NOISE_DECOY) else (1 if noise else 0))
        c = d.hours.get(k)
        if c is None:
            d.hours[k] = [n, n if stored else 0]
        else:
            c[0] += n
            if stored:
                c[1] += n
    if t in BAIT_TYPES and (cuts is None or h + 3600 > cuts["bait"]):
        data = ev.get("data") if isinstance(ev.get("data"), dict) else {}
        tok = data.get("token")
        if isinstance(tok, str) and tok:
            hit = lvl >= 5
            na = hit and not allow
            sk = src_key(ev.get("src_ip"))
            bv = [n if hit else 0, n if na else 0, n, ts if hit else None, ts if na else None,
                  {sk} if hit and sk and sk != INVALID else set()]
            bk = (tok[:TOKEN_MAX], h - h % 86400)
            c = d.bait.get(bk)
            if c is None:
                d.bait[bk] = bv
            else:
                _bait_merge(c, bv)
    if allow or not in_ev:
        return
    sk = src_key(ev.get("src_ip"))
    if sk is None:
        return
    pk = (h, sk, sensor)
    v = [n, lvl, proto_bit(ev.get("proto")), ts, ts, t in HONEY_TYPES]
    if cuts is not None and h + 3600 <= cuts["pair_h"]:
        v.append(False)                         # daily row only (the hour is past the hourly retention)
    c = d.pairs.get(pk)
    if c is None:
        d.pairs[pk] = v
    else:
        _pair_merge(c, v)


def _add_suppressed(d, data, sensor, ts, now, cuts=None):
    if not isinstance(data, dict):
        return
    n = data.get("suppressed")
    if not isinstance(n, int) or isinstance(n, bool) or n <= 0:
        return
    from rpot.console.scoring import BASE
    t = norm_type(data.get("type"))
    _add(d, {"ts": ts, "sensor": sensor, "type": t}, min(BASE.get(t, 0), 2), False, min(n, SUPPRESSED_MAX),
         NOISE_DECOY, now, cuts)


# ---------------------------------------------------------------------------------------------- writer
class State:
    """Writer state shared by every Acc of one engine (pair rows per hour, for the fold cap; pair keys of the newest
    hours; the daily compaction mark). Used under the engine lock only. reset() after a failed COMMIT / ROLLBACK:
    everything is reloaded from the DB."""

    def __init__(self, log=print):
        self.log = log
        self.pair_n = {}
        self.keys = {}          # h -> set((src key, sensor)) of every ru_pair_h row of hour h, or None (not known)
        self.top_h = None       # newest hour seen (key sets are kept for the KEY_HOURS newest hours only)
        self.pd_mark = None     # ce_meta ru_pd_mark (cached; None = not loaded)
        self.cap_logged = set()
        self.stats = {"flushes": 0, "errors": 0, "folded": 0, "compacted": 0}

    def reset(self):
        self.pair_n = {}
        self.keys = {}
        self.pd_mark = None

    def mark(self, db):
        """First hour not yet in ru_pair_d. Without a mark (a database without ce_meta, unit tests) every hour is
        written to ru_pair_d at once (the 1.0.2 W3 behaviour)."""
        if self.pd_mark is None:
            m = pd_mark(db)
            self.pd_mark = float("inf") if m is None else m
        return self.pd_mark

    def hour_keys(self, db, h):
        """The set of pair keys of hour h when it is known completely, else None (callers probe with an UPDATE)."""
        if self.top_h is None or h > self.top_h:
            self.top_h = h
            for k in [k for k in self.keys if k <= h - KEY_HOURS * 3600]:
                del self.keys[k]
        if h in self.keys:
            return self.keys[h]
        if h <= self.top_h - KEY_HOURS * 3600:
            return None                                     # an old hour (backfill, late event): not cached
        ks = None
        if self.hour_rows(db, h) <= KEYS_MAX:
            ks = {(r[0], r[1]) for r in db.execute("SELECT src_ip, sensor FROM ru_pair_h WHERE h=?", (h,)).fetchall()}
        self.keys[h] = ks
        return ks

    def key_added(self, h, key):
        ks = self.keys.get(h)
        if ks is not None:
            ks.add(key)
            if len(ks) > KEYS_MAX:
                self.keys[h] = None

    def hour_rows(self, db, h):
        n = self.pair_n.get(h)
        if n is None:
            if len(self.pair_n) > 4:
                for k in sorted(self.pair_n)[:-3]:
                    del self.pair_n[k]
            n = self.pair_n[h] = db.execute("SELECT COUNT(*) FROM ru_pair_h WHERE h=?", (h,)).fetchone()[0]
        return n


class Acc:
    """Rollup accumulator of one ingest transaction: add() per event, flush(db) just before COMMIT. Dropping the
    object (ROLLBACK) drops its delta. `hi` = highest events.id added (the caller stores it as ce_meta ru_hi)."""

    def __init__(self, state=None, clock=time.time):
        self.state = state if state is not None else State()
        self.clock = clock
        self.d = Delta()
        self.hi = None

    def add(self, ev, lvl, stored, n=1, noise=False, eid=None):
        """Count one event n times. ev: ts, sensor, type, src_ip, proto, allowlisted, data. A stored
        `sensor.sampled` summary also counts its `suppressed` events."""
        now = self.clock()
        _add(self.d, ev, lvl, stored, n, noise, now)
        if ev.get("type") == "sensor.sampled":
            _add_suppressed(self.d, ev.get("data"), ev.get("sensor"), ev.get("ts"), now)
        if isinstance(eid, int) and (self.hi is None or eid > self.hi):
            self.hi = eid

    def add_suppressed(self, data, sensor, ts):
        """`suppressed` events of a decoy summary that is NOT stored as a row (counted only)."""
        _add_suppressed(self.d, data, sensor, ts, self.clock())

    def flush(self, db):
        """Write the delta (one UPSERT per key) inside the caller's transaction, in a savepoint: a rollup error
        is logged and loses this delta, never the events. -> True on success."""
        d, self.d = self.d, Delta()
        return apply(db, d, self.state)

    def clear(self):
        self.d, self.hi = Delta(), None

    def merge(self, other):
        """RC-63 F1: add another accumulator's delta (a committed request of a group transaction) to this one."""
        merge_delta(self.d, other.d)
        if other.hi is not None and (self.hi is None or other.hi > self.hi):
            self.hi = other.hi


def merge_delta(d, o):
    """d += o (Delta). Pair values keep their 'daily only' marker (backfill) when either side has it."""
    for k, v in o.hours.items():
        c = d.hours.get(k)
        if c is None:
            d.hours[k] = list(v)
        else:
            c[0] += v[0]
            c[1] += v[1]
    for k, v in o.pairs.items():
        c = d.pairs.get(k)
        if c is None:
            d.pairs[k] = list(v)
        else:
            _pair_merge(c, v)
    for k, v in o.bait.items():
        c = d.bait.get(k)
        if c is None:
            d.bait[k] = v[:5] + [set(v[5])]
        else:
            _bait_merge(c, v)


def apply(db, d, state):
    """Write delta `d` (inside the caller's transaction). -> True on success, False (logged) on a rollup error."""
    if d is None or d.empty():
        return True
    db.execute("SAVEPOINT ru_flush")
    try:
        _write(db, d, state)
        db.execute("RELEASE ru_flush")
        state.stats["flushes"] += 1
        return True
    except Exception as e:                                  # noqa: BLE001 - never fail the events
        try:
            db.execute("ROLLBACK TO ru_flush")
            db.execute("RELEASE ru_flush")
        except Exception:                                   # noqa: BLE001
            pass
        state.reset()
        state.stats["errors"] += 1
        state.log(f"[ReD-Pot manager] rollup update failed ({type(e).__name__}): counts of this commit lost",
                  flush=True)
        return False


_UPD_H = ("UPDATE ru_pair_h SET n=n+?, max_level=MAX(max_level, ?), proto_mask=(proto_mask | ?), "
          "first_ts=MIN(first_ts, ?), last_ts=MAX(last_ts, ?), folded=folded+? WHERE h=? AND src_ip=? AND sensor=?")
_INS_H = ("INSERT INTO ru_pair_h(h, src_ip, sensor, n, max_level, proto_mask, first_ts, last_ts, folded) "
          "VALUES(?,?,?,?,?,?,?,?,?)")
_UPS_H = _INS_H + (" ON CONFLICT(h, src_ip, sensor) DO UPDATE SET n=n+excluded.n, "
                  "max_level=MAX(max_level, excluded.max_level), proto_mask=(proto_mask | excluded.proto_mask), "
                  "first_ts=MIN(first_ts, excluded.first_ts), last_ts=MAX(last_ts, excluded.last_ts), "
                  "folded=folded+excluded.folded")
_UPS_D = ("INSERT INTO ru_pair_d(d, src_ip, sensor, n, max_level, proto_mask, first_ts, last_ts, folded) "
          "VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(d, src_ip, sensor) DO UPDATE SET n=n+excluded.n, "
          "max_level=MAX(max_level, excluded.max_level), proto_mask=(proto_mask | excluded.proto_mask), "
          "first_ts=MIN(first_ts, excluded.first_ts), last_ts=MAX(last_ts, excluded.last_ts), "
          "folded=folded+excluded.folded")


def _write(db, d, state):
    if d.hours:
        db.executemany("INSERT INTO ru_hour(h, sensor, type, level, allowlisted, noise, n, stored) "
                       "VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(h, sensor, type, level, allowlisted, noise) "
                       "DO UPDATE SET n=n+excluded.n, stored=stored+excluded.stored",
                       [k + (v[0], v[1]) for k, v in d.hours.items()])
    if d.pairs:
        _write_pairs(db, d.pairs, state)
    if d.bait:
        _write_bait(db, d.bait)


def _fold_key(db, state, h, src, v):
    """Tier decision for a pair key that is NEW in hour h -> src (kept) or FOLD."""
    lvl, protect = v[1], v[5]
    if lvl >= 4 or protect:
        return src
    rows = state.hour_rows(db, h)
    if rows >= PAIR_HARD_H:
        if h not in state.cap_logged:
            state.cap_logged = {x for x in state.cap_logged if x >= h - 48 * 3600} | {h}
            state.log(f"[ReD-Pot manager] maps: {PAIR_HARD_H} source/decoy pairs in the hour {iso(h)[:13]}h; "
                      "pairs below level 4 are merged into one row per decoy", flush=True)
        return FOLD
    if rows >= PAIR_CAP_H and lvl <= 2:
        return FOLD
    return src


def _write_pairs(db, pairs, state):
    """Hourly pair rows: one UPDATE per known key, one INSERT per new key (key sets), an UPDATE probe first when the
    hour's keys are not known. The daily row only for an hour below the compaction mark (module text)."""
    folds = {}
    mark = state.mark(db)
    for (h, src, sensor), v in pairs.items():
        day = h - h % 86400
        if len(v) > 6:                                   # backfill of an hour past the hourly retention (_add)
            db.execute(_UPS_D, (day, src, sensor, v[0], v[1], v[2], v[3], v[4], 0))
            continue
        ks = state.hour_keys(db, h)
        if (ks is None or (src, sensor) in ks) and \
                db.execute(_UPD_H, (v[0], v[1], v[2], v[3], v[4], 0, h, src, sensor)).rowcount > 0:
            if h < mark:
                db.execute(_UPS_D, (day, src, sensor, v[0], v[1], v[2], v[3], v[4], 0))
            continue
        key = _fold_key(db, state, h, src, v)
        if key == src:
            db.execute(_UPS_H, (h, src, sensor, v[0], v[1], v[2], v[3], v[4], 0))
            state.pair_n[h] = state.hour_rows(db, h) + 1
            state.key_added(h, (src, sensor))
            if h < mark:
                db.execute(_UPS_D, (day, src, sensor, v[0], v[1], v[2], v[3], v[4], 0))
            continue
        state.stats["folded"] += 1
        o = folds.get((h, sensor))
        if o is None:
            folds[(h, sensor)] = v[:6] + [1]
        else:
            _pair_merge(o, v)
            o[6] += 1
    for (h, sensor), v in folds.items():
        ks = state.hour_keys(db, h)
        if (ks is not None and (FOLD, sensor) not in ks) or \
                db.execute(_UPD_H, (v[0], v[1], v[2], v[3], v[4], v[6], h, FOLD, sensor)).rowcount <= 0:
            db.execute(_UPS_H, (h, FOLD, sensor, v[0], v[1], v[2], v[3], v[4], v[6]))
            state.pair_n[h] = state.hour_rows(db, h) + 1
            state.key_added(h, (FOLD, sensor))
        if h < mark:
            db.execute(_UPS_D, (h - h % 86400, FOLD, sensor, v[0], v[1], v[2], v[3], v[4], v[6]))


# ---------------------------------------------------------------------------------------------- daily compaction
_COMPACT = ("INSERT INTO ru_pair_d(d, src_ip, sensor, n, max_level, proto_mask, first_ts, last_ts, folded) "
            "SELECT h - h % 86400, src_ip, sensor, n, max_level, proto_mask, first_ts, last_ts, folded FROM ru_pair_h "
            "WHERE h=? ON CONFLICT(d, src_ip, sensor) DO UPDATE SET n=n+excluded.n, "
            "max_level=MAX(max_level, excluded.max_level), proto_mask=(proto_mask | excluded.proto_mask), "
            "first_ts=MIN(first_ts, excluded.first_ts), last_ts=MAX(last_ts, excluded.last_ts), "
            "folded=folded+excluded.folded")


def pd_mark(db):
    """ce_meta ru_pd_mark (epoch hour) or None (no mark / no ce_meta table)."""
    from rpot.console import store
    try:
        return store.meta_get(db, "ru_pd_mark")
    except sqlite3.OperationalError:
        return None


def init_mark(db, now=None):
    """Engine start (inside no transaction): set the first mark when there is none (module text). Idempotent."""
    from rpot.console import store
    if pd_mark(db) is not None:
        return
    now = time.time() if now is None else now
    h0 = int(now) - int(now) % 3600
    busy = db.execute("SELECT 1 FROM ru_pair_h WHERE h=? LIMIT 1", (h0,)).fetchone() is not None
    store.meta_set(db, "ru_pd_mark", h0 + 3600 if busy else h0)


def compact_step(db, state, now=None):
    """Fold the oldest complete hour at or above the mark into ru_pair_d and move the mark past it, in ONE
    transaction. The caller holds the engine lock. -> 1 when the mark moved, 0 when nothing is due."""
    from rpot.console import store
    now = time.time() if now is None else now
    mark = state.mark(db)
    due = int(now - COMPACT_GRACE_S) - int(now - COMPACT_GRACE_S) % 3600     # hours below this are complete
    if mark == float("inf") or mark >= due:
        return 0
    db.execute("BEGIN IMMEDIATE")
    try:
        nxt = db.execute("SELECT MIN(h) FROM ru_pair_h WHERE h>=? AND h<?", (mark, due)).fetchone()[0]
        if nxt is None:
            new = due                                   # no hourly rows left below `due`: just move the mark
        else:
            db.execute(_COMPACT, (nxt,))
            new = nxt + 3600
        store.meta_set(db, "ru_pd_mark", new)
        db.execute("COMMIT")
    except BaseException:
        if db.in_transaction:
            db.execute("ROLLBACK")
        state.reset()
        raise
    state.pd_mark = new
    state.stats["compacted"] += 1
    return 1


def _write_bait(db, bait):
    for (tok, d), v in bait.items():
        r = db.execute("SELECT hits, hits_na, attempts, last_ts, last_na, sources FROM bait_use WHERE token=? AND d=?",
                       (tok, d)).fetchone()
        if r is None:
            db.execute("INSERT INTO bait_use(token, d, hits, hits_na, attempts, last_ts, last_na, sources) "
                       "VALUES(?,?,?,?,?,?,?,?)",
                       (tok, d, v[0], v[1], v[2], v[3], v[4], json.dumps(sorted(v[5])[:BAIT_SOURCES])))
            continue
        try:
            old = json.loads(r[5] or "[]")
        except ValueError:
            old = []
        c = [r[0], r[1], r[2], r[3], r[4], {x for x in old if isinstance(x, str)} if isinstance(old, list) else set()]
        _bait_merge(c, v)
        db.execute("UPDATE bait_use SET hits=?, hits_na=?, attempts=?, last_ts=?, last_na=?, sources=? "
                   "WHERE token=? AND d=?", (c[0], c[1], c[2], c[3], c[4], json.dumps(sorted(c[5])[:BAIT_SOURCES]),
                                             tok, d))


# ---------------------------------------------------------------------------------------------- backfill
def cuts_for(now, events_days, incidents_days):
    """Retention cuts (epochs) of the rollup tables: ru_hour / ru_pair_d = events retention, ru_pair_h =
    PAIR_H_KEEP_S, bait_use = incidents retention."""
    now = int(now)
    return {"ev": now - int(events_days) * 86400, "pair_h": now - PAIR_H_KEEP_S,
            "bait": now - int(incidents_days) * 86400}


def backfill_delta(rows, cuts=None, now=None):
    """Count already-stored event rows (WALK_COLS) into a Delta. Rows older than a table's retention cut are not
    counted there; `old_only` is set when no row of the step reached any table."""
    now = time.time() if now is None else now
    d = Delta()
    newest = None
    for r in rows:
        r = dict(r)
        data = r.get("data")
        if isinstance(data, str):
            try:
                data = json.loads(data or "{}")
            except ValueError:
                data = {}
        ev = {"ts": r.get("ts"), "sensor": r.get("sensor"), "type": r.get("type"), "src_ip": r.get("src_ip"),
              "proto": r.get("proto"), "allowlisted": r.get("allowlisted"),
              "data": data if isinstance(data, dict) else {}}
        _add(d, ev, r.get("level"), True, 1, False, now, cuts)
        if ev["type"] == "sensor.sampled":
            _add_suppressed(d, ev["data"], ev["sensor"], ev["ts"], now, cuts)
        h = ts_hour(ev["ts"], now)
        newest = h if newest is None or h > newest else newest
    if cuts is not None and newest is not None and d.empty():
        d.old_only = newest + 3600 <= min(cuts["ev"], cuts["bait"])
    return d


def rebuilding(db):
    """While the backfill walk has ranges left (ce_meta walk): {"from_ts": ts of the oldest event whose rollups are
    complete, None while no range is done yet}; else None. O(1) reads (store.walk_from_ts)."""
    from rpot.console import store
    walk = store.meta_get(db, "walk", [])
    if not isinstance(walk, list) or not walk:
        return None
    return {"from_ts": store.walk_from_ts(db)}


# ---------------------------------------------------------------------------------------------- readers
def _pair_src(since, now):
    """-> (table, bucket column, first bucket) for a range: hourly pairs up to HOURLY_MAX_S, else daily."""
    if now - since <= HOURLY_MAX_S:
        return "ru_pair_h", "h", since - since % 3600
    return "ru_pair_d", "d", since - since % 86400


def _pair_from(db, since, now):
    """-> (FROM text, its args, bucket column, first bucket) of a pair range read. Hourly ranges: ru_pair_h. Daily
    ranges: ru_pair_d plus the hourly rows not yet folded into it (at or above the mark, by day)."""
    t, b, b0 = _pair_src(since, now)
    if t == "ru_pair_h":
        return t, [], b, b0
    m = pd_mark(db)
    if m is None or m > now:
        return t, [], b, b0
    return ("(SELECT d, src_ip, sensor, n, max_level, proto_mask, first_ts, last_ts, folded FROM ru_pair_d WHERE d>=? "
            "UNION ALL SELECT h - h % 86400 AS d, src_ip, sensor, n, max_level, proto_mask, first_ts, last_ts, folded "
            "FROM ru_pair_h WHERE h>=?)", [b0, max(int(m), b0)], b, b0)


def _mask(masks):
    m = 0
    for x in str(masks or "").split(","):
        if x.isdigit():
            m |= int(x)
    return m


def pairs(db, since, now=None, min_level=1, globs=None, limit=20000):
    """(source, decoy) pairs active in [since, now] (epochs), fold rows and invalid sources left out; the highest
    levels first, then the newest. -> (rows, truncated, folded); row = dict src_ip, sensor, lvl, n, protos, first,
    last. `n` counts whole buckets (hours <= 48 h, else days)."""
    now = time.time() if now is None else now
    t, fa, b, b0 = _pair_from(db, since, now)
    s_iso = iso(since)
    where, args = "", fa + [b0, s_iso]
    if globs:
        where = " AND (" + " OR ".join("src_ip GLOB ?" for _ in globs) + ")"
        args += list(globs)
    rows = db.execute(
        f"SELECT src_ip, sensor, MAX(max_level) lvl, SUM(n) n, GROUP_CONCAT(DISTINCT proto_mask) masks, "
        f"MIN(first_ts) first, MAX(last_ts) last FROM {t} WHERE {b}>=? AND last_ts>=? AND src_ip NOT GLOB '[*]*' "
        f"AND sensor<>''" + where + " GROUP BY src_ip, sensor HAVING lvl>=? ORDER BY lvl DESC, last DESC LIMIT ?",
        args + [min_level, limit + 1]).fetchall()
    truncated = len(rows) > limit
    out = [{"src_ip": r["src_ip"], "sensor": r["sensor"], "lvl": int(r["lvl"] or 0), "n": int(r["n"] or 0),
            "protos": proto_names(_mask(r["masks"])) or None, "first": max(r["first"] or "", s_iso),
            "last": r["last"]} for r in rows[:limit]]
    return out, truncated, folded(db, since, now, min_level)


def sources(db, since, now=None, min_level=1, limit=5000):
    """Per source over every decoy, same rules as pairs(). -> (rows, truncated, folded); row = dict src_ip, lvl,
    n, protos, first, last, sensors."""
    now = time.time() if now is None else now
    t, fa, b, b0 = _pair_from(db, since, now)
    s_iso = iso(since)
    rows = db.execute(
        f"SELECT src_ip, MAX(max_level) lvl, SUM(n) n, GROUP_CONCAT(DISTINCT proto_mask) masks, MIN(first_ts) first, "
        f"MAX(last_ts) last, GROUP_CONCAT(DISTINCT sensor) sensors FROM {t} WHERE {b}>=? AND last_ts>=? "
        f"AND src_ip NOT GLOB '[*]*' GROUP BY src_ip HAVING lvl>=? ORDER BY lvl DESC, last DESC LIMIT ?",
        fa + [b0, s_iso, min_level, limit + 1]).fetchall()
    truncated = len(rows) > limit
    out = [{"src_ip": r["src_ip"], "lvl": int(r["lvl"] or 0), "n": int(r["n"] or 0),
            "protos": proto_names(_mask(r["masks"])) or None, "first": max(r["first"] or "", s_iso),
            "last": r["last"], "sensors": sorted({x for x in (r["sensors"] or "").split(",") if x})}
           for r in rows[:limit]]
    return out, truncated, folded(db, since, now, min_level)


def folded(db, since, now=None, min_level=0):
    """Fold rows of the range -> {"events": n, "pairs": folded pair keys, "sensors": [...]}."""
    now = time.time() if now is None else now
    t, fa, b, b0 = _pair_from(db, since, now)
    rows = db.execute(f"SELECT sensor, SUM(n) n, SUM(folded) f, MAX(max_level) lvl FROM {t} WHERE {b}>=? AND "
                      f"src_ip=? AND last_ts>=? GROUP BY sensor HAVING lvl>=?",
                      fa + [b0, FOLD, iso(since), min_level]).fetchall()
    return {"events": sum(int(r["n"] or 0) for r in rows), "pairs": sum(int(r["f"] or 0) for r in rows),
            "sensors": sorted(r["sensor"] for r in rows if r["sensor"])}


def distinct_sources(db, since, now=None, min_level=2):
    now = time.time() if now is None else now
    t, fa, b, b0 = _pair_from(db, since, now)
    return db.execute(f"SELECT COUNT(*) FROM (SELECT src_ip FROM {t} WHERE {b}>=? AND last_ts>=? AND "
                      f"src_ip NOT GLOB '[*]*' GROUP BY src_ip HAVING MAX(max_level)>=?)",
                      fa + [b0, iso(since), min_level]).fetchone()[0]


def counts(db, since, until=None):
    """Events counted in the hourly buckets overlapping [since, until) (epochs). -> {events, stored, noise,
    by_sensor: {name: n}}."""
    h0 = since - since % 3600
    q, args = "SELECT sensor, noise, SUM(n), SUM(stored) FROM ru_hour WHERE h>=?", [h0]
    if until is not None:
        q += " AND h<?"
        args.append(until)
    out = {"events": 0, "stored": 0, "noise": 0, "by_sensor": {}}
    for sensor, noise, n, stored in db.execute(q + " GROUP BY sensor, noise", args).fetchall():
        n, stored = int(n or 0), int(stored or 0)
        out["events"] += n
        out["stored"] += stored
        if noise == NOISE_PUBLIC:
            out["noise"] += n
        out["by_sensor"][sensor] = out["by_sensor"].get(sensor, 0) + n
    return out


def noise_by_sensor(db, since):
    """Per decoy over the hourly buckets since `since` (epoch): {sensor: {"received", "stored", "suppressed"}} where
    received / stored = public noise counted / kept as rows, suppressed = events the decoy's flood gate counted only.
    One PK range read."""
    h0 = since - since % 3600
    out = {}
    for sensor, kind, n, stored in db.execute("SELECT sensor, noise, SUM(n), SUM(stored) FROM ru_hour WHERE h>=? AND "
                                              "noise IN (?, ?) GROUP BY sensor, noise",
                                              (h0, NOISE_PUBLIC, NOISE_DECOY)).fetchall():
        c = out.setdefault(sensor, {"received": 0, "stored": 0, "suppressed": 0})
        if kind == NOISE_PUBLIC:
            c["received"] += int(n or 0)
            c["stored"] += int(stored or 0)
        else:
            c["suppressed"] += int(n or 0)
    return out


def bait_use(db, since=None):
    """-> {token: {hits, hits_na, attempts, last, last_na, sources}} over the days since `since` (epoch; None =
    everything kept)."""
    q, args = "SELECT token, hits, hits_na, attempts, last_ts, last_na, sources FROM bait_use", []
    if since is not None:
        q += " WHERE d>=?"
        args.append(since - since % 86400)
    out = {}
    for r in db.execute(q, args).fetchall():
        c = out.get(r[0])
        if c is None:
            c = out[r[0]] = {"hits": 0, "hits_na": 0, "attempts": 0, "last": None, "last_na": None, "sources": []}
        try:
            src = json.loads(r[6] or "[]")
        except ValueError:
            src = []
        c["hits"] += int(r[1] or 0)
        c["hits_na"] += int(r[2] or 0)
        c["attempts"] += int(r[3] or 0)
        if r[4] and (c["last"] is None or r[4] > c["last"]):
            c["last"] = r[4]
        if r[5] and (c["last_na"] is None or r[5] > c["last_na"]):
            c["last_na"] = r[5]
        for s in src if isinstance(src, list) else []:
            if isinstance(s, str) and s not in c["sources"] and len(c["sources"]) < BAIT_SOURCES:
                c["sources"].append(s)
    return out


def path(db, ip, since, now=None):
    """Attack path of one source: [{sensor, first, lvl, protos}] ordered by first touch. One PK seek per bucket
    (hourly pairs up to 48 h, else daily)."""
    now = time.time() if now is None else now
    t, b, b0 = _pair_src(since, now)
    step = 3600 if b == "h" else 86400
    buckets = list(range(b0, int(now) + 1, step))[:400]
    if not buckets or not isinstance(ip, str):
        return []
    marks = ",".join("?" for _ in buckets)
    m = pd_mark(db) if b == "d" else None
    if m is not None and m <= now:          # daily range: add the hours not yet folded into ru_pair_d (PK seeks)
        hours = list(range(int(m), int(now) + 1, 3600))[:72]
        hm = ",".join("?" for _ in hours)
        rows = db.execute(f"SELECT sensor, MIN(first_ts) first, MAX(max_level) lvl, GROUP_CONCAT(DISTINCT proto_mask) "
                          f"masks FROM (SELECT sensor, first_ts, max_level, proto_mask, last_ts FROM ru_pair_d WHERE "
                          f"d IN ({marks}) AND src_ip=? UNION ALL SELECT sensor, first_ts, max_level, proto_mask, "
                          f"last_ts FROM ru_pair_h WHERE h IN ({hm}) AND src_ip=?) WHERE sensor<>'' AND last_ts>=? "
                          f"GROUP BY sensor ORDER BY first", buckets + [ip] + hours + [ip, iso(since)]).fetchall()
    else:
        rows = db.execute(f"SELECT sensor, MIN(first_ts) first, MAX(max_level) lvl, GROUP_CONCAT(DISTINCT proto_mask) "
                          f"masks FROM {t} WHERE {b} IN ({marks}) AND src_ip=? AND sensor<>'' AND last_ts>=? "
                          f"GROUP BY sensor ORDER BY first", buckets + [ip, iso(since)]).fetchall()
    return [{"sensor": r["sensor"], "first": r["first"], "lvl": int(r["lvl"] or 0),
             "protos": proto_names(_mask(r["masks"])) or None} for r in rows]


# ---------------------------------------------------------------------------------------------- purge
PURGE = (
    ("ru_pair_h", "DELETE FROM ru_pair_h WHERE (h, src_ip, sensor) IN (SELECT h, src_ip, sensor FROM ru_pair_h "
                  "WHERE h < ? LIMIT ?)", "pair_h", 3600),
    ("ru_hour", "DELETE FROM ru_hour WHERE (h, sensor, type, level, allowlisted, noise) IN (SELECT h, sensor, type, "
                "level, allowlisted, noise FROM ru_hour WHERE h < ? LIMIT ?)", "ev", 3600),
    ("ru_pair_d", "DELETE FROM ru_pair_d WHERE (d, src_ip, sensor) IN (SELECT d, src_ip, sensor FROM ru_pair_d "
                  "WHERE d < ? LIMIT ?)", "ev", 86400),
    ("bait_use", "DELETE FROM bait_use WHERE (token, d) IN (SELECT token, d FROM bait_use WHERE d < ? LIMIT ?)",
     "bait", 86400),
)


def purge_statements(cuts, limit, mark=None):
    """[(table, sql, args)] of the rollup purge: buckets that ended before the table's cut (cuts_for()). `mark`
    (ce_meta ru_pd_mark): hourly pair rows at or above it are not yet in ru_pair_d and are kept (RC-63 F4)."""
    out = []
    for t, sql, k, size in PURGE:
        # bucket [b, b + size) is expired when b + size <= cut (the same rule the backfill uses to skip rows)
        lim = int(cuts[k]) - size + 1
        if t == "ru_pair_h" and mark is not None:
            lim = min(lim, int(mark))
        out.append((t, sql, (lim, int(limit))))
    return out


def purge(db, cuts, limit):
    """ONE delete statement (<= `limit` rows) of the first rollup table that still has expired buckets.
    -> rows deleted (0 = nothing left). The caller holds the engine lock for this call only."""
    for _t, sql, args in purge_statements(cuts, limit, pd_mark(db)):
        n = db.execute(sql, args).rowcount
        if n > 0:
            return n
    return 0
