"""Bounded read paths of the console (CE 1.0.2, API v2): events, incidents and hosts pages with keyset cursors.

Engine inherits ReadsMixin. Each page reads an index range (or a rowid range) as a STREAM of light key columns,
applies the filters in Python and counts every row it looks at. It ends when the page is full, the range is
exhausted, PAGE_ROWS rows were examined, or PAGE_SECONDS passed (SharedDB.read_budget, which also bounds a single
slow statement). A page that the budget ended is `partial`; `next` continues right after the last row looked at, so
"continue" always moves on, and `scanned_to_ts` says how far back it got. The full rows of the page are then fetched
by primary key, at most PAGE_BYTES of event `data` per page.

Access paths (EXPLAIN-checked in tests, no temp B-tree):
* events, no src / incident: id order. Floor = MIN(id) of the time window from the ev_ts index alone, with its own
  small cap (FLOOR_ROWS; when the cap cuts it there is no floor, never an error). Rows: rowid range below the cursor,
  `NOT INDEXED` (newest first), the window is a residual. Cursor [id].
* events, src: ev_src(src_ip, ts) range, newest first. Cursor [ts, id].
* events, incident: ev_inc(incident_id) range, id order. Cursor [id]. (No time window: the whole incident.)
* incidents: one inc_lvl(level, last_ts, id, src_ip) range per level, 5 down to min_level, concatenated (= the 1.0.1 order
  level DESC, last_ts DESC). Cursor [level, last_ts, id]. Until inc_lvl exists (deferred build on a big table): a
  rowid scan, newest first, under the same budget. Cursor [id].
* hosts: hosts_last(last_ts) range, newest first, HOSTS_PAGE per page. Cursor [last_ts, rowid]. Until hosts_last
  exists: rowid scan, cursor [rowid].
"""
import json
import time
from collections import namedtuple

from rpot.common.jsonsafe import loads_lenient
from rpot.console import paging
from rpot.console.paging import BadCursor, Page  # noqa: F401  (re-exported for app.py)
from rpot.console.scoring import describe
from rpot.console import store

EV_LIMIT, EV_LIMIT_MAX = 100, 500
INC_LIMIT, INC_LIMIT_MAX = 300, 300
V1_LIMIT_MAX = 500
HOSTS_PAGE = 200
PAGE_ROWS = 50_000              # rows examined per page
PAGE_SECONDS = 1.0
PAGE_BYTES = 4 * 1024 * 1024    # event `data` per page
FLOOR_ROWS = 5_000              # x OPS_PER_ROW = 100k VM steps for the index-only floor query
FLOOR_SECONDS = 0.25
FETCH_CHUNK = 50
TS_MAX = "9999-12-31T23:59:59.999Z"
ID_TOP = paging.ID_MAX
SHOWN_SENSOR = ("sensor.offline", "sensor.online", "sensor.gap")
BIG = 1 << 40

EvFilter = namedtuple("EvFilter", "hours min_level src incident sensor", defaults=(24, 0, None, None, None))


def _shown(t):
    t = t or ""
    return not t.startswith("sensor.") or t in SHOWN_SENSOR


def _clamp(v, lo, hi):
    return max(lo, min(hi, int(v)))


class ReadsMixin:
    """Needs self.db (SharedDB), self._since(hours), self.host_label(ip, row=None), self.is_internal, self._allowed,
    self.geo."""

    # ------------------------------------------------------------------ the scan loop
    def _scan(self, sql, args, match, limit, rows=None, seconds=None):
        """Stream `sql` (light key columns) under the page budget (`rows` examined, `seconds`). -> (picked rows, last
        row examined or None when the range was exhausted, partial, rows examined)."""
        picked, last, examined, partial = [], None, 0, False
        rows = PAGE_ROWS if rows is None else rows
        seconds = PAGE_SECONDS if seconds is None else seconds
        if rows <= 0 or seconds <= 0:
            return picked, None, True, 0
        with self.db.read_budget(rows=rows * 4, seconds=seconds, nbytes=BIG) as b:
            it = self.db.iter_read(sql, args)
            try:
                for r in it:
                    examined += 1
                    last = r
                    if match(r):
                        picked.append(r)
                        if len(picked) >= limit:
                            break
                    if examined >= rows:
                        partial = True
                        break
                else:
                    last = None             # range exhausted: nothing after it
            finally:
                it.close()
        if b.hit:
            partial = True
        if len(picked) >= limit:
            partial = False
        return picked, last, partial, examined

    def _fetch(self, table, ids, order, keyname="id"):
        """Full rows for `ids` (primary keys) in `order` (list of keys), in chunks."""
        out = {}
        for i in range(0, len(ids), FETCH_CHUNK):
            part = ids[i:i + FETCH_CHUNK]
            q = ",".join("?" * len(part))
            col = "rowid AS rid, *" if keyname == "rid" else "*"
            for r in self.db.execute(f"SELECT {col} FROM {table} WHERE {'rowid' if keyname == 'rid' else 'id'} "
                                     f"IN ({q})", part):
                out[r[keyname]] = r
        return [out[k] for k in order if k in out]

    # ------------------------------------------------------------------ events
    def _ev_floor(self, since):
        """MIN(id) of the window from the ev_ts index alone, own small cap; None when the cap cuts it."""
        got = None
        with self.db.read_budget(rows=FLOOR_ROWS, seconds=FLOOR_SECONDS, nbytes=BIG) as b:
            got = self.db.execute("SELECT MIN(id) FROM events INDEXED BY ev_ts WHERE ts >= ?", (since,)).fetchone()[0]
        return None if b.hit else got

    def events_page(self, f, cursor=None, limit=EV_LIMIT):
        limit = _clamp(limit, 1, EV_LIMIT_MAX)
        f = EvFilter(*f) if not isinstance(f, EvFilter) else f
        min_level = int(f.min_level or 0)
        sensor = str(f.sensor)[:64] if f.sensor else None
        since = self._since(f.hours)

        def ok(r, window=True):             # r = (id, ts, level, type, sensor)
            return ((not window or (r[1] or "") >= since) and (r[2] or 0) >= min_level and _shown(r[3])
                    and (sensor is None or r[4] == sensor))
        cols = "id, ts, level, type, sensor"
        if f.incident is not None:
            cid = paging.dec(cursor, ("int",))[0] if cursor else ID_TOP
            sql = (f"SELECT {cols} FROM events INDEXED BY ev_inc WHERE incident_id = ? AND id < ? "
                   "ORDER BY id DESC")
            args = (int(f.incident), cid)
            match, key = (lambda r: ok(r, window=False)), (lambda r: [r[0]])
            start = [cid]
        elif f.src:
            if cursor:
                cts, cid = paging.dec(cursor, ("ts", "int"))
            else:
                cts, cid = TS_MAX, ID_TOP
            sql = (f"SELECT {cols} FROM events INDEXED BY ev_src WHERE src_ip = ? AND ts >= ? AND ts <= ? "
                   "AND (ts < ? OR id < ?) ORDER BY ts DESC, id DESC")
            args = (str(f.src)[:64], since, cts, cts, cid)
            match, key = ok, (lambda r: [r[1], r[0]])
            start = [cts, cid]
        else:
            cid = paging.dec(cursor, ("int",))[0] if cursor else ID_TOP
            floor = self._ev_floor(since)
            sql = f"SELECT {cols} FROM events NOT INDEXED WHERE id >= ? AND id < ? ORDER BY id DESC"
            args = (floor or 0, cid)
            match, key = ok, (lambda r: [r[0]])
            start = [cid]
        picked, last, partial, _n = self._scan(sql, args, match, limit)
        rows, nbytes, cut = [], 0, None
        full = self._fetch("events", [r[0] for r in picked], [r[0] for r in picked])
        for p, r in zip(picked, full):
            size = len(r["data"] or "")
            if rows and nbytes + size > PAGE_BYTES:
                cut = rows[-1]["_key"]
                break
            d = dict(r)
            d["_key"] = key(p)
            rows.append(d)
            nbytes += size
        if cut is not None:
            nxt, partial, scanned = cut, True, rows[-1]["ts"]
        elif len(picked) >= limit:
            nxt, scanned = key(picked[-1]), None
        elif partial:
            nxt = key(last) if last is not None else start
            scanned = last[1] if last is not None else None
        else:
            nxt, scanned = None, None
        for d in rows:
            d.pop("_key", None)
            self._ev_row(d)
        return Page(rows, paging.enc(nxt) if nxt else None, partial, scanned)

    @staticmethod
    def _ev_row(d):
        try:        # R-4: a NaN / Infinity stored before 1.0.2 comes back as its text (the row is still shown)
            d["data"] = loads_lenient(d["data"] or "{}")
        except (ValueError, TypeError, RecursionError):
            d["data"] = {}
        if not isinstance(d["data"], dict):
            d["data"] = {"value": d["data"]}
        if d["type"] in SHOWN_SENSOR:
            d["desc"] = str((d["data"] or {}).get("summary") or describe(d))
            d["source"] = f"decoy {d['sensor']}"
        else:
            d["desc"] = describe(d)
        return d

    # ------------------------------------------------------------------ incidents
    def incidents_page(self, hours=24 * 7, min_level=1, status=None, cursor=None, limit=INC_LIMIT, limit_max=None):
        limit = _clamp(limit, 1, limit_max or INC_LIMIT_MAX)
        min_level = _clamp(min_level, 0, 5)
        since = self._since(hours)
        status = str(status)[:32] if status else None
        c = paging.dec(cursor, {("int", "ts", "int"), ("int",)}) if cursor else None
        picked, last, partial, keyf = [], None, False, None
        if (c is None or len(c) == 3) and store.has_index(self.db, "inc_lvl"):
            lvl0, ts0, id0 = c if c else (5, TS_MAX, ID_TOP)
            keyf = lambda r: [r[2], r[1], r[0]]                          # noqa: E731  r = (id, last_ts, level, status)
            t0, rows_left, start = time.monotonic(), PAGE_ROWS, [lvl0, ts0, id0]
            for lvl in range(min(5, lvl0), min_level - 1, -1):
                cts, cid = (ts0, id0) if lvl == lvl0 else (TS_MAX, ID_TOP)
                start = [lvl, cts, cid]                                  # resume point if cut before any row
                got, last, partial, n = self._scan(
                    "SELECT id, last_ts, level, status FROM incidents INDEXED BY inc_lvl WHERE level = ? AND "
                    "last_ts >= ? AND last_ts <= ? AND (last_ts < ? OR id < ?) ORDER BY last_ts DESC, id DESC",
                    (lvl, since, cts, cts, cid), lambda r: status is None or r[3] == status, limit - len(picked),
                    rows=rows_left, seconds=PAGE_SECONDS - (time.monotonic() - t0))
                picked += got
                rows_left -= n
                if partial or len(picked) >= limit:
                    break
        else:
            cid = c[0] if c and len(c) == 1 else ID_TOP
            keyf = lambda r: [r[0]]                                      # noqa: E731
            picked, last, partial, _n = self._scan(
                "SELECT id, last_ts, level, status FROM incidents WHERE id < ? ORDER BY id DESC", (cid,),
                lambda r: (r[1] or "") >= since and (r[2] or 0) >= min_level and (status is None or r[3] == status),
                limit)
            start = [cid]
        if len(picked) >= limit:
            nxt, scanned, partial = keyf(picked[-1]), None, False
        elif partial:
            nxt = keyf(last) if last is not None else start
            scanned = last[1] if last is not None else None
        else:
            nxt, scanned = None, None
        labels = {}
        rows = [self._inc_row(r, labels) for r in self._fetch("incidents", [p[0] for p in picked],
                                                               [p[0] for p in picked])]
        return Page(rows, paging.enc(nxt) if nxt else None, partial, scanned)

    # ------------------------------------------------------------------ hosts
    def hosts_page(self, hours=24 * 7, cursor=None, limit=HOSTS_PAGE):
        limit = _clamp(limit, 1, V1_LIMIT_MAX)
        since = self._since(hours)
        c = paging.dec(cursor, {("ts", "int"), ("int",)}) if cursor else None
        if (c is None or len(c) == 2) and store.has_index(self.db, "hosts_last"):
            cts, cid = c if c else (TS_MAX, ID_TOP)
            keyf = lambda r: [r[1], r[0]]                                # noqa: E731  r = (rowid, last_ts)
            picked, last, partial, _n = self._scan(
                "SELECT rowid, last_ts FROM hosts INDEXED BY hosts_last WHERE last_ts >= ? AND last_ts <= ? AND "
                "(last_ts < ? OR rowid < ?) ORDER BY last_ts DESC, rowid DESC", (since, cts, cts, cid),
                lambda r: True, limit)
            start = [cts, cid]
        else:
            cid = c[0] if c and len(c) == 1 else ID_TOP
            keyf = lambda r: [r[0]]                                      # noqa: E731
            picked, last, partial, _n = self._scan(
                "SELECT rowid, last_ts FROM hosts WHERE rowid < ? ORDER BY rowid DESC", (cid,),
                lambda r: (r[1] or "") >= since, limit)
            start = [cid]
        if len(picked) >= limit:
            nxt, scanned, partial = keyf(picked[-1]), None, False
        elif partial:
            nxt = keyf(last) if last is not None else start
            scanned = last[1] if last is not None else None
        else:
            nxt, scanned = None, None
        rows = []
        for r in self._fetch("hosts", [p[0] for p in picked], [p[0] for p in picked], keyname="rid"):
            d = dict(r)
            d.pop("rid", None)
            try:
                d["names"] = json.loads(d["names"] or "{}")
            except ValueError:
                d["names"] = {}
            d["label"] = self.host_label(d["ip"], row=r)
            d["allowlisted"] = self._allowed(d["ip"])
            rows.append(d)
        return Page(rows, paging.enc(nxt) if nxt else None, partial, scanned)
