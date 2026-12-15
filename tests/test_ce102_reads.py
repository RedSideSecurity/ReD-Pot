"""CE 1.0.2 W2 read paths (design-1.0.2 §2.2, §8 W2): events id-order above the ev_ts floor, src / incident ranges,
incidents per-level keyset, hosts keyset, bounded drawers, API v2 + ?v=1, cursors, budgets, read slots."""
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rpot.console import paging, reads, store  # noqa: E402
from rpot.console.app import create_app  # noqa: E402
from rpot.console.reads import EvFilter  # noqa: E402
from test_unit import mkcfg  # noqa: E402

NOW = datetime.now(timezone.utc)
TYPES = ("tcp.connect", "smb.negotiate", "auth.failed", "http.request", "sensor.heartbeat", "sensor.offline")


def ago(sec):
    return (NOW - timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def fill(path, events=3000, incidents=900, hosts=700, src_every=7, rare_at=None):
    """Rows straight into a migrated console DB (newest = highest id, 2 s apart)."""
    c = sqlite3.connect(path, isolation_level=None)
    c.execute("BEGIN")
    c.executemany(
        "INSERT INTO events(ts,sensor,role,sensor_ip,src_ip,src_port,dst_port,proto,type,session,level,data,"
        "incident_id,allowlisted) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,0)",
        ((ago(2 * (events - i)), ("FS01", "WEB01")[i % 2], "x", "172.30.0.21",
          "45.1.1.1" if i % src_every == 0 else f"45.2.{i % 200}.{i % 50 + 1}", 1, 445, "smb", TYPES[i % len(TYPES)],
          "s", 5 if rare_at is not None and i == rare_at else 1 + i % 4, json.dumps({"i": i}), 1 + i % 3)
         for i in range(events)))
    c.executemany("INSERT INTO incidents(src_ip, first_ts, last_ts, level, title, status, sensors, count) "
                  "VALUES(?,?,?,?,?,?,'[\"FS01\"]',1)",
                  ((f"45.3.{i % 250}.{i // 250 + 1}", ago(4000 + i), ago(i * 3 % 3600), 1 + i % 5, f"t{i}",
                    ("open", "ack", "closed")[i % 3]) for i in range(incidents)))
    c.executemany("INSERT INTO hosts(ip, first_ts, last_ts, max_level, internal, names) VALUES(?,?,?,?,0,'{}')",
                  ((f"45.4.{i // 250}.{i % 250 + 1}", ago(9000), ago(i % 500), 1 + i % 5) for i in range(hosts)))
    c.execute("COMMIT")
    c.close()


class Base(unittest.TestCase):
    FILL = {}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "rpot.db")
        with mock.patch("builtins.print"):
            self.app = create_app(mkcfg(self.tmp.name), self.path)
        self.e = self.app.engine
        fill(self.path, **self.FILL)
        self.c = self.app.test_client()
        self.c.post("/login", data={"token": "at"})

    def tearDown(self):
        self.e.db.close()
        self.tmp.cleanup()

    def pages(self, fn, n=5):
        out, cur = [], None
        for _ in range(n):
            p = fn(cur)
            out += p.rows
            cur = p.next
            if not cur:
                break
        return out, cur

    def plans(self, fn):
        """EXPLAIN QUERY PLAN of every SELECT `fn` runs. -> [(sql, plan text)]"""
        seen = []
        self.e.db.set_trace_callback(seen.append)
        try:
            fn()
        finally:
            self.e.db.set_trace_callback(None)
        c = sqlite3.connect(self.path)
        out = []
        for sql in seen:
            if sql.lstrip().upper().startswith("SELECT"):
                out.append((sql, " | ".join(r[3] for r in c.execute("EXPLAIN QUERY PLAN " + sql))))
        c.close()
        return out


SHOWN = "(type NOT LIKE 'sensor.%' OR type IN ('sensor.offline','sensor.online','sensor.gap'))"


class TestEvents(Base):
    FILL = {"rare_at": 10}
    def ref(self, where="", args=(), order="id DESC", limit=10 ** 6):
        return [r[0] for r in self.e.db.execute(f"SELECT id FROM events WHERE {SHOWN} {where} ORDER BY {order} LIMIT ?",
                                                tuple(args) + (limit,))]

    def test_id_order_pages_have_no_gap_and_no_dup(self):
        f = EvFilter(hours=24, min_level=2)
        got, _ = self.pages(lambda c: self.e.events_page(f, c, 100))
        self.assertEqual([r["id"] for r in got], self.ref("AND level >= 2 AND ts >= ?", [ago(86400)], limit=500))
        one = self.e.events_page(f, None, 500)
        self.assertEqual([r["id"] for r in one.rows], [r["id"] for r in got])
        self.assertTrue(all(r["desc"] and isinstance(r["data"], dict) for r in got))

    def test_src_pages(self):
        f = EvFilter(hours=24, src="45.1.1.1")
        got, _ = self.pages(lambda c: self.e.events_page(f, c, 50), n=20)
        self.assertEqual([r["id"] for r in got], self.ref("AND src_ip = ?", ["45.1.1.1"], order="ts DESC, id DESC"))

    def test_incident_pages(self):
        f = EvFilter(hours=1, incident=2)
        got, nxt = self.pages(lambda c: self.e.events_page(f, c, 100), n=50)
        self.assertIsNone(nxt)
        self.assertEqual([r["id"] for r in got], self.ref("AND incident_id = ?", [2]))   # whole incident

    def test_sensor_filter_and_hidden_heartbeats(self):
        p = self.e.events_page(EvFilter(hours=24, sensor="WEB01"), None, 200)
        self.assertTrue(p.rows and all(r["sensor"] == "WEB01" for r in p.rows))
        self.assertFalse(any(r["type"] == "sensor.heartbeat" for r in p.rows))
        self.assertTrue(any(r["type"] == "sensor.offline" and r["source"] == "decoy " + r["sensor"] for r in p.rows))

    def test_plans(self):
        for f, want in ((EvFilter(hours=24), "INTEGER PRIMARY KEY"), (EvFilter(hours=24, src="45.1.1.1"), "ev_src"),
                        (EvFilter(hours=24, incident=1), "ev_inc")):
            plans = self.plans(lambda: self.e.events_page(f, None, 100))
            scan = [p for s, p in plans if "id, ts, level, type, sensor" in s]
            self.assertEqual(len(scan), 1, plans)
            self.assertIn(want, scan[0])
            for s, p in plans:
                self.assertNotIn("TEMP B-TREE", p, s)
        floor = [p for s, p in self.plans(lambda: self.e.events_page(EvFilter(hours=24), None, 100))
                 if "MIN(id)" in s]
        self.assertTrue(floor and "COVERING INDEX ev_ts" in floor[0], floor)

    def test_floor_cap_is_no_error(self):
        with mock.patch.object(reads, "FLOOR_ROWS", 1):
            self.assertIsNone(self.e._ev_floor(ago(86400)))
            p = self.e.events_page(EvFilter(hours=24), None, 100)
        self.assertEqual(len(p.rows), 100)

    def test_rare_filter_is_partial_within_budget_and_continues(self):
        seen = []
        real = self.e._scan

        def spy(*a, **k):
            r = real(*a, **k)
            seen.append(r[3])
            return r
        f = EvFilter(hours=24, min_level=5)
        with mock.patch.object(reads, "PAGE_ROWS", 400), mock.patch.object(self.e, "_scan", spy):
            p = self.e.events_page(f, None, 100)
            self.assertTrue(p.partial)
            self.assertEqual(p.rows, [])
            self.assertTrue(p.scanned_to_ts and p.next)
            self.assertLessEqual(max(seen), 400)                          # rows examined, counted
            rows, cur = [], p.next
            for _ in range(20):
                q = self.e.events_page(f, cur, 100)
                rows += q.rows
                cur = q.next
                if not cur:
                    break
        self.assertIsNone(cur)
        self.assertEqual([r["id"] for r in rows], self.ref("AND level >= 5 AND ts >= ?", [ago(86400)]))

    def test_time_budget_partial(self):
        t = [0.0]

        def clock():
            t[0] += 0.3
            return t[0]
        with mock.patch("rpot.console.dbconn.time.monotonic", clock):
            p = self.e.events_page(EvFilter(hours=24, min_level=5), None, 100)
        self.assertTrue(p.partial)

    def test_byte_budget(self):
        f = EvFilter(hours=24)
        with mock.patch.object(reads, "PAGE_BYTES", 100):
            p = self.e.events_page(f, None, 100)
            self.assertTrue(p.partial)
            self.assertTrue(0 < len(p.rows) < 100)
            got, _ = self.pages(lambda c: self.e.events_page(f, c, 100), n=5)
        self.assertEqual([r["id"] for r in got], self.ref("AND ts >= ?", [ago(86400)], limit=len(got)))

    def test_cursor_below_retention_is_an_empty_last_page(self):
        p = self.e.events_page(EvFilter(hours=24), paging.enc([1]), 100)
        self.assertEqual((p.rows, p.next, p.partial), ([], None, False))


class TestIncidentsHosts(Base):
    FILL = {"events": 200, "incidents": 1500, "hosts": 1100}

    def ref_inc(self, min_level=1, status=None, limit=10 ** 6):
        q, a = "SELECT id FROM incidents WHERE last_ts >= ? AND level >= ?", [ago(7 * 86400), min_level]
        if status:
            q += " AND status = ?"
            a.append(status)
        return [r[0] for r in self.e.db.execute(q + " ORDER BY level DESC, last_ts DESC, id DESC LIMIT ?", a + [limit])]

    def test_incident_pages(self):
        for st in (None, "open"):
            got, nxt = self.pages(lambda c: self.e.incidents_page(24 * 7, 2, st, c, 100), n=30)
            self.assertIsNone(nxt)
            self.assertEqual([r["id"] for r in got], self.ref_inc(2, st))
        got, _ = self.pages(lambda c: self.e.incidents_page(24 * 7, 1, None, c, 60))
        self.assertEqual([r["id"] for r in got], self.ref_inc(1, limit=300))
        self.assertTrue(all(r["kind"] == "attack" and r["host"] for r in got))

    def test_incident_plan(self):
        for s, p in self.plans(lambda: self.e.incidents_page(24 * 7, 1, None, None, 300)):
            self.assertNotIn("TEMP B-TREE", p, s)
            if "FROM incidents INDEXED BY" in s:
                self.assertIn("inc_lvl", p)

    def test_one_label_per_source(self):
        calls = []
        real = self.e.host_label
        with mock.patch.object(self.e, "host_label", lambda ip, row=None: calls.append(ip) or real(ip, row)):
            p = self.e.incidents_page(24 * 7, 1, None, None, 300)
        self.assertEqual(len(calls), len(set(calls)))
        self.assertEqual(len(set(calls)), len({r["src_ip"] for r in p.rows}))

    def test_without_inc_lvl_budgeted_rowid_scan(self):
        self.e.db.execute("DROP INDEX inc_lvl")
        got, nxt = self.pages(lambda c: self.e.incidents_page(24 * 7, 3, None, c, 100), n=30)
        self.assertIsNone(nxt)
        self.assertEqual(sorted(r["id"] for r in got), sorted(self.ref_inc(3)))
        self.assertEqual([r["id"] for r in got], sorted((r["id"] for r in got), reverse=True))
        with mock.patch.object(reads, "PAGE_ROWS", 50):
            p = self.e.incidents_page(24 * 7, 5, None, None, 300)
        self.assertTrue(p.partial and p.next)

    def test_host_pages_of_200(self):
        calls = []
        real = self.e.host_label
        with mock.patch.object(self.e, "host_label", lambda ip, row=None: calls.append(row is not None) or real(ip, row)):
            p = self.e.hosts_page(24 * 7, None)
        self.assertEqual(len(p.rows), reads.HOSTS_PAGE)
        self.assertLessEqual(len(calls), reads.HOSTS_PAGE)
        self.assertTrue(all(calls))                                     # label from the page's own row
        got, nxt = self.pages(lambda c: self.e.hosts_page(24 * 7, c), n=10)
        ref = [r[0] for r in self.e.db.execute("SELECT ip FROM hosts WHERE last_ts >= ? ORDER BY last_ts DESC, "
                                               "rowid DESC", (ago(7 * 86400),))]
        self.assertIsNone(nxt)
        self.assertEqual([r["ip"] for r in got], ref)
        self.assertTrue(all("label" in r and "rid" not in r for r in got))
        for s, pl in self.plans(lambda: self.e.hosts_page(24 * 7, None)):
            self.assertNotIn("TEMP B-TREE", pl, s)
            if "INDEXED BY" in s:
                self.assertIn("hosts_last", pl)

    def test_hosts_without_index(self):
        self.e.db.execute("DROP INDEX hosts_last")
        got, nxt = self.pages(lambda c: self.e.hosts_page(24 * 7, c), n=10)
        self.assertIsNone(nxt)
        self.assertEqual(len(got), 1100)


class TestCursor(unittest.TestCase):
    def test_codec(self):
        for v, k in (([12], ("int",)), ([ago(5), 99], ("ts", "int")),
                     ([5, reads.TS_MAX, paging.ID_MAX], ("int", "ts", "int"))):
            s = paging.enc(v)
            self.assertLessEqual(len(s), 64)
            self.assertEqual(paging.dec(s, k), v)
        for bad in ("A" * 65, "", "!!", paging.enc(["x"]), paging.enc([-1]), paging.enc([1.5]), paging.enc([True]),
                    paging.enc([1, 2]), paging.enc({"a": 1}), paging.enc(["2026-12-08T00:00:00Z; drop", 1]),
                    "eyJ", paging.enc([1 << 54])):
            with self.assertRaises(paging.BadCursor, msg=bad):
                paging.dec(bad, ("int",) if bad != paging.enc(["2026-12-08T00:00:00Z; drop", 1]) else ("ts", "int"))


class TestApi(Base):
    FILL = {"events": 2500, "incidents": 400, "hosts": 450}

    def test_v2_shapes(self):
        d = self.c.get("/api/events?hours=24&min_level=0&limit=100").get_json()
        self.assertEqual(set(d), {"rows", "next", "partial"})
        self.assertEqual(len(d["rows"]), 100)
        d2 = self.c.get(f"/api/events?hours=24&min_level=0&limit=100&cursor={d['next']}").get_json()
        self.assertFalse({r["id"] for r in d["rows"]} & {r["id"] for r in d2["rows"]})
        self.assertEqual(len(self.c.get("/api/incidents?hours=168&min_level=1&limit=300").get_json()["rows"]), 300)
        self.assertEqual(len(self.c.get("/api/incidents?limit=60").get_json()["rows"]), 60)
        h = self.c.get("/api/hosts?hours=168").get_json()
        self.assertEqual(len(h["rows"]), 200)
        self.assertTrue(h["next"])

    def test_v1_list_and_limit(self):
        d = self.c.get("/api/events?v=1&limit=2000&hours=24").get_json()
        self.assertIsInstance(d, list)
        self.assertEqual(len(d), 500)
        self.assertIsInstance(self.c.get("/api/incidents?v=1").get_json(), list)
        self.assertEqual(len(self.c.get("/api/hosts?v=1&limit=2000").get_json()), 450)

    def test_bad_cursors_400(self):
        with mock.patch.object(paging, "dec", side_effect=AssertionError("decoded")):
            r = self.c.get("/api/events?cursor=" + "A" * 65)
        self.assertEqual((r.status_code, r.get_json()), (400, {"error": "bad_cursor"}))
        for path in ("/api/events?cursor=%21%21", "/api/incidents?cursor=" + paging.enc(["x"]),
                     "/api/hosts?cursor=" + paging.enc([1, 2, 3]), "/api/events?src=45.1.1.1&cursor=" + paging.enc([1])):
            r = self.c.get(path)
            self.assertEqual((r.status_code, r.get_json()), (400, {"error": "bad_cursor"}), path)
        self.assertEqual(self.c.get("/api/events?incident=1;2").status_code, 400)

    def test_drawers(self):
        inc = self.c.get("/api/incident/1").get_json()
        ids = [e["id"] for e in inc["events"]]
        self.assertEqual(len(ids), 500)
        self.assertEqual(ids, sorted(ids, reverse=True))
        more = self.c.get(f"/api/events?incident=1&hours=2160&min_level=0&limit=500&cursor={inc['next']}").get_json()
        self.assertTrue(more["rows"])
        self.assertFalse(set(ids) & {e["id"] for e in more["rows"]})
        self.assertLess(max(e["id"] for e in more["rows"]), min(ids))
        c = sqlite3.connect(self.path, isolation_level=None)
        c.execute("INSERT INTO hosts(ip, first_ts, last_ts, max_level, internal, names) VALUES('45.1.1.1',?,?,3,0,'{}')",
                  (ago(9000), ago(1)))
        c.close()
        h = self.c.get("/api/host/45.1.1.1").get_json()
        self.assertEqual(len(h["events"]), 200)
        self.assertTrue(h["next"])
        nx = self.c.get(f"/api/events?src=45.1.1.1&hours=2160&min_level=0&limit=200&cursor={h['next']}").get_json()
        self.assertFalse({e["id"] for e in h["events"]} & {e["id"] for e in nx["rows"]})

    def test_busy_on_real_endpoints(self):
        paths = ("/api/events", "/api/incidents", "/api/hosts", "/api/incident/1", "/api/host/45.4.0.1",
                 "/api/graph?hours=168", "/api/worldmap?hours=720")
        with self.e.slots.acquire("127.0.0.1"), self.e.slots.acquire("127.0.0.1"):
            for p in paths:
                r = self.c.get(p)
                self.assertEqual((r.status_code, r.get_json(), r.headers.get("Retry-After")),
                                 (429, {"error": "busy"}, "2"), p)
        for p in paths:
            self.assertIn(self.c.get(p).status_code, (200, 404), p)
        with self.e.slots.acquire("127.0.0.1"), self.e.slots.acquire("127.0.0.1"):
            self.assertEqual(self.c.get("/api/graph?hours=168").status_code, 200)     # memo hit: no slot
        self.assertEqual(self.e.slots.in_use(), 0)

    def test_summary_storage(self):
        d = self.c.get("/api/summary").get_json()
        self.assertGreater(d["db"]["size_bytes"], 0)
        self.assertGreater(d["disk"]["total_bytes"], 0)
        self.assertLessEqual(d["disk"]["free_bytes"], d["disk"]["total_bytes"])
        self.assertEqual(d["rebuilding"]["indexes_pending"], [])
        self.e.cfg["console"]["wall_token"] = "wt"
        w = self.app.test_client()
        w.get("/wall?k=wt")
        dw = w.get("/api/summary").get_json()
        self.assertNotIn("db", dw)
        self.assertNotIn("free_bytes", dw.get("disk") or {})

    def test_storage_is_memoised(self):
        with mock.patch("rpot.console.engine.os.statvfs", wraps=os.statvfs) as sv:
            self.e._memo.clear()
            self.e.storage()
            self.e.storage()
        self.assertEqual(sv.call_count, 1)


class TestStoreHasIndexUsed(unittest.TestCase):
    def test_constants(self):
        self.assertEqual(reads.EV_LIMIT_MAX, 500)
        self.assertEqual(reads.HOSTS_PAGE, 200)
        self.assertIn("inc_lvl", {n for _t, n, _s in store.INDEXES})


if __name__ == "__main__":
    unittest.main()
