"""RC-64 (CE 1.0.2, D-258): long-range maps and summary on a busy database.

Memo kept as JSON text (size check free, hits served without a dump), stale-while-revalidate for the 7 d / 30 d world
map with `as_of` (one background worker, deduplicated jobs, `pending` while the first answer is computed), the
network map collapses public sources beyond GRAPH_EXT_HOSTS (bounded answer, labels read in chunks), the feed's
range-start probe runs under a read budget, and the summary counters use the covering inc_lvl. No wall-clock asserts:
fake clocks, statement counts, query plans and answer sizes."""
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rpot.common.events import now_iso  # noqa: E402
from rpot.console import memo, rollup, store  # noqa: E402
from rpot.console.app import create_app  # noqa: E402
from rpot.console.engine import Engine  # noqa: E402
from test_unit import mkcfg  # noqa: E402

NOW = datetime.now(timezone.utc)


def ago(sec):
    return (NOW - timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def no_dupes(pairs):
    keys = [k for k, _v in pairs]
    assert len(keys) == len(set(keys)), keys
    return dict(pairs)


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


# ---------------------------------------------------------------------------------------------- memo.py
class TestMemo(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.logs = []
        self.m = memo.Memo(ttl=5.0, log=self.logs.append, clock=self.clock)

    def tearDown(self):
        self.assertTrue(self.m.drain(10))

    def test_kept_as_json_text_once(self):
        calls = []
        dumps = []
        real = memo.dumps
        with mock.patch.object(memo, "dumps", lambda v: dumps.append(1) or real(v)):
            for _ in range(3):
                self.assertEqual(self.m.get(("k",), lambda: calls.append(1) or {"a": [1, 2]}), {"a": [1, 2]})
        self.assertEqual((len(calls), len(dumps)), (1, 1))            # one computation, one serialisation
        self.assertIsInstance(self.m.entries[("k",)].raw, str)
        got = self.m.get(("k",), dict)
        got["a"].append(3)                                             # a copy: the kept value does not change
        self.assertEqual(self.m.get(("k",), dict), {"a": [1, 2]})
        self.clock.t += 5.1
        self.m.get(("k",), lambda: calls.append(1) or {"a": 0})
        self.assertEqual(len(calls), 2)                                # expired: computed again

    def test_value_and_total_caps(self):
        m = memo.Memo(ttl=60, value_max=1000, bytes_max=2500, clock=self.clock)
        calls = []
        for _ in range(2):
            m.get(("big",), lambda: calls.append(1) or {"x": "y" * 2000})
        self.assertEqual(len(calls), 2)                                # served, never kept
        for i in range(5):
            m.get(("k", i), lambda: {"x": "y" * 900})
        self.assertLessEqual(sum(len(e.raw) for e in m.entries.values()), 2500)
        self.assertLessEqual(len(m.entries), 2)

    def test_splice(self):
        self.assertEqual(json.loads(memo.splice('{"a":1}', {"now": "t"})), {"now": "t", "a": 1})
        self.assertEqual(json.loads(memo.splice("{}", {"now": "t"})), {"now": "t"})
        self.assertEqual(json.loads(memo.splice('{"a":1}', {})), {"a": 1})
        with self.assertRaises(ValueError):
            memo.splice("[1]", {"now": "t"})

    def test_now_becomes_as_of(self):
        raw, meta = self.m.get_raw(("g",), lambda: {"now": "2026-01-01T00:00:00.000Z", "x": 1})
        self.assertEqual(json.loads(raw), {"x": 1})
        self.assertEqual(meta, {"as_of": "2026-01-01T00:00:00.000Z", "stale": False, "pending": False})

    def test_stale_while_revalidate(self):
        n = []

        def fn():
            n.append(1)
            return {"now": f"t{len(n)}", "v": len(n)}
        get = lambda: self.m.get_raw(("w",), fn, ttl=300, stale=900, wait=10)   # noqa: E731
        raw, meta = get()                                  # miss: the worker computes, the request waits for it
        self.assertEqual((json.loads(raw), meta["as_of"], meta["stale"], meta["pending"]), ({"v": 1}, "t1", False, False))
        self.clock.t += 100
        self.assertEqual(get()[1]["as_of"], "t1")          # fresh: no job
        self.assertTrue(self.m.drain())
        self.assertEqual(self.m.runs, 1)
        self.clock.t += 250                                # 350 s old: stale, served at once, ONE refresh queued
        for _ in range(5):
            raw, meta = get()
            self.assertEqual((meta["as_of"], meta["stale"]), ("t1", True))
        self.assertTrue(self.m.drain())
        self.assertEqual(self.m.runs, 2)
        raw, meta = get()
        self.assertEqual((json.loads(raw), meta["as_of"], meta["stale"]), ({"v": 2}, "t2", False))
        self.clock.t += 901                                # older than the stale limit: never served
        raw, meta = get()
        self.assertEqual(meta["as_of"], "t3")

    def test_pending_placeholder_and_one_job(self):
        gate, n = threading.Event(), []

        def slow():
            n.append(1)
            gate.wait(10)
            return {"now": "late", "points": [1]}
        ph = lambda: {"now": "x", "points": []}             # noqa: E731
        outs = []
        ts = [threading.Thread(target=lambda: outs.append(self.m.get_raw(("w",), slow, 300, stale=900, wait=0.05,
                                                                          placeholder=ph))) for _ in range(4)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(10)
        self.assertEqual(len(outs), 4)
        for raw, meta in outs:
            self.assertEqual((json.loads(raw), meta["pending"], meta["as_of"]), ({"points": []}, True, None))
        gate.set()
        self.assertTrue(self.m.drain())
        self.assertEqual(len(n), 1)                         # four screens, one computation
        raw, meta = self.m.get_raw(("w",), slow, 300, stale=900, wait=0.05, placeholder=ph)
        self.assertEqual((json.loads(raw), meta["pending"], meta["as_of"]), ({"points": [1]}, False, "late"))

    def test_failed_refresh_keeps_the_old_answer(self):
        self.m.get_raw(("w",), lambda: {"v": 1}, 300, stale=900, wait=10)
        self.clock.t += 400

        def boom():
            raise sqlite3.OperationalError("database is locked")
        raw, meta = self.m.get_raw(("w",), boom, 300, stale=900, wait=10)
        self.assertTrue(self.m.drain())
        self.assertEqual((json.loads(raw), meta["stale"]), ({"v": 1}, True))
        self.assertEqual(json.loads(self.m.get_raw(("w",), boom, 300, stale=900, wait=10)[0]), {"v": 1})
        self.assertTrue(self.m.drain())
        self.assertTrue(any("background map refresh failed: OperationalError" in x for x in self.logs), self.logs)
        self.assertFalse(any("locked" in x for x in self.logs))   # class name only

    def test_worker_exits_when_idle(self):
        with mock.patch.object(memo, "IDLE_S", 0.01):
            self.m.get_raw(("w",), lambda: {"v": 1}, 300, stale=900, wait=10)
            for _ in range(200):
                if self.m._worker is None:
                    break
                time.sleep(0.01)
        self.assertIsNone(self.m._worker)


# ---------------------------------------------------------------------------------------------- engine
class _Eng(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "rpot.db")
        with mock.patch("builtins.print"):
            self.app = create_app(mkcfg(self.tmp.name), self.path)
        self.e = self.app.engine
        self.c = self.app.test_client()
        self.c.post("/login", data={"token": "at"})

    def tearDown(self):
        self.e.memos.drain(10)
        self.e.db.close()
        self.tmp.cleanup()

    def pairs(self, srcs, sensors=("FS01", "WEB01"), level=1, table="ru_pair_h"):
        """Hourly pair rollup rows: each source on each decoy, n=3, active 10 min ago."""
        b = int(time.time()) - 600
        b -= b % (3600 if table == "ru_pair_h" else 86400)
        col = "h" if table == "ru_pair_h" else "d"
        self.e.db.execute("BEGIN")
        self.e.db.executemany(f"INSERT INTO {table}({col}, src_ip, sensor, n, max_level, proto_mask, first_ts, last_ts) "
                              "VALUES(?,?,?,3,?,?,?,?)",
                              [(b, s, x, level if not isinstance(level, dict) else level.get(s, 1),
                                rollup.proto_bit("ssh") | (rollup.proto_bit("http") if x == "WEB01" else 0),
                                ago(900), ago(600)) for s in srcs for x in sensors])
        self.e.db.execute("COMMIT")


class TestGraphCollapse(_Eng):
    def test_public_sources_beyond_the_cap_are_one_node(self):
        self.e.GRAPH_EXT_HOSTS = 3
        pub = [f"45.10.0.{i}" for i in range(1, 11)]
        lan = [f"10.1.0.{i}" for i in range(1, 6)]
        self.pairs(pub + lan, level={"45.10.0.7": 4})
        g = self.e.graph(24, 1, "all")
        hosts = [n for n in g["nodes"] if n["kind"] == "host"]
        single = [n for n in hosts if not n.get("collapsed")]
        self.assertEqual(sum(1 for n in single if not n["internal"]), 3)
        self.assertIn("45.10.0.7", {n["ip"] for n in single})          # highest level first: never collapsed
        self.assertEqual(sum(1 for n in single if n["internal"]), 5)     # internal sources: never collapsed
        coll = [n for n in hosts if n.get("collapsed")]
        self.assertEqual(len(coll), 1)
        self.assertEqual((coll[0]["id"], coll[0]["collapsed"], coll[0]["subnet"]), (Engine.COLLAPSED_ID, 7, "Internet"))
        self.assertEqual((g["collapsed"], g["collapsed_events"]), (7, 7 * 2 * 3))
        ce = [x for x in g["edges"] if x["from"] == Engine.COLLAPSED_ID]
        self.assertEqual(sorted(x["to"] for x in ce), ["s:FS01", "s:WEB01"])
        web = next(x for x in ce if x["to"] == "s:WEB01")
        self.assertEqual((web["count"], web["collapsed"], web["protos"]), (21, 7, "http,ssh"))
        self.assertTrue(any(x.get("kind") == "member" and x["to"] == Engine.COLLAPSED_ID for x in g["edges"]))
        ids = [n["id"] for n in g["nodes"]]
        self.assertEqual(len(ids), len(set(ids)))
        gi = self.e.graph(24, 1, "internal")                             # scope=internal: unchanged, nothing collapsed
        self.assertEqual(gi["collapsed"], 0)
        self.assertEqual({n["ip"] for n in gi["nodes"] if n["kind"] == "host"}, set(lan))

    def test_answer_is_bounded_and_labels_are_batched(self):
        self.e.GRAPH_EXT_HOSTS, self.e.LABEL_CHUNK = 50, 20
        pub = [f"45.{11 + i // 250}.{i % 250}.1" for i in range(1500)]
        self.pairs(pub)
        self.e.db.execute("BEGIN")
        self.e.db.executemany("INSERT INTO hosts(ip, first_ts, last_ts, max_level, internal, names, rdns) "
                              "VALUES(?,?,?,1,0,'{}',?)", [(ip, ago(900), ago(600), f"h{i}.example") for i, ip in
                                                         enumerate(pub)])
        self.e.db.execute("COMMIT")
        seen = []
        real = self.e.db.execute
        with mock.patch.object(self.e.db, "execute", lambda sql, a=(): seen.append(sql) or real(sql, a)):
            g = self.e.graph(24, 1, "all")
        self.assertEqual(g["collapsed"], 1450)
        self.assertEqual(sum(1 for n in g["nodes"] if n["kind"] == "host"), 51)
        lookups = [q for q in seen if q.startswith("SELECT * FROM hosts")]
        self.assertEqual(len(lookups), 3)                                # 50 labels in chunks of 20, not 50 SELECTs
        self.assertTrue(all("ip IN (" in q for q in lookups), lookups)
        self.assertTrue(all(" h" in n["label"] for n in g["nodes"] if n["kind"] == "host" and not n.get("collapsed")))
        size = len(json.dumps(g))
        self.assertLess(size, 60_000)                                    # 1500 sources would be ~400 kB one by one

    def test_netmap_answer_has_as_of_and_now(self):
        self.pairs(["45.10.0.1"])
        d = json.loads(self.c.get("/api/graph?hours=24&min_level=1&scope=all").data, object_pairs_hook=no_dupes)
        self.assertTrue(d["now"] and d["as_of"])
        self.assertEqual(d["collapsed"], 0)
        self.assertIn("nodes", d)


class TestWorldmapApi(_Eng):
    def test_long_range_is_background_and_as_of(self):
        self.pairs([f"45.12.0.{i}" for i in range(1, 6)], table="ru_pair_d")
        calls = []
        real = self.e.worldmap_map
        self.e.worldmap_map = lambda *a: calls.append(threading.current_thread().name) or real(*a)
        d1 = json.loads(self.c.get("/api/worldmap?hours=720&min_level=1").data, object_pairs_hook=no_dupes)
        self.assertEqual(calls, ["memo-refresh"])                       # computed by the background worker
        self.assertEqual((d1["pending"], d1["stale"]), (False, False))
        self.assertEqual(len(d1["points"]), 5)
        for k in ("now", "as_of", "feed", "feed_level", "site", "sensors", "countries", "hours"):
            self.assertIn(k, d1)
        d2 = json.loads(self.c.get("/api/worldmap?hours=720&min_level=1").data)
        self.assertEqual(len(calls), 1)                                  # within map_ttl: the kept text
        self.assertEqual(d2["as_of"], d1["as_of"])
        self.assertGreaterEqual(d2["now"], d1["now"])                    # "now" is the server time of THIS answer
        e = self.e.memos.entries[("worldmap", 720, 1)]
        e.fresh -= 400                                                   # 400 s later: stale, served, refreshed
        d3 = json.loads(self.c.get("/api/worldmap?hours=720&min_level=1").data)
        self.assertTrue(d3["stale"])
        self.assertTrue(self.e.memos.drain())
        self.assertEqual(len(calls), 2)

    def test_pending_while_first_computation_runs(self):
        gate = threading.Event()
        real = self.e.worldmap_map
        self.e.worldmap_map = lambda *a: gate.wait(10) and real(*a)
        self.e.MAP_WAIT = 0.05
        d = json.loads(self.c.get("/api/worldmap?hours=720&min_level=1").data, object_pairs_hook=no_dupes)
        self.assertTrue(d["pending"])
        self.assertIsNone(d["as_of"])
        self.assertEqual((d["points"], d["countries"]), ([], []))
        self.assertIn("feed", d)                                         # the live part is there anyway
        gate.set()
        self.assertTrue(self.e.memos.drain())
        self.assertFalse(json.loads(self.c.get("/api/worldmap?hours=720&min_level=1").data)["pending"])

    def test_short_range_stays_synchronous(self):
        self.assertEqual(Engine.map_stale(24), 0)
        self.assertEqual((Engine.map_stale(168), Engine.map_stale(720), Engine.map_stale(2160)), (300.0, 900.0, 900.0))
        calls = []
        real = self.e.worldmap_map
        self.e.worldmap_map = lambda *a: calls.append(threading.current_thread().name) or real(*a)
        d = json.loads(self.c.get("/api/worldmap?hours=24&min_level=1").data, object_pairs_hook=no_dupes)
        self.assertEqual(len(calls), 1)
        self.assertNotEqual(calls[0], "memo-refresh")
        self.assertFalse(d["pending"])

    def test_wall_never_gets_decoy_addresses(self):
        admin = json.loads(self.c.get("/api/worldmap?hours=1&min_level=1").data)["sensors"]
        self.assertTrue(admin and all("ip" in s for s in admin))
        self.e.cfg["console"]["wall_token"] = "wt"
        c = self.app.test_client()
        c.get("/wall?k=wt")
        r = c.get("/api/worldmap?hours=1&min_level=1")
        self.assertEqual(r.status_code, 200)
        wall = json.loads(r.data)["sensors"]
        self.assertEqual(len(wall), len(admin))
        for s in wall:
            self.assertNotIn("ip", s)
            self.assertNotIn("geo_ip", s)

    def test_full_engine_answer_unchanged(self):
        d = self.e.worldmap(24, 1)
        for k in ("now", "points", "feed", "sensors", "site", "rebuilding", "countries", "orgs", "notice", "truncated"):
            self.assertIn(k, d)


class TestFeedFloor(_Eng):
    def _bulk(self, n, ts):
        self.e.db.execute("BEGIN")
        self.e.db.executemany("INSERT INTO events(ts,sensor,role,sensor_ip,src_ip,src_port,dst_port,proto,type,session,"
                              "level,data,incident_id,allowlisted) VALUES(?,'WEB01','x','172.30.0.22',?,1,80,'http',"
                              "'http.request',NULL,?,'{}',NULL,0)",
                              [(ts, f"45.13.{i % 200}.{i % 250 + 1}", 2 if i % 50 == 0 else 1) for i in range(n)])
        self.e.db.execute("COMMIT")

    def test_floor_budget_cut_gives_no_floor_and_the_same_feed(self):
        self._bulk(3000, now_iso())
        since = ago(3600)
        full = [r["id"] for r in self.e._worldmap_feed(since)]
        self.assertEqual(self.e._range_start_id(since), 1)
        self.e.FEED_FLOOR_ROWS = 10                                      # x OPS_PER_ROW: cut long before 3000 entries
        self.assertEqual(self.e._range_start_id(since), 0)
        self.assertEqual([r["id"] for r in self.e._worldmap_feed(since)], full)
        self.assertIsNone(Engine._range_start_id(self.e, "2999-01-01T00:00:00.000Z"))

    def test_rare_level_scan_is_bounded_without_a_floor(self):
        """No floor (cut probe) and no L4+ nearby: the reserve scan stops after FEED_EXAMINE_MAX rows examined
        instead of walking the table; with a big enough budget the old L4 row is still found."""
        self._bulk(1, now_iso())
        self.e.db.execute("UPDATE events SET level=4")                   # the oldest row: L4
        self._bulk(3000, now_iso())                                      # then 3000 rows at L1-L2
        since = ago(3600)
        self.assertEqual(len(self.e._scan_external(since, 4, 10, 0)), 1)
        self.e.FEED_EXAMINE_MAX = 100                                    # x OPS_PER_ROW: cut long before row 1
        self.assertEqual(self.e._scan_external(since, 4, 10, 0), [])
        self.e.FEED_EXAMINE_MAX = 1000                                   # L2 every 50th row: 5 of them inside it
        self.assertEqual(len(self.e._scan_external(since, 2, 5, 0)), 5)


class TestSummary(_Eng):
    def _incidents(self, n=600):
        self.e.db.execute("BEGIN")
        self.e.db.executemany("INSERT INTO incidents(src_ip, first_ts, last_ts, level, title, status, sensors, count) "
                              "VALUES(?,?,?,?,'t','open','[]',1)",
                              [(f"45.14.{i % 37}.1", ago(90000), ago((i * 7919) % (40 * 86400)), i % 6) for i in range(n)])
        self.e.db.execute("COMMIT")

    def test_counters_use_the_covering_index(self):
        self.assertIn("src_ip", dict((n, q) for _t, n, q in store.INDEXES)["inc_lvl"])
        for sql in (Engine.INC_LEVELS_SQL, Engine.INC_ATTACKERS_SQL):
            p = " | ".join(r[3] for r in self.e.db.execute("EXPLAIN QUERY PLAN " + sql, (ago(86400),)))
            self.assertIn("COVERING INDEX inc_lvl (level=? AND last_ts>?)", p)   # one range per level, no table rows
            self.assertNotIn("SCAN", p)
        seen = []
        self.e.db.set_trace_callback(seen.append)
        self.e._inc_levels(ago(86400))
        self.e.db.set_trace_callback(None)
        self.assertEqual(len([q for q in seen if "FROM incidents" in q]), 2)

    def test_same_numbers_with_and_without_the_index(self):
        self._incidents()
        for h in (24, 168, 720):
            a = self.e.summary_counts(h)
            self.e.db.execute("DROP INDEX inc_lvl")
            b = self.e.summary_counts(h)
            self.e.db.execute(dict((n, q) for _t, n, q in store.INDEXES)["inc_lvl"])
            self.assertEqual(a, b)
            self.assertGreater(a["attackers"] + a["touches"], 0)

    def test_api_summary_parts_and_ttls(self):
        self.assertEqual((Engine.summary_ttl(24), Engine.summary_ttl(720)), (5.0, 60.0))
        counts, live = [], []
        rc, rl = self.e.summary_counts, self.e.summary_live
        self.e.summary_counts = lambda h: counts.append(h) or rc(h)
        self.e.summary_live = lambda: live.append(1) or rl()
        for _ in range(2):
            d = json.loads(self.c.get("/api/summary?hours=720").data)
        self.assertEqual((counts, len(live)), ([720], 1))
        for k in ("attackers", "sensors_total", "sensors_offline", "noise", "events", "by_level", "now"):
            self.assertIn(k, d)
        self.e.memos.entries[("summary_live",)].fresh = 0                # 5 s later: the decoy state is read again,
        self.c.get("/api/summary?hours=720")                            # the 30 d counters are not (60 s)
        self.assertEqual((counts, len(live)), ([720], 2))


class TestIncidentsPageOrder(_Eng):
    def test_page_order_needs_no_sort_with_the_wider_index(self):
        p = " | ".join(r[3] for r in self.e.db.execute(
            "EXPLAIN QUERY PLAN SELECT id, last_ts, level, status FROM incidents INDEXED BY inc_lvl WHERE level = ? AND "
            "last_ts >= ? AND last_ts <= ? AND (last_ts < ? OR id < ?) ORDER BY last_ts DESC, id DESC",
            (3, "a", "b", "b", 9)))
        self.assertNotIn("TEMP B-TREE", p)


if __name__ == "__main__":
    unittest.main()
