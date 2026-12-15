"""CE 1.0.2 W3: rollup tables (ru_hour, ru_pair_h, ru_pair_d, bait_use), the accumulator in the ingest transaction,
the fold cap, the backfill walk and the consumers that read rollups instead of raw events."""
import json
import os
import random
import re
import sqlite3
import sys
import tempfile
import time
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rpot.common.events import now_iso  # noqa: E402
from rpot.console import rollup, store  # noqa: E402
from rpot.console.engine import Engine, SCHEMA  # noqa: E402
from test_unit import mkcfg, ev  # noqa: E402

PUBLIC = ["45.1.1.%d" % i for i in range(1, 30)]
TYPES = ["tcp.connect", "smb.negotiate", "auth.failed", "http.request", "http.notfound", "ssh.client", "dns.query",
         "x.custom", "weird.type", "file.read"]


def raw_totals(db):
    """Recompute from the events table what the rollups must hold (stored rows only)."""
    hours = {}
    for r in db.execute("SELECT ts, sensor, type, level, allowlisted FROM events").fetchall():
        k = (rollup.ts_hour(r[0]), rollup.norm_sensor(r[1]), rollup.norm_type(r[2]), r[3] or 0, 1 if r[4] else 0)
        hours[k] = hours.get(k, 0) + 1
    pairs = {}
    for r in db.execute("SELECT src_ip, sensor, COUNT(*), MAX(level) FROM events WHERE src_ip IS NOT NULL AND "
                        "allowlisted=0 GROUP BY src_ip, sensor").fetchall():
        pairs[(rollup.src_key(r[0]), rollup.norm_sensor(r[1]))] = (r[2], r[3])
    return hours, pairs


def ru_totals(db):
    hours = {}
    for r in db.execute("SELECT h, sensor, type, level, allowlisted, SUM(n), SUM(stored) FROM ru_hour "
                        "GROUP BY h, sensor, type, level, allowlisted").fetchall():
        hours[tuple(r[:5])] = (r[5], r[6])
    pairs = {}
    # RC-63 F4: the daily view = ru_pair_d + the hourly rows not yet folded into it (at or above ce_meta ru_pd_mark)
    mark = rollup.pd_mark(db)
    daily = "SELECT src_ip, sensor, n, max_level FROM ru_pair_d" + (
        "" if mark is None else " UNION ALL SELECT src_ip, sensor, n, max_level FROM ru_pair_h WHERE h>=%d" % mark)
    for r in db.execute(f"SELECT src_ip, sensor, SUM(n), MAX(max_level) FROM ({daily}) GROUP BY src_ip, sensor").fetchall():
        pairs[(r[0], r[1])] = (r[2], r[3])
    pairs_h = {}
    for r in db.execute("SELECT src_ip, sensor, SUM(n), MAX(max_level) FROM ru_pair_h GROUP BY src_ip, sensor").fetchall():
        pairs_h[(r[0], r[1])] = (r[2], r[3])
    return hours, pairs, pairs_h


def rebuild(e):
    """Plan the backfill again (as a restart would) and run the walk to the end."""
    with e.lock:
        rollup.init_schema(e.db)
        store.init(e.db)
    while e.walk.step():
        pass


def rand_events(rng, n):
    out = []
    for _ in range(n):
        src = rng.choice(PUBLIC + ["172.30.0.5", "172.30.0.77", "10.9.9.9", "not-an-ip", None])
        e = ev(rng.choice(TYPES), src=src, sensor=rng.choice(["FS01", "WEB01", "BKP01"]),
               proto=rng.choice(["smb", "http", "ssh", None, "gopher"]))
        if src is None:
            e.pop("src_ip")
        out.append(e)
    return out


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = mkcfg(self.tmp.name)
        self.path = os.path.join(self.tmp.name, "t.db")
        self.e = Engine(self.cfg, self.path)

    def tearDown(self):
        self.e.db.close()
        self.tmp.cleanup()

    def trace(self, fn):
        seen = []
        self.e.db.set_trace_callback(seen.append)
        try:
            out = fn()
        finally:
            self.e.db.set_trace_callback(None)
        return out, seen


class TestTotals(Base):
    def test_rollup_totals_equal_raw_counts_randomised(self):
        rng = random.Random(45)
        toks = list(self.cfg["tokens"])
        for _ in range(6):
            batch = rand_events(rng, 80)
            batch += [ev("honeytoken.used", src=rng.choice(PUBLIC), token=rng.choice(toks), username="u", success=True)
                      for _ in range(3)]
            batch.append({"ts": now_iso(), "sensor": "WEB01", "role": "x", "type": "sensor.sampled",
                          "data": {"type": "tcp.connect", "suppressed": 1234, "first_ts": now_iso()}})
            batch.append({"ts": now_iso(), "sensor": "WEB01", "type": "sensor.heartbeat", "data": {}})  # not stored
            self.e.ingest(batch)
        # counted-only events (noise sample overflow / a summary that is not stored), in one write transaction
        with self.e.lock:
            acc = self.e.new_acc()
            self.e.db.execute("BEGIN")
            for i in range(50):
                acc.add(ev("tcp.connect", src=PUBLIC[i % 5], sensor="WEB01", proto="http"), 1, False, noise=True)
            acc.add_suppressed({"type": "http.request", "suppressed": 10 ** 9}, "WEB01", now_iso())   # capped
            self.e._ru_flush(acc)
            self.e.db.execute("COMMIT")
        raw_h, raw_p = raw_totals(self.e.db)
        ru_h, ru_p, ru_ph = ru_totals(self.e.db)
        n_rows = self.e.db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        total_n = sum(v[0] for v in ru_h.values())
        total_stored = sum(v[1] for v in ru_h.values())
        self.assertEqual(total_stored, n_rows)
        self.assertEqual(total_n, n_rows + 50 + 6 * 1234 + rollup.SUPPRESSED_MAX)
        self.assertEqual({k: v[1] for k, v in ru_h.items() if v[1]}, raw_h)            # stored rows per key, exact
        noise = self.e.db.execute("SELECT SUM(n), SUM(stored) FROM ru_hour WHERE noise=1").fetchone()
        self.assertEqual(tuple(noise), (50, 0))
        sup = self.e.db.execute("SELECT SUM(n - stored) FROM ru_hour WHERE type='tcp.connect' AND noise=2 "
                                "AND sensor='WEB01'").fetchone()[0]                    # 2 = decoy flood gate
        self.assertEqual(sup, 6 * 1234)
        # pairs: stored rows + the 50 counted-only events, daily == hourly (one hour of data)
        extra = {}
        for i in range(50):
            k = (PUBLIC[i % 5], "WEB01")
            extra[k] = extra.get(k, 0) + 1
        want = {k: (v[0] + extra.get(k, 0), v[1]) for k, v in raw_p.items()}
        for k, n in extra.items():
            want.setdefault(k, (n, 1))
        self.assertEqual(ru_p, want)
        self.assertEqual(ru_ph, want)
        self.assertNotIn(("172.30.0.5", "FS01"), ru_p)                                 # allow-listed: never a pair
        self.assertIn(rollup.INVALID, {k[0] for k in ru_p})
        # bait use = raw honeytoken rows
        raw_b = {}
        for r in self.e.db.execute("SELECT data, level, src_ip FROM events WHERE type='honeytoken.used'").fetchall():
            t = json.loads(r[0])["token"]
            raw_b[t] = raw_b.get(t, 0) + 1
        self.assertEqual({k: v["attempts"] for k, v in rollup.bait_use(self.e.db).items()}, raw_b)
        hi = self.e.db.execute("SELECT MAX(id) FROM events").fetchone()[0]
        self.assertEqual(store.meta_get(self.e.db, "ru_hi"), hi)

    def test_rolled_back_batch_leaves_no_delta(self):
        self.e.ingest([ev("auth.failed", src="45.9.9.9")])
        before = (ru_totals(self.e.db), store.meta_get(self.e.db, "ru_hi"))
        orig, calls = self.e._one, []

        def boom(x):
            calls.append(x)
            if len(calls) == 3:
                raise RuntimeError("disk")
            return orig(x)
        self.e._one = boom
        with self.assertRaises(RuntimeError):
            self.e.ingest([ev("auth.failed", src="45.9.9.8"), ev("file.read", src="45.9.9.7"), ev("tcp.connect")])
        self.e._one = orig
        self.assertEqual((ru_totals(self.e.db), store.meta_get(self.e.db, "ru_hi")), before)
        self.e.ingest([ev("tcp.connect", src="45.9.9.6")])                     # the next batch counts normally
        self.assertEqual(sum(v[1] for v in ru_totals(self.e.db)[0].values()),
                         self.e.db.execute("SELECT COUNT(*) FROM events").fetchone()[0])

    def test_rollup_error_never_loses_the_events(self):
        logs = []
        self.e.ru_state.log = lambda *a, **k: logs.append(a[0])
        self.e.db.execute("DROP TABLE ru_pair_h")      # RC-63: ru_pair_d is not written per commit any more
        self.e.ingest([ev("auth.failed", src="45.9.9.9")])
        self.assertEqual(self.e.db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)
        self.assertEqual(self.e.db.execute("SELECT COUNT(*) FROM ru_hour").fetchone()[0], 0)   # savepoint rolled back
        self.assertTrue(logs and "rollup update failed" in logs[0])

    def test_watchdog_alert_is_counted(self):
        s = {"name": "FS01", "role": "windows-file-server", "ip": "172.30.0.21"}
        self.e._sensor_alert(s, "sensor.offline", "Sensor FS01 stopped reporting")
        r = self.e.db.execute("SELECT n, stored FROM ru_hour WHERE type='sensor.offline'").fetchone()
        self.assertEqual(tuple(r), (1, 1))
        self.assertEqual(store.meta_get(self.e.db, "ru_hi"), self.e.db.execute("SELECT MAX(id) FROM events").fetchone()[0])


class TestNormalisation(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.db.row_factory = sqlite3.Row
        rollup.init_schema(self.db)

    def test_10k_random_types_fold_to_other(self):
        rng = random.Random(1)
        acc = rollup.Acc()
        for i in range(10000):
            t = "".join(rng.choice("abcdefghij.") for _ in range(rng.randint(1, 40)))
            acc.add({"ts": now_iso(), "sensor": "WEB01", "type": t, "src_ip": "45.1.1.1"}, 2, True)
        acc.add({"ts": now_iso(), "sensor": "WEB01", "type": "auth.failed", "src_ip": "45.1.1.1"}, 3, True)
        acc.add({"ts": now_iso(), "sensor": "WEB01", "type": "sensor.sampled", "data": {}}, 0, True)
        acc.flush(self.db)
        types = {r[0]: r[1] for r in self.db.execute("SELECT type, SUM(n) FROM ru_hour GROUP BY type")}
        self.assertEqual(types, {"other": 10000, "auth.failed": 1, "sensor.sampled": 1})
        self.assertIn("auth.failed", rollup.KNOWN_TYPES)
        self.assertNotIn("abc", rollup.KNOWN_TYPES)

    def test_hostile_dimensions_are_bounded(self):
        acc = rollup.Acc()
        acc.add({"ts": "garbage", "sensor": "S" * 500, "type": 7, "src_ip": "x" * 5000, "proto": "p" * 900,
                 "data": {"token": "t" * 900}}, 99, True)
        acc.add({"ts": now_iso(), "sensor": None, "type": "canary.hit", "src_ip": ["1.2.3.4"],
                 "data": {"token": "t" * 900}}, 5, True)
        acc.flush(self.db)
        r = self.db.execute("SELECT sensor, type, level FROM ru_hour ORDER BY type").fetchall()
        self.assertEqual([tuple(x) for x in r], [("", "canary.hit", 5), ("S" * 64, "other", 0)])
        self.assertEqual({x[0] for x in self.db.execute("SELECT src_ip FROM ru_pair_h")}, {rollup.INVALID})
        self.assertEqual(self.db.execute("SELECT MAX(LENGTH(token)) FROM bait_use").fetchone()[0], rollup.TOKEN_MAX)
        self.assertEqual(rollup.proto_names(rollup.proto_bit("p" * 900)), "other")


class TestFoldCap(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.db.row_factory = sqlite3.Row
        rollup.init_schema(self.db)

    def test_30k_spoofed_sources_and_one_l4(self):
        logs = []
        st = rollup.State(log=lambda *a, **k: logs.append(a[0]))
        ts = now_iso()
        for b in range(30):
            acc = rollup.Acc(st)
            for i in range(1000):
                n = b * 1000 + i
                acc.add({"ts": ts, "sensor": "WEB01", "type": "tcp.connect", "proto": "http",
                         "src_ip": "11.%d.%d.%d" % (n >> 16, (n >> 8) & 255, n & 255)}, 1 + (i % 2), True)
            if b == 29:
                acc.add({"ts": ts, "sensor": "WEB01", "type": "file.read", "proto": "smb", "src_ip": "203.0.113.66"},
                        4, True)
            self.db.execute("BEGIN")
            acc.flush(self.db)
            self.db.execute("COMMIT")
        kept = self.db.execute("SELECT COUNT(*) FROM ru_pair_h WHERE src_ip NOT GLOB '[*]*' AND max_level<4").fetchone()[0]
        self.assertLessEqual(kept, rollup.PAIR_CAP_H)
        fold = self.db.execute("SELECT n, folded FROM ru_pair_h WHERE src_ip='*'").fetchone()
        self.assertEqual(fold["n"] + kept, 30000)                                    # nothing lost: folded, counted
        self.assertEqual(fold["folded"], 30000 - kept)
        self.assertEqual(self.db.execute("SELECT SUM(n) FROM ru_pair_d").fetchone()[0], 30001)
        now = time.time()
        rows, truncated, folded = rollup.sources(self.db, int(now - 86400), now, 1, limit=5000)
        self.assertEqual(rows[0]["src_ip"], "203.0.113.66")                         # the L4 is on the map ...
        self.assertTrue(truncated)                                                   # ... even with 20k on it
        self.assertEqual(folded["pairs"], 30000 - kept)
        prs, _t, _f = rollup.pairs(self.db, int(now - 86400), now, 4)
        self.assertEqual([(r["src_ip"], r["lvl"], r["protos"]) for r in prs], [("203.0.113.66", 4, "smb")])
        self.assertFalse(logs)                                                       # hard cap not reached

    def test_hard_cap_folds_l3_but_never_l4_or_honeytoken(self):
        st = rollup.State(log=lambda *a, **k: None)
        h = rollup.ts_hour(now_iso())
        st.pair_n[h] = rollup.PAIR_HARD_H
        acc = rollup.Acc(st)
        ts = now_iso()
        acc.add({"ts": ts, "sensor": "WEB01", "type": "auth.failed", "src_ip": "45.3.3.3"}, 3, True)
        acc.add({"ts": ts, "sensor": "WEB01", "type": "file.read", "src_ip": "45.4.4.4"}, 4, True)
        acc.add({"ts": ts, "sensor": "WEB01", "type": "honeytoken.attempt", "src_ip": "45.5.5.5"}, 3, True)
        acc.flush(self.db)
        keys = {r[0] for r in self.db.execute("SELECT src_ip FROM ru_pair_h")}
        self.assertEqual(keys, {"*", "45.4.4.4", "45.5.5.5"})


class TestBackfill(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = mkcfg(self.tmp.name)
        self.path = os.path.join(self.tmp.name, "old.db")
        c = sqlite3.connect(self.path)                       # a 1.0.1 database: events only, no rollups
        c.executescript(SCHEMA)
        rng = random.Random(7)
        toks = list(self.cfg["tokens"])
        rows = []
        for i in range(4500):
            age = rng.randint(0, 3 * 86400)
            ts = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(time.time() - age))
            t = rng.choice(TYPES + ["honeytoken.used"])
            data = {"token": rng.choice(toks)} if t == "honeytoken.used" else {"x": "y" * rng.randint(0, 50)}
            rows.append((ts, rng.choice(["FS01", "WEB01", None]), "r", "172.30.0.21",
                         rng.choice(PUBLIC + ["10.1.1.1", None, "bad"]), 1, 80, rng.choice(["smb", "http", None]), t,
                         None, rng.choice([1, 2, 3, 5]), json.dumps(data), None, rng.choice([0, 0, 0, 1])))
        rows.sort(key=lambda r: r[0])                        # ids grow with time, as in a real table
        c.executemany("INSERT INTO events(ts,sensor,role,sensor_ip,src_ip,src_port,dst_port,proto,type,session,level,"
                      "data,incident_id,allowlisted) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        c.commit()
        c.close()

    def tearDown(self):
        self.tmp.cleanup()

    def check_exact(self, e):
        raw_h, raw_p = raw_totals(e.db)
        ru_h, ru_p, _ = ru_totals(e.db)
        self.assertEqual({k: v[0] for k, v in ru_h.items()}, raw_h)
        self.assertEqual({k: v[0] for k, v in ru_h.items()}, {k: v[1] for k, v in ru_h.items()})
        self.assertEqual(ru_p, raw_p)

    def test_backfill_with_live_ingest_and_restart_is_exact(self):
        e = Engine(self.cfg, self.path)
        hi0 = e.db.execute("SELECT MAX(id) FROM events").fetchone()[0]
        self.assertEqual(store.meta_get(e.db, "walk"), [[1, hi0]])
        self.assertEqual(store.meta_get(e.db, "ru_hi"), hi0)
        self.assertIsNotNone(e.summary()["rebuilding"])
        rng = random.Random(9)
        self.assertTrue(e.walk.step())
        e.ingest(rand_events(rng, 40))                       # live ingest between walk steps
        e.db.close()
        e = Engine(self.cfg, self.path)                      # restart mid-walk (kill -9 between two commits)
        self.assertEqual(len(store.meta_get(e.db, "walk")), 1)
        while e.walk.step():
            e.ingest(rand_events(rng, 15))
        self.assertEqual(store.meta_get(e.db, "walk"), [])
        self.assertIsNone(e.summary()["rebuilding"])
        self.check_exact(e)
        # the 1.0.1 console runs again after a rollback and stores rows without rollups; the next start backfills
        e.db.execute("INSERT INTO events(ts, sensor, src_ip, type, level, data, allowlisted) "
                      "VALUES(?, 'FS01', '45.1.1.1', 'auth.failed', 3, '{}', 0)", (now_iso(),))
        e.db.close()
        e = Engine(self.cfg, self.path)
        hi = e.db.execute("SELECT MAX(id) FROM events").fetchone()[0]
        self.assertEqual(store.meta_get(e.db, "walk"), [[hi, hi]])
        while e.walk.step():
            pass
        self.check_exact(e)
        e.db.close()

    def test_backfill_skips_rows_past_the_rollup_retention(self):
        e = Engine(self.cfg, self.path)
        e.cfg["console"]["retention"] = {"events": 3, "incidents": 3}
        old = "2001-01-01T00:00:00.000Z"
        rows = [{"id": 1, "ts": old, "sensor": "FS01", "type": "auth.failed", "level": 3, "src_ip": "45.1.1.1",
                 "proto": "smb", "allowlisted": 0, "data": None}]
        d = rollup.backfill_delta(rows, e.ru_cuts())
        self.assertTrue(d.empty() and d.old_only)
        h2 = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(time.time() - 60 * 3600))
        d = rollup.backfill_delta([dict(rows[0], ts=h2)], e.ru_cuts())
        self.assertEqual(d.totals(), 1)
        self.assertEqual([len(v) for v in d.pairs.values()], [7])                 # daily row only (> 49 h old)
        e.db.close()

    def test_walk_reads_data_only_where_needed(self):
        import inspect
        if "cols" not in inspect.signature(store.Walk.register).parameters:
            self.skipTest("this store walk reads every column (no cols argument)")
        e = Engine(self.cfg, self.path)
        _o, seen = None, []
        e.db.set_trace_callback(seen.append)
        e.walk.step()
        e.db.set_trace_callback(None)
        q = [x for x in seen if re.search(r"FROM events WHERE id\s*>=", x)]
        self.assertEqual(len(q), 1)
        self.assertIn("CASE WHEN type IN", q[0])
        e.db.close()


class TestConsumers(Base):
    def test_summary_reads_no_events_for_24h_and_longer(self):
        toks = list(self.cfg["tokens"])
        self.e.ingest([ev("auth.failed", src="45.2.2.2"), ev("honeytoken.used", src="45.2.2.3", token=toks[0],
                                                             username="u", success=True)])
        for h in (24, 168, 720):
            s, seen = self.trace(lambda: self.e.summary(h))
            self.assertFalse([x for x in seen if re.search(r"\bFROM events\b", x)], (h, seen))
            self.assertEqual(s["events"], self.e.db.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            self.assertEqual(s["honeytokens_used"], [toks[0]])
            self.assertEqual(s["attackers"], 2)
            self.assertIsNone(s["rebuilding"])
        s, seen = self.trace(lambda: self.e.summary(1))                 # sub-hour/1 h: raw rows on the ts index
        self.assertTrue([x for x in seen if "FROM events WHERE ts>=" in x])
        plan = " ".join(r[3] for r in self.e.db.execute("EXPLAIN QUERY PLAN SELECT COUNT(*) FROM events WHERE ts>=?",
                                                       ("x",)))
        self.assertIn("COVERING INDEX ev_ts", plan)

    def test_tokens_reads_no_events(self):
        toks = list(self.cfg["tokens"])
        self.e.ingest([ev("honeytoken.used", src="45.2.2.3", token=toks[0], username="u", success=True),
                       ev("honeytoken.used", src="172.30.0.5", token=toks[1], username="u", success=True),  # allow-listed
                       ev("honeytoken.used", src="45.2.2.4", token=toks[0], username="u", success=False)])
        out, seen = self.trace(self.e.tokens)
        self.assertFalse([x for x in seen if re.search(r"\bFROM events\b", x)], seen)
        by = {t["id"]: t for t in out}
        raw = self.e.db.execute("SELECT COUNT(*) FROM events WHERE type='honeytoken.used' AND level>=5 AND "
                                "data LIKE ?", ('%' + toks[0] + '%',)).fetchone()[0]
        self.assertEqual((by[toks[0]]["hits"], by[toks[0]]["attempts"], by[toks[0]]["sources"]),
                         (raw, 2, ["45.2.2.3", "45.2.2.4"]))
        self.assertEqual(by[toks[1]]["hits"], 1)                             # allow-listed use still shown here ...
        used, seen = self.trace(lambda: self.e.tokens_used(self.e._since(24)))
        self.assertNotIn(toks[1], used)                                      # ... but not in the KPI (1.0.1 rule)
        self.assertFalse([x for x in seen if re.search(r"\bFROM events\b", x)], seen)

    def test_graph_and_worldmap_from_pairs(self):
        self.e.ingest([ev("auth.failed", src="45.6.6.6", sensor="WEB01", proto="ssh"),
                       ev("smb.negotiate", src="172.30.0.50"), ev("file.read", src="172.30.0.50", proto="smb")])
        (g, seen) = self.trace(lambda: self.e.graph(24, 1, "all"))
        self.assertFalse([x for x in seen if re.search(r"\bFROM events\b", x)], seen)
        e = {(x["from"], x["to"]): x for x in g["edges"] if "level" in x}
        self.assertEqual((e[("h:172.30.0.50", "s:FS01")]["count"], e[("h:172.30.0.50", "s:FS01")]["level"]), (2, 4))
        self.assertEqual(e[("h:45.6.6.6", "s:WEB01")]["protos"], "ssh")
        self.assertEqual((g["folded"], g["folded_events"]), (0, 0))         # numbers (the UI notice reads them)
        self.assertIn("rebuilding", g)
        w = self.e.worldmap(168, 1)
        self.assertEqual([(p["ip"], p["count"], p["sensors"]) for p in w["points"]], [("45.6.6.6", 1, ["WEB01"])])
        self.assertEqual((w["folded"], w["folded_events"]), (0, 0))
        self.assertEqual([x["sensor"] for x in self.e.attack_path("172.30.0.50")], ["FS01"])
        self.assertEqual(self.e.attack_path("172.30.0.50", hours=24)[0]["lvl"], 4)
        q, seen = self.trace(lambda: self.e.attack_path("172.30.0.50"))
        self.assertFalse([x for x in seen if re.search(r"\bFROM events\b", x)], seen)

    def test_attack_path_plan_uses_primary_key_seeks(self):
        for t, b in (("ru_pair_d", "d"), ("ru_pair_h", "h")):
            plan = " ".join(r[3] for r in self.e.db.execute(
                f"EXPLAIN QUERY PLAN SELECT sensor FROM {t} WHERE {b} IN (1,2,3) AND src_ip=?", ("x",)))
            self.assertIn("PRIMARY KEY", plan)
            self.assertNotIn("SCAN", plan)

    def test_worldmap_notice_counts_sources_from_pairs(self):
        self.e.ingest([ev("smb.negotiate", src="172.30.0.50")])
        n = self.e._worldmap_notice([], "2000-01-01T00:00:00Z")
        self.assertEqual(n["internal_sources"], 1)

    def test_purge_one_statement_per_call(self):
        st = self.e.ru_state
        acc = rollup.Acc(st)
        old = "2001-01-01T10:00:00.000Z"
        for i in range(12):
            acc.add({"ts": old, "sensor": "FS01", "type": "auth.failed", "src_ip": "45.0.0.%d" % i}, 3, True)
        acc.add({"ts": now_iso(), "sensor": "FS01", "type": "auth.failed", "src_ip": "45.0.1.1"}, 3, True)
        with self.e.lock:
            acc.flush(self.e.db)
        cuts = self.e.ru_cuts()
        seen, total = [], 0
        self.e.db.set_trace_callback(seen.append)
        while True:
            seen.clear()
            with self.e.lock:
                k = rollup.purge(self.e.db, cuts, 5)
            self.assertLessEqual(len([x for x in seen if x.startswith("DELETE") and "LIMIT 5" in x]), 4)
            self.assertLessEqual(k, 5)
            if not k:
                break
            total += k
        self.e.db.set_trace_callback(None)
        self.assertEqual(total, 12 + 1 + 12)                         # ru_pair_h 12, ru_hour 1, ru_pair_d 12
        left = {t: self.e.db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in rollup.TABLES}
        # RC-63 F4: the current hour reaches ru_pair_d by the hourly compaction, not at once
        self.assertEqual(left, {"ru_hour": 1, "ru_pair_h": 1, "ru_pair_d": 0, "bait_use": 0})

    def test_memo_ttl_and_value_cap(self):
        self.assertEqual((Engine.map_ttl(24), Engine.map_ttl(168), Engine.map_ttl(720)), (5.0, 60.0, 300.0))
        calls = []
        big = {"x": "y" * (Engine.MEMO_VALUE_MAX + 10)}
        for _ in range(2):
            self.e.memo(("big",), lambda: calls.append(1) or big)
        self.assertEqual(len(calls), 2)                              # served, never kept
        for _ in range(2):
            self.e.memo(("small",), lambda: calls.append(1) or {"a": 1}, 60)
        self.assertEqual(len(calls), 3)

    def test_api_summary_is_memoised(self):
        from rpot.console.app import create_app
        app = create_app(self.cfg, self.path)
        c = app.test_client()
        self.assertIn(c.post("/login", data={"token": "at"}).status_code, (302, 303))
        n = []
        orig = app.engine.summary_counts                             # RC-64: the API reads the range part here
        app.engine.summary_counts = lambda h: n.append(h) or orig(h)
        for q in ("24", "24", "20", "168"):
            r = c.get("/api/summary?hours=" + q)
            self.assertEqual(r.status_code, 200, r.data[:200])
            self.assertEqual(r.get_json()["edition"], "community")
        self.assertEqual(n, [24, 168])                               # hours rounded up to a preset, one computation
        app.engine.db.close()


class TestNoEnterpriseLeak(unittest.TestCase):
    def test_rollup_and_store_carry_no_ee_only_terms(self):
        bad = re.compile(r"licens|evstore|fts|MATCH|ev_keep|segment|beacon_noise|ru_top_h|ru_vol_h|incident_tech|"
                         r"settings\.|S\.define|audit\(|techniques|EE-\d")
        for f in ("rollup.py", "store.py"):
            with open(os.path.join(REPO, "rpot", "console", f)) as fh:
                hits = [ln for ln in fh if bad.search(ln)]
            self.assertEqual(hits, [], f)


if __name__ == "__main__":
    unittest.main()
