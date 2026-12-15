"""RC-59 (security review 1.0.2 M2 + L1, D-247).

M2: the retention clock guard compares the wall clock with the kernel boot clock (boot id + CLOCK_BOOTTIME). The
reviewer's two-step jump (+12 d, then +400 d) is refused, a pause never resumes by itself, the incident cut is guarded
too, restarts are handled, and the first purge after the update still runs.
L1: incident / alert record / event ids are never handed out again after a purge (ce_meta hi_<table>)."""
import os
import sqlite3
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rpot.console import store  # noqa: E402
from test_ce102_retention import Base, R, DAY  # noqa: E402
from test_unit import ev  # noqa: E402


class Boot:
    """Fake kernel boot clock: (boot id, seconds since boot)."""

    def __init__(self, bid="boot-1", t=1000.0):
        self.bid, self.t = bid, t

    def __call__(self):
        return self.bid, self.t

    def tick(self, sec):
        self.t += sec

    def reboot(self, bid, uptime):
        self.bid, self.t = bid, uptime


class ClockBase(Base):
    def setUp(self):
        super().setUp()
        self.boot = Boot()

    def go(self, wall, elapsed=0.0, **kw):
        """purge_step at wall clock `wall` after `elapsed` s of real time (boot clock)."""
        self.boot.tick(elapsed)
        return R.purge_step(self.e, wall, boot=self.boot, **kw)

    def history(self):
        for d in range(29, -1, -1):                  # 30 days x 200 events, as the reviewer's PoC
            self.add_events(d + 0.5, 200)
        return self.add_incident(10, 3)

    def paused_incidents(self):
        return self.n("incidents", "subject = ?", R.MANAGER_SUBJECT)


class TestClockJumpRegression(ClockBase):
    def test_reviewer_poc_two_step_jump(self):
        """test_clockjump_poc.py (security review M2), same sequence incl. the reset of ce_meta purge. Before the fix:
        step 1 deleted 2,400 events unpaused and step 2 deleted the rest plus the L3 incident."""
        iid = self.history()
        total = self.n("events")
        self.assertFalse(R.purge_step(self.e, self.now)["paused"])
        self.assertTrue(R.purge_step(self.e, self.now + 400 * DAY)["paused"])
        R.store.meta_set(self.e.db, "purge", {"last_frac": 0.0})      # the PoC's "calm state" reset
        r1 = R.purge_step(self.e, self.now + 12 * DAY)
        self.assertTrue(r1["paused"])
        self.assertEqual(r1["rows"], 0)
        r2 = R.purge_step(self.e, self.now + 400 * DAY)
        self.assertTrue(r2["paused"])
        self.assertEqual(self.n("events"), total)
        self.assertEqual(self.n("incidents", "id=?", iid), 1)

    def test_two_step_without_reset(self):
        iid = self.history()
        total = self.n("events")
        self.assertFalse(self.go(self.now)["paused"])
        self.assertTrue(self.go(self.now + 12 * DAY, 60)["paused"])         # +12 d in one minute: refused
        self.assertTrue(self.go(self.now + 400 * DAY, 60)["paused"])
        self.assertEqual((self.n("events"), self.n("incidents", "id=?", iid)), (total, 1))
        self.assertEqual(self.paused_incidents(), 1)
        inc = self.sql("SELECT level, title, note FROM incidents WHERE subject = ?", R.MANAGER_SUBJECT)[0]
        self.assertEqual(inc[0], 4)
        self.assertIn("Retention paused", inc[1])
        self.assertIn("more than the time that really passed", inc[2])
        self.assertIn("install.sh retention --resume", inc[2])

    def test_small_steps_add_up(self):
        self.history()
        total = self.n("events")
        self.assertFalse(self.go(self.now)["paused"])
        wall = self.now
        for _ in range(3):                                   # +0.5 d per 15 min run: fine twice, then over the slack
            wall += 0.5 * DAY
            r = self.go(wall, 900)
        self.assertTrue(r["paused"])
        self.assertLessEqual(total - self.n("events"), 400)        # at most the 1 day slack's worth (200 / day) went

    def test_real_time_passing_purges_normally(self):
        self.history()
        self.assertFalse(self.go(self.now)["paused"])
        before = self.n("events")
        r = self.go(self.now + 5 * DAY, 5 * DAY + 30)           # 5 real days later
        self.assertFalse(r["paused"])
        self.assertEqual(before - self.n("events"), 1000)          # the 5 oldest days
        r = self.go(self.now + 5.9 * DAY, 0.1 * DAY)              # NTP step of +0.8 d: inside the slack
        self.assertFalse(r["paused"])

    def test_clock_back_never_resumes_by_itself(self):
        self.history()
        total = self.n("events")
        self.go(self.now)
        self.assertTrue(self.go(self.now + 400 * DAY, 60)["paused"])
        for wall in (self.now + 12 * DAY, self.now, self.now + 1):            # "clock back to normal"
            self.assertTrue(self.go(wall, 60)["paused"])
        self.assertEqual(self.n("events"), total)
        self.assertEqual(self.paused_incidents(), 1)
        self.assertTrue(self.e.purge_state()["paused"])

    def test_resume_by_operator_then_guarded_again(self):
        self.history()
        self.go(self.now)
        self.assertTrue(self.go(self.now + 40 * DAY, 60)["paused"])
        self.e.cfg["console"]["retention"] = {"events": 30, "resume": int(self.now)}
        r = self.go(self.now + 40 * DAY, 60)                     # install.sh retention --resume: purge now
        self.assertFalse(r["paused"])
        self.assertEqual(self.n("events"), 0)
        self.assertTrue(self.go(self.now + 80 * DAY, 60)["paused"])   # the next jump is checked against it

    def test_resume_after_an_earlier_resume_made_with_a_wrong_clock(self):
        self.history()
        self.go(self.now)
        self.assertTrue(self.go(self.now + 40 * DAY, 60)["paused"])
        self.e.cfg["console"]["retention"] = {"events": 30, "resume": int(self.now + 400 * DAY)}   # clock was ahead
        self.assertFalse(self.go(self.now + 40 * DAY, 60)["paused"])
        self.assertTrue(self.go(self.now + 80 * DAY, 60)["paused"])
        self.e.cfg["console"]["retention"] = {"events": 30, "resume": int(self.now + 80 * DAY)}    # smaller, but new
        self.assertFalse(self.go(self.now + 80 * DAY, 60)["paused"])

    def test_policy_change_resumes(self):
        self.history()
        self.go(self.now)
        self.assertTrue(self.go(self.now + 40 * DAY, 60)["paused"])
        self.e.retention = R.Policy(60, 90, 365)                  # install.sh retention --events-days 60
        self.assertFalse(self.go(self.now + 40 * DAY, 60)["paused"])

    def test_incident_cut_is_guarded(self):
        """No events at all (so the old events fraction rule saw 0 %): a jump still keeps the L3+ incidents."""
        old = [self.add_incident(300, 3, src=f"45.3.0.{i}") for i in range(5)]
        self.go(self.now)
        r = self.go(self.now + 100 * DAY, 60)
        self.assertTrue(r["paused"])
        self.assertEqual(self.n("incidents", f"id IN ({','.join('?' * 5)})", *old), 5)

    def test_first_purge_after_update_still_runs(self):
        self.add_events(60, 700)                                  # 1.0.1 install, 70 % past the new 30 d retention
        self.add_events(5, 300)
        self.add_incident(500, 3, src="45.4.0.1")
        r = self.go(self.now)
        self.assertFalse(r["paused"])
        self.assertEqual(self.n("events"), 300)
        self.assertEqual(self.n("incidents", "src_ip = ?", "45.4.0.1"), 0)
        self.assertIsNotNone(store.meta_get(self.e.db, R.CLOCK_KEY))


class TestRestart(ClockBase):
    def test_console_restart_same_boot(self):
        self.history()
        self.go(self.now)
        self.assertTrue(self.go(self.now + 12 * DAY, 120)["paused"])     # the boot clock is the host's: same boot

    def test_short_reboot_purges_normally(self):
        self.history()
        self.go(self.now)
        self.boot.reboot("boot-2", 300.0)
        r = self.go(self.now + 6 * 3600 + 600)                    # down 10 min, up 5 min
        self.assertFalse(r["paused"])
        self.boot.tick(60)
        self.assertTrue(self.go(self.now + 20 * DAY)["paused"])  # then same-boot rules again

    def test_reboot_with_big_jump_pauses(self):
        iid = self.history()
        total = self.n("events")
        self.go(self.now)
        self.boot.reboot("boot-2", 300.0)
        r = self.go(self.now + 400 * DAY)
        self.assertTrue(r["paused"])
        self.assertEqual((self.n("events"), self.n("incidents", "id=?", iid)), (total, 1))
        note = self.sql("SELECT note FROM incidents WHERE subject = ?", R.MANAGER_SUBJECT)[0][0]
        self.assertIn("after a restart", note)

    def test_reboot_incident_cut_guarded(self):
        old = [self.add_incident(300, 3, src=f"45.5.0.{i}") for i in range(4)]
        self.add_incident(10, 3, src="45.5.1.1")
        self.go(self.now)
        self.boot.reboot("boot-2", 300.0)
        self.assertTrue(self.go(self.now + 100 * DAY)["paused"])  # 4 of 5 L3+ incidents only through the jump
        self.assertEqual(self.n("incidents", f"id IN ({','.join('?' * 4)})", *old), 4)

    def test_long_legitimate_downtime_under_half_purges(self):
        self.history()
        self.go(self.now)
        self.boot.reboot("boot-2", 300.0)
        r = self.go(self.now + 10 * DAY)                          # off for 10 days: a third of the events go
        self.assertFalse(r["paused"])
        self.assertEqual(self.n("events"), 4000)

    def test_walk_without_inc_lvl(self):
        self.sql("DROP INDEX IF EXISTS inc_lvl")
        old = [self.add_incident(300, 3, src=f"45.6.0.{i}") for i in range(3)]
        self.go(self.now)
        self.boot.reboot("boot-2", 300.0)
        self.assertTrue(self.go(self.now + 100 * DAY)["paused"])
        self.assertEqual(self.n("incidents", f"id IN ({','.join('?' * 3)})", *old), 3)

    def test_boot_clock_reads_the_kernel(self):
        bid, t = R.boot_clock()
        self.assertIsInstance(t, float)
        self.assertGreater(t, 0)
        self.assertTrue(bid is None or (isinstance(bid, str) and len(bid) <= 40))


class TestIdsNotReused(Base):
    def l3(self, src):
        self.e.ingest([ev("smb.tree", src=src, share="Finance")])
        return self.sql("SELECT MAX(id) FROM incidents WHERE src_ip = ?", src)[0][0]

    def test_reviewer_poc_incident_id(self):
        """test_idreuse_poc.py (security review L1): the newest incident (untouched L2, 40 d old) is purged; the next
        incident must not get its id."""
        self.add_incident(5, 3, src="45.9.9.1")
        old = self.add_incident(40, 2, src="45.9.9.2")
        self.add_events(45, 10)
        self.add_events(1, 10)
        R.purge_step(self.e, self.now)
        self.assertEqual(self.n("incidents", "id=?", old), 0)
        new = self.l3("203.0.113.7")
        self.assertGreater(new, old)
        self.assertEqual(store.meta_get(self.e.db, "hi_incidents"), old)

    def test_alert_record_and_event_ids(self):
        iid = self.l3("203.0.113.8")
        ar = self.sql("SELECT MAX(id) FROM alert_records")[0][0]
        ev_hi = self.sql("SELECT MAX(id) FROM events")[0][0]
        self.sql("UPDATE events SET ts = ? WHERE incident_id = ?", R.iso(self.now - 400 * DAY), iid)
        self.sql("UPDATE alert_records SET ts = ?", R.iso(self.now - 400 * DAY))
        self.sql("UPDATE incidents SET last_ts = ?, first_ts = ?", R.iso(self.now - 400 * DAY), R.iso(self.now - 401 * DAY))
        R.purge_step(self.e, self.now)
        self.assertEqual((self.n("events"), self.n("alert_records"), self.n("incidents")), (0, 0, 0))
        self.l3("203.0.113.9")
        self.assertGreater(self.sql("SELECT MIN(id) FROM alert_records")[0][0], ar)
        self.assertGreater(self.sql("SELECT MIN(id) FROM events")[0][0], ev_hi)
        self.assertGreater(self.sql("SELECT MIN(id) FROM incidents")[0][0], iid)

    def test_batch_ids_stay_consecutive_and_unique(self):
        self.add_events(45, 5)
        hi = self.sql("SELECT MAX(id) FROM events")[0][0]
        R.purge_step(self.e, self.now)
        self.e.ingest([ev("tcp.connect", src="45.7.0.%d" % i) for i in range(20)])
        ids = [r[0] for r in self.sql("SELECT id FROM events ORDER BY id")]
        self.assertEqual(ids, list(range(hi + 1, hi + 21)))

    def test_no_rebuild_and_1_0_1_compatible(self):
        """No AUTOINCREMENT / table rebuild: the schema text is unchanged, no sqlite_sequence; the mark is two O(1)
        probes. A 1.0.1 console (plain INSERT without id) keeps working on the same file after a rollback."""
        self.add_incident(40, 2, src="45.9.9.2")
        R.purge_step(self.e, self.now)
        sch = self.sql("SELECT sql FROM sqlite_master WHERE name IN ('events','incidents','alert_records')")
        self.assertFalse(any("AUTOINCREMENT" in r[0].upper() for r in sch))
        self.assertEqual(self.n("sqlite_master", "name = 'sqlite_sequence'"), 0)
        c = sqlite3.connect(self.path, isolation_level=None)
        c.execute("INSERT INTO incidents(src_ip, first_ts, last_ts, level, title, sensors, count) "
                  "VALUES('45.1.1.1', 'x', 'x', 1, 't', '[]', 1)")
        c.close()

    def test_next_id_probes(self):
        db = self.e.db
        self.assertIsNone(store.next_id(db, "events"))           # no mark: SQLite's own id
        self.add_events(1, 3)
        store.raise_hi(db, "events")
        self.assertIsNone(store.next_id(db, "events"))           # newest row still there: MAX(id) + 1 is fine
        self.sql("DELETE FROM events WHERE id = 3")
        self.assertEqual(store.next_id(db, "events"), 4)
        self.sql("DELETE FROM events")
        self.assertEqual(store.next_id(db, "events"), 4)
        with self.assertRaises(ValueError):
            store.next_id(db, "hosts")

    def test_bad_mark_is_reset(self):
        self.sql("INSERT INTO ce_meta(k, v) VALUES('hi_incidents', '\"x\"')")
        with mock.patch("builtins.print"):
            self.assertIsNone(store.next_id(self.e.db, "incidents"))


if __name__ == "__main__":
    unittest.main()
