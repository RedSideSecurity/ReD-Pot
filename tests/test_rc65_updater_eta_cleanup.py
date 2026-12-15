"""RC-65 (QA RC-57 M2 + L3, D-259): a realistic map-history rebuild estimate after an update from 1.0.0 / 1.0.1, its
progress (walk samples -> /api/summary, UI banner, console log), and the update backups a failed attempt leaves.

The update-flow cases (real sqlite backup, stubbed host) are in test_ce102_w7_updater.TestUpdateFlow; this file has
the model, the console side and the clean-up rules on their own."""
import contextlib
import io
import os
import re
import sys
import tempfile
import types
import unittest
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "installer"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import redpot_install as R  # noqa: E402
from rpot.console import store  # noqa: E402
from test_ce102_store import Tmp, count_consumer, counts_table, make_101_db  # noqa: E402
from test_ce102_reads import Base  # noqa: E402

ANSI = re.compile(r"\x1b\[[0-9;]*m")
LAB_EVENTS, LAB_BYTES, LAB_MIN = 9_890_000, 3_370_000_000, 38.9      # QA RC-57 A10: measured rebuild on the lab VM


def text_of(fn, *a, **k):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        fn(*a, **k)
    return ANSI.sub("", buf.getvalue())


# ----------------------------------------------------------------------------- M2: the estimate
class TestRebuildModel(unittest.TestCase):
    def test_lab_vm_measurement_is_inside_expected_and_upper_bound(self):
        exp, up = R.rebuild_eta(LAB_EVENTS)
        self.assertLess(abs(exp / 60 - LAB_MIN) / LAB_MIN, 0.25, exp / 60)    # expected within 25 % of the measurement
        self.assertGreaterEqual(up, 2 * exp)                                 # busy-server bound well above it
        self.assertGreater(up / 60, LAB_MIN)

    def test_size_only_gives_the_same_order(self):
        n = R.rebuild_events(LAB_BYTES)
        self.assertLess(abs(n - LAB_EVENTS) / LAB_EVENTS, 0.05)
        self.assertGreaterEqual(R._rebuild_minutes(LAB_BYTES), 35)             # was "about 3 min" (QA M2)
        self.assertEqual(R._rebuild_minutes(0), 1)

    def test_scales_linearly(self):
        a, b = R.rebuild_eta(1_000_000), R.rebuild_eta(10_000_000)
        self.assertAlmostEqual((b[0] - R.REBUILD_FIXED_S) / (a[0] - R.REBUILD_FIXED_S), 10.0)
        self.assertEqual(R.rebuild_eta(None), (R.REBUILD_FIXED_S, R.REBUILD_FIXED_S))

    def test_probe_beats_size_and_skips_what_the_first_purge_deletes(self):
        pr = {"total": 6_800_000, "old": {30: 2_600_000, 90: 0}, "oldest": None, "method": "index"}
        self.assertEqual(R.rebuild_events(LAB_BYTES, pr, 30), 4_200_000)
        self.assertEqual(R.rebuild_events(LAB_BYTES, pr, 90), 6_800_000)
        self.assertEqual(R.rebuild_events(LAB_BYTES, pr, None), 6_800_000)
        pr["old"][30] = None                                                  # no estimate for the cut: count all
        self.assertEqual(R.rebuild_events(None, pr, 30), 6_800_000)
        self.assertIsNone(R.rebuild_events(None, None, 30))
        self.assertEqual(R.rebuild_events(LAB_BYTES, {"total": "x"}), R.rebuild_events(LAB_BYTES))

    def test_text_lab_vm(self):
        t = R.rebuild_text(LAB_BYTES)
        self.assertRegex(t, r"~9\.9M events, about 4\d min \(up to 1 h 5\d min while the server is busy\)")
        self.assertNotIn("about 3 min", t)
        self.assertIn(R.REBUILD_LOG_HINT, t)
        self.assertIn("the banner in the web UI", t)

    def test_text_small_and_unknown(self):
        t = R.rebuild_text(None, {"total": 300, "old": {}}, 30)
        self.assertIn("~300 events, about 1 min.", t)
        self.assertNotIn("up to", t)                                          # no bound when it adds < 2 min
        self.assertNotIn("events, about", R.rebuild_text())
        self.assertIn("in the background: about 1 min.", R.rebuild_text(None, {"total": 0, "old": {}}))
        self.assertIn(R.REBUILD_LOG_HINT, R.rebuild_text())


# ----------------------------------------------------------------------------- M2: progress in the console
class TestWalkProgress(Tmp):
    def setUp(self):
        super().setUp()
        make_101_db(self.path, events=5000)
        self.e = self.shared()
        self.plan = store.init(self.e.db)
        counts_table(self.e.db)
        self.t = [0.0]
        self.w = store.Walk(self.e, self.plan, clock=lambda: self.t[0], sleep=lambda s: None)
        self.w.register("t", *count_consumer())
        self.w.rows = 1000

    def step(self, dt):
        self.t[0] += dt
        r = self.w.step()
        self.w.rows = 1000                       # fixed batch: the fake clock does not move inside the step
        return r

    def test_left_and_time_left(self):
        self.assertIsNone(self.w.progress())                    # nothing measured yet
        self.step(0)
        self.assertEqual(self.w.progress(), {"events_left": 4000, "eta_s": None})
        self.step(10)                                           # 1000 ids per 10 s
        self.assertEqual(self.w.progress(), {"events_left": 3000, "eta_s": 30})
        self.step(10)
        self.assertEqual(self.w.progress(), {"events_left": 2000, "eta_s": 20})
        while self.step(10):
            pass
        self.assertIsNone(self.w.progress())                    # done: no banner numbers

    def test_rate_window_follows_a_slowdown(self):
        with mock.patch.object(store, "PROGRESS_WINDOW_S", 25.0):
            for dt in (0, 10, 10, 100):                          # last step 10x slower
                self.step(dt)
            p = self.w.progress()
        self.assertEqual(p["events_left"], 1000)
        self.assertEqual(p["eta_s"], 100)                       # rate of the window (1000 ids / 100 s), not the start

    def test_ids_left_bad_values(self):
        self.assertEqual(store.ids_left([[1, 10], [20, 29]]), 20)
        self.assertEqual(store.ids_left(None), 0)
        self.assertEqual(store.ids_left([["x", 1]]), 0)

    def test_log_lines(self):
        lines = []
        with mock.patch.object(store, "_log", lines.append):
            self.step(0)
            self.w._log_progress()
            self.step(10)
            self.w._log_progress()                               # within PROGRESS_LOG_S: quiet
            self.t[0] += store.PROGRESS_LOG_S
            self.w._log_progress()
            self.w._log_progress(final=True)
        self.assertEqual(len(lines), 3, lines)
        self.assertEqual(lines[0], "history rebuild: about 4000 events left (time left measured in the next minutes)")
        self.assertRegex(lines[1], r"^history rebuild: about 3000 events left, about \d+ min to go$")
        self.assertRegex(lines[2], r"^history rebuild: complete \(4000 event ids in \d+ min\)$")

    def test_thread_logs_completion(self):
        lines = []
        w = store.Walk(self.e, self.plan)
        w.register("t", *count_consumer())
        with mock.patch.object(store, "WALK_PAUSE", 0), mock.patch.object(store, "_log", lines.append):
            w.start()
            w.thread.join(20)
        self.assertFalse(w.thread.is_alive())
        self.assertTrue(lines and lines[0].startswith("history rebuild: about "), lines)
        self.assertTrue(lines[-1].startswith("history rebuild: complete ("), lines)
        self.assertIsNone(w.progress())


class TestSummaryProgress(Base):
    def test_summary_carries_left_and_eta(self):
        with mock.patch.object(self.e.walk, "progress", lambda: {"events_left": 1234, "eta_s": 600}):
            rb = self.c.get("/api/summary").get_json()["rebuilding"]
        self.assertEqual((rb["events_left"], rb["eta_s"]), (1234, 600))
        self.assertIn("indexes_pending", rb)

    def test_summary_without_progress(self):
        with mock.patch.object(self.e.walk, "progress", lambda: None):
            rb = self.c.get("/api/summary").get_json()["rebuilding"]
        self.assertNotIn("events_left", rb)


class TestBannerText(unittest.TestCase):
    def test_app_js_shows_left_and_time(self):
        js = open(os.path.join(REPO, "rpot", "console", "static", "app.js")).read()
        self.assertIn("events left", js)
        self.assertIn("to go", js)
        self.assertIn("function etaText(sec)", js)
        self.assertIn("rb.rollups_from || left > 0", js)       # banner also before the first range is complete


# ----------------------------------------------------------------------------- L3: the clean-up rules
class TestDiscardRules(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.realpath(self.tmp.name)
        self.broot = os.path.join(self.root, "var-backups-redpot")
        self.bdir = os.path.join(self.root, "big")
        os.makedirs(self.broot)
        os.makedirs(self.bdir)
        for p in (mock.patch.object(R, "UPDATE_BACKUP_ROOT", self.broot),
                  mock.patch.object(R, "A", types.SimpleNamespace(dry_run=False, backup_dir=self.bdir))):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(R.BACKUP_MADE.clear)

    def mk(self, *parts, files=("rpot.json",)):
        p = os.path.join(*parts)
        os.makedirs(p)
        for f in files:
            open(os.path.join(p, f), "w").write("x" * 100)
        return p

    def test_only_recorded_dirs_of_the_expected_shape(self):
        b = self.mk(self.broot, "20261208T114500-manager-1.0.1")
        dd = self.mk(self.bdir, "redpot-update-20261208T114500-manager-1.0.1")
        other = self.mk(self.broot, "20261201T000000-manager-1.0.0")          # an earlier run: never recorded
        odd = self.mk(self.root, "elsewhere")                                    # recorded but not a backup path
        weird = self.mk(self.broot, "not-a-backup")
        R.BACKUP_MADE.extend([b, dd, odd, weird])
        t = text_of(R.discard_unused_backup)
        self.assertFalse(os.path.exists(b))
        self.assertFalse(os.path.exists(dd))
        for p in (other, odd, weird, self.broot, self.bdir):
            self.assertTrue(os.path.isdir(p), p)
        self.assertIn("Removed the backup this attempt created", t)
        self.assertIn("could not remove the backup this attempt created", t)
        self.assertIn(f"sudo rm -rf {weird} {odd}", t)
        self.assertEqual(R.BACKUP_MADE, [])

    def test_symlink_never_followed(self):
        target = self.mk(self.root, "precious", files=("rpot.db",))
        link = os.path.join(self.broot, "20261208T114500-manager-1.0.1")
        os.symlink(target, link)
        R.BACKUP_MADE.append(link)
        text_of(R.discard_unused_backup)
        self.assertTrue(os.path.exists(os.path.join(target, "rpot.db")))
        self.assertTrue(os.path.islink(link))

    def test_rmtree_failure_prints_the_command(self):
        b = self.mk(self.broot, "20261208T114500-manager-1.0.1")
        R.BACKUP_MADE.append(b)
        with mock.patch.object(R.shutil, "rmtree", lambda *a, **k: None):
            t = text_of(R.discard_unused_backup)
        self.assertTrue(os.path.isdir(b))
        self.assertIn(f"Remove it with: sudo rm -rf {b}", t)

    def test_dry_run_and_nothing_made(self):
        self.assertEqual(text_of(R.discard_unused_backup), "")
        b = self.mk(self.broot, "20261208T114500-manager-1.0.1")
        R.BACKUP_MADE.append(b)
        R.A.dry_run = True
        self.assertEqual(text_of(R.discard_unused_backup), "")
        self.assertTrue(os.path.isdir(b))

    def test_stale_backups_listed_not_removed(self):
        done = self.mk(self.broot, "20261201T000000-manager-1.0.0", files=("rpot.json", "meta.json"))
        half = self.mk(self.broot, "20261208T114500-manager-1.0.1", files=("rpot.json", "rpot.db-wal"))
        os.symlink(half, os.path.join(self.broot, "20261208T114501-manager-1.0.1"))
        self.mk(self.broot, "lost+found", files=())
        self.assertEqual(R.stale_backups(), [(half, 200)])
        t = text_of(R._note_stale_backups)
        self.assertIn(f"an incomplete backup (no meta.json; not usable for a rollback): {half} (0 MiB)", t)
        self.assertIn(f"sudo rm -rf {half}", t)
        self.assertNotIn(done, t)
        self.assertTrue(os.path.isdir(half))

    def test_kept_backup_text(self):
        b = self.mk(self.broot, "20261208T114500-manager-1.0.1")
        dd = self.mk(self.bdir, "redpot-update-20261208T114500-manager-1.0.1", files=("rpot.db",))
        t = R.kept_backup_text(b, os.path.join(dd, "rpot.db"), "1.0.1")
        self.assertIn(f"Left on disk: {b} 0 MiB, {dd} 0 MiB.", t)
        self.assertIn("Keep it until 1.0.1 runs as expected (the database copy is the only way back to the pre-update database, "
                      "see the manual full rollback in docs/INSTALL.md; not removed automatically); then remove it with", t)
        self.assertIn(f"sudo rm -rf {b} {dd}", t)
        t = R.kept_backup_text(b, None, "1.0.1")
        self.assertNotIn("database copy", t)
        self.assertTrue(t.endswith(f"sudo rm -rf {b}"))


if __name__ == "__main__":
    unittest.main()
