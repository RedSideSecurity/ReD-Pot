"""CE 1.0.2 W7: update from 1.0.0 / 1.0.1 (space pre-check, --backup-dir, --no-db-backup, size-based backup limit,
database file checks, messages) and the operator settings CLIs (retention, noise, decoy-limits) + floodgate.py.

Host-changing helpers are stubbed; file systems are faked through _fs / MOUNTINFO (no loop mounts on the build box)."""
import contextlib
import io
import json
import os
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "installer"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import redpot_install as R  # noqa: E402
from rpot.common import config as C  # noqa: E402
from rpot.common import floodgate as FG  # noqa: E402
import helper_standin as HS  # noqa: E402

ANSI = re.compile(r"\x1b\[[0-9;]*m")
INSTALLER = os.path.join(REPO, "installer", "redpot_install.py")
GIB, MIB = 1 << 30, 1 << 20
UID = os.geteuid()


def ns(**kw):
    base = dict(dry_run=False, yes=True, dir=None, keep_data=False, purge_image=False, target=None, backup_dir=None,
                no_db_backup=False, events_days=None, resume=False, noise_on=False, noise_off=False, max_level=None,
                sample=None, sources=None, alert_level=None, fg_bulk_rate=None, fg_other_rate=None,
                fg_per_source_min=None, resume_rollback=False, no_ssh_move=False)
    base.update(kw)
    return types.SimpleNamespace(**base)


class Out:
    """Runs fn with stdout captured; .text = output without colours, .exit = SystemExit code or None."""

    def __init__(self, fn, *a, **k):
        buf = io.StringIO()
        self.exit = None
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            try:
                self.ret = fn(*a, **k)
            except SystemExit as e:
                self.exit = e.code if e.code is not None else 0
        self.raw = buf.getvalue()
        self.text = ANSI.sub("", self.raw)


ROOT_HOST = os.geteuid() == 0 or os.getegid() == 0
IMG = "rpot:1.0.1"


def local_helper(db, top=None):
    """db_helper stand-in for tests: the same child code (prelude included), run locally with the container paths
    mapped to the test files; as the test user, or as root like the container (dropped to uid 10001, RC-111: CI runs
    the suite with sudo). top = the test's temp root (default: the database's directory), see helper_standin."""
    def run(image, code, args, timeout, out_dir=None, memory="256m", heartbeat=None):
        R.helper_argv(image, "t", code, args, out_dir, memory)          # same image validation as the real one
        return HS.run_child(R, code, args, timeout, db, top or os.path.dirname(db), out_dir, heartbeat)
    return run


# ----------------------------------------------------------------------------- bounds and readers
class TestConfigReaders(unittest.TestCase):
    def test_retention_events_only(self):
        self.assertEqual(C.retention_policy({})[0], {"events": 30, "alerts": 90, "incidents": 365})
        self.assertEqual(C.retention_policy({"console": {"retention": {"events": 7}}}), (
            {"events": 7, "alerts": 90, "incidents": 365}, []))
        for bad in (2, 91, True, "30", 30.0, None):
            pol, probs = C.retention_policy({"console": {"retention": {"events": bad}}})
            self.assertEqual(pol["events"], 30, bad)
            self.assertTrue(probs, bad)
        pol, probs = C.retention_policy({"console": {"retention": {"events": 10, "alerts": 400, "incidents": 9}}})
        self.assertEqual(pol, {"events": 10, "alerts": 90, "incidents": 365})
        self.assertEqual(len(probs), 2)
        self.assertIn("not a Community Edition setting", probs[0])

    def test_legacy_retention_days(self):
        self.assertEqual(C.retention_policy({"console": {"retention_days": 14}})[0]["events"], 14)
        pol, probs = C.retention_policy({"console": {"retention_days": 365}})
        self.assertEqual(pol["events"], 90)
        self.assertIn("outside 3..90", probs[0])
        self.assertEqual(C.retention_policy({"console": {"retention_days": 14, "retention": {"events": 5}}})[0]["events"], 5)
        self.assertEqual(C.retention_policy({"console": "x"})[0]["events"], 30)

    def test_resume(self):
        self.assertEqual(C.retention_resume({"console": {"retention": {"resume": 1700000000}}}), 1700000000)
        for v in (True, -1, "1", 2 ** 41):
            self.assertEqual(C.retention_resume({"console": {"retention": {"resume": v}}}), 0)

    def test_noise_and_alert_level(self):
        self.assertEqual(C.noise_config({})[0], {"enabled": True, "max_level": 2, "sample_per_hour": 20,
                                                 "sources_per_hour": 2000})
        got, bad = C.noise_config({"noise": {"enabled": False, "max_level": 1, "sample_per_hour": 0,
                                             "sources_per_hour": 20000}})
        self.assertEqual((got["enabled"], got["max_level"], got["sample_per_hour"], got["sources_per_hour"], bad),
                         (False, 1, 0, 20000, []))
        got, bad = C.noise_config({"noise": {"enabled": 1, "max_level": 3, "sample_per_hour": 1001, "x": 1}})
        self.assertEqual(got, C.NOISE_DEFAULTS)
        self.assertEqual(len(bad), 4)
        self.assertEqual(C.noise_config({"noise": []})[0], C.NOISE_DEFAULTS)
        self.assertEqual(C.public_min_level({}), (4, []))
        self.assertEqual(C.public_min_level({"alerts": {"public_min_level": 3}}), (3, []))
        self.assertEqual(C.public_min_level({"alerts": {"public_min_level": 6}})[0], 4)


class TestFloodgateModule(unittest.TestCase):
    def test_parse_and_bounds(self):
        self.assertEqual(FG.parse_arg("bulk_rate", "200"), 200)
        for bad in ("9", "2001", "-5", "1e3", "0x10", " 50", "５０", "", None, "1234567"):
            with self.assertRaises(ValueError, msg=bad):
                FG.parse_arg("bulk_rate", bad)
        with self.assertRaises(ValueError):
            FG.check_value("other_rate", True)

    def test_clean_merge_env(self):
        vals, bad = FG.clean({"bulk_rate": 200, "other_rate": 100, "per_source_min": "x", "evil": 1})
        self.assertEqual(vals, {"bulk_rate": 200})                     # default dropped, bad and unknown ignored
        self.assertEqual(len(bad), 2)
        self.assertEqual(FG.clean("x")[0], {})
        self.assertEqual(FG.merge({"bulk_rate": 200}, {"bulk_rate": 50, "per_source_min": 120}), {"per_source_min": 120})
        self.assertEqual(FG.env_lines({"per_source_min": 120, "bulk_rate": 200}),
                         ['      RPOT_EMIT_BULK_RATE: "200"', '      RPOT_EMIT_PER_SOURCE_MIN: "120"'])
        with self.assertRaises(ValueError):
            FG.env_lines({"bulk_rate": '50"\n  evil:'})
        self.assertEqual(FG.env_lines({}), [])

    def test_installer_loads_the_same_tables(self):
        self.assertEqual(R.FGM.LIMITS, FG.LIMITS)
        self.assertEqual(R.CFGM.RETENTION_EVENTS, C.RETENTION_EVENTS)
        self.assertEqual(C.RETENTION_EVENTS, (3, 90, 30))


@pytest.mark.slow
class TestRpotctlCompose(unittest.TestCase):
    """Flood limits reach every local decoy; a default install's compose file is unchanged (no decoy recreated)."""

    def test_floodgate_env_only_when_set(self):
        import rpotctl
        from test_ce_rpotctl import HOST3, ctl
        with tempfile.TemporaryDirectory() as d:
            p = ctl("init", "-d", d, "--force", "--domain", "corp.example.com", *HOST3[:8])
            self.assertEqual(p.returncode, 0, p.stderr[-800:])
            cfg = json.load(open(os.path.join(d, "rpot.json")))
        base = rpotctl.compose_text(cfg)
        self.assertNotIn("RPOT_EMIT", base)
        cfg2 = dict(cfg, floodgate={"bulk_rate": 50})            # = default: nothing written
        self.assertEqual(rpotctl.compose_text(cfg2), base)
        cfg3 = dict(cfg, floodgate={"bulk_rate": 200, "per_source_min": 120}, noise={"enabled": False},
                    console=dict(cfg["console"], retention={"events": 10}))
        y = rpotctl.compose_text(cfg3)
        self.assertEqual(y.count('      RPOT_EMIT_BULK_RATE: "200"\n'), 2)       # both decoys
        self.assertEqual(y.count('      RPOT_EMIT_PER_SOURCE_MIN: "120"\n'), 2)
        self.assertEqual(re.sub(r"(?m)^      RPOT_EMIT_[A-Z_]+: \"\d+\"\n", "", y), base)
        cfg4 = dict(cfg, floodgate={"bulk_rate": '9"\n  evil:'})            # hand-edited: ignored, never in YAML
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(rpotctl.compose_text(cfg4), base)


class TestSensorCompose(unittest.TestCase):
    def text(self, limits=None):
        with mock.patch.object(R, "A", ns()):
            return R.sensor_compose_text("BR-FS-01", "windows-file-server", "192.168.50.10", "eth1", False,
                                         limits=limits)

    def test_default_unchanged_and_round_trip(self):
        base = self.text()
        self.assertNotIn("RPOT_EMIT", base)
        self.assertEqual(R.sensor_compose_floodgate(base, {}), base)
        set_ = R.sensor_compose_floodgate(base, {"other_rate": 300})
        self.assertEqual(set_, self.text({"other_rate": 300}))          # same bytes as a fresh generation
        self.assertEqual(R.sensor_compose_floodgate(set_, {}), base)
        self.assertIsNone(R.sensor_compose_floodgate("services: {}\n", {"other_rate": 300}))

    def test_sensor_update_keeps_limits(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "conf"))
            json.dump({"bulk_rate": 400}, open(os.path.join(d, "conf", "floodgate.json"), "w"))
            base = self.text().replace(R.IMAGE, "rpot:1.0.1")
            open(os.path.join(d, "docker-compose.yml"), "w").write(base)
            calls = []
            with mock.patch.object(R, "A", ns()), mock.patch.object(R, "run", lambda c, **k: calls.append(c)), \
                    mock.patch.object(R, "IMAGE", "rpot:1.0.2"), \
                    mock.patch.object(R, "_sensor_running", lambda d: True), \
                    mock.patch.object(R, "_marker_seen", lambda *a: None), contextlib.redirect_stdout(io.StringIO()):
                self.assertTrue(R._update_sensor(d, "1.0.1"))
            new = open(os.path.join(d, "docker-compose.yml")).read()
        self.assertIn('      RPOT_EMIT_BULK_RATE: "400"\n', new)
        self.assertIn("image: rpot:1.0.2", new)
        self.assertNotIn("rpot:1.0.1", new)


# ----------------------------------------------------------------------------- update: compat, db file, backup dir
class TestCompat(unittest.TestCase):
    def test_sources(self):
        self.assertIn(("1.0.0", "1.0.2"), R.UPDATE_COMPAT)
        self.assertIn(("1.0.1", "1.0.2"), R.UPDATE_COMPAT)

    def test_backup_timeout_and_rebuild_estimate(self):
        self.assertEqual(R.backup_timeout(0), 600)
        self.assertGreater(R.backup_timeout(10 * 10 ** 9, R.HELPER_MIN_MEMORY), 5 * 3600)   # 10 GB, little memory
        self.assertGreaterEqual(R._rebuild_minutes(2 * 10 ** 9), 20)       # RC-65: ~5.9M events at ~4,000/s
        self.assertGreaterEqual(R._rebuild_minutes(1), 1)


class TestDbFileChecks(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.mp = os.path.realpath(self.t.name)
        self.db = os.path.join(self.mp, "rpot.db")
        sqlite3.connect(self.db).close()
        p = mock.patch.object(R, "DECOY_UID", UID)
        p.start()
        self.addCleanup(p.stop)

    def test_regular_file_ok(self):
        self.assertIsNone(R.db_file_problem(self.mp, self.db))

    def test_symlink_fifo_hardlink_owner(self):
        real = os.path.join(self.mp, "real.db")
        os.rename(self.db, real)
        os.symlink(real, self.db)
        self.assertIn("is a symlink", R.db_file_problem(self.mp, self.db))
        os.remove(self.db)
        os.mkfifo(self.db)
        self.assertIn("is a FIFO", R.db_file_problem(self.mp, self.db))
        os.remove(self.db)
        os.link(real, self.db)
        self.assertIn("2 hard links", R.db_file_problem(self.mp, self.db))
        os.remove(real)
        self.assertIsNone(R.db_file_problem(self.mp, self.db))
        with mock.patch.object(R, "DECOY_UID", UID + 1):
            self.assertIn(f"owned by uid {UID}", R.db_file_problem(self.mp, self.db))

    def test_wal_and_volume_path(self):
        os.symlink("/etc/passwd", self.db + "-wal")
        self.assertIn("-wal is a symlink", R.db_file_problem(self.mp, self.db))
        os.remove(self.db + "-wal")
        link = os.path.join(self.mp, "vol")
        os.symlink(self.mp, link)
        self.assertIn("goes through a symlink", R.db_file_problem(link, os.path.join(link, "rpot.db")))

    def test_db_path_refuses_before_any_read(self):
        os.remove(self.db)
        os.symlink("/etc/shadow", self.db)
        fake = lambda cmd, **k: subprocess.CompletedProcess(cmd, 0, self.mp + "\n", "")   # noqa: E731
        with mock.patch.object(R, "A", ns()), mock.patch.object(R, "run", fake):
            o = Out(R._db_path, "manager", "/opt/x")
        self.assertEqual(o.exit, 1)
        self.assertIn("is a symlink — refusing to read it as root, not updating", o.text)


class _Tree(unittest.TestCase):
    """A temp root whose owner/mode chain the backup-dir walk accepts (BACKUP_DIR_WALK_TOP = the temp root)."""

    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.root = os.path.realpath(self.t.name)
        os.chmod(self.root, 0o755)
        self.mi = os.path.join(self.root, "mountinfo")
        self.mount("ext4")
        for p in (mock.patch.object(R, "BACKUP_DIR_WALK_TOP", self.root), mock.patch.object(R, "MOUNTINFO", self.mi),
                  mock.patch.object(R, "BACKUP_DIR_FORBIDDEN", tuple(x for x in R.BACKUP_DIR_FORBIDDEN
                                                                      if not _under(self.root, x))),
                  mock.patch.object(R, "UPDATE_BACKUP_ROOT", os.path.join(self.root, "var-backups-redpot"))):
            p.start()
            self.addCleanup(p.stop)
        self.install = os.path.join(self.root, "opt-redpot-manager")
        os.makedirs(self.install)

    def mount(self, typ, extra=()):
        lines = [f"22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
                 f"30 22 0:5 / {self.root} rw shared:2 - {typ} x rw", *extra]
        open(self.mi, "w").write("\n".join(lines) + "\n")

    def mkdir(self, name, mode=0o700):
        p = os.path.join(self.root, name)
        os.makedirs(p, exist_ok=True)
        os.chmod(p, mode)
        return p


def _under(p, top):
    return p == top or p.startswith(top.rstrip("/") + "/")


class TestBackupDirRules(_Tree):
    def test_good_dir(self):
        self.assertIsNone(R.backup_dir_problem(self.mkdir("bk"), self.install))

    def test_each_refusal(self):
        good = self.mkdir("bk")
        cases = [("relative/path", "absolute"), (good + "/../bk", "normalised"), ("/", "normalised"),
                 ("/var/lib/docker/volumes/x", "Docker's data"), ("/tmp/x", "/tmp"), ("/etc/redpot", "/etc"),
                 (os.path.join(self.root, "missing"), "does not exist"),
                 (os.path.join(self.install, "bk"), "install dir"), (self.root, "holds or is inside"),
                 (R.UPDATE_BACKUP_ROOT, "holds or is inside"), (os.path.join(R.UPDATE_BACKUP_ROOT, "x"), "inside")]
        for p, want in cases:
            self.assertIn(want, R.backup_dir_problem(p, self.install) or "", p)

    def test_symlink_anywhere(self):
        real = self.mkdir("real")
        os.makedirs(os.path.join(real, "bk"), mode=0o700)
        os.symlink(real, os.path.join(self.root, "lnk"))
        self.assertIn("symlink", R.backup_dir_problem(os.path.join(self.root, "lnk", "bk"), self.install))
        os.symlink(os.path.join(real, "bk"), os.path.join(self.root, "lnk2"))
        self.assertIn("symlink", R.backup_dir_problem(os.path.join(self.root, "lnk2"), self.install))

    def test_not_a_directory_and_modes(self):
        f = os.path.join(self.root, "file")
        open(f, "w").close()
        self.assertIn("not a directory", R.backup_dir_problem(f, self.install))
        self.assertIn("writable by group / others (mode 0770)",
                      R.backup_dir_problem(self.mkdir("gw", 0o770), self.install))
        par = self.mkdir("sticky", 0o1777)                 # a /tmp-style parent fails too
        os.makedirs(os.path.join(par, "bk"), mode=0o700)
        self.assertIn(f"{par} is writable by group / others", R.backup_dir_problem(os.path.join(par, "bk"), self.install))

    @unittest.skipUnless(UID == 0, "chown needs root")
    def test_owner(self):
        p = self.mkdir("own")
        os.chown(p, 1000, 1000)
        self.assertIn("owned by uid 1000", R.backup_dir_problem(p, self.install))

    def test_file_system_types(self):
        p = self.mkdir("bk")
        for typ in ("tmpfs", "nfs4", "cifs", "fuse.sshfs", "overlay"):
            self.mount(typ)
            self.assertIn(f"on a {typ} file system", R.backup_dir_problem(p, self.install), typ)
        self.mount("ext4", [f"40 30 0:9 / {p} rw - tmpfs t rw"])          # a deeper mount wins
        self.assertIn("tmpfs", R.backup_dir_problem(p, self.install))
        self.mount("xfs")
        self.assertIsNone(R.backup_dir_problem(p, self.install))
        with mock.patch.object(R, "MOUNTINFO", os.path.join(self.root, "none")):
            self.assertIn("unknown file system", R.backup_dir_problem(p, self.install))


# ----------------------------------------------------------------------------- pre-check numbers
def fake_fs(table):
    """_fs replacement: the first prefix of p found in table -> (dev, free, size)."""
    def f(p):
        for k in sorted(table, key=len, reverse=True):
            if _under(p, k):
                return table[k]
        raise AssertionError(p)
    return f


class TestSpace(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.vol = os.path.join(os.path.realpath(self.t.name), "vol")
        os.makedirs(self.vol)
        self.db = os.path.join(self.vol, "rpot.db")
        with open(self.db, "wb") as f:
            f.truncate(2 * GIB)                            # sparse: size counts, no disk used
        with open(self.db + "-wal", "wb") as f:
            f.truncate(100 * MIB)

    def test_numbers_same_fs(self):
        S = 2 * GIB + 100 * MIB
        with mock.patch.object(R, "_fs", fake_fs({"/": (1, 10 * GIB, 40 * GIB)})):
            sp = R.update_space(self.db, "/var/backups/redpot")
        self.assertEqual(sp["S"], S)
        self.assertTrue(sp["same"])
        g = S // 10 + 256 * MIB
        self.assertEqual(sp["G"], g)
        self.assertEqual(sp["reserve"], 2 * GIB)           # 5 % of 40 GiB > 1 GiB
        self.assertEqual(sp["need_same"], S * 105 // 100 + g + 2 * GIB)
        self.assertTrue(sp["backup_ok"])
        with mock.patch.object(R, "_fs", fake_fs({"/": (1, 4 * GIB, 40 * GIB)})):
            sp = R.update_space(self.db, "/var/backups/redpot")
        self.assertFalse(sp["backup_ok"])
        self.assertTrue(sp["db_ok"])                      # growth + reserve alone fits

    def test_numbers_two_fs(self):
        S = 2 * GIB + 100 * MIB
        tab = {"/": (1, 3 * GIB, 20 * GIB), "/mnt/big": (2, 3 * GIB, 100 * GIB)}
        with mock.patch.object(R, "_fs", fake_fs(tab)):
            sp = R.update_space(self.db, "/mnt/big/bk")
        self.assertFalse(sp["same"])
        self.assertEqual(sp["need_b"], S * 105 // 100 + 512 * MIB)
        self.assertEqual(sp["need_d"], S // 10 + 256 * MIB + GIB)
        self.assertTrue(sp["backup_ok"])
        tab["/mnt/big"] = (2, 2 * GIB, 100 * GIB)
        with mock.patch.object(R, "_fs", fake_fs(tab)):
            self.assertFalse(R.update_space(self.db, "/mnt/big/bk")["backup_ok"])

    def precheck(self, tab, **a):
        with mock.patch.object(R, "A", ns(**a)), mock.patch.object(R, "_fs", fake_fs(tab)), \
                mock.patch.object(R, "_db_path", lambda k, d: self.db), \
                mock.patch.object(R, "backup_dir_problem", lambda p, d: None):
            return Out(R.update_precheck, "manager", "/opt/redpot/manager")

    def test_refuses_with_numbers_then_passes_with_backup_dir(self):
        small = {"/": (1, 3 * GIB, 20 * GIB)}
        o = self.precheck(small)
        self.assertEqual(o.exit, 1)
        for want in ("database            2.1 GiB", "free on its disk    3.0 GiB", "needs 3.7 GiB",
                     "(copy 2.2 GiB + growth 471 MiB + reserve 1.0 GiB)",
                     "not enough free space for a safe update (678 MiB short)", "--backup-dir /mnt/bigdisk",
                     "--no-db-backup", "copy ≈ ", "check ≈ ", "limit ",
                     "The console keeps running and storing events meanwhile"):
            self.assertIn(want, o.text)
        o = self.precheck(dict(small, **{"/mnt/big": (2, 50 * GIB, 100 * GIB)}), backup_dir="/mnt/big/bk")
        self.assertIsNone(o.exit, o.text)
        self.assertIn("free for the copy   50.0 GiB in /mnt/big/bk  — needs 2.7 GiB", o.text)
        self.assertEqual(o.ret[0], self.db)

    def test_sensor_has_no_db(self):
        with mock.patch.object(R, "A", ns(backup_dir="/x")):
            self.assertEqual(Out(R.update_precheck, "sensor", "/opt/redpot/sensor").exit, 1)
        with mock.patch.object(R, "A", ns()):
            self.assertEqual(Out(R.update_precheck, "sensor", "/opt/redpot/sensor").ret, (None, None))

    def test_backup_dir_refusal_stops_before_reading(self):
        with mock.patch.object(R, "A", ns(backup_dir="relative")), \
                mock.patch.object(R, "_db_path", side_effect=AssertionError("read")):
            o = Out(R.update_precheck, "manager", "/opt/redpot/manager")
        self.assertEqual(o.exit, 1)
        self.assertIn("--backup-dir refused: give an absolute path", o.text)


# ----------------------------------------------------------------------------- --no-db-backup confirmation
class TestNoDbBackupConfirmation(TestSpace):
    def run_confirm(self, typed, tty=True, free=3 * GIB, yes=True):
        tab = {"/": (1, free, 20 * GIB)}
        with mock.patch("os.isatty", lambda fd: tty), mock.patch("sys.stdin", io.StringIO(typed)):
            return self.precheck(tab, no_db_backup=True, yes=yes)

    def test_exact_phrase_accepted(self):
        o = self.run_confirm("UPDATE WITHOUT DATABASE BACKUP\n")
        self.assertIsNone(o.exit, o.text)
        self.assertIn("there is no copy to go back to", o.text)
        self.assertIn("manual full-database rollback is NOT available", o.text)
        self.assertIn("confirmed", o.text)

    def test_bypasses_refused(self):
        for typed in ("", "y\n", "yes\n", "update without database backup\n", "UPDATE WITHOUT DATABASE\n",
                      " UPDATE WITHOUT DATABASE BACKUP\n", "UPDATE WITHOUT DATABASE BACKUP \n",
                      "UPDATE WITHOUT DATABASE BACKUPX\n", "UPDATE WITHOUT DATABASE BACKUP" + " " * 60 + "\n",
                      "A" * 200 + "\n"):
            o = self.run_confirm(typed)
            self.assertEqual(o.exit, 1, repr(typed))
            self.assertIn("the confirmation did not match", o.text)

    def test_no_tty_refused_even_with_yes_and_phrase(self):
        with mock.patch.dict(os.environ, {"RPOT_NO_DB_BACKUP": "UPDATE WITHOUT DATABASE BACKUP"}):
            o = self.run_confirm("UPDATE WITHOUT DATABASE BACKUP\n", tty=False, yes=True)
        self.assertEqual(o.exit, 1)
        self.assertIn("--no-db-backup needs an interactive confirmation", o.text)

    def test_db_fs_check_still_applies(self):
        o = self.run_confirm("UPDATE WITHOUT DATABASE BACKUP\n", free=1 * GIB)
        self.assertEqual(o.exit, 1)
        self.assertIn("needs 1.5 GiB there even without a backup", o.text)
        self.assertNotIn("type exactly", o.text)

    def test_backup_would_fit_is_said(self):
        o = self.run_confirm("UPDATE WITHOUT DATABASE BACKUP\n", free=50 * GIB)
        self.assertIn("A backup would fit (need", o.text)

    def test_with_backup_dir_refused(self):
        o = self.precheck({"/": (1, 50 * GIB, 100 * GIB)}, no_db_backup=True, backup_dir="/mnt/x")
        self.assertEqual(o.exit, 1)
        self.assertIn("choose one", o.text)


# ----------------------------------------------------------------------------- backup + update end to end (stubbed)
class TestUpdateFlow(_Tree):
    """update() 1.0.1 -> 1.0.2 with the host parts stubbed: real sqlite backup, files, marker, meta.json, messages."""

    def setUp(self):
        super().setUp()
        self.d = self.install
        cfg = {"version": 2, "console": {"admin_token": "x"}, "floodgate": {"bulk_rate": 300},
               "noise": {"sample_per_hour": 5}}
        for n, t in (("docker-compose.yml", "services:\n  console:\n    image: rpot:1.0.1\n"),
                     ("firewall.sh", "#!/bin/sh\n"), ("installer.json", json.dumps({"mgmt_ip": "10.0.0.5",
                                                                                     "ports": {"ui": 50000}})),
                     ("rpot.json", json.dumps(cfg)), ("INSTALL-INFO.txt", "Version 1.0.1\n")):
            open(os.path.join(self.d, n), "w").write(t)
        self.vol = self.mkdir("vol", 0o755)
        self.db = os.path.join(self.vol, "rpot.db")
        c = sqlite3.connect(self.db)
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("CREATE TABLE events(id INTEGER PRIMARY KEY, ts TEXT, x TEXT)")
        c.execute("CREATE INDEX ev_ts ON events(ts)")
        c.executemany("INSERT INTO events(ts, x) VALUES(?, ?)", [("2026-09-01T00:00:00", str(i)) for i in range(300)])
        c.commit()
        self.live = c
        self.addCleanup(c.close)
        HS.give_to_helper(R, self.db)                   # as root: owned by 10001, as the console volume (RC-111)
        self.unit = os.path.join(self.root, "redpot.service")
        open(self.unit, "w").write("[Unit]\n")
        self.calls = []
        self.health = True

    def go(self, typed="", tty=False, free=50 * GIB, stubs=(), **a):
        os.makedirs(R.UPDATE_BACKUP_ROOT, exist_ok=True)
        tab = {"/": (1, free, 100 * GIB), self.root + "/big": (2, 50 * GIB, 100 * GIB)}

        def upd(d):
            self.console_at_start = json.load(open(os.path.join(d, "rpot.json")))["console"]
            open(os.path.join(d, "docker-compose.yml"), "w").write("services:\n  console:\n    image: rpot:1.0.2\n")
            return self.health
        s = contextlib.ExitStack()
        for name, val in (("VERSION", "1.0.2"), ("IMAGE", "rpot:1.0.2"), ("REGISTRY_IMAGE", "ghcr.io/x:1.0.2"),
                          ("A", ns(dir=self.d, **a)), ("_fs", fake_fs(tab)), ("_db_path", lambda k, d: self.db),
                          ("db_helper", local_helper(self.db, self.root)), ("DECOY_UID", HS.helper_uid(R)),
                          ("_update_manager", upd), ("_detect_install", lambda: ("manager", self.d)),
                          ("_existing_manager", lambda d: {}), ("ensure_docker", lambda: None),
                          ("ensure_image", lambda: None), ("_installed_edition", lambda img: "community"),
                          ("UNIT_FILE", os.path.join(self.root, "{}.service")), ("firewall_in_effect", lambda d: True),
                          ("wait_https", lambda h, p, secs=90: True), ("refresh_info", lambda d, c: None),
                          ("run", lambda cmd, **k: self.calls.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", "")),
                          *stubs):
            s.enter_context(mock.patch.object(R, name, val))
        s.enter_context(mock.patch("os.isatty", lambda fd: tty))
        s.enter_context(mock.patch("sys.stdin", io.StringIO(typed)))
        with s:
            return Out(R.update)

    def backups(self):
        return sorted(x for x in os.listdir(R.UPDATE_BACKUP_ROOT) if os.path.isdir(os.path.join(R.UPDATE_BACKUP_ROOT, x)))

    def meta(self):
        return json.load(open(os.path.join(R.UPDATE_BACKUP_ROOT, self.backups()[-1], "meta.json")))

    def test_success_with_backup(self):
        o = self.go()
        self.assertIsNone(o.exit, o.text[-2000:])
        m = self.meta()
        self.assertTrue(m["db_backup"])
        b = os.path.join(R.UPDATE_BACKUP_ROOT, self.backups()[-1])
        self.assertEqual(m["db_copy"], os.path.join(b, "rpot.db"))
        self.assertEqual(sqlite3.connect(m["db_copy"]).execute("SELECT COUNT(*) FROM events").fetchone()[0], 300)
        self.assertEqual(stat.S_IMODE(os.stat(m["db_copy"]).st_mode), 0o600)
        self.assertIn("ReD-Pot manager updated to 1.0.2", o.text)
        self.assertIn("indexing and rebuilding its map history in the background: about 1 min.", o.text)   # all purged
        self.assertIn(R.REBUILD_LOG_HINT, o.text)                                 # RC-65: how to follow it
        self.assertIn("Retention: events 30 d, alert records 90 d, incidents / hosts 365 d", o.text)
        self.assertRegex(o.text, r"Stored events: ~300; the oldest is from 2026-09-01 \(\d+ days old\)")
        self.assertIn("Events will be kept 30 days — the first clean-up deletes ~300 events. To keep 90 days "
                      "instead: --events-days 90.", o.text)
        self.assertLess(o.text.index("Event retention after the update"), o.text.index("Backup:"))
        self.assertFalse(os.path.exists(R._marker("manager")))
        cfg = json.load(open(os.path.join(self.d, "rpot.json")))          # settings survive the update
        self.assertEqual((cfg["floodgate"], cfg["noise"]), ({"bulk_rate": 300}, {"sample_per_hour": 5}))
        self.assertEqual(cfg["console"]["retention"], {"events": 30})       # D-242: written before the console starts
        self.assertLess(o.text.index("Space and time for the update backup"), o.text.index("Backup:"))

    def test_backup_dir_puts_the_copy_there(self):
        big = self.mkdir("big")
        o = self.go(backup_dir=big)
        self.assertIsNone(o.exit, o.text[-2000:])
        m = self.meta()
        sub = os.path.join(big, "redpot-update-" + self.backups()[-1])
        self.assertEqual(m["db_copy"], os.path.join(sub, "rpot.db"))
        self.assertEqual(stat.S_IMODE(os.lstat(sub).st_mode), 0o700)
        self.assertFalse(os.path.exists(os.path.join(R.UPDATE_BACKUP_ROOT, self.backups()[-1], "rpot.db")))
        self.assertIn(f"Database copy: {m['db_copy']}", o.text)

    def test_short_space_refuses_before_anything(self):
        o = self.go(free=2 * GIB)
        self.assertNotEqual(o.exit, None)
        self.assertEqual(self.backups(), [])
        self.assertEqual(self.calls, [])
        self.assertIn("not enough free space", o.text)

    def test_no_db_backup_recorded_everywhere(self):
        marker_seen = {}
        orig = R.write_private

        def spy(p, text, *a, **k):
            if p.endswith("update-in-progress-manager.json"):
                marker_seen.update(json.loads(text))
            return orig(p, text, *a, **k)
        with mock.patch.object(R, "write_private", spy):
            o = self.go(typed="UPDATE WITHOUT DATABASE BACKUP\n", tty=True, no_db_backup=True)
        self.assertIsNone(o.exit, o.text[-2000:])
        m = self.meta()
        self.assertIs(m["db_backup"], False)
        self.assertNotIn("db_copy", m)
        self.assertIs(marker_seen["db_backup"], False)
        self.assertFalse(os.path.exists(os.path.join(R.UPDATE_BACKUP_ROOT, self.backups()[-1], "rpot.db")))
        self.assertTrue(os.path.exists(os.path.join(R.UPDATE_BACKUP_ROOT, self.backups()[-1], "rpot.json")))
        self.assertRegex(open(os.path.join(self.d, "INSTALL-INFO.txt")).read(),
                         r"(?m)^Last update: without database backup \(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\)$")
        self.assertIn("this update ran WITHOUT a database backup", o.text)

    def test_no_db_backup_without_tty_changes_nothing(self):
        o = self.go(typed="UPDATE WITHOUT DATABASE BACKUP\n", tty=False, no_db_backup=True)
        self.assertEqual(o.exit, 1)
        self.assertEqual(self.backups(), [])
        self.assertEqual(self.calls, [])

    def test_failed_update_without_db_copy_rolls_back_config_only(self):
        self.health = False
        o = self.go(typed="UPDATE WITHOUT DATABASE BACKUP\n", tty=True, no_db_backup=True)
        self.assertEqual(o.exit, 1)
        self.assertIn("ROLLED BACK", o.text)
        self.assertNotIn("ROLLBACK INCOMPLETE", o.text)                  # meta.json info keys are not "files"
        self.assertIn("There is NO database copy (--no-db-backup)", o.text)
        self.assertIn("The database stays as 1.0.2 left it", o.text)
        self.assertIn("image: rpot:1.0.1", open(os.path.join(self.d, "docker-compose.yml")).read())
        self.assertEqual(sqlite3.connect(self.db).execute("SELECT COUNT(*) FROM events").fetchone()[0], 300)

    def test_failed_update_with_copy_names_it(self):
        self.health = False
        o = self.go()
        self.assertIn("ROLLED BACK", o.text)
        self.assertNotIn("ROLLBACK INCOMPLETE", o.text)
        self.assertIn("(database copy: ", o.text)
        b = os.path.join(R.UPDATE_BACKUP_ROOT, self.backups()[-1])           # RC-65 L3: kept, said where + how big
        self.assertTrue(os.path.isfile(os.path.join(b, "rpot.db")))
        self.assertIn(f"Left on disk: {b} ", o.text)
        self.assertIn("Keep it until 1.0.1 runs as expected (the database copy is the only way back to the pre-update "
                      "database", o.text)
        self.assertIn(f"remove it with: sudo rm -rf {b}", o.text)

    # ------------------------------------------------------------------ RC-65 L3: backups of a failed attempt
    def test_failed_update_with_backup_dir_keeps_both_and_names_them(self):
        big = self.mkdir("big")
        self.health = False
        o = self.go(backup_dir=big)
        self.assertIn("ROLLED BACK", o.text)
        b = os.path.join(R.UPDATE_BACKUP_ROOT, self.backups()[-1])
        sub = os.path.join(big, "redpot-update-" + self.backups()[-1])
        self.assertTrue(os.path.isfile(os.path.join(sub, "rpot.db")))
        self.assertIn(f"sudo rm -rf {b} {sub}", o.text)

    def test_failed_update_without_db_copy_keeps_config_backup(self):
        self.health = False
        o = self.go(typed="UPDATE WITHOUT DATABASE BACKUP\n", tty=True, no_db_backup=True)
        b = os.path.join(R.UPDATE_BACKUP_ROOT, self.backups()[-1])
        self.assertTrue(os.path.isfile(os.path.join(b, "meta.json")))
        self.assertIn(f"Left on disk: {b} ", o.text)
        self.assertNotIn("the database copy is the only way back", o.text)

    def _fresh_paths(self):
        before = set(self.backups())
        return lambda: sorted(set(self.backups()) - before)

    def _install_unchanged(self, o):
        self.assertIn("image: rpot:1.0.1", open(os.path.join(self.d, "docker-compose.yml")).read())
        self.assertNotIn("retention", json.load(open(os.path.join(self.d, "rpot.json")))["console"])
        self.assertFalse(os.path.exists(R._marker("manager")))
        self.assertFalse([c for c in self.calls if "systemctl" in str(c) or "firewall" in str(c)])  # no restart
        self.assertNotIn("ROLL", o.text)

    def test_failed_backup_removes_only_what_this_run_created(self):
        os.makedirs(R.UPDATE_BACKUP_ROOT, exist_ok=True)
        old_ok = os.path.join(R.UPDATE_BACKUP_ROOT, "20261201T000000-manager-1.0.0")
        old_half = os.path.join(R.UPDATE_BACKUP_ROOT, "20261205T000000-manager-1.0.1")
        for p, files in ((old_ok, ("meta.json", "rpot.json")), (old_half, ("rpot.json",))):
            os.makedirs(p)
            for f in files:
                open(os.path.join(p, f), "w").write("{}")
        new = self._fresh_paths()
        with mock.patch.object(R, "_BACKUP_CHILD", "import sys\nsys.exit(3)\n"):
            o = self.go()
        self.assertEqual(o.exit, 1)
        self.assertIn("the database backup failed", o.text)
        self.assertIn("Removed the backup this attempt created", o.text)
        self.assertEqual(new(), [])                                           # this run's dir is gone
        self.assertTrue(os.path.isfile(os.path.join(old_ok, "meta.json")))    # earlier runs: never touched
        self.assertTrue(os.path.isfile(os.path.join(old_half, "rpot.json")))
        self.assertIn(f"incomplete backup (no meta.json; not usable for a rollback): {old_half}", o.text)
        self.assertNotIn(f"{old_ok} (", o.text)
        self._install_unchanged(o)
        self.assertEqual(sqlite3.connect(self.db).execute("SELECT COUNT(*) FROM events").fetchone()[0], 300)

    def test_failed_backup_with_backup_dir_removes_its_sub_dir_too(self):
        big = self.mkdir("big")
        keep = os.path.join(big, "redpot-update-20261201T000000-manager-1.0.0")
        os.makedirs(keep)
        open(os.path.join(keep, "rpot.db"), "w").write("old copy")
        with mock.patch.object(R, "_BACKUP_CHILD", "import sys\nsys.exit(3)\n"):
            o = self.go(backup_dir=big)
        self.assertEqual(o.exit, 1)
        self.assertEqual(self.backups(), [])
        self.assertEqual(os.listdir(big), [os.path.basename(keep)])          # only the earlier copy is left
        self._install_unchanged(o)

    def test_image_failure_after_a_full_copy_removes_the_duplicate(self):
        def no_image():
            R.die("could not download the image")
        o = self.go(stubs=(("ensure_image", no_image),))
        self.assertEqual(o.exit, 1)
        self.assertEqual(self.backups(), [])
        self.assertIn("nothing of the install was changed, so it is not needed", o.text)
        self._install_unchanged(o)

    def test_ctrl_c_during_the_copy_removes_the_backup(self):
        def interrupted(*a, **k):
            raise KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.go(stubs=(("copy_database", interrupted),))
        self.assertEqual(self.backups(), [])

    def test_rebuild_estimate_counts_the_kept_events(self):
        now = R._iso_cut(1)                                       # 200 events from yesterday: kept; the 300 old ones not
        self.live.executemany("INSERT INTO events(ts, x) VALUES(?, ?)", [(now, str(i)) for i in range(200)])
        self.live.commit()
        o = self.go(events_days="30")
        self.assertIsNone(o.exit, o.text[-2000:])
        self.assertIn("map history in the background: ~200 events, about 1 min. Ingest", o.text)
        self.assertIn(R.REBUILD_LOG_HINT, o.text)

    def test_success_keeps_the_backup(self):
        o = self.go()
        self.assertIsNone(o.exit, o.text[-2000:])
        self.assertEqual(len(self.backups()), 1)
        self.assertNotIn("Removed the backup", o.text)
        self.assertEqual(R.BACKUP_MADE, [])


    # ------------------------------------------------------------------ D-242: retention choice on update
    def set_console(self, **kw):
        p = os.path.join(self.d, "rpot.json")
        cfg = json.load(open(p))
        cfg["console"].update(kw)
        open(p, "w").write(json.dumps(cfg))

    def console(self):
        return json.load(open(os.path.join(self.d, "rpot.json")))["console"]

    def test_scripted_events_days_with_yes(self):
        o = self.go(events_days="60")
        self.assertIsNone(o.exit, o.text[-2000:])
        self.assertEqual(self.console()["retention"], {"events": 60})
        self.assertIn("Events will be kept 60 days — the first clean-up deletes ~300 events.", o.text)

    def test_explicit_retention_days_is_kept_unattended(self):
        self.set_console(retention_days=60)
        o = self.go()
        self.assertIsNone(o.exit, o.text[-2000:])
        c = self.console()
        self.assertEqual(c["retention"], {"events": 60})
        self.assertNotIn("retention_days", c)
        self.assertIn("This install keeps events 60 days.", o.text)
        self.assertEqual(R.current_event_days({"console": {"retention_days": 365}}), (90, True))

    def test_interactive_keep_current(self):
        o = self.go(typed="2\ny\n", yes=False)                 # options: 1) 30 days (default)  2) keep 90 days
        self.assertIsNone(o.exit, o.text[-2000:])
        self.assertIn("1) 30 days (1.0.2 default) — the first clean-up deletes ~300 events", o.text)
        self.assertIn("2) keep 90 days — the first clean-up deletes ~300 events", o.text)
        self.assertEqual(self.console()["retention"], {"events": 90})
        self.assertLess(o.text.index("Event retention after the update?"), o.text.index("Update now?"))

    def test_interactive_default_is_the_documented_one(self):
        o = self.go(typed="\ny\n", yes=False)
        self.assertIsNone(o.exit, o.text[-2000:])
        self.assertEqual(self.console()["retention"], {"events": 30})

    def test_cancel_after_the_choice_changes_nothing(self):
        o = self.go(typed="2\nn\n", yes=False)
        self.assertEqual(o.exit, 1)
        self.assertNotIn("retention", self.console())
        self.assertEqual(self.backups(), [])

    def test_bad_events_days_refused_before_anything(self):
        for v in ("2", "91", "x"):
            o = self.go(events_days=v)
            self.assertEqual(o.exit, 1, v)
            self.assertIn("--events-days", o.text)
        self.assertEqual(self.backups(), [])
        self.assertNotIn("retention", self.console())

    def test_rollback_restores_the_previous_rpot_json(self):
        self.set_console(retention_days=60)
        self.health = False
        o = self.go(events_days="10")
        self.assertIn("ROLLED BACK", o.text)
        self.assertNotIn("ROLLBACK INCOMPLETE", o.text)
        c = self.console()
        self.assertEqual(c.get("retention_days"), 60)
        self.assertNotIn("retention", c)

    def test_hostile_ts_in_the_preview(self):
        self.live.execute("INSERT INTO events(ts, x) VALUES(?, 'x')", ("0000-\x1b[8mHIDDEN\x1b]0;pwn\x07",))
        self.live.commit()
        o = self.go()
        self.assertIsNone(o.exit, o.text[-2000:])
        self.assertIn("Stored events: ~301; the oldest event has no plain date (not shown).", o.text)
        self.assertNotIn("HIDDEN", o.raw)
        self.assertNotIn("\x1b[8m", o.raw)
        self.assertNotIn("\x1b]0", o.raw)

    def test_written_before_the_console_starts(self):
        o = self.go(events_days="45")
        self.assertIsNone(o.exit, o.text[-2000:])
        self.assertEqual(self.console_at_start.get("retention"), {"events": 45})   # what the new console reads
        self.assertNotIn("ROLLBACK", o.text)                 # the marker knows the rewritten rpot.json


class TestEventsProbe(unittest.TestCase):
    """The pre-update estimate: a few seeks, never a scan (op count), close to the real count."""
    N = 100_000
    NOW = 1_800_000_000.0                                   # fixed clock

    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.db = os.path.join(self.t.name, "rpot.db")
        c = sqlite3.connect(self.db)
        c.execute("CREATE TABLE events(id INTEGER PRIMARY KEY, ts TEXT, data TEXT)")
        step = 60 * 86400 / self.N                          # 60 days of events, oldest first
        c.executemany("INSERT INTO events(ts, data) VALUES(?, 'x')",
                      ((R._iso_cut(0, self.NOW - 60 * 86400 + i * step),) for i in range(self.N)))
        c.execute("CREATE INDEX ev_ts ON events(ts)")
        c.execute("DELETE FROM events WHERE id <= 1000")    # a 1.0.1 purge already removed the oldest rows
        c.commit()
        self.c = c
        self.addCleanup(c.close)

    def exact(self, days):
        return self.c.execute("SELECT COUNT(*) FROM events WHERE ts < ?", (R._iso_cut(days, self.NOW),)).fetchone()[0]

    def run_probe(self, cuts):
        ns_ = {}
        exec(R._PROBE_CODE, ns_)
        ops = [0]

        def tick():
            ops[0] += 1
            return 0
        self.c.set_progress_handler(tick, 100)
        try:
            return ns_["probe"](self.c, cuts), ops[0] * 100
        finally:
            self.c.set_progress_handler(None, 0)

    def check(self, method):
        cuts = {d: R._iso_cut(d, self.NOW) for d in (30, 45, 90)}
        out, ops = self.run_probe(list(cuts.values()))
        self.assertEqual(out["method"], method)
        self.assertLess(ops, 20_000, ops)                  # a scan of 99k rows needs far more VM steps
        for d, cut in cuts.items():
            est = out["first"][cut] - out["lo"]
            self.assertLessEqual(abs(est - self.exact(d)), 2, d)
        self.assertEqual(out["oldest"], self.c.execute("SELECT MIN(ts) FROM events").fetchone()[0])
        return out

    def test_index_seek(self):
        out = self.check("index")
        self.assertEqual(out["lo"], 1001)
        _sum, ops = self.run_probe([])
        scan = [0]
        self.c.set_progress_handler(lambda: scan.__setitem__(0, scan[0] + 1) or 0, 100)
        self.c.execute("SELECT COUNT(*) FROM events WHERE data = 'x'").fetchone()
        self.c.set_progress_handler(None, 0)
        self.assertGreater(scan[0] * 100, 50 * ops)       # the probe is far cheaper than one scan

    def test_without_ev_ts_bisects_by_id(self):
        self.c.execute("DROP INDEX ev_ts")
        self.c.commit()
        self.check("ids")

    def test_child_process_and_numbers(self):
        with mock.patch.object(R, "A", ns()), mock.patch.object(R, "db_helper", local_helper(self.db)):
            pr = R.events_probe(self.db, [30, 90], now=self.NOW, image=IMG)
        self.assertEqual(pr["total"], self.N - 1000)
        self.assertLessEqual(abs(pr["old"][30] - self.exact(30)), 2)
        self.assertEqual(pr["old"][90], 0)
        self.assertEqual(R._approx(pr["old"][30]), f"~{round(self.exact(30) / 1000)}k")

    def test_empty_and_failures(self):
        self.c.execute("DELETE FROM events")
        self.c.commit()
        with mock.patch.object(R, "db_helper", local_helper(self.db)):
            self.assertEqual(R.events_probe(self.db, [30], image=IMG)["old"], {30: 0})
            self.assertIsNone(R.events_probe(None, [30], image=IMG))
            self.assertIsNone(R.events_probe(self.db, [30], image=None))          # no image: no estimate
            self.assertIsNone(R.events_probe(self.db, [30], image="nginx:1"))     # never a foreign image
            with mock.patch.object(R, "PROBE_TIMEOUT", 1), \
                    mock.patch.object(R, "_PROBE_MAIN", "import time\ntime.sleep(30)\n"):
                self.assertIsNone(R.events_probe(self.db, [30], image=IMG))
        with mock.patch.object(R, "db_helper", local_helper(os.path.join(self.t.name, "missing.db"))):
            self.assertIsNone(R.events_probe(self.db, [30], image=IMG))

    def test_approx_text(self):
        self.assertEqual([R._approx(x) for x in (None, 0, 7, 12_345, 1_234_567)],
                         ["an unknown number of", "no", "~7", "~12k", "~1.2M"])

    def test_current_event_days(self):
        self.assertEqual(R.current_event_days({"console": {}}), (90, False))
        self.assertEqual(R.current_event_days({"console": {"retention_days": 14}}), (14, True))
        self.assertEqual(R.current_event_days({"console": {"retention_days": 2}}), (3, True))
        self.assertEqual(R.current_event_days({"console": {"retention": {"events": 20}}}), (20, True))


class TestUpdateEventsDaysScope(unittest.TestCase):
    def test_sensor_and_no_crossing_refused(self):
        with mock.patch.object(R, "A", ns(events_days="30")):
            self.assertEqual(Out(R.choose_update_retention, "sensor", "/x", "1.0.1", None).exit, 1)
            with mock.patch.object(R, "VERSION", "1.0.3"):
                o = Out(R.choose_update_retention, "manager", "/x", "1.0.2", None)
        self.assertEqual(o.exit, 1)
        self.assertIn("sudo ./install.sh retention --events-days N", o.text)
        with mock.patch.object(R, "A", ns()), mock.patch.object(R, "VERSION", "1.0.3"):
            self.assertIsNone(Out(R.choose_update_retention, "manager", "/x", "1.0.2", None).ret)


@unittest.skipIf(ROOT_HOST, "the helper child refuses to run as root (the lab runs the suite as uid 10001)")
class TestCopyDatabase(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.db = os.path.join(self.t.name, "rpot.db")
        c = sqlite3.connect(self.db)
        c.execute("CREATE TABLE t(x)")
        c.execute("INSERT INTO t VALUES(1)")
        c.commit()
        c.close()
        self.out = os.path.join(self.t.name, "b")
        os.mkdir(self.out, 0o700)
        for p in (mock.patch.object(R, "db_helper", local_helper(self.db)), mock.patch.object(R, "DECOY_UID", UID)):
            p.start()
            self.addCleanup(p.stop)

    def leftovers(self):
        return [n for n in os.listdir(self.out) if n.startswith(".db-copy-")]

    def test_copy_ok_private_and_no_leftovers(self):
        dst = os.path.join(self.out, "rpot.db")
        o = Out(R.copy_database, self.db, dst, "/b", IMG)
        self.assertIsNone(o.exit, o.text)
        st = os.lstat(dst)
        self.assertEqual((stat.S_IMODE(st.st_mode), st.st_nlink), (0o600, 1))
        self.assertEqual(sqlite3.connect(dst).execute("SELECT x FROM t").fetchone(), (1,))
        self.assertEqual(self.leftovers(), [])

    def test_child_uses_mmap_and_preread_by_budget(self):
        size = os.path.getsize(self.db)
        for budget, want_start in ((10 ** 9, 0), (0, None)):
            dst = os.path.join(self.out, f"c{budget}.db")
            r = local_helper(self.db)(IMG, R._BACKUP_CHILD, [R.HELPER_DB, dst, str(budget)], 60)
            self.assertEqual(r.returncode, 0, r.stderr)
            lines = r.stdout.split("\n")
            self.assertEqual(lines[0], "copied")
            tag, mm, start = lines[1].split()
            self.assertEqual(tag, "checking")
            self.assertGreaterEqual(int(mm), size)                 # the whole small copy is inside the mmap window
            self.assertEqual(int(start), want_start if want_start is not None else os.path.getsize(dst))
            self.assertEqual(lines[2], "ok")

    def test_timeout_removes_the_partial_copy(self):
        dst = os.path.join(self.out, "copy.db")
        with mock.patch.object(R, "backup_timeout", lambda *a: 1), \
                mock.patch.object(R, "_BACKUP_CHILD", "import time; time.sleep(30)"):
            o = Out(R.copy_database, self.db, dst, "/b", IMG)
        self.assertEqual(o.exit, 1)
        self.assertIn("did not finish within 1 s (size-based limit)", o.text)
        self.assertFalse(os.path.exists(dst))
        self.assertEqual(self.leftovers(), [])

    def test_existing_target_or_link_refused(self):
        dst = os.path.join(self.out, "copy.db")
        os.symlink("/nonexistent-target", dst)
        o = Out(R.copy_database, self.db, dst, "/b", IMG)
        self.assertEqual(o.exit, 1)
        self.assertIn("already exists", o.text)

    def test_corrupt_source_fails(self):
        open(self.db, "wb").write(b"SQLite format 3\x00" + b"\xff" * 4000)
        o = Out(R.copy_database, self.db, os.path.join(self.out, "c2.db"), "/b", IMG)
        self.assertEqual(o.exit, 1)
        self.assertIn("the database backup failed", o.text)
        self.assertEqual(self.leftovers(), [])

    def test_foreign_image_never_runs(self):
        o = Out(R.copy_database, self.db, os.path.join(self.out, "c3.db"), "/b", "alpine:3")
        self.assertEqual(o.exit, 1)
        self.assertIn("could not start (not a ReD-Pot image", o.text)

    def test_copy_swapped_for_a_link_by_the_child_is_refused(self):
        evil = os.path.join(self.t.name, "evil")
        open(evil, "w").write("x")
        code = ("import os,sys\nos.symlink(%r, sys.argv[2])\nprint('ok')\n" % evil)
        with mock.patch.object(R, "_BACKUP_CHILD", code):
            o = Out(R.copy_database, self.db, os.path.join(self.out, "c4.db"), "/b", IMG)
        self.assertEqual(o.exit, 1)
        self.assertIn("missing or not a plain file", o.text)
        self.assertFalse(os.path.lexists(os.path.join(self.out, "c4.db")))


class TestBackupTimeModel(unittest.TestCase):
    """RC-62 (QA U1): the limit and the ETA scale with the database size and with what fits in memory."""

    def test_lab_vm_case_gets_a_limit_above_what_qa_saw(self):
        S = int(3.1 * GIB)
        mem = R.check_memory(S, avail=1 * GIB)                    # little RAM: the copy cannot stay cached
        self.assertEqual(mem, R.HELPER_MIN_MEMORY)
        p = R.check_plan(S, mem)
        self.assertEqual((p["mmap_cold"], p["read_cold"], p["preread"]), (R.MMAP_MAX, S - R.MMAP_MAX, 0))
        cp, ck = R.backup_eta(S, mem)
        self.assertGreater(ck, 15 * 60)                            # the read() tail alone is ~1.1 GiB of random reads
        limit = R.backup_timeout(S, mem)
        self.assertGreater(limit, 2 * (cp + ck))
        self.assertGreater(limit, 90 * 60)                         # QA's read()-only check ran > 40 min
        mem = R.check_memory(S, avail=int(3.7 * GIB))              # the lab VM's free memory: the tail is pre-read
        p = R.check_plan(S, mem)
        self.assertEqual((p["preread"], p["hot"], p["read_cold"]), (S - R.MMAP_MAX, S - R.MMAP_MAX, 0))

    def test_lab_vm_102_update_eta_is_not_short(self):
        """RC-73 (QA L-1): lab VM, 1.0.2 update, 3.1 GiB DB, 36 % checked from memory: printed check ~5 min, real 516 s
        (copy ~90 s). The ETA must now be at least the real time, not far above it, with a generous limit."""
        S = int(3.14 * GIB)                                         # "database 3.1 GiB", "copy 3.3 GiB" (x 1.05)
        mem = R.check_memory(S, avail=int(3.7 * GIB))
        self.assertEqual(round(R.cached_fraction(S, mem) * 100), 36)
        cp, ck = R.backup_eta(S, mem)
        self.assertGreaterEqual(cp, 90)                             # copy: real 90 s
        self.assertGreaterEqual(ck, 516)                            # check: real 516 s, never printed short
        self.assertLessEqual(ck, 1.25 * 516)                        # ... and still realistic
        self.assertEqual(R._mins(ck), "9 min")
        limit = R.backup_timeout(S, mem)
        self.assertGreaterEqual(limit, 5 * (90 + 516))              # >= 5x the real copy + check
        self.assertGreater(limit, 2 * (cp + ck))
        self.assertEqual(R._mins(limit), "1 h 33 min")              # the limit QA saw is unchanged

    def test_enough_memory_means_a_hot_check(self):
        S = int(3.1 * GIB)
        mem = R.check_memory(S, avail=8 * GIB)
        self.assertEqual(mem, S + R.HELPER_OVERHEAD)
        self.assertEqual(R.check_plan(S, mem)["preread"], S)
        self.assertEqual(R.cached_fraction(S, mem), 1.0)
        cp, ck = R.backup_eta(S, mem)
        self.assertLess(ck, 10 * 60)
        self.assertGreater(R.backup_timeout(S, mem), 2 * (cp + ck))   # the limit still assumes half of it cold

    def test_small_db_and_monotonic(self):
        self.assertEqual(R.backup_timeout(0), 600)
        last = 0
        for gib in (0.5, 1, 2, 4, 8, 16):
            t = R.backup_timeout(int(gib * GIB), R.HELPER_MIN_MEMORY)
            self.assertGreaterEqual(t, last)
            last = t
        self.assertEqual(R._mins(45 * 60), "45 min")
        self.assertEqual(R._mins(150 * 60), "2 h 30 min")

    def test_mem_available(self):
        with tempfile.NamedTemporaryFile("w", suffix=".meminfo") as f:
            f.write("MemTotal: 4000000 kB\nMemAvailable:    3000000 kB\n")
            f.flush()
            self.assertEqual(R.mem_available(f.name), 3000000 * 1024)
        self.assertIsNone(R.mem_available("/nonexistent"))
        self.assertEqual(R.check_memory(GIB, avail=None) >= R.HELPER_MIN_MEMORY, True)

    def test_precheck_says_long_and_names_the_ways_out(self):
        sp = {"S": 8 * GIB, "same": True, "free_d": 50 * GIB, "need_same": 9 * GIB, "G": GIB, "reserve": GIB}
        with mock.patch.object(R, "mem_available", lambda path="/proc/meminfo": 4 * GIB):
            text = ANSI.sub("", "\n".join(R._space_lines(sp, "/var/backups/redpot", "/x/rpot.db")))
        self.assertIn("check ≈ ", text)
        self.assertIn("long backup", text)
        self.assertIn("--backup-dir PATH on a faster (SSD) disk", text)
        self.assertIn("--no-db-backup (typed confirmation", text)
        self.assertIn("The console keeps running and storing events meanwhile", text)
        sp["S"] = 200 * MIB
        with mock.patch.object(R, "mem_available", lambda path="/proc/meminfo": 8 * GIB):
            text = ANSI.sub("", "\n".join(R._space_lines(sp, "/var/backups/redpot", "/x/rpot.db")))
        self.assertNotIn("long backup", text)


@unittest.skipIf(ROOT_HOST, "the helper child refuses to run as root")
class TestBackupHeartbeat(unittest.TestCase):
    def test_copy_and_check_progress_lines(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        db = os.path.join(t.name, "rpot.db")
        c = sqlite3.connect(db)
        c.execute("CREATE TABLE t(x)")
        c.commit()
        c.close()
        out = os.path.join(t.name, "b")
        os.mkdir(out, 0o700)
        slow = R._BACKUP_CHILD.replace('print("copied", flush=True)',
                                       'import time\ntime.sleep(0.7)\nprint("copied", flush=True)\ntime.sleep(0.7)')
        self.assertNotEqual(slow, R._BACKUP_CHILD)
        with mock.patch.object(R, "db_helper", local_helper(db)), mock.patch.object(R, "DECOY_UID", UID), \
                mock.patch.object(R, "HEARTBEAT_S", 0.25), mock.patch.object(R, "_BACKUP_CHILD", slow):
            o = Out(R.copy_database, db, os.path.join(out, "rpot.db"), "/b", IMG)
        self.assertIsNone(o.exit, o.text)
        self.assertIn("Copying the database (", o.text)
        self.assertIn("… copying the database: ", o.text)
        self.assertIn("… copy done in ", o.text)
        self.assertIn("… checking the copy: ", o.text)
        self.assertIn("the console keeps running", o.text)


class TestProbeBackdatedIds(unittest.TestCase):
    """QA Info: ids need not grow with time at the start (install-day events, then a backdated fill)."""

    def test_nothing_older_than_the_cut_is_zero(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        c = sqlite3.connect(os.path.join(t.name, "x.db"))
        c.execute("CREATE TABLE events(id INTEGER PRIMARY KEY, ts TEXT)")
        c.execute("CREATE INDEX ev_ts ON events(ts)")
        now = 1_800_000_000
        c.executemany("INSERT INTO events(ts) VALUES(?)", [(R._iso_cut(0, now),)] * 7 +
                      [(R._iso_cut(28 - i / 100, now),) for i in range(2800)])
        ns_ = {}
        exec(R._PROBE_CODE, ns_)
        cuts = [R._iso_cut(30, now), R._iso_cut(90, now), R._iso_cut(10, now)]
        out = ns_["probe"](c, cuts)
        self.assertEqual(out["first"][cuts[0]] - out["lo"], 0)
        self.assertEqual(out["first"][cuts[1]] - out["lo"], 0)
        self.assertGreater(out["first"][cuts[2]] - out["lo"], 0)


class TestDbHelperHardening(unittest.TestCase):
    """L2: the helpers that open rpot.db run as uid 10001 in a throwaway container and re-check the file on its fd."""

    def test_container_argv(self):
        a = R.helper_argv("rpot:1.0.1", "n1", "print(1)", [R.HELPER_DB], out_dir="/var/backups/redpot/x/.db-copy-1")
        for want in (["--user", f"{R.DECOY_UID}:{R.DECOY_UID}"], ["--network", "none"], ["--read-only"],
                     ["--cap-drop", "ALL"], ["--security-opt", "no-new-privileges"], ["--pids-limit", "64"],
                     ["-v", "redpot_console-data:/var/lib/rpot"], ["-v", "/var/backups/redpot/x/.db-copy-1:/out"],
                     ["--entrypoint", "python", "rpot:1.0.1", "-I", "-c", "print(1)", R.HELPER_DB], ["--rm"]):
            self.assertTrue(any(a[i:i + len(want)] == want for i in range(len(a))), want)
        self.assertNotIn("--privileged", a)
        self.assertNotIn("--user", [x for x in a if x == "0"])
        for bad in ("nginx:latest", "rpot:latest", "ghcr.io/x/rpot:1.0.1", "", None, "rpot:1.0.1 --privileged"):
            with self.assertRaises(ValueError, msg=bad):
                R.helper_argv(bad, "n", "x", [])
        self.assertIsNone(R.helper_image("/nonexistent"))

    def test_db_helper_removes_the_container_on_timeout(self):
        calls = []

        def streaming(argv, timeout, heartbeat=None, on_timeout=None, every=None):
            calls.append(argv)
            on_timeout()
            raise subprocess.TimeoutExpired(argv, timeout)
        with mock.patch.object(R, "run_streaming", streaming), \
                mock.patch.object(R.subprocess, "run", lambda argv, **k: calls.append(argv)):
            with self.assertRaises(subprocess.TimeoutExpired):
                R.db_helper("rpot:1.0.1", "x", [R.HELPER_DB], 1)
        name = calls[0][calls[0].index("--name") + 1]
        self.assertTrue(name.startswith("redpot-dbhelper-"))
        self.assertEqual(calls[1], ["docker", "rm", "-f", name])

    def test_run_streaming_heartbeat_output_and_timeout(self):
        beats = []
        code = "import time,sys\nprint('copied',flush=True)\ntime.sleep(0.8)\nprint('ok')\n"
        r = R.run_streaming([sys.executable, "-I", "-c", code], 30, lambda e, lines: beats.append((e, lines)), every=0.2)
        self.assertEqual((r.returncode, r.stdout), (0, "copied\nok\n"))
        self.assertGreaterEqual(len(beats), 2)
        self.assertIn("copied\n", beats[-1][1])
        hit = []
        with self.assertRaises(subprocess.TimeoutExpired):
            R.run_streaming([sys.executable, "-I", "-c", "import time; time.sleep(30)"], 0.5,
                            on_timeout=lambda: hit.append(1))
        self.assertEqual(hit, [1])

    def prelude(self, uid=None):
        ns_ = {}
        exec(R._CHILD_PRELUDE.replace(f"UID = {R.DECOY_UID}", f"UID = {UID if uid is None else uid}"), ns_)
        if ROOT_HOST:       # RC-111: in-process as root (CI): the fd checks are under test here, the root refusal is
            ns_["os"] = HS.NonRootOs(R.DECOY_UID)       # covered by test_child_refuses_root; the child sees uid 10001
        return ns_

    def mkdb(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        db = os.path.join(t.name, "rpot.db")
        c = sqlite3.connect(db)
        c.execute("CREATE TABLE events(id INTEGER PRIMARY KEY, ts TEXT)")
        c.commit()
        c.close()
        return t.name, db

    def test_child_refuses_root(self):
        ns_ = self.prelude()
        _d, db = self.mkdb()
        with mock.patch.object(ns_["os"], "geteuid", lambda: 0), self.assertRaises(SystemExit) as e, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            ns_["open_db"](db)
        self.assertEqual(e.exception.code, 3)
        self.assertIn("does not run as root", err.getvalue())

    @unittest.skipIf(ROOT_HOST, "needs a non-root test user")
    def test_helper_child_runs_as_non_root(self):
        _d, db = self.mkdb()
        r = local_helper(db)(IMG, "c, fd = open_db(sys.argv[1])\nprint(os.geteuid(), os.getegid())\n", [R.HELPER_DB], 30)
        self.assertEqual(r.returncode, 0, r.stderr)
        uid, gid = map(int, r.stdout.split())
        self.assertNotEqual((uid, gid), (0, 0))
        self.assertNotIn(0, (uid, gid))

    def refused(self, db, ns_=None):
        ns_ = ns_ or self.prelude()
        with self.assertRaises(SystemExit) as e, contextlib.redirect_stderr(io.StringIO()) as err:
            ns_["open_db"](db)
        self.assertEqual(e.exception.code, 3)
        return err.getvalue()

    def test_fd_checks(self):
        d, db = self.mkdb()
        other = os.path.join(d, "other.db")
        os.rename(db, other)
        os.symlink(other, db)
        with self.assertRaises(OSError):                                  # O_NOFOLLOW: a symlink is never opened
            self.prelude()["open_db"](db)
        os.remove(db)
        os.mkfifo(db)
        self.assertIn("not a regular file", self.refused(db))           # O_NONBLOCK: a FIFO does not block
        os.remove(db)
        os.link(other, db)
        self.assertIn("2 hard links", self.refused(db))
        os.remove(other)
        self.assertIn(f"owned by uid {UID}", self.refused(db, self.prelude(uid=UID + 1)))
        os.symlink("/etc/passwd", db + "-wal")
        self.assertIn("-wal is not a regular file", self.refused(db))
        os.remove(db + "-wal")
        c, fd = self.prelude()["open_db"](db)
        c.close()
        os.close(fd)

    def swap_during_open(self, how):
        d, db = self.mkdb()
        other = os.path.join(d, "other.db")
        sqlite3.connect(other).close()
        ns_ = self.prelude()
        real = ns_["sqlite3"].connect

        def connect(*a, **k):                                             # the race: after the fd check
            if how == "symlink":
                os.rename(db, db + ".old")
                os.symlink(other, db)
            else:
                os.rename(db, db + ".old")
                os.link(other, db)
            return real(*a, **k)
        ns_["sqlite3"] = types.SimpleNamespace(connect=connect)
        return self.refused(db, ns_)

    def test_symlink_swap_after_the_check_is_refused(self):
        self.assertIn("changed while it was opened", self.swap_during_open("symlink"))

    def test_hardlink_swap_after_the_check_is_refused(self):
        self.assertIn("changed while it was opened", self.swap_during_open("hardlink"))


class TestTerminalFiltering(unittest.TestCase):
    """L3: nothing read from the database reaches root's terminal with control or escape characters."""

    def test_clean_text_and_ts(self):
        self.assertEqual(R._clean_text("a\x1b[8mb\x07c\u202ed\u200be\x9bf"), "a[8mbcdef")
        self.assertEqual(R._clean_text(None), "")
        for bad in ("2026-01-01T\x1b[8m", "2026-01-01\x1b]0;x\x07", "\x1b[2J2026-01-01T00:00:00Z",
                    "2026-01-01T00:00:00Z\n", "２０２６-01-01T00:00", "2026-01-01T00:00:00\u202e", 5, None):
            self.assertIsNone(R._ts_or_none(bad), repr(bad))
        self.assertEqual(R._ts_or_none("2026-11-10T08:00:00.123Z"), "2026-11-10T08:00:00.123Z")

    @unittest.skipIf(ROOT_HOST, "the helper child refuses to run as root")
    def test_hostile_oldest_ts_never_printed(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        db = os.path.join(t.name, "rpot.db")
        c = sqlite3.connect(db)
        c.execute("CREATE TABLE events(id INTEGER PRIMARY KEY, ts TEXT)")
        c.execute("CREATE INDEX ev_ts ON events(ts)")
        hostile = "0000-\x1b[8mHIDDEN\x1b]0;pwn\x07"                      # sorts first: it is MIN(ts)
        c.executemany("INSERT INTO events(ts) VALUES(?)", [(hostile,), ("2026-11-01T00:00:00.000Z",)])
        c.commit()
        c.close()
        with mock.patch.object(R, "db_helper", local_helper(db)):
            pr = R.events_probe(db, [30], image=IMG)
            self.assertEqual(pr["total"], 2)
            self.assertIsNone(pr["oldest"])
            self.assertIsNone(R._oldest_event(db, IMG))
            o = Out(R._purge_preview, db, 30, IMG)
        self.assertNotIn("\x1b", o.raw)
        self.assertNotIn("HIDDEN", o.raw)


# ----------------------------------------------------------------------------- settings CLIs
class _Manager(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.d = os.path.join(self.t.name, "manager")
        os.makedirs(self.d)
        open(os.path.join(self.d, "docker-compose.yml"), "w").write(f"services:\n  c:\n    image: {R.IMAGE}\n")
        self.put({"version": 2, "console": {"admin_token": "x", "retention_days": 60}, "alerts": {"min_level": 3}})
        os.chmod(os.path.join(self.d, "rpot.json"), 0o640)
        self.calls = []
        for p in (mock.patch.object(R, "UPDATE_BACKUP_ROOT", os.path.join(self.t.name, "bk")),
                  mock.patch.object(R, "_restart_console", lambda d: self.calls.append("restart") or True),
                  mock.patch.object(R, "run", lambda c, **k: self.calls.append(c) or
                                    subprocess.CompletedProcess(c, 0, "", ""))):
            p.start()
            self.addCleanup(p.stop)

    def put(self, cfg):
        open(os.path.join(self.d, "rpot.json"), "w").write(json.dumps(cfg))

    def cfg(self):
        return json.load(open(os.path.join(self.d, "rpot.json")))

    def go(self, fn, **a):
        with mock.patch.object(R, "A", ns(dir=self.d, **a)):
            return Out(fn)


class TestRetentionCli(_Manager):
    def test_show(self):
        o = self.go(R.retention_mode)
        self.assertIsNone(o.exit, o.text)
        self.assertIn("events              60 days  (set; default 30, allowed 3..90", o.text)
        self.assertIn("alert records       90 days  (fixed)", o.text)
        self.assertIn("incidents, hosts   365 days  (fixed", o.text)
        self.assertEqual(self.calls, [])

    def test_set_events_keeps_owner_and_mode(self):
        st0 = os.lstat(os.path.join(self.d, "rpot.json"))
        o = self.go(R.retention_mode, events_days="14")
        self.assertIsNone(o.exit, o.text)
        c = self.cfg()
        self.assertEqual(c["console"]["retention"], {"events": 14})
        self.assertNotIn("retention_days", c["console"])
        st = os.lstat(os.path.join(self.d, "rpot.json"))
        self.assertEqual((st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)), (st0.st_uid, st0.st_gid, 0o640))
        self.assertEqual(self.calls[-1], "restart")
        self.assertFalse([c for c in self.calls[:-1] if c[:3] != ["docker", "volume", "inspect"]])
        self.assertIn("events retention 60 → 14 days", o.text)

    def test_bounds(self):
        for v in ("2", "91", "abc", "-5", "30.0", "1e1", ""):
            o = self.go(R.retention_mode, events_days=v)
            self.assertEqual(o.exit, 1, v)
            self.assertIn("--events-days", o.text)
        self.assertEqual(self.cfg()["console"]["retention_days"], 60)
        self.assertEqual(self.calls, [])

    def test_resume(self):
        o = self.go(R.retention_mode, resume=True)
        self.assertIsNone(o.exit, o.text)
        self.assertGreater(C.retention_resume(self.cfg()), 1700000000)

    def test_cancel_and_old_version(self):
        with mock.patch.object(R, "ask_yes", lambda *a, **k: False):
            self.assertEqual(self.go(R.retention_mode, events_days="10").exit, 1)
        self.assertNotIn("retention", self.cfg()["console"])
        open(os.path.join(self.d, "docker-compose.yml"), "w").write("services:\n  c:\n    image: rpot:0.9.0\n")
        o = self.go(R.retention_mode, events_days="10")
        self.assertIn("Run sudo ./install.sh update first", o.text)

    def test_symlinked_rpot_json_refused(self):
        p = os.path.join(self.d, "rpot.json")
        os.rename(p, p + ".real")
        os.symlink(p + ".real", p)
        o = self.go(R.retention_mode, events_days="10")
        self.assertEqual(o.exit, 1)
        self.assertIn("is not readable", o.text)

    @pytest.mark.slow
    def test_enterprise_flags_refused_by_the_cli(self):
        for args in (["--alerts-days", "30"], ["--incidents-days", "30"], ["--whatever"]):
            p = subprocess.run([sys.executable, INSTALLER, "retention", *args, "--dry-run"], capture_output=True,
                               text=True, timeout=60)
            out = ANSI.sub("", p.stdout + p.stderr)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn("per-type retention (alert records, incidents, hosts) is a ReD-Pot Enterprise feature", out)
            self.assertIn("Only --events-days N (3..90)", out)
        p = subprocess.run([sys.executable, INSTALLER, "noise", "--events-days", "5", "--dry-run"],
                           capture_output=True, text=True, timeout=60)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("--events-days is an option of 'update' / 'retention' only", p.stderr)


class TestNoiseCli(_Manager):
    def test_show_default(self):
        o = self.go(R.noise_mode)
        self.assertIn("noise gate          on", o.text)
        self.assertIn("--alert-level       4", o.text)
        self.assertEqual(self.calls, [])

    def test_set_and_back_to_default(self):
        o = self.go(R.noise_mode, noise_off=True, sample="0", sources="500", alert_level="3", max_level="1")
        self.assertIsNone(o.exit, o.text)
        c = self.cfg()
        self.assertEqual(c["noise"], {"enabled": False, "max_level": 1, "sample_per_hour": 0, "sources_per_hour": 500})
        self.assertEqual(c["alerts"], {"min_level": 3, "public_min_level": 3})
        self.assertIn("every internet scan creates incidents", o.text)
        o = self.go(R.noise_mode, noise_on=True, sample="20", sources="2000", alert_level="4", max_level="2")
        self.assertIsNone(o.exit, o.text)
        c = self.cfg()
        self.assertNotIn("noise", c)
        self.assertEqual(c["alerts"], {"min_level": 3})

    def test_bounds(self):
        for kw in ({"max_level": "3"}, {"max_level": "0"}, {"sample": "1001"}, {"sources": "20001"},
                   {"alert_level": "2"}, {"alert_level": "6"}, {"noise_on": True, "noise_off": True}):
            self.assertEqual(self.go(R.noise_mode, **kw).exit, 1, kw)
        self.assertNotIn("noise", self.cfg())


class TestDecoyLimitsCli(_Manager):
    def test_manager_set_and_reset(self):
        ctx = {"ifs": {"eth0": {"ip": "10.0.0.5"}}, "mgmt": "eth0"}
        ctls = []
        with mock.patch.object(R, "_add_context", lambda d, **k: ctx), \
                mock.patch.object(R, "ctl", lambda d, *a: ctls.append(a)):
            o = self.go(R.decoy_limits_mode, fg_bulk_rate="200", fg_per_source_min="120")
            self.assertIsNone(o.exit, o.text)
            self.assertEqual(self.cfg()["floodgate"], {"bulk_rate": 200, "per_source_min": 120})
            self.assertEqual(ctls, [("compose", "-d", "/d", "--ui-bind", "10.0.0.5")])
            self.assertIn(["systemctl", "reload", "redpot"], self.calls)
            o = self.go(R.decoy_limits_mode, fg_bulk_rate="200", fg_per_source_min="120")
            self.assertIn("unchanged — nothing to do", o.text)
            o = self.go(R.decoy_limits_mode, target="reset")
            self.assertIsNone(o.exit, o.text)
            self.assertNotIn("floodgate", self.cfg())

    def test_bad_values_and_args(self):
        for kw in ({"fg_bulk_rate": "9"}, {"fg_other_rate": "5001"}, {"fg_per_source_min": "1e3"},
                   {"target": "reset", "fg_bulk_rate": "100"}, {"target": "show", "fg_bulk_rate": "100"},
                   {"target": "evil"}):
            self.assertEqual(self.go(R.decoy_limits_mode, **kw).exit, 1, kw)
        self.assertNotIn("floodgate", self.cfg())

    def test_show(self):
        o = self.go(R.decoy_limits_mode)
        self.assertIn("--bulk-rate", o.text)
        self.assertIn("(default; default 50, allowed 10..2000; RPOT_EMIT_BULK_RATE)", o.text)


class TestDecoyLimitsSensorHost(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.d = os.path.join(self.t.name, "sensor")
        os.makedirs(os.path.join(self.d, "conf"))
        open(os.path.join(self.d, "conf", "sensor.json"), "w").write("{}")
        with mock.patch.object(R, "A", ns()):
            self.base = R.sensor_compose_text("BR-FS-01", "windows-file-server", "192.168.50.10", "eth1", False)
        open(os.path.join(self.d, "docker-compose.yml"), "w").write(self.base)
        self.calls = []

    def go(self, **a):
        with mock.patch.object(R, "A", ns(dir=self.d, **a)), \
                mock.patch.object(R, "UPDATE_BACKUP_ROOT", os.path.join(self.t.name, "bk")), \
                mock.patch.object(R, "run", lambda c, **k: self.calls.append(c)):
            return Out(R.decoy_limits_mode)

    def test_set_then_reset(self):
        o = self.go(fg_other_rate="300")
        self.assertIsNone(o.exit, o.text)
        p = os.path.join(self.d, "conf", "floodgate.json")
        self.assertEqual(json.load(open(p)), {"other_rate": 300})
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)
        self.assertIn('      RPOT_EMIT_OTHER_RATE: "300"\n', open(os.path.join(self.d, "docker-compose.yml")).read())
        self.assertEqual(self.calls, [["systemctl", "reload", "redpot-sensor"]])
        o = self.go(target="reset")
        self.assertIsNone(o.exit, o.text)
        self.assertFalse(os.path.exists(p))
        self.assertEqual(open(os.path.join(self.d, "docker-compose.yml")).read(), self.base)

    def test_broken_conf_never_stops(self):
        open(os.path.join(self.d, "conf", "floodgate.json"), "w").write("{nope")
        with mock.patch.object(R, "A", ns()):
            o = Out(R.read_floodgate_conf, self.d)
        self.assertEqual(o.ret, {})
        self.assertIn("is not readable", o.text)


if __name__ == "__main__":
    unittest.main()
