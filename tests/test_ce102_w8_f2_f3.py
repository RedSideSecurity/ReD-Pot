"""CE 1.0.2 W8: F2 (uninstall --purge-image removes the local and the ghcr tags, nothing else) and F3 (version
commands; the version is shown to the admin only)."""
import contextlib
import io
import os
import re
import subprocess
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
from rpot import VERSION  # noqa: E402

ANSI = re.compile(r"\x1b\[[0-9;]*m")
GHCR = "ghcr.io/redsidesecurity/red-pot"
INSTALLER = os.path.join(REPO, "installer", "redpot_install.py")


def compose(*tags):
    return "services:\n" + "".join(f"  s{i}:\n    image: {t}\n" for i, t in enumerate(tags))


class FakeDocker:
    """Records every command; `present` = tags on the host, `in_use` = tags Docker refuses to remove."""

    def __init__(self, present, in_use=()):
        self.present, self.in_use, self.log = set(present), set(in_use), []

    def __call__(self, cmd, check=True, capture=False, quiet=False, **k):
        self.log.append(cmd if isinstance(cmd, str) else list(cmd))
        rc, err = 0, ""
        if isinstance(cmd, list) and cmd[:3] == ["docker", "image", "inspect"]:
            rc = 0 if cmd[-1] in self.present else 1
        elif isinstance(cmd, list) and cmd[:3] == ["docker", "image", "rm"]:
            t = cmd[-1]
            if t in self.in_use:
                rc, err = 1, (f"Error response from daemon: conflict: unable to remove repository reference \"{t}\" "
                              f"(must force) - container 0123abcd is using its referenced image")
            elif t not in self.present:
                rc, err = 1, f"Error: No such image: {t}"
            else:
                self.present.discard(t)
        return subprocess.CompletedProcess(cmd, rc, "", err)

    def docker(self):
        return [c for c in self.log if isinstance(c, list) and c[:1] == ["docker"]]

    def removed(self):
        return [c[-1] for c in self.docker() if c[:3] == ["docker", "image", "rm"]]


def _ns(**kw):
    base = dict(dry_run=False, yes=True, no_ssh_move=False, dir=None, keep_data=False, purge_image=True)
    base.update(kw)
    return types.SimpleNamespace(**base)


class TestTagSelection(unittest.TestCase):
    def test_twins_and_only_the_two_patterns(self):
        got = R.with_registry_twins(["rpot:1.0.0-hotfix1", "rpot:1.0.0", "nginx:latest", "rpot:latest",
                                     "ghcr.io/evil/red-pot:1.0.0", f"{GHCR}:1.0.1", "rpot:1.0.0",
                                     "registry.example/rpot:1.0.0", "rpot:1.0.0;rm", f"{GHCR}:latest"])
        self.assertEqual(got, ["rpot:1.0.0-hotfix1", f"{GHCR}:1.0.0", "rpot:1.0.0", f"{GHCR}:1.0.1"])

    def test_installed_and_installer_version(self):
        with tempfile.TemporaryDirectory() as t:
            man, sen = os.path.join(t, "m"), os.path.join(t, "s")
            for d, c in ((man, compose("rpot:1.0.0-hotfix1", "rpot:1.0.0", "postgres:16")), (sen, compose("rpot:1.0.0"))):
                os.makedirs(d)
                open(os.path.join(d, "docker-compose.yml"), "w").write(c)
            got = R.purge_image_tags([man, sen, os.path.join(t, "missing")])
        self.assertEqual(got, ["rpot:1.0.0-hotfix1", f"{GHCR}:1.0.0", "rpot:1.0.0", R.IMAGE, R.REGISTRY_IMAGE])


class TestPurgeImages(unittest.TestCase):
    def run_purge(self, tags, present, in_use=()):
        fd = FakeDocker(present, in_use)
        buf = io.StringIO()
        with mock.patch.object(R, "run", fd), contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            res = R.purge_images(tags)
        return fd, res, ANSI.sub("", buf.getvalue())

    def test_removes_present_tags_without_force_or_prune(self):
        tags = ["rpot:1.0.1", f"{GHCR}:1.0.1", "rpot:1.0.0", f"{GHCR}:1.0.0"]
        fd, (gone, kept), out = self.run_purge(tags, {"rpot:1.0.1", f"{GHCR}:1.0.1", "nginx:latest"})
        self.assertEqual(gone, ["rpot:1.0.1", f"{GHCR}:1.0.1"])
        self.assertEqual(kept, [])
        self.assertEqual(fd.removed(), ["rpot:1.0.1", f"{GHCR}:1.0.1"])       # absent tags are not even tried
        for c in fd.docker():
            self.assertNotIn("-f", c)
            self.assertNotIn("--force", c)
            self.assertNotIn("prune", c)
        self.assertIn("nginx:latest", fd.present)
        self.assertIn("removed the Docker image(s) rpot:1.0.1, " + f"{GHCR}:1.0.1", out)

    def test_in_use_tag_is_reported_not_forced(self):
        fd, (gone, kept), out = self.run_purge(["rpot:1.0.1", f"{GHCR}:1.0.1"], {"rpot:1.0.1", f"{GHCR}:1.0.1"},
                                               in_use={"rpot:1.0.1"})
        self.assertEqual((gone, kept), ([f"{GHCR}:1.0.1"], ["rpot:1.0.1"]))
        self.assertIn("Docker image rpot:1.0.1 was kept", out)
        self.assertIn("container 0123abcd is using its referenced image", out)
        self.assertIn("sudo docker image rm rpot:1.0.1", out)
        self.assertEqual([c for c in fd.removed() if c == "rpot:1.0.1"], ["rpot:1.0.1"])   # one try, no retry -f

    def test_foreign_tag_never_reaches_docker(self):
        fd, (gone, kept), _ = self.run_purge(["nginx:latest", "ghcr.io/evil/red-pot:1.0.1", "rpot:latest"],
                                             {"nginx:latest", "ghcr.io/evil/red-pot:1.0.1", "rpot:latest"})
        self.assertEqual(fd.log, [])
        self.assertEqual((gone, kept), ([], []))


class TestUninstallPurgeImage(unittest.TestCase):
    """uninstall --purge-image with every host-changing helper stubbed and docker faked: the docker image rm log
    is exactly the local + ghcr tags of the installed and the installer version."""

    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        root = self.t.name
        self.man = os.path.join(root, "manager")
        os.makedirs(self.man)
        open(os.path.join(self.man, "docker-compose.yml"), "w").write(compose("rpot:1.0.0-hotfix1", "rpot:1.0.0"))
        open(os.path.join(self.man, "rpot.json"), "w").write('{"version": 2}')
        self.etc = os.path.join(root, "etc")
        os.makedirs(os.path.join(self.etc, "systemd"))

    def go(self, fd, **a):
        buf = io.StringIO()
        with mock.patch.object(R, "A", _ns(**a)), \
                mock.patch.multiple(R, INSTALL_DIRS=(self.man,), UNIT_DIR=os.path.join(self.etc, "systemd"),
                                    MOTD=os.path.join(self.etc, "motd"),
                                    UPDATE_BACKUP_ROOT=os.path.join(self.t.name, "backups"), run=fd,
                                    restore_ssh=lambda: None, unpin_ssh=lambda: None,
                                    remove_pinned_route=lambda d: False, restore_stopped=lambda d: None,
                                    ask_yes=lambda *x, **k: True), \
                contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            R.uninstall()
        return ANSI.sub("", buf.getvalue())

    def test_removes_installed_and_installer_tags_nothing_else(self):
        present = {"rpot:1.0.0-hotfix1", "rpot:1.0.0", f"{GHCR}:1.0.0", R.IMAGE, R.REGISTRY_IMAGE,
                   "nginx:latest", "rpot:0.9.0", f"{GHCR}:0.9.0", "python:3.12-slim"}
        fd = FakeDocker(present)
        out = self.go(fd)
        self.assertEqual(sorted(fd.removed()), sorted(["rpot:1.0.0-hotfix1", "rpot:1.0.0", f"{GHCR}:1.0.0",
                                                       R.IMAGE, R.REGISTRY_IMAGE]))
        self.assertEqual(fd.present, {"nginx:latest", "rpot:0.9.0", f"{GHCR}:0.9.0", "python:3.12-slim"})
        self.assertFalse(os.path.exists(self.man))
        self.assertIn("removed the Docker image(s)", out)
        for c in fd.docker():
            self.assertFalse({"-f", "--force", "prune"} & set(c), c)

    def test_keep_data_still_reads_the_tags_and_without_flag_nothing_is_removed(self):
        fd = FakeDocker({"rpot:1.0.0", f"{GHCR}:1.0.0", R.IMAGE})
        self.go(fd, keep_data=True)
        self.assertEqual(sorted(fd.removed()), sorted(["rpot:1.0.0", f"{GHCR}:1.0.0", R.IMAGE]))
        os.makedirs(self.man, exist_ok=True)
        open(os.path.join(self.man, "docker-compose.yml"), "w").write(compose("rpot:1.0.0"))
        fd = FakeDocker({"rpot:1.0.0", f"{GHCR}:1.0.0", R.IMAGE})
        self.go(fd, purge_image=False)
        self.assertEqual(fd.removed(), [])
        self.assertFalse([c for c in fd.docker() if c[:2] == ["docker", "image"]])

    def test_dry_run_plan_lists_both_tags(self):
        def no_run(cmd, **k):
            raise AssertionError(f"dry-run must not run {cmd}")
        out = self.go(no_run, dry_run=True)
        self.assertIn("Docker images (those present; in use = reported, not forced): rpot:1.0.0-hotfix1, "
                      f"{GHCR}:1.0.0, rpot:1.0.0, {R.IMAGE}, {R.REGISTRY_IMAGE}", out)
        self.assertTrue(os.path.isdir(self.man))


class TestVersionCommands(unittest.TestCase):
    def test_rpotctl_version(self):
        p = subprocess.run([sys.executable, os.path.join(REPO, "rpotctl.py"), "version"], capture_output=True,
                           text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.strip(), f"ReD-Pot {VERSION} (community edition)")

    def _installer(self, *args):
        p = subprocess.run([sys.executable, INSTALLER, "version", *args], capture_output=True, text=True, timeout=60)
        return p.returncode, ANSI.sub("", p.stdout + p.stderr)

    def test_install_sh_version_reports_each_install(self):
        with tempfile.TemporaryDirectory() as t:
            m = os.path.join(t, "m")
            os.makedirs(m)
            open(os.path.join(m, "rpot.json"), "w").write("{}")
            open(os.path.join(m, "docker-compose.yml"), "w").write(compose("rpot:1.0.0-hotfix1", "rpot:1.0.0"))
            rc, out = self._installer("--dir", m)
            self.assertEqual(rc, 0, out)
            lines = out.strip().splitlines()
            self.assertEqual(lines[0], f"ReD-Pot installer {VERSION} (community edition)")
            self.assertTrue(lines[1].startswith(f"  manager in {m}: 1.0.0 (hotfix image rpot:1.0.0-hotfix1)"), lines)
            s = os.path.join(t, "s")
            os.makedirs(os.path.join(s, "conf"))
            open(os.path.join(s, "docker-compose.yml"), "w").write(compose(R.IMAGE, R.IMAGE))
            rc, out = self._installer("--dir", s)
            self.assertIn(f"  sensor in {s}: {VERSION} — up to date", out)
            open(os.path.join(s, "docker-compose.yml"), "w").write(compose("nginx:1"))
            rc, out = self._installer("--dir", s)
            self.assertIn(f"  sensor in {s}: unknown (nginx:1)", out)
            rc, out = self._installer("--dir", os.path.join(t, "none"))
            self.assertEqual(rc, 0)
            self.assertIn("no ReD-Pot install found", out)

    def test_install_sh_version_names_an_update_path(self):
        with tempfile.TemporaryDirectory() as t:
            open(os.path.join(t, "rpot.json"), "w").write("{}")
            open(os.path.join(t, "docker-compose.yml"), "w").write(compose("rpot:0.4.0"))
            buf = io.StringIO()
            with mock.patch.object(R, "A", _ns(dir=t)), mock.patch.object(R, "VERSION", "9.9.9"), \
                    mock.patch.object(R, "UPDATE_COMPAT", {("0.4.0", "9.9.9")}), contextlib.redirect_stdout(buf):
                R.show_version()
            self.assertIn("0.4.0 — update with: sudo ./install.sh update", buf.getvalue())
            buf = io.StringIO()
            with mock.patch.object(R, "A", _ns(dir=t)), mock.patch.object(R, "VERSION", "9.9.9"), \
                    mock.patch.object(R, "UPDATE_COMPAT", set()), contextlib.redirect_stdout(buf):
                R.show_version()
            self.assertIn("0.4.0 — this installer cannot update it in place", buf.getvalue())

    def test_install_sh_lists_version(self):
        self.assertIn("./install.sh version", open(os.path.join(REPO, "install.sh")).read())


class TestVersionOnlyForTheAdmin(unittest.TestCase):
    def setUp(self):
        from rpot.console.app import create_app
        from test_unit import mkcfg
        self._tmp = tempfile.TemporaryDirectory()
        self.cfg = mkcfg(self._tmp.name)
        self.cfg["console"]["wall_token"] = "wt-secret"
        with contextlib.redirect_stdout(io.StringIO()):
            self.app = create_app(self.cfg, os.path.join(self._tmp.name, "c.db"))

    def tearDown(self):
        self.app.engine.db.close()
        self._tmp.cleanup()

    def test_login_page_has_no_version(self):
        c = self.app.test_client()
        html = c.get("/").get_data(as_text=True)
        self.assertIn("login", html.lower())
        self.assertNotIn(VERSION, html)
        self.assertNotIn(VERSION, c.get("/static/login.js").get_data(as_text=True))

    def test_admin_summary_has_version_wall_summary_not(self):
        c = self.app.test_client()
        c.post("/login", data={"token": "at"})
        self.assertEqual(c.get("/api/summary").get_json()["version"], VERSION)
        w = self.app.test_client()
        w.get("/wall?k=wt-secret")
        d = w.get("/api/summary").get_json()
        self.assertNotIn("version", d)
        self.assertNotIn(VERSION, w.get("/wall").get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
