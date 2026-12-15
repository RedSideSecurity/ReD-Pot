"""RC-92 (pentest P-6): the installer pulls the prebuilt image by the digest published with the release.

Before, ensure_image() pulled ghcr.io/redsidesecurity/red-pot:<VERSION> by tag and trusted the image's own
io.redside.src-sha256 label. Now the digest comes from red-pot-image.json on the GitHub Release (written by
release.yml after the pushed image passed its checks); the image is pulled by that digest and the label is an extra
check. Offline, unpublished, refused or mismatching → local build, never an unverified prebuilt image.
"""
import io
import json
import os
import re
import sys
import types
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from unittest import mock

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "installer"))

import redpot_install as R  # noqa: E402

WANT = "a" * 64
DIGEST = "sha256:" + "1" * 64
AMD, ARM = "sha256:" + "2" * 64, "sha256:" + "3" * 64


def manifest(**over):
    m = {"schema": 1, "version": R.VERSION, "image": R.REGISTRY_REPO, "tag": R.VERSION, "digest": DIGEST,
         "platforms": {"linux/amd64": AMD, "linux/arm64": ARM}, "src_sha256": WANT, "source_commit": "c" * 40}
    m.update(over)
    return json.dumps(m)


class FakeDocker:
    """Records docker calls. labels: ref → io.redside.src-sha256 of images 'present'; pull_rc: result of pulls."""

    def __init__(self, labels=None, pull_rc=0, pull_err=""):
        self.calls, self.labels, self.pull_rc, self.pull_err = [], dict(labels or {}), pull_rc, pull_err

    def __call__(self, cmd, check=True, capture=False, quiet=False, **kw):
        self.calls.append(list(cmd))
        ok = types.SimpleNamespace(returncode=0, stdout="", stderr="")
        if cmd[:3] == ["docker", "image", "inspect"]:
            ref = cmd[-1]
            if ref not in self.labels:
                return types.SimpleNamespace(returncode=1, stdout="", stderr="No such image")
            return types.SimpleNamespace(returncode=0, stdout=self.labels[ref] + "\n", stderr="")
        if cmd[:2] == ["docker", "pull"]:
            if self.pull_rc:
                return types.SimpleNamespace(returncode=self.pull_rc, stdout="", stderr=self.pull_err)
            self.labels.setdefault(cmd[-1], WANT)
            return ok
        return ok

    def of(self, *prefix):
        return [c for c in self.calls if c[:len(prefix)] == list(prefix)]


class EnsureImage(unittest.TestCase):
    def go(self, docker, fetched=(manifest(), None), build=False, dry_run=False):
        fetch = mock.Mock(return_value=fetched)
        out = io.StringIO()
        with mock.patch.object(R, "A", types.SimpleNamespace(dry_run=dry_run, build=build)), \
                mock.patch.object(R, "run", docker), mock.patch.object(R, "src_hash", lambda *a: WANT), \
                mock.patch.object(R, "fetch_image_manifest", fetch), mock.patch.object(R, "banner", lambda *a: None), \
                redirect_stdout(out):
            R.ensure_image()
        self.out, self.fetch = out.getvalue(), fetch
        return docker

    def assert_built_not_tagged(self, d):
        self.assertEqual(len(d.of("docker", "build")), 1)
        self.assertEqual(d.of("docker", "tag"), [], "nothing unverified may be tagged")

    def assert_never_pulled_by_tag(self, d):
        for c in d.of("docker", "pull"):
            self.assertNotEqual(c[-1], R.REGISTRY_IMAGE)
            self.assertRegex(c[-1], rf"^{re.escape(R.REGISTRY_REPO)}@sha256:[0-9a-f]{{64}}$")

    # --- pass ---------------------------------------------------------------------------------------------------
    def test_pass_pulls_by_release_digest_checks_label_and_tags(self):
        d = self.go(FakeDocker())
        ref = f"{R.REGISTRY_REPO}@{DIGEST}"
        self.assertEqual(d.of("docker", "pull"), [["docker", "pull", "-q", ref]])
        self.assertIn(["docker", "image", "inspect", "-f", '{{index .Config.Labels "io.redside.src-sha256"}}', ref],
                      d.calls)
        self.assertEqual(d.of("docker", "tag"), [["docker", "tag", ref, R.IMAGE], ["docker", "tag", ref, R.REGISTRY_IMAGE]])
        self.assertEqual(d.of("docker", "build"), [])
        self.assertIn("prebuilt image verified: digest sha256:111111111111", self.out)
        self.assertIn(f"published with the v{R.VERSION} release", self.out)
        self.assertNotIn("built from exactly this code", self.out)       # P-6: no over-claim from a label

    def test_image_already_on_host_with_matching_label_is_reused(self):
        d = self.go(FakeDocker(labels={R.IMAGE: WANT}))
        self.fetch.assert_not_called()
        self.assertEqual(d.of("docker", "pull") + d.of("docker", "build") + d.of("docker", "tag"), [])
        self.assertIn("label matches this checkout", self.out)

    # --- fail / mismatch ----------------------------------------------------------------------------------------
    def test_label_mismatch_after_digest_pull_builds_locally(self):
        d = FakeDocker(labels={f"{R.REGISTRY_REPO}@{DIGEST}": "b" * 64})
        self.go(d)
        self.assert_built_not_tagged(d)
        self.assertIn("carries source label bbbbbbbbbbbbbbbb", self.out)

    def test_checkout_differs_from_release_skips_download(self):
        d = self.go(FakeDocker(), fetched=(manifest(src_sha256="f" * 64), None))
        self.assertEqual(d.of("docker", "pull"), [])
        self.assert_built_not_tagged(d)
        self.assertIn("this checkout differs from the v", self.out)

    def test_refused_manifests_build_locally_without_pull(self):
        bad = {"wrong version": manifest(version="9.9.9"),
               "wrong image": manifest(image="ghcr.io/evil/red-pot"),
               "bad digest": manifest(digest="sha256:XYZ"),
               "tag instead of digest": manifest(digest=R.REGISTRY_IMAGE),
               "missing arm64": manifest(platforms={"linux/amd64": AMD}),
               "bad src hash": manifest(src_sha256="nothex"),
               "schema": manifest(schema=2),
               "not json": "<html>rate limited</html>",
               "list": "[]"}
        for name, text in bad.items():
            with self.subTest(name):
                d = self.go(FakeDocker(), fetched=(text, None))
                self.assertEqual(d.of("docker", "pull"), [], name)
                self.assert_built_not_tagged(d)
                self.assertIn("release image manifest was refused", self.out)

    def test_pull_by_digest_fails_builds_locally_with_hint(self):
        for err, hint in (("denied: permission_denied", "not public"), ("manifest unknown", "not published"),
                          ("dial tcp: i/o timeout", "offline or registry unreachable")):
            with self.subTest(err):
                d = self.go(FakeDocker(pull_rc=1, pull_err=err))
                self.assert_built_not_tagged(d)
                self.assertIn(hint, self.out)
                self.assert_never_pulled_by_tag(d)

    # --- offline / no release / --build / dry-run ---------------------------------------------------------------
    def test_offline_or_unpublished_builds_locally_and_never_pulls_by_tag(self):
        for why in ("offline or GitHub unreachable (timed out)", "not published for this version"):
            with self.subTest(why):
                d = self.go(FakeDocker(), fetched=(None, why))
                self.assertEqual(d.of("docker", "pull"), [])
                self.assert_built_not_tagged(d)
                self.assertIn(f"could not get the digest of the v{R.VERSION} release image — {why}", self.out)
                self.assertIn("building locally instead", self.out)

    def test_build_flag_skips_download_entirely(self):
        d = self.go(FakeDocker(), build=True)
        self.fetch.assert_not_called()
        self.assertEqual(d.of("docker", "pull"), [])
        self.assertEqual(len(d.of("docker", "build")), 1)
        build = d.of("docker", "build")[0]
        self.assertIn(f"SRC_SHA={WANT}", build)
        self.assertEqual(build[build.index("-t") + 1], R.IMAGE)

    def test_dry_run_announces_digest_pull_without_network(self):
        d = self.go(FakeDocker(), dry_run=True)
        self.fetch.assert_not_called()
        self.assertEqual(d.of("docker", "build"), [])
        self.assertEqual(len(d.of("docker", "pull")), 1)
        self.assertIn(f"{R.REGISTRY_REPO}@<digest", d.of("docker", "pull")[0][-1])
        self.assertIn(R.RELEASE_MANIFEST_URL, self.out)


class ParseManifest(unittest.TestCase):
    def test_valid(self):
        m = R.parse_image_manifest(manifest())
        self.assertEqual((m["digest"], m["src_sha256"]), (DIGEST, WANT))

    def test_explicit_version_and_repo(self):
        text = manifest(version="2.0.0", image="ghcr.io/x/y")
        self.assertEqual(R.parse_image_manifest(text, version="2.0.0", repo="ghcr.io/x/y")["version"], "2.0.0")
        with self.assertRaises(ValueError):
            R.parse_image_manifest(text)

    def test_uppercase_or_short_digest_refused(self):
        for dg in ("sha256:" + "A" * 64, "sha256:" + "1" * 63, "sha512:" + "1" * 64, "sha256:" + "1" * 64 + "\n"):
            with self.subTest(dg), self.assertRaises(ValueError):
                R.parse_image_manifest(manifest(digest=dg))

    def test_constants(self):
        self.assertEqual(R.REGISTRY_REPO, "ghcr.io/redsidesecurity/red-pot")
        self.assertEqual(R.RELEASE_MANIFEST_URL, "https://github.com/RedSideSecurity/ReD-Pot/releases/download/"
                                                 f"v{R.VERSION}/red-pot-image.json")


class FetchManifest(unittest.TestCase):
    def _opener(self, body=b"", exc=None):
        resp = mock.MagicMock()
        resp.__enter__.return_value = resp
        resp.read.side_effect = lambda n=-1: body[:n] if n >= 0 else body
        opener = mock.Mock()
        opener.open.side_effect = exc if exc else (lambda *a, **k: resp)
        return mock.patch.object(urllib.request, "build_opener", return_value=opener), opener

    def test_ok(self):
        p, opener = self._opener(manifest().encode())
        with p:
            text, why = R.fetch_image_manifest()
        self.assertIsNone(why)
        self.assertEqual(json.loads(text)["digest"], DIGEST)
        req = opener.open.call_args[0][0]
        self.assertEqual(req.full_url, R.RELEASE_MANIFEST_URL)
        self.assertLessEqual(opener.open.call_args[1]["timeout"], 30)

    def test_http_url_refused_without_network(self):
        with mock.patch.object(urllib.request, "build_opener") as bo:
            self.assertEqual(R.fetch_image_manifest("http://github.com/x")[0], None)
        bo.assert_not_called()

    def test_redirect_to_http_refused(self):
        h = R._HttpsOnlyRedirect()
        req = urllib.request.Request("https://github.com/a")
        with self.assertRaises(OSError):
            h.redirect_request(req, None, 302, "Found", {}, "http://objects.example/x")
        self.assertIsNotNone(h.redirect_request(req, None, 302, "Found", {}, "https://objects.example/x"))

    def test_404_offline_and_oversize(self):
        e404 = urllib.error.HTTPError(R.RELEASE_MANIFEST_URL, 404, "Not Found", {}, None)
        cases = ((None, e404, "not published for this version"),
                 (None, urllib.error.URLError("timed out"), "offline or GitHub unreachable"),
                 (None, OSError("refused redirect"), "offline or GitHub unreachable"),
                 (b"x" * 70000, None, "too large"),
                 (b"\xff\xfe", None, "not text"))
        for body, exc, want in cases:
            with self.subTest(want):
                p, _ = self._opener(body or b"", exc)
                with p:
                    text, why = R.fetch_image_manifest()
                self.assertIsNone(text)
                self.assertIn(want, why)


class Dockerfile(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(REPO, "Dockerfile"), encoding="utf-8") as f:
            self.text = f.read()

    def test_base_image_pinned_by_digest(self):
        froms = re.findall(r"(?m)^FROM\s+(\S+)", self.text)
        self.assertTrue(froms)
        for ref in froms:
            self.assertRegex(ref, r"^python:3\.13-slim@sha256:[0-9a-f]{64}$")

    def test_healthcheck_explicitly_none(self):
        self.assertRegex(self.text, r"(?m)^HEALTHCHECK NONE$")

    def test_still_non_root(self):
        self.assertRegex(self.text, r"(?m)^USER rpot$")


if __name__ == "__main__":
    unittest.main()
