"""RC-33: the release workflow and the installer must agree on the image and its source hash.

The installer accepts ghcr.io/redsidesecurity/red-pot:<VERSION> only if the label io.redside.src-sha256 equals
src_hash() of the checkout. The release workflow therefore computes SRC_SHA by importing the installer and calling
src_hash() itself. These tests check that statically (no second hash implementation, build-args wired to that
output) and run the workflow's own meta / notes scripts against this checkout. Text-based on purpose: PyYAML is not
a project dependency.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WF = os.path.join(REPO, ".github", "workflows")
sys.path.insert(0, os.path.join(REPO, "installer"))

import redpot_install as R  # noqa: E402

LABEL = "io.redside.src-sha256"


def _read(*p):
    with open(os.path.join(*p), encoding="utf-8") as f:
        return f.read()


def _step_script(wf_text, step_id):
    """The python heredoc of the step with `id: <step_id>`, dedented as the YAML block scalar would be."""
    m = re.search(rf"^\s+id: {re.escape(step_id)}\n(.*?)^\s+python3 -I - <<'PY'\n(.*?)^\s+PY\n", wf_text, re.M | re.S)
    assert m, f"step {step_id} with a python heredoc not found"
    assert "\n      - " not in m.group(1), f"heredoc does not belong to step {step_id}"
    return textwrap.dedent(m.group(2))


def _run_script(script, env_extra):
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "github_output")
        open(out, "w").close()
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GITHUB_WORKSPACE": REPO, "GITHUB_OUTPUT": out}
        env.update(env_extra)
        p = subprocess.run([sys.executable, "-I", "-"], input=script, capture_output=True, text=True,
                           cwd=REPO, env=env, timeout=60)
        return p, _read(out)


class TestReleaseWorkflowStatic(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rel = _read(WF, "release.yml")
        cls.ci = _read(WF, "ci.yml")

    def test_src_sha_comes_from_installer_src_hash(self):
        meta = _step_script(self.rel, "meta")
        self.assertIn("import redpot_install as inst", meta)
        self.assertRegex(meta, r"src_sha = inst\.src_hash\(\)")
        self.assertIn("ref = inst.REGISTRY_IMAGE", meta)
        self.assertIn('"v" + version', meta)
        self.assertIn("version = os.environ[\"TAG\"], inst.VERSION", meta)
        self.assertIn("src_sha: ${{ steps.meta.outputs.src_sha }}", self.rel)

    def test_no_second_hash_implementation(self):
        for needle in ("hashlib", "sha256sum", "os.walk", "SRC_PATHS", "shasum", "openssl dgst"):
            self.assertNotIn(needle, self.rel, f"release.yml must not hash the source itself ({needle})")
        self.assertEqual(self.rel.count("inst.src_hash()"), 3)   # meta + build-context + image manifest re-check

    def test_build_args_and_tag_wired_to_meta(self):
        self.assertIn("SRC_SHA=${{ needs.meta.outputs.src_sha }}", self.rel)
        self.assertIn("VERSION=${{ needs.meta.outputs.version }}", self.rel)
        self.assertIn("tags: ${{ needs.meta.outputs.ref }}", self.rel)
        self.assertIn("platforms: linux/amd64,linux/arm64", self.rel)
        self.assertIn("context: .", self.rel)
        self.assertNotRegex(self.rel, r"(?m)^[^#\n]*:latest")   # no :latest outside comments

    def test_label_name_matches_dockerfile_and_installer(self):
        self.assertIn(f'{LABEL}="${{SRC_SHA}}"', _read(REPO, "Dockerfile"))
        self.assertIn(f'.Config.Labels "{LABEL}"', _read(REPO, "installer", "redpot_install.py"))
        self.assertIn(f'.Config.Labels "{LABEL}"', self.rel)
        self.assertIn(f'labels.get("{LABEL}")', self.rel)

    def test_tag_trigger(self):
        self.assertRegex(self.rel, r'on:\n  push:\n    tags: \["v\*\.\*\.\*"\]')

    def test_actions_pinned_by_sha(self):
        for name in sorted(os.listdir(WF)):
            text = _read(WF, name)
            for line in re.findall(r"^\s*(?:- )?uses: (.+)$", text, re.M):
                if line.startswith("./"):
                    continue
                self.assertRegex(line, r"^[\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$", f"{name}: {line}")

    def test_least_privilege_and_no_extra_secrets(self):
        self.assertRegex(self.rel, r"(?m)^permissions: \{\}$")
        self.assertRegex(self.ci, r"(?m)^permissions:\n  contents: read$")
        for name, text in (("release.yml", self.rel), ("ci.yml", self.ci)):
            self.assertEqual(set(re.findall(r"\$\{\{\s*secrets\.(\w+)", text)) - {"GITHUB_TOKEN"}, set(), name)
            self.assertNotIn("write-all", text, name)
        self.assertEqual(self.rel.count("packages: write"), 1)
        self.assertEqual(self.rel.count("contents: write"), 1)


class TestReleaseWorkflowScripts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rel = _read(WF, "release.yml")

    def test_meta_script_matches_installer(self):
        p, out = _run_script(_step_script(self.rel, "meta"), {"TAG": "v" + R.VERSION, "OWNER": "RedSideSecurity"})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        got = dict(line.split("=", 1) for line in out.splitlines())
        self.assertEqual(got["src_sha"], R.src_hash())
        self.assertEqual(got["version"], R.VERSION)
        self.assertEqual(got["ref"], R.REGISTRY_IMAGE)
        self.assertEqual(got["image"], "ghcr.io/redsidesecurity/red-pot")
        self.assertEqual(got["prerelease"], "false")

    def test_meta_script_refuses_wrong_tag_or_owner(self):
        p, out = _run_script(_step_script(self.rel, "meta"), {"TAG": "v0.0.1", "OWNER": "RedSideSecurity"})
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("does not match", p.stdout)
        self.assertEqual(out, "")
        p, out = _run_script(_step_script(self.rel, "meta"), {"TAG": "v" + R.VERSION, "OWNER": "someone-else"})
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(out, "")

    def test_notes_script_extracts_changelog_section(self):
        p, out = _run_script(_step_script(self.rel, "notes"), {"VERSION": R.VERSION})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        m = re.fullmatch(r"notes<<(EOF_[0-9a-f]{32})\n(.*)\n\1\n", out, re.S)
        self.assertTrue(m, out[:200])
        self.assertIn("Community Edition", m.group(2))
        self.assertNotIn(f"## {R.VERSION}", m.group(2))
        p, out = _run_script(_step_script(self.rel, "notes"), {"VERSION": "9.9.9"})
        self.assertNotEqual(p.returncode, 0)


def _index_fixture(digests=None):
    """`docker buildx imagetools inspect --raw` of a pushed release index: two images + two attestation manifests."""
    digests = digests or {"amd64": "sha256:" + "2" * 64, "arm64": "sha256:" + "3" * 64}
    mans = [{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": d, "size": 1,
             "platform": {"os": "linux", "architecture": a}} for a, d in digests.items()]
    mans += [{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": "sha256:" + c * 64, "size": 1,
              "platform": {"os": "unknown", "architecture": "unknown"},
              "annotations": {"vnd.docker.reference.type": "attestation-manifest"}} for c in "45"]
    return {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": mans}


class TestImageManifestStep(unittest.TestCase):
    """RC-92 / P-6: dry-run of the verify job's red-pot-image.json step against a fixture index, and the installer
    reading what it writes (the same parse_image_manifest() on both sides)."""
    DIGEST = "sha256:" + "1" * 64

    @classmethod
    def setUpClass(cls):
        cls.rel = _read(WF, "release.yml")
        cls.script = _step_script(cls.rel, "manifest")

    def run_step(self, index, **env_over):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "image-index.json"), "w", encoding="utf-8") as f:
                json.dump(index, f)
            out = os.path.join(d, "github_output")
            open(out, "w").close()
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GITHUB_WORKSPACE": REPO, "GITHUB_OUTPUT": out,
                   "VERSION": R.VERSION, "IMAGE": R.REGISTRY_REPO, "DIGEST": self.DIGEST, "SRC_SHA": R.src_hash(),
                   "SOURCE_COMMIT": "c" * 40}
            env.update(env_over)
            p = subprocess.run([sys.executable, "-I", "-"], input=self.script, capture_output=True, text=True,
                               cwd=d, env=env, timeout=60)
            return p, _read(out)

    def test_fixture_dry_run_round_trips_through_installer(self):
        p, out = self.run_step(_index_fixture())
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertTrue(out.startswith("manifest=") and out.endswith("\n") and out.count("\n") == 1, out)
        m = R.parse_image_manifest(out[len("manifest="):])
        self.assertEqual(m["digest"], self.DIGEST)
        self.assertEqual(m["src_sha256"], R.src_hash())
        self.assertEqual(m["platforms"], {"linux/amd64": "sha256:" + "2" * 64, "linux/arm64": "sha256:" + "3" * 64})
        self.assertEqual((m["version"], m["image"], m["source_commit"]), (R.VERSION, R.REGISTRY_REPO, "c" * 40))

    def test_installer_accepts_the_step_output_end_to_end(self):
        """The success path: fixture → release step → installer ensure_image pulls exactly that digest."""
        import io
        import types
        from contextlib import redirect_stdout
        from unittest import mock
        p, out = self.run_step(_index_fixture())
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        calls, ref = [], f"{R.REGISTRY_REPO}@{self.DIGEST}"

        def fake_run(cmd, check=True, capture=False, quiet=False, **kw):
            calls.append(cmd)
            if cmd[:3] == ["docker", "image", "inspect"]:
                return types.SimpleNamespace(returncode=0 if cmd[-1] == ref else 1,
                                             stdout=R.src_hash() if cmd[-1] == ref else "", stderr="")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")
        with mock.patch.object(R, "A", types.SimpleNamespace(dry_run=False, build=False)), \
                mock.patch.object(R, "run", fake_run), mock.patch.object(R, "banner", lambda *a: None), \
                mock.patch.object(R, "fetch_image_manifest", lambda *a, **k: (out[len("manifest="):], None)), \
                redirect_stdout(io.StringIO()):
            R.ensure_image()
        self.assertIn(["docker", "pull", "-q", ref], calls)
        self.assertIn(["docker", "tag", ref, R.IMAGE], calls)
        self.assertFalse([c for c in calls if c[:2] == ["docker", "build"]])

    def test_step_refuses_wrong_src_sha_missing_platform_or_bad_digest(self):
        cases = (("src", _index_fixture(), {"SRC_SHA": "f" * 64}),
                 ("platform", _index_fixture({"amd64": "sha256:" + "2" * 64}), {}),
                 ("digest", _index_fixture(), {"DIGEST": "sha256:short"}),
                 ("version", _index_fixture(), {"VERSION": "9.9.9"}))
        for name, index, env in cases:
            with self.subTest(name):
                p, out = self.run_step(index, **env)
                self.assertNotEqual(p.returncode, 0)
                self.assertIn("::error::", p.stdout)
                self.assertEqual(out, "")

    def test_wiring(self):
        self.assertIn("manifest: ${{ steps.manifest.outputs.manifest }}", self.rel)
        self.assertIn("MANIFEST: ${{ needs.verify.outputs.manifest }}", self.rel)
        self.assertIn('docker buildx imagetools inspect --raw "$REF@$DIGEST" > image-index.json', self.rel)
        self.assertIn('docker pull -q "$IMAGE@$DIGEST"', self.rel)
        self.assertRegex(self.rel, r'gh release create .*\n.*"\$\{extra\[@\]\}" red-pot-image\.json\n')
        self.assertIn("inst.parse_image_manifest(text, version=inst.VERSION, repo=inst.REGISTRY_REPO)", self.rel)
        self.assertEqual(R.RELEASE_MANIFEST, "red-pot-image.json")
        self.assertRegex(self.rel, r"(?m)^    needs: \[meta, build, verify\]$")


if __name__ == "__main__":
    unittest.main()
