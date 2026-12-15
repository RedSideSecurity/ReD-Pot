"""Customer-visible text carries no internal ticket ids or lab names: the firewall.sh and systemd unit the installer
writes on the target server, and the files the console serves to browsers."""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_installer_wizard import REPO, _mod  # noqa: E402

# ticket keys (RC-12, EE-57), decisions (D-234), review/QA finding tags (R2-M1, QA U1), lab VM names (vm1)
INTERNAL = re.compile(r"\b(?:RC|EE|AS|TEAM)-\d+|\bD-\d+\b|\bR\d-[MLH]\d|\bQA\b|\bvm\d\b|\breview F\d|\bS-1 [MH]\d")
STATIC = os.path.join(REPO, "rpot", "console", "static")


class TestNoInternalIds(unittest.TestCase):
    def assertClean(self, text, where):
        hits = sorted({m.group(0) for m in INTERNAL.finditer(text)})
        self.assertEqual(hits, [], where)

    def test_firewall_sh(self):
        r = _mod()
        variants = [
            r.firewall_text("10.0.0.5", {"ui": [r.ANY], "sensor": [r.ANY], "ssh": [r.ANY]},
                            {"ui": 8443, "sensor": 8444, "ssh": 22}, False),
            r.firewall_text("10.0.0.7", {}, {"ssh": 52187}, True, mgmt_if="eth0", out_guard=True, follow=True,
                            decoys=[{"name": "DC01", "role": "windows-domain-controller", "ip": "10.0.0.7",
                                     "iface": "eth0"}]),
        ]
        for txt, _ in variants:
            self.assertIn("apply() {", txt)
            self.assertClean(txt, "firewall.sh")

    def test_unit_files(self):
        r = _mod()
        for fw in (True, False):
            self.assertClean(r.unit_text("/opt/redpot/manager", "redpot", "ReD-Pot manager + decoys", fw), "unit")

    def test_served_static_files(self):
        n = 0
        for name in sorted(os.listdir(STATIC)):
            p = os.path.join(STATIC, name)
            if os.path.isfile(p) and name.endswith((".js", ".css", ".html")):
                with open(p, encoding="utf-8") as f:
                    self.assertClean(f.read(), name)
                n += 1
        self.assertGreaterEqual(n, 5)


if __name__ == "__main__":
    unittest.main()
