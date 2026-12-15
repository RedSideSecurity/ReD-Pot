"""CE 1.0.2 leak control (design-1.0.2 §1): the stability work is re-typed into CE modules. No Enterprise-only
feature, module or licence code may reach the CE console / common code."""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIRS = ("rpot/console", "rpot/common")
WORDS = re.compile(r"licens|evstore|\bfts\d?\b|FTS5|\bMATCH\b|ev_keep|segment|beacon_noise|ru_top_h|ru_vol_h|"
                   r"incident_tech|\bsettings\.|S\.define|\baudit\(")
EE_ONLY = ("licensing", "evstore", "evmigrate", "fts", "ingestq", "guard", "settings", "api_settings", "audit",
           "membudget", "capacity", "incstore", "blocklist", "rule_engine", "rules", "beacons_api",
           "public_beacon_api", "backupctl", "backup_api", "attack_backfill", "attack_api", "authz", "channels",
           "siem", "report", "ai", "api_alerting", "fleet_health", "fleet_health_api", "sensor_refresh_api",
           "bait_rotate_api", "persona_api", "tlsserve", "clientaddr", "countries", "schema")
IMPORT = re.compile(r"^\s*(?:from\s+rpot\.(?:console|common)(?:\.(\w+))?\s+import\s+([\w, ()]+)|"
                    r"import\s+rpot\.(?:console|common)\.(\w+))", re.M)


def py_files():
    for d in DIRS:
        for base, _dirs, files in os.walk(os.path.join(ROOT, d)):
            for f in files:
                if f.endswith(".py"):
                    yield os.path.join(base, f)


class TestNoEnterpriseCode(unittest.TestCase):
    def test_no_ee_words(self):
        hits = []
        for p in py_files():
            with open(p, encoding="utf-8") as fh:
                for i, line in enumerate(fh, 1):
                    if WORDS.search(line):
                        hits.append(f"{os.path.relpath(p, ROOT)}:{i}: {line.strip()[:100]}")
        self.assertEqual(hits, [])

    def test_no_ee_only_module(self):
        hits = []
        for p in py_files():
            name = os.path.splitext(os.path.basename(p))[0]
            if name in EE_ONLY:
                hits.append(os.path.relpath(p, ROOT))
            with open(p, encoding="utf-8") as fh:
                for m in IMPORT.finditer(fh.read()):
                    mods = [m.group(1) or m.group(3)]
                    if m.group(1) is None and m.group(2):
                        mods += [x.strip() for x in m.group(2).strip("()").split(",")]
                    hits += [f"{os.path.relpath(p, ROOT)} imports {x}" for x in mods if x in EE_ONLY]
        self.assertEqual(hits, [])

    def test_the_check_sees_a_leak(self):
        self.assertTrue(WORDS.search("from x import evstore"))
        self.assertTrue(WORDS.search("CREATE VIRTUAL TABLE t USING fts5(x)"))
        self.assertFalse(WORDS.search("const shifts = [0]"))
        m = IMPORT.search("from rpot.console import licensing, store\n")
        self.assertIn("licensing", m.group(2))


if __name__ == "__main__":
    unittest.main()
