"""RC-55 (CE 1.0.2 B6): no false "Clock mismatch" banner when /api/summary is slow.

The server stamps server_time after the summary is computed, i.e. near the END of a slow request. The UI used the
request midpoint, so a 4 min answer read as "manager 2 min ahead". clockSkew() now uses the interval
[srv - t1, srv - t0] (every skew consistent with the answer) and updates the point estimate only when the round trip
is <= 5 s. No JS engine on the build box: the function is mirrored here 1:1 and pinned to the source text; the
browser run (CDP, 250 s summary) is in the RC-55 report."""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_ce_console_ui import read  # noqa: E402

CLOCK_MAX_RTT, CLOCK_WARN = 5000, 120e3


def clock_skew(srv, t0, t1):              # mirror of app.js clockSkew()
    rtt = t1 - t0
    if rtt < 0:
        return None
    lo, hi = srv - t1, srv - t0
    off = lo if lo > 0 else hi if hi < 0 else 0
    return {"rtt": rtt, "est": (lo + hi) / 2 if rtt <= CLOCK_MAX_RTT else None, "off": off, "bad": abs(off) > CLOCK_WARN}


class TestClockSkew(unittest.TestCase):
    def test_source_matches_mirror(self):
        js = read("app.js")
        self.assertIn("const CLOCK_MAX_RTT = 5000, CLOCK_WARN = 120e3;", js)
        body = js[js.index("function clockSkew("):js.index("function clockCheck(")]
        for line in ("const lo = srv - t1, hi = srv - t0;",
                     "const off = lo > 0 ? lo : hi < 0 ? hi : 0;",
                     "est: rtt <= CLOCK_MAX_RTT ? (lo + hi) / 2 : null, off, bad: Math.abs(off) > CLOCK_WARN"):
            self.assertIn(line, body)
        chk = js[js.index("function clockCheck("):js.index("const VERSION_RE")]
        self.assertIn("if (k.est !== null) st.skew = k.est;", chk)
        self.assertIn("const bad = k.bad,", chk)
        self.assertNotRegex(chk, r"st\.skew = srv - \(t0 \+ t1\) / 2")

    def test_b6_slow_summary_real_drift_small(self):
        # QA RC-42 B6: 4 min request, server stamps at the end, real drift +1.7 s
        t0, rtt, drift = 1_000_000.0, 240_000.0, 1_700.0
        k = clock_skew(t0 + rtt + drift, t0, t0 + rtt)
        self.assertFalse(k["bad"])
        self.assertIsNone(k["est"])                     # slow answer never moves the "ago" estimate
        self.assertAlmostEqual(k["off"], drift)

    def test_stamp_anywhere_inside_the_request(self):
        t0, rtt = 0.0, 600_000.0
        for frac in (0, .25, .5, .75, 1):
            for drift in (-60_000.0, 0.0, 90_000.0):
                k = clock_skew(t0 + frac * rtt + drift, t0, t0 + rtt)
                self.assertFalse(k["bad"], (frac, drift))

    def test_real_mismatch_still_reported(self):
        for rtt in (50.0, 240_000.0):
            k = clock_skew(10_000_000.0 + rtt + 300_000.0, 10_000_000.0, 10_000_000.0 + rtt)    # 5 min ahead
            self.assertTrue(k["bad"]); self.assertGreater(k["off"], 0)
            k = clock_skew(10_000_000.0 - 300_000.0, 10_000_000.0, 10_000_000.0 + rtt)          # 5 min behind
            self.assertTrue(k["bad"]); self.assertLess(k["off"], 0)

    def test_fast_answer_point_estimate(self):
        k = clock_skew(5_000_000.0 + 40 + 2_000.0, 5_000_000.0, 5_000_080.0)
        self.assertAlmostEqual(k["est"], 2_000.0)
        self.assertFalse(k["bad"])

    def test_bad_input(self):
        self.assertIsNone(clock_skew(1.0, 10.0, 5.0))

    def test_wall_uses_the_same_check(self):
        wall = read("wall.js")
        self.assertRegex(wall, r"const t0 = Date\.now\(\);\s*const s = await api\(`/api/summary")
        self.assertIn("clockCheck(s, t0, Date.now())", wall)


if __name__ == "__main__":
    unittest.main()
