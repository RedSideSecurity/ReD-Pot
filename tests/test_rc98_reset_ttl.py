"""RC-98 (CE 1.0.2 pentest re-test R-1): the hidden admin ports must not stand out by TTL.

From a source that is not on the admin allow-list, the web UI / sensor API ports of the address that the manager
shares with a Windows decoy answered with a TCP reset of TTL 64, while every other closed port of that address
answered with TTL 128. The reset comes from the REJECT in FORWARD (after DNAT, source = the container) and the
console's forwarded answers have TTL 63; neither passes mangle OUTPUT with the decoy's address as source. The fix
hooks REDPOT-TTL also from mangle POSTROUTING and adds a rule for replies to connections whose ORIGINAL destination is
the Windows decoy's address. Linux decoys on their own address (WEB01, TTL 64) must not change.
"""
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from test_installer_wizard import _mod  # noqa: E402

PORTS = {"ui": 60716, "sensor": 51293, "ssh": 62510}
MGMT = "192.168.1.190"
DECOYS = [{"name": "DC01", "role": "windows-domain-controller", "ip": MGMT, "iface": "enp0s3"},
          {"name": "WEB01", "role": "linux-web-hosting", "ip": "192.168.56.20", "iface": "enp0s8"}]
ALLOW = {"ui": ["192.168.1.104/32"], "sensor": ["192.168.1.192/32"], "ssh": ["192.168.1.192/32"]}


def ttl_after(txt, hook, src, ctdir="ORIGINAL", origdst=None, oface="enp0s3", ttl=64):
    """TTL a packet leaves with after the generated REDPOT-TTL rules ran at `hook` (OUTPUT or POSTROUTING), if the
    chain is hooked there. A tiny evaluator of the rule shapes firewall.sh writes; every TTL rule is non-terminal."""
    if f"$IPT -t mangle -I {hook} 1 -j REDPOT-TTL" not in txt:
        return ttl
    for line in txt.splitlines():
        t = line.split()
        if t[:5] != ["$IPT", "-t", "mangle", "-A", "REDPOT-TTL"]:
            continue
        r = t[5:t.index("2>/dev/null")]
        ok, k = True, 0
        while k < len(r) and r[k] != "-j":
            o = r[k]
            if o == "-s":
                ok &= src == r[k + 1]
            elif o == "-o":
                ok &= oface == r[k + 1]
            elif o == "--ctdir":
                ok &= ctdir == r[k + 1]
            elif o == "--ctorigdst":
                ok &= origdst == r[k + 1]
            elif o == "--sports":
                ok = False                           # port-restricted rules: not used for these packets
            elif o not in ("-p", "-m"):
                raise AssertionError(f"unknown option {o} in {line}")
            k += 2
        if ok:
            assert r[k:k + 4] == ["-j", "TTL", "--ttl-set", "128"], line
            ttl = 128
    return ttl


def leaves_with(txt, kind, ip=MGMT):
    """End TTL of the packets that matter, as they pass this host's hooks."""
    if kind == "input-reset":        # REJECT in INPUT (closed port / SSH allow-list): local, source = the address
        t = ttl_after(txt, "OUTPUT", ip, "REPLY", ip)
        return ttl_after(txt, "POSTROUTING", ip, "REPLY", ip, ttl=t)
    if kind == "forward-reset":      # REJECT in FORWARD after DNAT: ip_local_out, source = container until SNAT
        t = ttl_after(txt, "OUTPUT", "172.18.0.2", "REPLY", ip)
        return ttl_after(txt, "POSTROUTING", "172.18.0.2", "REPLY", ip, ttl=t)
    if kind == "forwarded-answer":   # console's SYN-ACK, routed (TTL 64 - 1), no OUTPUT
        return ttl_after(txt, "POSTROUTING", "172.18.0.2", "REPLY", ip, ttl=63)
    if kind == "into-container":     # the client's packet DNAT'd to the console: not ours to change
        return ttl_after(txt, "POSTROUTING", "192.168.1.104", "ORIGINAL", ip, oface="br-1234", ttl=63)
    raise ValueError(kind)


class TestResetTtl(unittest.TestCase):
    def setUp(self):
        self.r = _mod()

    def fw(self, decoys=DECOYS, allow=ALLOW, mi=MGMT, follow=False, mgmt_if="enp0s3"):
        txt, _ = self.r.firewall_text(mi, allow, PORTS, True, self.r.ttl_targets(decoys), mgmt_if=mgmt_if,
                                      decoys=decoys, out_guard=True, follow=follow)
        return txt

    def test_admin_port_reset_has_the_windows_ttl(self):
        """R-1: the reset of a hidden admin port = the reset of any closed port of the DC01 address (TTL 128)."""
        txt = self.fw()
        self.assertIn(f"$IPT -t mangle -A REDPOT-TTL -m conntrack --ctdir REPLY --ctorigdst {MGMT} -j TTL "
                      "--ttl-set 128", txt)
        self.assertIn("$IPT -t mangle -I POSTROUTING 1 -j REDPOT-TTL", txt)
        self.assertIn("$IPT -t mangle -I OUTPUT 1 -j REDPOT-TTL", txt)                      # kept
        self.assertEqual(leaves_with(txt, "input-reset"), 128)                              # closed port / SSH
        self.assertEqual(leaves_with(txt, "forward-reset"), 128)                            # 60716 / 51293 (R-1)
        self.assertEqual(leaves_with(txt, "forwarded-answer"), 128)                         # was 63
        self.assertEqual(leaves_with(txt, "into-container"), 63)                            # inbound untouched
        # the admin ports are still rejected with a reset for everyone else
        self.assertIn(f"--ctorigdst {MGMT} --ctorigdstport 60716 -j REJECT --reject-with tcp-reset", txt)
        self.assertIn(f"--ctorigdst {MGMT} --ctorigdstport 51293 -j REJECT --reject-with tcp-reset", txt)
        self.assertIn("--dport 62510 -j REJECT --reject-with tcp-reset", txt)

    def test_same_for_open_allow_lists(self):
        txt = self.fw(allow={"ui": [self.r.ANY], "sensor": [self.r.ANY], "ssh": [self.r.ANY]})
        self.assertEqual(leaves_with(txt, "forwarded-answer"), 128)

    def test_linux_decoy_on_its_own_address_keeps_ttl_64(self):
        txt = self.fw()
        web = "192.168.56.20"
        self.assertNotIn(web, "\n".join(x for x in txt.splitlines() if "REDPOT-TTL" in x))
        for kind in ("input-reset", "forward-reset", "forwarded-answer"):
            self.assertEqual(leaves_with(txt, kind, web), 64 if kind != "forwarded-answer" else 63, kind)

    def test_manager_on_a_linux_address_gets_no_ttl_rules(self):
        decoys = [{"name": "WEB01", "role": "linux-web-hosting", "ip": MGMT, "iface": "enp0s3"}]
        txt = self.fw(decoys=decoys)
        self.assertNotIn("REDPOT-TTL", txt.split("\napply() {")[1])
        self.assertEqual(leaves_with(txt, "forward-reset"), 64)                             # like its closed ports
        self.assertEqual(leaves_with(txt, "input-reset"), 64)

    def test_windows_and_linux_on_one_address_only_port_rules(self):
        """Mixed address: TTL 128 only on the Windows decoy's ports; closed ports (and the admin reset) stay 64."""
        decoys = [{"name": "FS01", "role": "windows-file-server", "ip": MGMT, "iface": "enp0s3"},
                  {"name": "WEB01", "role": "linux-web-hosting", "ip": MGMT, "iface": "enp0s3"}]
        txt = self.fw(decoys=decoys)
        self.assertNotIn("--ctorigdst " + MGMT + " -j TTL", txt)
        self.assertEqual(leaves_with(txt, "forward-reset"), 64)
        self.assertEqual(leaves_with(txt, "input-reset"), 64)

    def test_follow_mode_matches_the_interface_in_postrouting(self):
        """Remote sensor decoy on the manager link (DHCP): '-o iface' already covers forwarded packets once the
        chain is hooked from POSTROUTING; no rule pins today's lease."""
        decoys = [{"name": "FS01", "role": "windows-file-server", "ip": "203.0.113.20", "iface": "enp0s3"}]
        txt, _ = self.r.firewall_text("203.0.113.20", {}, {"ssh": 62510}, True, self.r.ttl_targets(decoys),
                                      mgmt_if="enp0s3", decoys=decoys, out_guard=True, follow=True)
        self.assertIn("$IPT -t mangle -A REDPOT-TTL -o enp0s3 -j TTL --ttl-set 128", txt)
        self.assertNotIn("--ctorigdst 203.0.113.20 -j TTL", txt)
        self.assertIn("$IPT -t mangle -I POSTROUTING 1 -j REDPOT-TTL", txt)
        self.assertEqual(ttl_after(txt, "POSTROUTING", "172.18.0.2", "REPLY", "203.0.113.77", ttl=63), 128)

    def test_remove_unhooks_postrouting(self):
        txt = self.fw()
        drop = txt.split("dropgen() {")[1].split("\n}")[0]
        self.assertIn("unhook $IPT -t mangle -D POSTROUTING -j REDPOT-TTL$1", drop)
        self.assertLess(drop.index("-D POSTROUTING -j REDPOT-TTL"), drop.index("-X REDPOT-TTL"))

    def test_rollback_unhooks_postrouting_before_the_old_script_runs(self):
        """An older firewall.sh only unhooks mangle OUTPUT: the POSTROUTING jumps go before the restart."""
        r = self.r
        calls = []

        def fake_run(cmd, **k):
            calls.append(" ".join(cmd) if isinstance(cmd, list) else cmd)
            rc = 1 if "-D POSTROUTING" in calls[-1] and calls.count(calls[-1]) > 1 else 0
            return subprocess.CompletedProcess(cmd, rc, "", "")

        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as b:
            with open(os.path.join(b, "meta.json"), "w") as f:
                f.write("{}")
            with mock.patch.object(r, "run", fake_run), mock.patch.object(r, "_sensor_running", lambda d: True), \
                    mock.patch.object(r, "write_private", lambda p, t, m: open(p, "w").close()), \
                    mock.patch.object(r.A, "dry_run", False):
                r._rollback("sensor", d, b, "1.0.1", "#!/bin/sh\n# NEW\n")
        restart = next(i for i, c in enumerate(calls) if c.startswith("systemctl restart"))
        for g in ("", "-B"):
            i = calls.index(f"iptables -t mangle -D POSTROUTING -j REDPOT-TTL{g}")
            self.assertLess(i, restart)
        self.assertEqual(sum("-D POSTROUTING" in c for c in calls), 4)        # one hit + the miss that ends it, x2


@pytest.mark.slow       # runs the real script against the iptables model (a few s)
class TestPostroutingHookLifecycle(unittest.TestCase):
    """The generated script for real against the iptables model (no host change, see test_rc35_firewall_swap)."""

    def test_apply_swap_remove(self):
        from test_rc35_firewall_swap import Lab
        r = _mod()
        lab = Lab(self)
        txt, _ = r.firewall_text(MGMT, ALLOW, PORTS, True, r.ttl_targets(DECOYS), mgmt_if="enp0s3",
                                 decoys=[dict(x, iface="rpt9zz" if x["iface"] == "enp0s3" else "rpt9zy")
                                         for x in DECOYS], out_guard=True)
        lab.write(txt)
        for gen in ("REDPOT-TTL", "REDPOT-TTL-B"):                             # boot, then a re-apply (swap)
            p = lab.run()
            self.assertEqual(p.returncode, 0, p.stderr)
            m = lab.model().state["iptables"]["mangle"]
            self.assertEqual(m["POSTROUTING"], [["-j", gen]])
            self.assertEqual(m["OUTPUT"], [["-j", gen]])
            self.assertIn(["-m", "conntrack", "--ctdir", "REPLY", "--ctorigdst", MGMT, "-j", "TTL", "--ttl-set",
                           "128"], m[gen])
            self.assertEqual([c for c in m if c.startswith("REDPOT")], [gen])  # old generation gone
        p = lab.run("remove")
        self.assertEqual(p.returncode, 0, p.stderr)
        m = lab.model().state["iptables"]["mangle"]
        self.assertEqual(m["POSTROUTING"], [])
        self.assertFalse([c for c in m if c.startswith("REDPOT")])


if __name__ == "__main__":
    unittest.main()
