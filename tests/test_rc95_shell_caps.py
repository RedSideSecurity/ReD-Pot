"""RC-95 (security review M-1): no single command line in the WEB01 fake shell may OOM-kill or freeze the decoy.

Every PoC of the finding gets a memory bound (tracemalloc peak) and a time bound (thread CPU time, wide margins), and
the failure must look like a real tool's error. Inputs are scaled so that the unfixed shell would need hundreds of MB
or minutes; the fixed one answers within a few MB and well under a second."""
import os
import random
import re
import socket
import sys
import time
import tracemalloc
import unittest

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_rc91_ssh_shell import Persona  # noqa: E402

MIB = 1 << 20


class Caps(Persona):
    def measure(self, sh, line):
        """→ (output, peak traced bytes, thread CPU seconds) of one command line."""
        tracemalloc.start()
        t = time.thread_time()
        try:
            out = sh.run(line)
            cpu = time.thread_time() - t
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        return out, peak, cpu


class TestMemory(Caps):
    def test_printf_width_is_clamped(self):
        sh = self.shell()
        out, peak, _ = self.measure(sh, "printf '%100000000s' x | wc -c")
        self.assertLess(peak, 16 * MIB)                                   # unfixed: ~190 MiB
        self.assertLessEqual(int(out.split()[0]), sh.MAX_DATA)
        out, peak, _ = self.measure(sh, "printf '%.100000000d%999999999999999999999s' 7 x | wc -c")
        self.assertLess(peak, 16 * MIB)
        self.assertLessEqual(int(out.split()[0]), sh.MAX_DATA)
        out, peak, _ = self.measure(sh, "z=\"$(printf '%100000s' a)\"; printf \"$z%s\" $(seq 200) | wc -c")
        self.assertLess(peak, 24 * MIB)
        self.assertLessEqual(int(out.split()[0]), sh.MAX_DATA)
        self.assertEqual(sh.run("printf '%5s|%-4s|%03d|%.2s\\n' ab cd 7 xyz"), "   ab|cd  |007|xy\n")

    def test_loop_doubling_stops_with_a_bash_allocation_error(self):
        sh = self.shell()
        out, peak, _ = self.measure(sh, "z=0123456789abcdef; for i in {1..27}; do z=$z$z; done; echo ${#z}")
        self.assertLess(peak, 24 * MIB)                                   # unfixed: OOM (exit 137)
        self.assertIn("-bash: xrealloc: cannot allocate", out)
        self.assertLessEqual(len(sh.env["z"]), sh.MAX_VAR)
        self.assertEqual(out.strip().splitlines()[-1], str(len(sh.env["z"])))
        self.assertEqual(sh.run("echo ok"), "ok\n")                       # the session goes on

    def test_variable_growth_across_lines_is_capped(self):
        sh = self.shell()
        sh.run("x=0123456789")
        for _ in range(3):
            _, peak, _ = self.measure(sh, "x=" + "$x" * 1300)
            self.assertLess(peak, 24 * MIB)
        self.assertLessEqual(len(sh.env["x"]), sh.MAX_VAR)
        out = sh.run("y=" + "$x" * 400)
        self.assertTrue(out.startswith("-bash: xrealloc: cannot allocate "), out)
        self.assertEqual(sh.rc, 1)

    @pytest.mark.slow
    def test_session_variables_have_a_total_budget(self):
        sh = self.shell()
        sh.run("z=$(printf '%60000s' | tr ' ' q)")
        for k in range(40):
            sh.run(f"for i in {{1..20}}; do export v{k}_$i=$z; done")
        total = sum(len(k) + len(v) for k, v in sh.env.items())
        self.assertLessEqual(total, sh.MAX_ENV)
        self.assertGreater(total, sh.MAX_ENV // 2)
        sh = self.shell()
        for k in range(30):
            sh.run(f"for i in {{1..256}}; do export w{k}_$i=1; done")
        self.assertLessEqual(len(sh.env), sh.MAX_VARS)

    def test_expansion_and_word_budget(self):
        sh = self.shell()
        sh.run("z=$(printf '%100000s' | tr ' ' a)")
        self.assertEqual(len(sh.env["z"]), 100000)
        out, peak, _ = self.measure(sh, "echo " + "$z" * 1000 + " | wc -c")
        self.assertLess(peak, 24 * MIB)
        self.assertIn("xrealloc: cannot allocate", out)
        sh.run("w=\"$(seq 10000)\"")
        out, peak, _ = self.measure(sh, "echo " + "$w " * 400 + "| wc -c")
        self.assertLess(peak, 32 * MIB)
        self.assertIn("xrealloc: cannot allocate", out)
        out, peak, _ = self.measure(sh, "echo " + "/*/* " * 700 + "| wc -l")
        self.assertLess(peak, 48 * MIB)
        out, peak, _ = self.measure(sh, "echo $(( " + "+".join(["$z"] * 300) + " ))")
        self.assertLess(peak, 24 * MIB)
        out, peak, _ = self.measure(sh, "for i in " + "{1..2000} " * 300 + "; do true; done; echo $i")
        self.assertLess(peak, 24 * MIB)
        self.assertIn("xrealloc: cannot allocate", out)
        self.assertEqual(sh.run("for i in {1..3} {7..8}; do echo -n $i; done"), "12378")

    @pytest.mark.slow
    def test_data_generators_are_capped(self):
        sh = self.shell()
        sh.run("printf '%60000s' a > f; z=\"$(printf '%100000s' a)\"; y=$(printf '%100000s' | tr ' ' a)")
        self.assertEqual((len(sh.env["z"]), len(sh.env["y"])), (100000, 100000))
        for line in ("cat " + "f " * 2000 + "| wc -c",                 # unfixed: ~240 MiB
                     "cut -c 1-1000000000 f | wc -c",                    # unfixed: list of 10**9 ints
                     "cut -d a -f 1-999999999 f | wc -c",
                     "seq -s \"$z\" 10000 | wc -c",                     # unfixed: ~1 GB
                     "echo \"$z\" | awk '{print " + ",".join(["$0"] * 500) + "}' | wc -c",
                     "seq 3000 | xargs -n1 printf '%100000s' | wc -c",
                     "printf '%2000s\\n' | tr ' ' b | xargs -I a echo \"$y\" | wc -c",
                     "grep -r '' / 2>&1 | wc -c",
                     "printf '%250000s' | tr ' ' '\\n' | sort | uniq -c | wc -l"):
            out, peak, _ = self.measure(sh, line)
            self.assertLess(peak, 48 * MIB, line)
            n = re.findall(r"\d+", out)
            if n and "wc -c" in line:
                self.assertLessEqual(int(n[-1]), sh.MAX_DATA + 1, line)
        self.assertEqual(sh.run("echo abcdef | cut -c 2-4"), "bcd\n")
        self.assertEqual(sh.run("seq -s , 3"), "1,2,3\n")

    def test_sed_pattern_space_growth(self):
        sh = self.shell()
        line = "echo abcdefgh | sed " + " ".join(["-e 's/./&&&&&&&&&&/g'"] * 8)
        out, peak, _ = self.measure(sh, line)                             # unfixed: 10**8 x 8 chars
        self.assertLess(peak, 24 * MIB)
        self.assertEqual(out, "sed: couldn't re-allocate memory\n")
        self.assertEqual(sh.rc, 4)
        self.assertEqual(sh.run("echo abc | sed 's/b/&&/g'"), "abbc\n")


class TestRegex(Caps):
    def assert_fast(self, sh, line, expect=None, cpu=2.0):
        out, peak, t = self.measure(sh, line)
        self.assertLess(t, cpu, line)                                     # budget 0.5 s; unfixed: seconds .. hours
        self.assertLess(peak, 16 * MIB, line)
        if expect is not None:
            self.assertEqual(out, expect, line)
        return out

    def test_grep_nested_quantifier_pocs(self):
        sh = self.shell()
        for n in (24, 32, 200):
            a = "a" * n
            self.assert_fast(sh, f"echo {a}b | grep '^\\(a*\\)*$'", "")
            self.assertEqual(sh.rc, 1)
            self.assert_fast(sh, f"echo {a}b | grep -E '^(a+)+$'", "")
            self.assert_fast(sh, f"grep -E '^(a|aa)+$' <<< {a}b", "")
            self.assert_fast(sh, f"echo {a} | grep -cE '^(a|aa)+$'", "1\n")   # still matches correctly
            self.assert_fast(sh, f"echo {a} | grep '^\\(a*\\)*$'", a + "\n")
            self.assertEqual(sh.rc, 0)

    def test_sed_and_awk_nested_quantifiers(self):
        sh = self.shell()
        a = "a" * 40
        self.assert_fast(sh, f"echo {a}b | sed -E 's/^(a+)+$/X/'", a + "b\n")
        self.assert_fast(sh, f"echo {a}b | sed 's/^(a|aa)+$/X/'", a + "b\n")
        self.assert_fast(sh, f"echo {a}b | sed -n '/^(a+)+$/p'", "")
        self.assert_fast(sh, f"echo {a}b | awk '/^(a+)+$/'", "")
        self.assert_fast(sh, f"echo {a}b x | awk '$1 ~ /^(a|aa)+$/ {{print $2}}'", "")
        self.assert_fast(sh, f"echo {a} x | awk '$1 ~ /^(a|aa)+$/ {{print $2}}'", "x\n")
        self.assert_fast(sh, f"[[ {a}b =~ ^(a+)+$ ]]; echo $?", "1\n")
        self.assert_fast(sh, "pgrep -f '^(.*a)+(.*a)+(.*a)+(.*a)+(.*a)+QQQ$'; echo $?", "1\n")

    def test_polynomial_patterns_on_long_lines(self):
        sh = self.shell()
        sh.run("z=$(printf '%2048s' | sed 's/ /ab/g')")                 # 4096 chars: 'a.*b.*c' took 10 s
        self.assertEqual(len(sh.env["z"]), 4096)
        self.assert_fast(sh, "echo $z | grep -c 'a.*b.*c'", "0\n")
        self.assert_fast(sh, "echo ${z}c | grep -c 'a.*b.*c'", "1\n")
        self.assert_fast(sh, "echo $z | grep -cE 'x.*y.*z.*w.*v|a.*b.*a.*b.*c'", "0\n")
        self.assert_fast(sh, "echo $z | sed -n '/a.*b.*c/p'", "")
        self.assert_fast(sh, "echo $z | awk '/a.*b.*c/' | wc -l", "0\n")

    @pytest.mark.slow
    def test_cpu_budget_per_command_line(self):
        sh = self.shell()
        sh.run("z=$(printf '%135s' | sed 's/ /ab/g')")                  # each `re` call is cheap, 1024 of them are not
        feed = "printf '%s\\n' $z $z $z $z"
        out = self.assert_fast(sh, f"for i in {{1..256}}; do {feed} | grep 'a.*b.*c'; done", cpu=4.0)
        self.assertIn("grep: memory exhausted\n", out)
        self.assertEqual(sh.rc, 2)
        out = self.assert_fast(sh, f"for i in {{1..256}}; do {feed} | sed -n 's/a.*b.*c/X/p'; done | sort -u", cpu=4.0)
        self.assertEqual(out, "sed: couldn't re-allocate memory\n")
        out = self.assert_fast(sh, f"for i in {{1..256}}; do {feed} | awk '/a.*b.*c/'; done | sort -u", cpu=4.0)
        self.assertIn("awk: run time error: out of memory\n", out)
        self.assertEqual(sh.run("echo fine | grep -c fine"), "1\n")      # next line: fresh budget
        # a pattern whose DFA has ~2**20 states, on random text: every step is a cache miss
        sh.run("r=; for i in {1..256}; do r=$r$RANDOM$RANDOM$RANDOM$RANDOM; done")
        self.assertGreater(len(sh.env["r"]), 3000)
        out = self.assert_fast(sh, "for i in {1..50}; do echo $r | grep -E '([0-9]|x)*[0-4]([0-9]|y){20}z'; done", cpu=4.0)
        self.assertIn(out, ("", "grep: memory exhausted\n" * out.count("grep:")))

    def test_everyday_regex_still_works(self):
        sh = self.shell()
        r = sh.run
        self.assertEqual(r("printf 'DB_PASS=x\\nfoo\\nPassword: y\\n' | grep -i pass"), "DB_PASS=x\nPassword: y\n")
        self.assertEqual(r("echo 'ip 10.1.2.3 ok' | grep -oE '([0-9]{1,3}\\.){3}[0-9]{1,3}'"), "10.1.2.3\n")
        self.assertEqual(r("printf 'cat\\ncatalog\\n' | grep -w cat"), "cat\n")
        self.assertEqual(r("printf 'cat\\ncatalog\\n' | grep -x 'cat.*g'"), "catalog\n")
        self.assertEqual(r("printf 'a\\n#b\\nc\\n' | grep -v '^#' | grep -c ."), "2\n")
        self.assertEqual(r("echo 'user=admin' | sed -E 's/(\\w+)=(\\w+)/\\2:\\1/'"), "admin:user\n")
        self.assertEqual(r("echo hello | sed 's/l/L/g'"), "heLLo\n")
        self.assertEqual(r("printf 'a 1\\nb 2\\n' | awk '/^b/ {print $2}'"), "2\n")
        self.assertEqual(r("[[ abc123 =~ ^[a-z]+[0-9]+$ ]] && echo yes"), "yes\n")
        self.assertRegex(r("pgrep -f sshd"), r"^\d+\n")


class TestLinearMatcher(unittest.TestCase):
    """The fallback matcher must agree with `re` wherever both apply."""

    def test_agrees_with_re_on_random_patterns(self):
        from rpot.sensor.services.fakeshell import _NFA, _Unsupported, _sre_parse
        rnd = random.Random(95)
        atoms = ["a", "b", ".", "[ab]", "[^a]", "\\w", "\\d", "\\s", "(a|b)", "(ab|a)", "(a*)", "(a+b?)", "x"]
        quant = ["", "", "*", "+", "?", "{1,3}", "{2}"]
        checked = 0
        for _ in range(400):
            pat = "".join(rnd.choice(atoms) + rnd.choice(quant) for _ in range(rnd.randint(1, 4)))
            if rnd.random() < 0.3:
                pat = "^" + pat
            if rnd.random() < 0.3:
                pat += "$"
            if rnd.random() < 0.2:
                pat = "\\b" + pat
            flags = re.I if rnd.random() < 0.2 else 0
            try:
                rx = re.compile(pat, flags)
                p = _sre_parse.parse(pat, flags)
                nfa = _NFA(list(p), p.state.flags)
            except (re.error, _Unsupported):
                continue
            for _ in range(15):
                s = "".join(rnd.choice("aabbA 1x_") for _ in range(rnd.randint(0, 12)))
                self.assertEqual(nfa.search(s, lambda: None), rx.search(s) is not None, (pat, s))
                checked += 1
        self.assertGreater(checked, 3000)


class TestSSHChannelSurvives(Persona):
    """Over a real SSH connection: the PoC lines answer, their cmd.exec events are recorded, the decoy keeps serving."""

    @pytest.mark.slow
    def test_pocs_over_exec_channel(self):
        import paramiko
        from rpot.sensor.services.ssh import start_ssh, _host_keys
        from test_dc_dns import free_port
        _host_keys(self.web)
        port = free_port()
        start_ssh(self.web, {"type": "ssh", "port": port})
        time.sleep(0.2)
        self.em.events.clear()
        pocs = ["echo " + "a" * 32 + "b | grep '^\\(a*\\)*$'",
                "printf '%100000000s' x | wc -c",
                "z=0123456789abcdef; for i in {1..27}; do z=$z$z; done; echo ${#z}"]
        t = paramiko.Transport(socket.create_connection(("127.0.0.1", port), timeout=5))
        try:
            t.start_client(timeout=10)
            t.auth_password("deploy", self.deploy_pw)
            for line in pocs + ["echo still-here"]:
                ch = t.open_session(timeout=5)
                ch.exec_command(line)
                ch.settimeout(30)
                ch.recv_exit_status()
                out = ch.makefile().read().decode()
                ch.close()
            self.assertEqual(out, "still-here\r\n")
        finally:
            t.close()
        types = [e["type"] for e in self.em.events]
        cmds = [e.get("cmd") for e in self.em.events if e["type"] == "cmd.exec"]
        self.assertEqual(cmds, pocs + ["echo still-here"])
        self.assertIn("honeytoken.used", types)
        self.assertLess(types.index("honeytoken.used"), types.index("cmd.exec"))


if __name__ == "__main__":
    unittest.main()
