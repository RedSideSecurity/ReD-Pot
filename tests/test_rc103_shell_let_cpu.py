"""RC-103 (security review 1.0.2-final M-A / M-B) for the WEB01 fake shell.

M-A: `let` wrote self.env directly and bypassed the RC-95 variable caps; variable names had no length limit. Every
     writer of the session's variables now goes through FakeShell._setvar (value, name, count and total caps).
M-B: one short line (`for i in {1..256}; do find / ...; done`) burned about a minute of CPU and starved the other
     threads of the sensor. Each command line now has a thread-CPU budget over all its commands and loop iterations;
     past it the line ends like a killed job ("Killed", $? 137) and the session goes on. Long lines hand over the GIL.

Resource checks use tracemalloc, thread CPU time and operation counts (no tight wall-clock asserts). Most CPU tests
lower LINE_CPU on the instance so that they stay fast; one slow test runs the real default against the PoC."""
import os
import sys
import threading
import time
import tracemalloc
import unittest
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_rc91_ssh_shell import Persona  # noqa: E402

MIB = 1 << 20
FIND_POC = "for i in {1..256}; do find / >/dev/null 2>&1; done; echo end"
GLOB_POC = "for i in {1..256}; do echo /*/*/*/* >/dev/null; done; echo end"
SEQ_POC = "for i in {1..256}; do seq 1 30000 | sort -r | wc -l >/dev/null; done; echo end"


def env_chars(sh):
    return sum(len(k) + len(v) for k, v in sh.env.items())


class Base(Persona):
    def measure(self, sh, line, trace=False):
        """→ (output, peak traced bytes or 0, thread CPU seconds) of one command line."""
        if trace:
            tracemalloc.start()
        t = time.thread_time()
        try:
            out = sh.run(line)
            cpu = time.thread_time() - t
            peak = tracemalloc.get_traced_memory()[1] if trace else 0
        finally:
            if trace:
                tracemalloc.stop()
        return out, peak, cpu


# ------------------------------------------------------------------------------------------------ M-A
class TestLetAndSetters(Base):
    @pytest.mark.slow
    def test_let_poc_is_capped_in_memory(self):
        sh = self.shell()
        sh.run("n=$(printf '%120000s' | tr ' ' a)")
        self.assertEqual(len(sh.env["n"]), 120000)
        before = dict(sh.env)
        for line_no in range(4):                                         # unfixed: ~28 MiB more per line, OOM at ~7
            line = "; ".join(f"let ${{n}}{k}=1" for k in range(line_no * 250, line_no * 250 + 250))
            out, peak, _ = self.measure(sh, line, trace=True)
            self.assertLess(peak, 16 * MIB)
            self.assertIn("-bash: xrealloc: cannot allocate", out)
        self.assertEqual(sh.env, before)                                 # not one of the 1000 names was stored
        self.assertLessEqual(env_chars(sh), sh.MAX_ENV)
        self.assertEqual(sh.run("x=1; echo $x"), "1\n")                  # normal assignments still work
        self.assertEqual(sh.rc, 0)

    def test_let_still_works_and_returns_bash_status(self):
        sh = self.shell()
        self.assertEqual(sh.run("let a=5+2; echo $a"), "7\n")
        self.assertEqual(sh.run("let b=a*3 c=0; echo $? $b $c"), "1 21 0\n")
        self.assertEqual(sh.run("let 'd=1<<4'; echo $d"), "16\n")

    def test_let_counts_toward_the_variable_count(self):
        sh = self.shell()
        sh.MAX_VARS = len(sh.env) + 3
        out = sh.run("for i in {1..10}; do let v$i=$i; done; echo done")
        self.assertIn("-bash: xrealloc: cannot allocate", out)
        self.assertEqual(len(sh.env), sh.MAX_VARS)

    def test_let_counts_toward_the_session_total(self):
        sh = self.shell()
        sh.run("z=$(printf '%100000s' | tr ' ' q)")
        sh.MAX_ENV = env_chars(sh) + 50
        out = sh.run("let " + " ".join(f"w{k}=12345678" for k in range(20)))
        self.assertTrue(out.startswith("-bash: xrealloc: cannot allocate"), out)
        self.assertLessEqual(env_chars(sh), sh.MAX_ENV)

    def test_name_length_is_capped_on_every_setter(self):
        sh = self.shell()
        ok, bad = "N" * sh.MAX_NAME, "N" * (sh.MAX_NAME + 1)
        for tmpl in ("{n}=1", "export {n}=1", "let {n}=1", "for {n} in a; do :; done", ": ${{{n}:=x}}",
                     "echo ${{{n}=x}}"):
            sh.env.pop(ok, None)
            self.assertEqual(sh.run(tmpl.format(n=ok)).replace("x\n", ""), "", tmpl)
            self.assertIn(ok, sh.env, tmpl)
            out = sh.run(tmpl.format(n=bad))
            self.assertTrue(out.startswith("-bash: xrealloc: cannot allocate"), (tmpl, out))
            self.assertEqual(sh.rc, 1, tmpl)
            self.assertNotIn(bad, sh.env, tmpl)

    def test_names_count_toward_the_total(self):
        sh = self.shell()
        sh.MAX_ENV = env_chars(sh) + 300
        sh.run("A" * 200 + "=" + "v" * 50)
        self.assertIn("A" * 200, sh.env)
        out = sh.run("B" * 200 + "=1")                                 # 200 + 1 > 300 - 250 left
        self.assertTrue(out.startswith("-bash: xrealloc: cannot allocate"), out)
        self.assertNotIn("B" * 200, sh.env)

    def test_every_env_writer_goes_through_setvar(self):
        """Audit: with _setvar refusing everything, no command may still change self.env (except unset)."""
        sh = self.shell()
        from rpot.sensor.services import fakeshell as F

        def refuse(self, k, v):
            raise F._ExpandError(self._nomem(len(v)))
        before = dict(sh.env)
        with mock.patch.object(F.FakeShell, "_setvar", refuse):
            for line in ("a=1", "export b=2", "let c=3", "for d in x; do :; done", "echo ${e:=5}", "read f",
                         "declare g=7", "typeset h=8", "set i=9", "cd /tmp", "cd -", "getopts ab j",
                         "x=$(k=1)", "eval l=1", "bash -c 'm=1'", "echo n=1 | xargs export",
                         "find /tmp -maxdepth 0 -exec export o=1 \\;", "o=1 true", "timeout 1 let p=1"):
                sh.run(line)
        self.assertEqual(sh.env, before)
        self.assertEqual(sh.cwd, "/tmp")                                # cd still changes the directory

    def test_cd_keeps_pwd_and_oldpwd(self):
        sh = self.shell()
        home = sh.cwd
        self.assertEqual(sh.run("cd /tmp; echo $PWD $OLDPWD"), f"/tmp {home}\n")
        self.assertEqual(sh.run("cd -"), home + "\n")
        self.assertEqual(sh.env["OLDPWD"], "/tmp")

    def test_session_file_store_paths_are_capped(self):
        sh = self.shell()
        long = "/tmp/" + "a" * 300
        self.assertEqual(sh.run(f"echo x > {long}"), f"-bash: {long}: File name too long\n")
        self.assertEqual(sh.rc, 1)
        sh.run(f"touch {long}; echo y | tee {long}; cp /etc/hostname {long}")
        out = sh.run("d=$(printf '%200s' | tr ' ' d); echo x >> /tmp" + "/$d" * 21 + "/c")   # PATH_MAX, short names
        self.assertTrue(out.endswith(": File name too long\n"), out[-60:])
        self.assertEqual(sh.vfs, {})
        self.assertEqual(sh.run("echo hi > /tmp/f; cat /tmp/f"), "hi\n")


# ------------------------------------------------------------------------------------------------ M-B
class TestLineCpuBudget(Base):
    def fast(self, budget=0.3):
        sh = self.shell()
        sh.LINE_CPU = budget
        # RC-111: these tests are about the CPU budget, so the output / expansion caps must not end a loop first. With
        # the real caps, `x=$(for ...; do find /; done)` reaches MAX_OUT (256 KiB, ~30 finds) before 0.3 s of CPU on
        # a fast CPU (GitHub's runner), and the line then ends by the output cap instead of "Killed".
        sh.MAX_OUT = sh.MAX_EXPAND = 1 << 26
        sh.MAX_WORDS = 1 << 22
        return sh

    def assert_killed(self, sh, out, cpu, budget):
        self.assertLess(cpu, 5 * budget, out[-200:])                      # unfixed: 10-60 s
        self.assertTrue(out.endswith("Killed\n"), out[-200:])
        self.assertNotIn("end\n", out)
        self.assertEqual(sh.rc, 137)
        self.assertEqual(sh.run("echo ok; echo $?"), "ok\n0\n")           # the session goes on, new budget

    def test_find_glob_seq_loops_are_bounded(self):
        for line in (FIND_POC, GLOB_POC, SEQ_POC):
            sh = self.fast()
            out, _, cpu = self.measure(sh, line)
            self.assert_killed(sh, out, cpu, sh.LINE_CPU)

    @pytest.mark.slow
    def test_nested_and_indirect_commands_are_bounded(self):
        for line in ("eval 'for i in {1..256}; do find / >/dev/null; done'; echo end",
                     "bash -c 'for i in {1..256}; do find / >/dev/null; done'; echo end",
                     "x=$(for i in {1..256}; do find / ; done); echo end",
                     "seq 256 | xargs -I{} find / -name {} >/dev/null; echo end",
                     "for i in {1..256}; do for j in {1..256}; do echo /*/*/* >/dev/null; done; done; echo end",
                     "i=0; while [ $i -lt 1000 ]; do find / >/dev/null; i=$((i+1)); done; echo end",
                     "for i in {1..256}; do grep -r root / >/dev/null 2>&1; done; echo end"):
            sh = self.fast()
            out, _, cpu = self.measure(sh, line)
            self.assert_killed(sh, out, cpu, sh.LINE_CPU)

    def test_output_before_the_kill_is_kept(self):
        sh = self.fast()
        out, _, _ = self.measure(sh, "for i in {1..256}; do echo line$i; find / >/dev/null 2>&1; done")
        self.assertTrue(out.startswith("line1\n"), out[:50])
        self.assertTrue(out.endswith("Killed\n"))

    def test_kill_inside_command_substitution_ends_the_line(self):
        sh = self.fast()
        out = sh.run("echo before; x=$(for i in {1..256}; do find /; done); echo after")
        self.assertEqual(out, "before\nKilled\n")
        self.assertEqual(sh.rc, 137)

    @pytest.mark.slow
    def test_kill_inside_command_substitution_on_a_fast_cpu(self):
        """RC-111: the same line on a CPU 10x faster than the lab (the thread clock runs at 1/10): still "Killed"."""
        from rpot.sensor.services import fakeshell as F

        class FastCpu:
            def __getattr__(self, name):
                return getattr(time, name)

            @staticmethod
            def thread_time():
                return time.thread_time() / 10

        sh = self.fast()
        with mock.patch.object(F, "time", FastCpu()):
            out = sh.run("echo before; x=$(for i in {1..256}; do find /; done); echo after")
        self.assertEqual(out, "before\nKilled\n")
        self.assertEqual(sh.rc, 137)

    @pytest.mark.slow
    def test_normal_commands_stay_within_the_default_budget(self):
        sh = self.shell()
        for line in ("find / -name passwd 2>/dev/null", "find / -perm -4000 2>/dev/null", "ls -la /*/* >/dev/null",
                     "ls -la /proc/*/ >/dev/null 2>&1", "du -sh /* 2>/dev/null", "stat /*/* >/dev/null 2>&1",
                     "seq 1 10000 | sort -rn | head -3", "for i in {1..256}; do echo $i; done | tail -1",
                     "grep -r password /var/www 2>/dev/null | head -5"):
            out, _, cpu = self.measure(sh, line)
            print(f"\nRC-103 normal line cpu={cpu:.2f}s {line}")
            self.assertNotIn("Killed", out, line)
            self.assertNotEqual(sh.rc, 137, line)
            self.assertLess(cpu, sh.LINE_CPU, line)
        self.assertIn("/etc/passwd\n", sh.run("find / -name passwd 2>/dev/null"))

    def test_bait_reads_before_the_kill_are_still_reported(self):
        sh = self.fast()
        self.em.events.clear()
        out = sh.run("cat /var/www/portal/.env >/dev/null; for i in {1..256}; do find / >/dev/null 2>&1; done")
        self.assertTrue(out.endswith("Killed\n"))
        self.assertTrue(any(e["type"] == "file.read" and e["path"] == "/var/www/portal/.env" for e in self.em.events))

    def test_long_lines_hand_over_the_gil(self):
        """Operation count: a line that runs for its whole budget releases the GIL about every YIELD_CPU."""
        from rpot.sensor.services import fakeshell as F
        sh = self.fast(0.5)
        real, zeros = F.time.sleep, [0]

        def sleep(n):
            if n == 0:
                zeros[0] += 1
            real(n)
        with mock.patch.object(F.time, "sleep", sleep):
            out, _, cpu = self.measure(sh, FIND_POC)
        self.assertTrue(out.endswith("Killed\n"))
        self.assertGreater(zeros[0], 0.3 * cpu / sh.YIELD_CPU)            # ~cpu / YIELD_CPU expected

    def test_glob_work_is_capped_per_expansion(self):
        sh = self.shell()
        calls = [0]
        orig = sh._listdir

        def counted(p):
            calls[0] += 1
            return orig(p)
        sh._listdir = counted
        sh.GLOB_WORK = 500
        sh.run("echo /*/*/*/*/* >/dev/null")
        self.assertLess(calls[0], 500)


class TestConcurrency(Base):
    @pytest.mark.slow
    def test_find_poc_with_default_budget_and_a_ticker_thread(self):
        """The PoC at the real LINE_CPU: thread CPU stays near the budget (unfixed: ~59 s) and a 10 ms ticker thread
        (stands in for the sensor's HTTP/SSH/emitter threads) keeps most of its wake-ups (unfixed: ~14 %)."""
        sh = self.shell()
        ticks, stop = [0], threading.Event()

        def tick():
            while not stop.is_set():
                time.sleep(0.01)
                ticks[0] += 1
        th = threading.Thread(target=tick, daemon=True)
        th.start()
        try:
            w = time.monotonic()
            out, _, cpu = self.measure(sh, FIND_POC)
            wall = time.monotonic() - w
        finally:
            stop.set()
            th.join(5)
        ratio = ticks[0] / max(1.0, wall / 0.0101)
        print(f"\nRC-103 find PoC: cpu={cpu:.2f}s wall={wall:.2f}s ticks={ticks[0]} ratio={ratio:.2f}")
        # On a fast CPU the 256 finds can finish inside the budget; then there is nothing to kill. Either way the
        # line's CPU stays bounded: killed near LINE_CPU, or done below it.
        if not out.endswith("Killed\n"):
            self.assertLess(cpu, sh.LINE_CPU)
        self.assertLess(cpu, 2 * sh.LINE_CPU)
        self.assertGreater(ratio, 0.4)
        self.assertEqual(sh.run("echo ok"), "ok\n")


if __name__ == "__main__":
    unittest.main()
