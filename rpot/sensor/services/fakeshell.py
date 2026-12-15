"""Simulated bash behind the SSH decoy. Nothing the attacker types is ever executed and no real host file is read:
answers come from the persona (linuxhost.Host), the bait tree and the session's own in-memory writes.

Parser: quotes, $VAR/${VAR}/${#VAR}/${VAR:-x}, $(…)/`…`, $((…)) arithmetic, ~, globs, ;, &&, ||, |, redirections,
for/while/until/if blocks. Bounded: a command line is capped in length, loop iterations, nesting and output; variables,
expansions and the data one command reads or writes have a memory budget, and attacker regexes (grep/sed/awk/=~/pgrep)
have a worst-case cost check, a linear-time fallback matcher and a CPU budget per line (RC-95). Every variable write
goes through _setvar (value, name, count and total caps), and a whole line has a thread-CPU budget over all its
commands, loop passes and path lookups; past it the line ends like a killed job and the GIL is handed over regularly
on the way (RC-103).
"""
import base64
import binascii
import fnmatch
import hashlib
import math
import posixpath
import re
import time

from rpot.sensor.services.linuxhost import Host, human, free_human, ls_time, DAY

INT64 = 1 << 64


def _wrap(x):
    x &= INT64 - 1
    return x - INT64 if x >= 1 << 63 else x


class _ExpandError(Exception):
    """Bash expansion error: message printed, command not run, $? = 1."""


class _Syntax(Exception):
    pass


class _TooBig(Exception):
    """A command went past the per-line memory/CPU budget (RC-95). The tool prints the out-of-memory error its real
    counterpart prints (grep: memory exhausted, sed: couldn't re-allocate memory, ...)."""


class _Killed(Exception):
    """The command line went past its thread-CPU budget (RC-103). It ends like a job the kernel killed: what it printed
    so far stays, nothing more runs, bash prints "Killed" and $? = 137. The session goes on."""


# ------------------------------------------------------------------------------------------------ attacker regex
# grep/sed/awk/[[ =~ ]]/pgrep take an attacker pattern and attacker text. Python `re` backtracks and holds the GIL,
# so one '^(a*)*$' or 'a.*b.*c' on a long line would freeze every thread of the sensor. Each pattern gets a worst-case
# cost from its parse tree; `re` runs only when that bound is small for the text at hand, else a linear-time
# (Thompson NFA) matcher answers. Both draw on a per-command-line CPU budget (_TooBig past it).
try:
    from re import _parser as _sre_parse              # Python 3.11+
except ImportError:                                   # pragma: no cover - 3.10
    import sre_parse as _sre_parse
from _sre import MAXREPEAT as _MAXREPEAT

_RX_LOG_LIMIT = math.log(2e7)   # worst-case backtracking steps one `re` call may take (~10 ms) before the NFA is used
_INF = float("inf")


def _rx_cost(items):
    """(d, logB): one `re` search over n chars takes at most ~ (n+1)**(d+1) * B steps; d = inf → exponential."""
    d, lb = 0, 0.0
    for op, av in items:
        name = op.name
        if name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            lo, hi, sub = av
            sd, sl = _rx_cost(sub)
            if hi == _MAXREPEAT:
                if sd or sl > 0:
                    return _INF, _INF                 # (a+)+, (a|aa)*, (\w+\s?)* ...: exponential
                d += 1
            else:
                d += sd * hi
                lb += sl * hi + math.log(hi - lo + 1)
        elif name in ("SUBPATTERN", "ATOMIC_GROUP", "ASSERT", "ASSERT_NOT"):
            sd, sl = _rx_cost(av if name == "ATOMIC_GROUP" else av[-1])
            d, lb = d + sd, lb + sl
        elif name in ("BRANCH", "GROUPREF_EXISTS"):
            alts = av[1] if name == "BRANCH" else [x for x in av[1:] if x is not None]
            cs = [_rx_cost(x) for x in alts]
            d += max(c[0] for c in cs)
            lb += max(c[1] for c in cs) + math.log(len(cs) + 1)
        elif name == "GROUPREF":
            d += 1
        if d == _INF or lb == _INF:
            return _INF, _INF
    return d, lb


def _word(ch):
    return ch.isalnum() or ch == "_"


_CATS = {"CATEGORY_DIGIT": str.isdecimal, "CATEGORY_NOT_DIGIT": lambda c: not c.isdecimal(),
         "CATEGORY_SPACE": str.isspace, "CATEGORY_NOT_SPACE": lambda c: not c.isspace(),
         "CATEGORY_WORD": _word, "CATEGORY_NOT_WORD": lambda c: not _word(c)}


class _Unsupported(Exception):
    pass


class _NFA:
    """Boolean regex search in O(len(text) * len(program)): Thompson construction from the `re` parse tree, simulated
    as a lazily built, cached DFA; no backtracking. Back-references, look-around, atomic groups and possessive repeats are not supported."""
    MAX_PROG = 4000

    def __init__(self, parsed, flags):
        self.prog = []
        self._seq(parsed, flags)
        self.prog.append(("m",))
        self.asserts = any(ins[0] == "a" for ins in self.prog)
        self.cache, self.cached = {}, 0

    def _pred(self, name, av, fl):
        ic = fl & re.I
        if name == "ANY":
            return (lambda c: True) if fl & re.S else (lambda c: c != "\n")
        if name in ("LITERAL", "NOT_LITERAL"):
            ch = chr(av)
            base = (lambda c: c == ch or c.lower() == ch.lower()) if ic else (lambda c: c == ch)
            return base if name == "LITERAL" else (lambda c: not base(c))
        neg, lits, ranges, cats = False, set(), [], []
        for op, v in av:
            if op.name == "NEGATE":
                neg = True
            elif op.name == "LITERAL":
                lits.add(chr(v))
            elif op.name == "RANGE":
                ranges.append((chr(v[0]), chr(v[1])))
            elif op.name == "CATEGORY" and v.name in _CATS:
                cats.append(_CATS[v.name])
            else:
                raise _Unsupported(op.name)

        def hit(c):
            return c in lits or any(a <= c <= b for a, b in ranges) or any(f(c) for f in cats)
        if ic:
            return lambda c: (hit(c) or hit(c.lower()) or hit(c.upper())) != neg
        return lambda c: hit(c) != neg

    def _seq(self, items, fl):
        for op, av in items:
            self._node(op.name, av, fl)

    def _node(self, name, av, fl):
        P = self.prog
        if len(P) > self.MAX_PROG:
            raise _Unsupported("size")
        if name in ("LITERAL", "NOT_LITERAL", "ANY", "IN"):
            P.append(("c", self._pred(name, av, fl)))
        elif name == "AT":
            if av.name not in self._ATS:
                raise _Unsupported(av.name)
            P.append(("a", av.name, fl))
        elif name == "SUBPATTERN":
            self._seq(av[3], (fl | av[1]) & ~av[2])
        elif name == "BRANCH":
            jumps, alts = [], av[1]
            for k, alt in enumerate(alts):
                if k == len(alts) - 1:
                    self._seq(alt, fl)
                    break
                s = len(P)
                P.append(None)
                self._seq(alt, fl)
                jumps.append(len(P))
                P.append(None)
                P[s] = ("s", s + 1, len(P))
            for j in jumps:
                P[j] = ("j", len(P))
        elif name in ("MAX_REPEAT", "MIN_REPEAT"):
            lo, hi, sub = av
            for _ in range(lo):
                self._seq(sub, fl)
                if len(P) > self.MAX_PROG:
                    raise _Unsupported("size")
            if hi == _MAXREPEAT:
                s = len(P)
                P.append(None)
                self._seq(sub, fl)
                P.append(("j", s))
                P[s] = ("s", s + 1, len(P))
            else:
                splits = []
                for _ in range(hi - lo):
                    splits.append(len(P))
                    P.append(None)
                    self._seq(sub, fl)
                    if len(P) > self.MAX_PROG:
                        raise _Unsupported("size")
                for s in splits:
                    P[s] = ("s", s + 1, len(P))
        else:
            raise _Unsupported(name)

    _ATS = ("AT_BEGINNING", "AT_BEGINNING_STRING", "AT_END", "AT_END_STRING", "AT_BOUNDARY", "AT_NON_BOUNDARY")
    MAX_CACHE = 200000        # program counters kept in the transition cache

    @staticmethod
    def _ctx(t, i):
        """What the assertions ^ $ \\A \\Z \\b \\B may look at, at position i."""
        n = len(t)
        p = t[i - 1] if i > 0 else ""
        c = t[i] if i < n else ""
        return i == 0, p != "" and _word(p), p == "\n", i == n, c != "" and _word(c), c == "\n", i == n - 1

    @staticmethod
    def _at(kind, fl, x):
        start, pword, pnl, end, cword, cnl, last = x
        if kind == "AT_BEGINNING":
            return start or (bool(fl & re.M) and pnl)
        if kind == "AT_BEGINNING_STRING":
            return start
        if kind == "AT_END":
            return end or (last and cnl) or (bool(fl & re.M) and cnl)
        if kind == "AT_END_STRING":
            return end
        return (pword != cword) == (kind == "AT_BOUNDARY")

    def _close(self, pcs, x):
        """Epsilon closure → sorted tuple of the char-consuming pcs, or None when the closure reaches a match."""
        P, seen, out, stack = self.prog, set(), [], list(pcs)
        while stack:
            pc = stack.pop()
            if pc in seen:
                continue
            seen.add(pc)
            ins = P[pc]
            k = ins[0]
            if k == "c":
                out.append(pc)
            elif k == "s":
                stack.append(ins[2])
                stack.append(ins[1])
            elif k == "j":
                stack.append(ins[1])
            elif k == "a":
                if self._at(ins[1], ins[2], x):
                    stack.append(pc + 1)
            else:
                return None
        return tuple(sorted(out))

    def search(self, t, tick):
        """Lazy DFA over the NFA state sets: one cached transition per (state, char, assertion context)."""
        P, n, cache, ctx = self.prog, len(t), self.cache, self._ctx if self.asserts else (lambda t, i: None)
        S = self._close([0], ctx(t, 0))
        if S is None:
            return True
        work = 0
        for i in range(n):
            c = t[i]
            key = (S, c, ctx(t, i + 1))
            nxt = cache.get(key, False)
            work += 1
            if nxt is False:
                work += 8 * len(S) + 8
                nxt = self._close([pc + 1 for pc in S if P[pc][1](c)] + [0], key[2])
                self.cached += len(nxt or ()) + 1
                if self.cached > self.MAX_CACHE:
                    cache.clear()
                    self.cached = 0
                cache[key] = nxt
            if nxt is None:
                return True
            S = nxt
            if work > 8192:                        # ~ a few ms of work between budget checks
                work = 0
                tick()
        return False


class _RxClock:
    """Counts the thread CPU time of one regex call against the shell's per-line budget."""
    __slots__ = ("sh", "t0")

    def __init__(self, sh):
        self.sh = sh

    def __enter__(self):
        self.sh._rx_check()
        self.t0 = self.sh._rx_t0 = time.thread_time()
        return self

    def __exit__(self, *exc):
        self.sh._rx_spent += time.thread_time() - self.t0
        self.sh._rx_t0 = None


class _Rx:
    """An attacker regex with a bounded cost (see above). re.error from a bad pattern is raised as with re.compile."""

    def __init__(self, sh, pattern, flags=0):
        self.sh = sh
        self.rx = re.compile(pattern, flags)
        try:
            parsed = _sre_parse.parse(pattern, flags)
            self.flags = parsed.state.flags
            self.items = list(parsed)
            self.d, self.lb = _rx_cost(self.items)
        except Exception:
            self.d, self.lb, self.items = _INF, _INF, None
        self.nfa = None

    def cheap(self, n):
        return self.d != _INF and (self.d + 1) * math.log(n + 1) + self.lb <= _RX_LOG_LIMIT

    def search(self, text):
        """→ bool."""
        with _RxClock(self.sh):
            if self.cheap(len(text)):
                return self.rx.search(text) is not None
            if self.nfa is None:
                try:
                    self.nfa = _NFA(self.items, self.flags) if self.items is not None else False
                except (_Unsupported, RecursionError):
                    self.nfa = False
            if self.nfa is False:
                raise _TooBig()
            return self.nfa.search(text, self.sh._rx_check)

    def find(self, text):
        """→ match object or None (needs spans: only when `re` is safe on this text)."""
        if self.cheap(len(text)):
            with _RxClock(self.sh):
                return self.rx.search(text)
        if not self.search(text):
            return None
        raise _TooBig()

    def subn(self, rep, text, count, room):
        """re.subn with a template; the replacement may add at most `room` characters."""
        self.rx.subn(rep, "", count=1)                # a bad template raises re.error up front, as re.subn does
        if not self.cheap(len(text)):
            if not self.search(text):
                return text, 0
            raise _TooBig()
        grown = [0]

        def f(m):
            s = m.expand(rep)
            grown[0] += len(s)
            if grown[0] > room:
                raise _TooBig()
            return s
        with _RxClock(self.sh):
            return self.rx.subn(f, text, count=count)


# ------------------------------------------------------------------------------------------------ $(( ))
_FDREDIR = re.compile(r"\d+[<>]")
_AT = re.compile(r"\s*(?:(0[xX][0-9a-fA-F]+|[0-9]+)|([A-Za-z_][A-Za-z0-9_]*)|(\*\*|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%()<>!~&|^?:,]))")


class Arith:
    """Bash integer arithmetic (64-bit wrap-around), no assignment. Errors raise _ExpandError with bash's text."""
    MAXDEPTH = 100

    def __init__(self, text, var):
        self.text, self.var, self.toks, self.pos, self.depth = text, var, [], 0, 0
        i, n = 0, len(text)
        while i < n:
            m = _AT.match(text, i)
            if not m:
                if text[i:].strip() == "":
                    break
                raise _ExpandError(f"{text.strip()}: syntax error: invalid arithmetic operator (error token is \"{text[i:].strip()}\")")
            if m.group(1):
                g = m.group(1)
                try:
                    v = int(g, 16) if g[:2].lower() == "0x" else (int(g, 8) if len(g) > 1 and g[0] == "0" else int(g))
                except ValueError:
                    raise _ExpandError(f"{text.strip()}: value too great for base (error token is \"{g}\")")
                self.toks.append(("n", v, m.start(1)))
            elif m.group(2):
                self.toks.append(("v", m.group(2), m.start(2)))
            else:
                self.toks.append(("o", m.group(3), m.start(3)))
            i = m.end()

    def err(self, what):
        rest = self.text[self.toks[self.pos][2]:].strip() if self.pos < len(self.toks) else ""
        raise _ExpandError(f"{self.text.strip()}: {what} (error token is \"{rest}\")")

    def peek(self):
        return self.toks[self.pos] if self.pos < len(self.toks) else None

    def take(self, op):
        t = self.peek()
        if t and t[0] == "o" and t[1] == op:
            self.pos += 1
            return True
        return False

    def value(self):
        if not self.toks:
            return 0
        v = self.ternary()
        while self.take(","):
            v = self.ternary()
        if self.pos < len(self.toks):
            self.err("syntax error in expression")
        return v

    def ternary(self):
        c = self.binary(0)
        if self.take("?"):
            a = self.ternary()
            if not self.take(":"):
                self.err("expected `:' for conditional expression")
            b = self.ternary()
            return a if c else b
        return c

    LEVELS = (("||",), ("&&",), ("|",), ("^",), ("&",), ("==", "!="), ("<", ">", "<=", ">="), ("<<", ">>"),
              ("+", "-"), ("*", "/", "%"))

    def binary(self, lvl):
        if lvl == len(self.LEVELS):
            return self.power()
        v = self.binary(lvl + 1)
        while True:
            t = self.peek()
            if not (t and t[0] == "o" and t[1] in self.LEVELS[lvl]):
                return v
            self.pos += 1
            r = self.binary(lvl + 1)
            op = t[1]
            if op in ("/", "%") and r == 0:
                self.pos -= 1
                rest = self.text[t[2] + 1:].strip()
                raise _ExpandError(f"{self.text.strip()}: division by 0 (error token is \"{rest}\")")
            if op == "/":
                q = abs(v) // abs(r)
                v = q if (v >= 0) == (r >= 0) else -q
            elif op == "%":
                v = abs(v) % abs(r) * (1 if v >= 0 else -1)
            else:
                v = {"||": lambda a, b: int(bool(a or b)), "&&": lambda a, b: int(bool(a and b)), "|": lambda a, b: a | b,
                     "^": lambda a, b: a ^ b, "&": lambda a, b: a & b, "==": lambda a, b: int(a == b),
                     "!=": lambda a, b: int(a != b), "<": lambda a, b: int(a < b), ">": lambda a, b: int(a > b),
                     "<=": lambda a, b: int(a <= b), ">=": lambda a, b: int(a >= b), "<<": lambda a, b: a << (b & 63),
                     ">>": lambda a, b: a >> (b & 63), "+": lambda a, b: a + b, "-": lambda a, b: a - b,
                     "*": lambda a, b: a * b}[op](v, r)
            v = _wrap(v)

    def power(self):
        b = self.unary()
        if self.take("**"):
            e = self.power()
            if e < 0:
                self.err("exponent less than 0")
            return _wrap(pow(b, e, INT64))
        return b

    def unary(self):
        self.depth += 1
        if self.depth > self.MAXDEPTH:
            self.err("expression recursion level exceeded")
        try:
            for op, f in (("-", lambda x: -x), ("+", lambda x: x), ("!", lambda x: int(not x)), ("~", lambda x: ~x)):
                if self.take(op):
                    return _wrap(f(self.unary()))
            return self.primary()
        finally:
            self.depth -= 1

    def primary(self):
        t = self.peek()
        if t is None:
            raise _ExpandError(f"{self.text.strip()}: syntax error: operand expected (error token is \"{self.text.strip()[-1:] if self.text.strip() else ''}\")")
        if t[0] == "n":
            self.pos += 1
            return _wrap(t[1])
        if t[0] == "v":
            self.pos += 1
            raw = str(self.var(t[1]) or "0").strip()
            try:
                return _wrap(int(raw, 0) if raw.lower().startswith("0x") else int(raw))
            except ValueError:
                return 0
        if self.take("("):
            v = self.ternary()
            while self.take(","):
                v = self.ternary()
            if not self.take(")"):
                self.err("missing `)'")
            return v
        self.err("syntax error: operand expected")


# ------------------------------------------------------------------------------------------------ the shell
BUILTINS = {"echo", "printf", "cd", "pwd", "export", "unset", "set", "alias", "unalias", "history", "type", "command",
            "test", "[", "[[", "true", "false", ":", "exit", "logout", "let", "read", "source", ".", "umask", "ulimit",
            "jobs", "wait", "hash", "kill", "eval", "exec", "shopt", "declare", "typeset", "local", "times", "help",
            "builtin", "enable", "disown", "suspend", "fg", "bg", "trap", "return", "shift", "getopts", "printenv"}
BUILTINS.discard("printenv")

# installed tools that only change state (or open a full-screen UI): silent success
SILENT = {"tar", "gzip", "gunzip", "zcat", "bzip2", "xz", "unxz", "chmod", "ln", "mkdir", "vi", "vim", "nano",
          "less", "more", "clear", "reset", "tput", "stty", "sync", "logger", "renice", "nice", "nohup", "script",
          "tmux", "screen", "watch", "mesg", "tabs", "unzip", "rmdir"}

ALIASES = {"alert": "notify-send --urgency=low -i \"$([ $? = 0 ] && echo terminal || echo error)\" "
                    "\"$(history|tail -n1|sed -e '\\''s/^\\s*[0-9]\\+\\s*//;s/[;&|]\\s*alert$//'\\'')\"",
           "egrep": "egrep --color=auto", "fgrep": "fgrep --color=auto", "grep": "grep --color=auto",
           "l": "ls -CF", "la": "ls -A", "ll": "ls -alF", "ls": "ls --color=auto"}

CNF_UBUNTU = {"ifconfig": "net-tools", "netstat": "net-tools", "route": "net-tools", "arp": "net-tools",
              "gcc": "gcc", "cc": "gcc", "make": "make", "nmap": "nmap", "tcpdump": None, "socat": "socat",
              "traceroute": "inetutils-traceroute", "zip": "zip", "php": "php8.1-cli", "mysql": "mysql-client-core-8.0",
              "docker": "docker.io", "kubectl": None, "pip": "python3-pip", "pip3": "python3-pip", "telnet": None,
              "whois": "whois", "john": "john", "hydra": "hydra", "sshpass": "sshpass", "smbclient": "smbclient",
              "ncat": "ncat", "netcat": None, "nslookup": None, "dig": None, "host": None}

SUID_UBUNTU = """/snap/snapd/21759/usr/lib/snapd/snap-confine
/snap/core20/2434/usr/bin/chfn
/snap/core20/2434/usr/bin/chsh
/snap/core20/2434/usr/bin/gpasswd
/snap/core20/2434/usr/bin/mount
/snap/core20/2434/usr/bin/newgrp
/snap/core20/2434/usr/bin/passwd
/snap/core20/2434/usr/bin/su
/snap/core20/2434/usr/bin/sudo
/snap/core20/2434/usr/bin/umount
/snap/core20/2434/usr/lib/dbus-1.0/dbus-daemon-launch-helper
/snap/core20/2434/usr/lib/openssh/ssh-keysign
/usr/bin/chfn
/usr/bin/chsh
/usr/bin/fusermount3
/usr/bin/gpasswd
/usr/bin/mount
/usr/bin/newgrp
/usr/bin/passwd
/usr/bin/su
/usr/bin/sudo
/usr/bin/umount
/usr/lib/dbus-1.0/dbus-daemon-launch-helper
/usr/lib/openssh/ssh-keysign
/usr/lib/snapd/snap-confine
/usr/libexec/polkit-agent-helper-1
"""
SUID_DEBIAN = """/usr/bin/chfn
/usr/bin/chsh
/usr/bin/gpasswd
/usr/bin/mount
/usr/bin/newgrp
/usr/bin/passwd
/usr/bin/su
/usr/bin/sudo
/usr/bin/umount
/usr/lib/dbus-1.0/dbus-daemon-launch-helper
/usr/lib/openssh/ssh-keysign
"""
SGID = "/usr/bin/chage\n/usr/bin/crontab\n/usr/bin/expiry\n/usr/bin/ssh-agent\n/usr/sbin/unix_chkpwd\n"

VERSIONS = {
    "bash": lambda s: f"GNU bash, version {s.H.d['bash']} (x86_64-pc-linux-gnu)\nCopyright (C) 2020 Free Software Foundation, Inc.\n"
                      "License GPLv3+: GNU GPL version 3 or later <http://gnu.org/licenses/gpl.html>\n\n"
                      "This is free software; you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n",
    "python3": lambda s: f"Python {s.H.d['python']}\n",
    "openssl": lambda s: "OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)\n" if s.H.ubuntu else
                         "OpenSSL 3.0.15 3 Sep 2024 (Library: OpenSSL 3.0.15 3 Sep 2024)\n",
    "git": lambda s: "git version 2.34.1\n" if s.H.ubuntu else "git version 2.39.5\n",
    "curl": lambda s: ("curl 7.81.0 (x86_64-pc-linux-gnu) libcurl/7.81.0 OpenSSL/3.0.2 zlib/1.2.11 brotli/1.0.9 zstd/1.4.8 "
                       "libidn2/2.3.2 libpsl/0.21.0 (+libidn2/2.3.2) libssh/0.9.6/openssl/zlib nghttp2/1.43.0 librtmp/2.3 OpenLDAP/2.5.18\n"
                       "Release-Date: 2022-01-05\n") if s.H.ubuntu else
                      ("curl 7.88.1 (x86_64-pc-linux-gnu) libcurl/7.88.1 OpenSSL/3.0.15 zlib/1.2.13 brotli/1.0.9 zstd/1.5.4 "
                       "libidn2/2.3.3 libpsl/0.21.2 (+libidn2/2.3.3) libssh2/1.10.0 nghttp2/1.52.0 librtmp/2.3 OpenLDAP/2.5.13\n"
                       "Release-Date: 2023-02-20, security patched: 7.88.1-10+deb12u8\n"),
    "php": lambda s: "PHP 8.1.2-1ubuntu2.19 (cli) (built: Sep 30 2024 16:25:25) (NTS)\nCopyright (c) The PHP Group\n"
                     "Zend Engine v4.1.2, Copyright (c) Zend Technologies\n    with Zend OPcache v8.1.2-1ubuntu2.19, Copyright (c), by Zend Technologies\n",
    "mysql": lambda s: "mysql  Ver 8.0.40-0ubuntu0.22.04.1 for Linux on x86_64 ((Ubuntu))\n",
    "sudo": lambda s: f"Sudo version {s.H.d['sudo']}\n",
    "perl": lambda s: f"\nThis is perl 5, version {34 if s.H.ubuntu else 36}, subversion 0 (v5.{34 if s.H.ubuntu else 36}.0) built for x86_64-linux-gnu-thread-multi\n",
}


class FakeShell:
    NET_DELAY = 1.5           # seconds before a (simulated) failed outbound connection gives up
    MAX_ITER = 256            # loop iterations per command line
    MAX_OUT = 262144          # characters of output per command line
    # RC-95: memory/CPU budget, so that no command or loop can OOM-kill or freeze the decoy
    MAX_DATA = 262144         # characters one command reads in or writes (pipe data, cat, printf, sed, ...)
    MAX_VAR = 131072          # characters of one variable value
    MAX_ENV = 524288          # characters of all variables of the session
    MAX_VARS = 2048           # variables of the session
    MAX_EXPAND = 262144       # characters of $… / `…` results in one simple command
    MAX_WORDS = 16384         # words of one simple command after expansion
    RX_CPU = 0.5              # seconds of regex CPU time per command line
    # RC-103: CPU budget of a whole command line (every command, loop iteration, find/glob walk, regex), and how often a
    # long line hands the GIL to the other threads of the sensor (HTTP, SSH, emitter, heartbeat)
    LINE_CPU = 5.0            # seconds of thread CPU time per command line (the heaviest normal recon line seen,
                              # `ls -la /*/*`, needs ~1.4 s; loaded boxes and tracemalloc make that 2-3x)
    YIELD_CPU = 0.005         # seconds of thread CPU time between two GIL hand-overs
    MAX_NAME = 255            # characters of one variable name (names count toward MAX_ENV as well)
    GLOB_WORK = 20000         # directory entries one pathname expansion may look at

    def __init__(self, ctx, user, home_root, addr=None, port=None, session=None):
        self.ctx, self.user = ctx, user
        self.addr, self.port, self.session = addr, port, session
        self.home_root = home_root  # bait dir with home/<user> (and ftp/ = /srv/ftp, www/ = web root)
        self.H = Host(ctx, home_root)
        pw = self.H.user(user)
        self.uid, self.gid = pw[2], pw[3]
        self.home = "/root" if user == "root" else (pw[5] if pw[5].startswith("/") else f"/home/{user}")
        self.cwd = self.home
        self.host = self.H.name
        self.t0 = time.time()
        self.pids = self.H.session(user, self.t0)
        self.pid_next = self.pids["bash"] + 2 + self.H.r % 7
        self.H.proc_hook = self._proc_pids
        if addr:
            self.H.peer = (addr[0], addr[1] if len(addr) > 1 else 50000, port or 22)
        self.env = {"HOME": self.home, "USER": user, "LOGNAME": user, "SHELL": "/bin/bash", "PATH": self.H.d["path"],
                    "LANG": "C.UTF-8", "TERM": "xterm-256color", "SHLVL": "1", "PWD": self.cwd, "MAIL": f"/var/mail/{user}",
                    "HOSTNAME": self.host}
        if addr:
            ip, sport = addr[0], addr[1] if len(addr) > 1 else 50000
            me = self.H.ip()
            self.env["SSH_CLIENT"] = f"{ip} {sport} {port or 22}"
            self.env["SSH_CONNECTION"] = f"{ip} {sport} {me} {port or 22}"
            self.env["SSH_TTY"] = "/dev/pts/0"
        self.rc = 0
        self.vfs = {}             # files this session wrote with > / >> (memory only, never on disk; capped)
        self.gone = set()         # paths this session removed (hidden from listings)
        self.tty = True           # False for `ssh host cmd` (exec channel)
        self.pending = None       # an open password prompt (sudo/su/passwd)
        self.hist = []
        self._piped = False
        self._begin_line()
        self._end_line()

    def _begin_line(self):
        """Per-command-line budgets: loop iterations, output, regex CPU (RC-95), whole-line CPU (RC-103)."""
        self._iters, self._outlen = 0, 0
        self._rx_spent, self._rx_t0 = 0.0, None
        self._cpu_t0 = self._cpu_y = time.thread_time()
        self._killed = False
        self._pids = None
        self._hot = 0

    def _end_line(self):
        self._cpu_t0, self._pids = None, None

    def _tick(self, hot=False):
        """RC-103: called at every command, loop iteration, path lookup/listing and regex call. Past LINE_CPU the line is
        killed (_Killed); every YIELD_CPU the GIL is released so that the decoy's other threads keep running. Outside a
        command line (no budget running) it does nothing. hot=True (per path lookup): the clock is read every 8th call
        only, as reading the thread clock costs about as much as a cheap lookup."""
        if self._cpu_t0 is None:
            return
        if hot:
            self._hot += 1
            if self._hot & 7 and not self._killed:
                return
        now = time.thread_time()
        if self._killed or now - self._cpu_t0 > self.LINE_CPU:
            self._killed = True
            raise _Killed()
        if now - self._cpu_y > self.YIELD_CPU:
            self._cpu_y = now
            time.sleep(0)

    def _proc_pids(self):
        """PIDs under /proc for Host.lookup/listdir. RC-103: built once per command line and own PID (one path lookup
        used to rebuild the whole process table, ~1 ms, which made `find /` and `ls -la /*/*` cost seconds)."""
        key = self.pid_next
        if self._cpu_t0 is None or self._pids is None or self._pids[0] != key:
            pids = [r[1] for r in self._procs(key, "ps")]
            if self._cpu_t0 is None:
                return pids
            self._pids = (key, pids)
        return self._pids[1]

    def prompt(self):
        cwd = "~" + self.cwd[len(self.home):] if self.cwd == self.home or self.cwd.startswith(self.home + "/") else self.cwd
        return f"{self.user}@{self.host}:{cwd}{'#' if self.uid == 0 else '$'} "

    # ---------------------------------------------------------------------------------- paths / files
    def _abs(self, path):
        p = posixpath.normpath(posixpath.join(self.cwd, path or "."))
        return p[1:] if p.startswith("//") else p

    @staticmethod
    def _too_long(p):
        """RC-103: PATH_MAX / NAME_MAX, so that the session file store keys stay small as well."""
        return len(p) >= 4096 or any(len(x) > 255 for x in p.split("/"))

    def _writable(self, p):
        if self._too_long(p):
            return False
        return p.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")) or p.startswith(self.home + "/")

    def _node(self, p):
        self._tick(True)                                # RC-103: every path lookup counts toward the line's CPU budget
        if p in self.gone:
            return None
        if p in self.vfs:
            from rpot.sensor.services.linuxhost import Node
            t = self.vfs[p]
            return Node("file", "-rw-rw-r--", self.user, self.user, self.t0, len(t.encode()), text=t)
        if p.startswith("/dev/"):
            if p in ("/dev/null", "/dev/zero", "/dev/urandom", "/dev/random", "/dev/tty", "/dev/stdin", "/dev/stdout",
                     "/dev/stderr", "/dev/shm", "/dev/pts", "/dev/mapper"):
                from rpot.sensor.services.linuxhost import Node
                if p in ("/dev/shm", "/dev/pts", "/dev/mapper"):
                    return Node("dir", "drwxrwxrwt" if p == "/dev/shm" else "drwxr-xr-x", "root", "root", self.H.boot())
                return Node("file", "crw-rw-rw-", "root", "root", self.H.boot(), 0,
                            text="\0" * 4096 if p == "/dev/zero" else (hashlib.sha256(str(time.time_ns()).encode()).hexdigest() * 64
                                                                       if p.endswith("random") else ""))
        return self.H.lookup(p, self.user)

    def _listdir(self, p):
        self._tick(True)
        names = None if p in self.gone else self.H.listdir(p, self.user)
        extra = {k[len(p.rstrip("/")) + 1:] for k in self.vfs if posixpath.dirname(k) == p}
        if names is None:
            if p == "/dev":
                names = ["autofs", "block", "btrfs-control", "bus", "char", "console", "core", "cpu", "cpu_dma_latency",
                         "disk", "dm-0", "fd", "full", "fuse", "hugepages", "input", "kmsg", "log", "loop0", "loop1",
                         "loop2", "mapper", "mem", "mqueue", "null", "port", "ptmx", "pts", "random", "rtc0", "sda",
                         "sda1", "sda2", "sda3", "sg0", "shm", "snapshot", "sr0", "stderr", "stdin", "stdout", "tty",
                         "tty0", "tty1", "ttyS0", "urandom", "vcs", "vhost-net", "zero"]
            elif not extra and not (p in ("/dev/shm", "/dev/pts", "/dev/mapper")):
                return None
            else:
                names = []
        return sorted((set(names) | extra) - {posixpath.basename(g) for g in self.gone if posixpath.dirname(g) == p})

    def _read(self, f, cmd):
        """(text, None) or (None, error line)."""
        p = self._abs(f)
        n = self._node(p)
        if p in self.vfs and p not in self.gone:
            return self.vfs[p], None
        if n is None:
            return None, f"{cmd}: {f}: No such file or directory\n"
        if n.kind == "dir":
            return None, f"{cmd}: {f}: Is a directory\n"
        try:
            text, node = self.H.read(p, self.user) if not p.startswith("/dev/") else (n.text or "", n)
        except FileNotFoundError:
            return None, f"{cmd}: {f}: No such file or directory\n"
        except IsADirectoryError:
            return None, f"{cmd}: {f}: Is a directory\n"
        except OSError:
            return None, f"{cmd}: {f}: Permission denied\n"
        if node.bait:
            self.ctx.emit("file.read", self.addr, self.port, "ssh", self.session, path=p, username=self.user)
        return text, None

    def _glob(self, pat):
        """Pathname expansion of one unquoted word (no match → the word itself, like bash)."""
        absolute = pat.startswith("/")
        parts = [x for x in pat.split("/") if x != ""]
        cur = [("/" if absolute else "", self._abs("/") if absolute else self.cwd)]
        work = self.GLOB_WORK                          # RC-103: entries looked at by one expansion
        for i, part in enumerate(parts):
            nxt = []
            for shown, real in cur:
                if any(c in part for c in "*?["):
                    names = self._listdir(real) or []
                    work -= len(names) + 1
                    if work < 0:
                        break
                    for nm in names:
                        if (nm.startswith(".") and not part.startswith(".")) or not fnmatch.fnmatchcase(nm, part):
                            continue
                        nxt.append((shown + ("" if shown in ("", "/") else "/") + nm if shown else nm,
                                    posixpath.join(real, nm)))
                else:
                    nxt.append(((shown + ("" if shown in ("", "/") else "/") + part) if shown else part, posixpath.join(real, part)))
            cur = nxt[:1000]
            if not cur:
                return [pat]
        out = [s for s, r in cur if self._node(r) is not None]
        return sorted(out) or [pat]

    # ---------------------------------------------------------------------------------- variables
    def _var(self, name):
        if name == "?":
            return str(self.rc)
        if name == "$":
            return str(self.pids["bash"])
        if name == "PPID":
            return str(self.pids["sshd"])
        if name in ("UID", "EUID"):
            return str(self.uid)
        if name == "0":
            return "-bash"
        if name == "#":
            return "0"
        if name == "-":
            return "himBHs" if self.tty else "hBc"
        if name == "RANDOM":
            return str(int.from_bytes(hashlib.sha256(f"{time.time_ns()}".encode()).digest()[:2], "big") % 32768)
        if name == "PWD":
            return self.cwd
        if name == "BASH_VERSION":
            return self.H.d["bash"]
        if name in ("HOSTTYPE",):
            return "x86_64"
        if name == "OSTYPE":
            return "linux-gnu"
        if name == "MACHTYPE":
            return "x86_64-pc-linux-gnu"
        if name == "BASH":
            return "/usr/bin/bash"
        if name == "PS1":
            return self.env.get("PS1", "\\u@\\h:\\w\\$ ")
        if name == "HISTFILE":
            return f"{self.home}/.bash_history"
        if name == "SECONDS":
            return str(int(time.time() - self.t0))
        return self.env.get(name, "")

    def _braced(self, inner):
        if inner.startswith("#"):
            return str(len(self._var(inner[1:])))
        m = re.match(r"([A-Za-z_][A-Za-z0-9_]*|[?$#0-9])(:?[-=+?])?(.*)$", inner, re.S)
        if not m:
            raise _ExpandError(f"${{{inner}}}: bad substitution")
        name, op, word = m.group(1), m.group(2), m.group(3)
        v = self._var(name)
        if not op:
            if word:
                raise _ExpandError(f"${{{inner}}}: bad substitution")
            return v
        empty = (v == "") if op.startswith(":") else (name not in self.env and name not in ("?", "$", "PWD"))
        if op.endswith("-"):
            return word if empty else v
        if op.endswith("="):
            if empty:
                self._setvar(name, word)
                return word
            return v
        if op.endswith("+"):
            return "" if empty else word
        if empty:
            raise _ExpandError(f"{name}: {word or 'parameter null or not set'}")
        return v

    def _nomem(self, n):
        """bash's out-of-memory text, for a value or expansion past the session budget (RC-95)."""
        return f"xrealloc: cannot allocate {n + 1} bytes ({(1 << 21) + 4096 * (len(self.env) + 8)} bytes allocated)"

    def _setvar(self, k, v):
        """The only writer of self.env for attacker-chosen names and values (RC-95 caps; RC-103: name length too)."""
        old = self.env.get(k)
        if len(k) > self.MAX_NAME or len(v) > self.MAX_VAR or (old is None and len(self.env) >= self.MAX_VARS) or \
                sum(map(len, self.env)) + sum(map(len, self.env.values())) - len(old or "") + len(k) + len(v) > self.MAX_ENV:
            raise _ExpandError(self._nomem(len(v) if len(k) <= self.MAX_NAME else len(k)))
        self.env[k] = v

    def _rx_check(self):
        self._tick()
        spent = self._rx_spent + (time.thread_time() - self._rx_t0 if self._rx_t0 is not None else 0.0)
        if spent > self.RX_CPU:
            raise _TooBig()

    # ---------------------------------------------------------------------------------- parsing
    def _tokens(self, line, depth=0):
        """→ list of ("w", word) / ("op", ";"|"&&"|"||"|"|") / ("r", (fd, op, target))."""
        toks, i, n = [], 0, len(line)
        word, has, glob = [], False, False
        grown, globbed = [0], {}

        def grow(t):                         # RC-95: $… / `…` results of one command are capped
            grown[0] += len(t)
            if grown[0] > self.MAX_EXPAND or len(toks) > self.MAX_WORDS:
                raise _ExpandError(self._nomem(grown[0]))
            return t

        def unquoted(text):                  # unquoted $… / `…` result: split into words like bash (IFS)
            nonlocal word, has
            parts = re.split(r"[ \t\n]+", text)
            if len(parts) == 1:
                if text:
                    word.append(text)
                    has = True
                return
            if parts[0]:
                word.append(parts[0])
                has = True
            flush()
            toks.extend(("w", x) for x in parts[1:-1] if x)
            grow("")
            if parts[-1]:
                word.append(parts[-1])
                has = True

        def flush():
            nonlocal word, has, glob
            if has:
                w = "".join(word)
                if glob:
                    if w not in globbed:                 # RC-95: `/*/* /*/* …` walks the tree once
                        globbed[w] = self._glob(w)
                    toks.extend(("w", x) for x in globbed[w])
                else:
                    toks.append(("w", w))
                grow("")
            word, has, glob = [], False, False

        def dollar(i):                       # at line[i] == "$" → (text, next index)
            if line.startswith("$((", i):
                lvl, j = 2, i + 3
                while j < n and lvl:
                    lvl += {"(": 1, ")": -1}.get(line[j], 0)
                    j += 1
                if lvl == 0 and line[j - 2] == ")":
                    expr = line[i + 3:j - 2]
                    expr = re.sub(r"\$\{([^}]*)\}|\$([A-Za-z_][A-Za-z0-9_]*|[?$#0-9])",
                                  lambda m: grow(self._braced(m.group(1)) if m.group(1) is not None else self._var(m.group(2))), expr)
                    if "$(" in expr or "`" in expr:
                        expr = self.run(expr.replace("`", ""), depth + 1).strip() if depth < 3 else "0"
                    return str(Arith(expr, self._var).value()), j
            if i + 1 < n and line[i + 1] == "{":
                j = line.find("}", i + 2)
                if j > 0:
                    return grow(self._braced(line[i + 2:j])), j + 1
            if i + 1 < n and line[i + 1] == "(":
                lvl, j = 1, i + 2
                while j < n and lvl:
                    lvl += {"(": 1, ")": -1}.get(line[j], 0)
                    j += 1
                sub = self.run(line[i + 2:j - 1], depth + 1) if depth < 3 else ""
                return grow(sub.replace("\x04", "").rstrip("\n")), j
            m = re.match(r"[A-Za-z_][A-Za-z0-9_]*|[?$#0-9-]", line[i + 1:])
            if m:
                return grow(self._var(m.group(0))), i + 1 + len(m.group(0))
            return "$", i + 1

        while i < n:
            c = line[i]
            if c in " \t\n":
                flush()
                i += 1
            elif c == "\\" and i + 1 < n:
                word.append(line[i + 1]); has = True; i += 2
            elif c == "'":
                j = line.find("'", i + 1)
                j = n if j < 0 else j
                word.append(line[i + 1:j]); has = True; i = j + 1
            elif c == '"':
                i += 1
                has = True
                while i < n and line[i] != '"':
                    if line[i] == "\\" and i + 1 < n and line[i + 1] in '"$\\`':
                        word.append(line[i + 1]); i += 2
                    elif line[i] == "$":
                        t, i = dollar(i)
                        word.append(t)
                    elif line[i] == "`":
                        j = line.find("`", i + 1)
                        j = n if j < 0 else j
                        word.append(grow(self.run(line[i + 1:j], depth + 1).replace("\x04", "").rstrip("\n")) if depth < 3 else "")
                        i = j + 1
                    else:
                        word.append(line[i]); i += 1
                i += 1
            elif c == "$":
                t, i = dollar(i)
                if t == "$":
                    word.append(t)
                    has = True
                else:
                    unquoted(t)
            elif c == "#" and not has:
                break
            elif c == "~" and not has and (i + 1 == n or line[i + 1] in "/ \t;|&"):
                word.append(self.home); has = True; i += 1
            elif c == "~" and not has and re.match(r"~([a-z_][a-z0-9_.-]*)(?=$|[/ \t;|&])", line[i:]):
                m = re.match(r"~([a-z_][a-z0-9_.-]*)", line[i:])
                row = next((x for x in self.H.users if x[0] == m.group(1)), None)
                word.append(row[5] if row else m.group(0)); has = True; i += len(m.group(0))
            elif c == "`":
                j = line.find("`", i + 1)
                j = n if j < 0 else j
                unquoted(grow(self.run(line[i + 1:j], depth + 1).replace("\x04", "").rstrip("\n")) if depth < 3 else "")
                i = j + 1
            elif c in ";|&<>" or (c.isdigit() and not has and _FDREDIR.match(line, i)):
                flush()
                if line.startswith("&>", i):                                   # &>file / &>>file
                    m = re.match(r"&>>?\s*([^\s;|&<>]*)", line[i:])
                    toks.append(("r", ("&", ">", m.group(1))))
                    i += len(m.group(0))
                elif c in ";|&":
                    op = line[i:i + 2] if line[i:i + 2] in ("&&", "||") else c
                    toks.append(("op", ";" if op == "&" else op))
                    i += len(op)
                else:                                                          # [n]> [n]>> [n]>&m [n]< <<<
                    if line.startswith("<<<", i):
                        m = re.match(r"<<<\s*(\"[^\"]*\"|'[^']*'|[^\s;|&<>]*)", line[i:])
                        toks.append(("r", ("0", "<<<", self._tokens(m.group(1), depth)[0][1] if m.group(1) else "")))
                        i += len(m.group(0))
                        continue
                    m = re.match(r"(\d*)(>>|>&|>\||>|<)\s*(&?\d+(?![^\s;|&<>])|[^\s;|&<>]*)", line[i:])
                    tgt = m.group(3)
                    if tgt.startswith("~/") or tgt == "~":
                        tgt = self.home + tgt[1:]
                    if "$" in tgt:
                        tgt = "".join(x[1] for x in self._tokens(tgt, depth) if x[0] == "w")
                    toks.append(("r", (m.group(1) or ("0" if m.group(2) == "<" else "1"), m.group(2).replace(">|", ">"), tgt)))
                    i += len(m.group(0))
            else:
                if c in "*?[":
                    glob = True
                word.append(c); has = True; i += 1
        flush()
        return toks

    @staticmethod
    def _split(line):
        """Split at top-level ; && || | & and newlines (quotes, $(…), `…` respected) → [(connector, [cmd, …])].
        Words are expanded later, per command, so `X=1; echo $X` behaves like bash."""
        lists, pipe, cur, i, n = [], [], [], 0, len(line)
        conn, q, par, bq = ";", None, 0, False
        while i < n:
            c = line[i]
            if c == "\\" and q != "'" and i + 1 < n:
                cur.append(line[i:i + 2]); i += 2
                continue
            if q:
                q = None if c == q else q
            elif bq:
                bq = c != "`"
            elif c in "'\"":
                q = c
            elif c == "`":
                bq = True
            elif line.startswith("$(", i):
                par += 1; cur.append("$("); i += 2
                continue
            elif c == "(" and par:
                par += 1
            elif c == ")" and par:
                par -= 1
            elif par:
                pass
            elif c == "#" and (not cur or cur[-1] in " \t\n"):
                j = line.find("\n", i)
                if j < 0:
                    break
                i = j
                continue
            elif c in ";|&\n" and not (c == "&" and (line[i - 1:i] in (">", "<") or line[i + 1:i + 2] == ">")) and \
                    not (c == "|" and line[i - 1:i] == ">"):
                op = line[i:i + 2] if line[i:i + 2] in ("&&", "||") else c
                pipe.append("".join(cur)); cur = []
                if op == "|":
                    pass
                else:
                    lists.append((conn, pipe))
                    conn, pipe = (";" if op in ("&", "\n") else op), []
                i += len(op)
                continue
            cur.append(c); i += 1
        pipe.append("".join(cur))
        lists.append((conn, pipe))
        return [(cn, [x.strip() for x in p]) for cn, p in lists if any(x.strip() for x in p)]

    KEYWORDS = ("for", "while", "until", "if", "do", "done", "then", "elif", "else", "fi")

    @staticmethod
    def _kw(stage):
        w = stage.split(None, 1)
        return (w[0], w[1] if len(w) > 1 else "") if w and w[0] in FakeShell.KEYWORDS else (None, stage)

    def _block(self, items, i, stop):
        """items[i:] → (nodes, index of the stop keyword). Nodes: ("cmd", conn, pipe) / ("for", conn, var, words,
        body, post) / ("while", conn, cond, body, post, until) / ("if", conn, [(cond, body)], else, post)."""
        nodes = []
        while i < len(items):
            conn, pipe = items[i]
            kw, rest = self._kw(pipe[0])
            if kw in stop:
                return nodes, i
            if kw == "for":
                m = re.match(r"([A-Za-z_][A-Za-z0-9_]*)(?:\s+in\s*(.*))?$", rest.strip(), re.S)
                if not m or len(pipe) > 1:
                    raise _Syntax("syntax error near unexpected token `|'" if m else "syntax error near unexpected token `newline'")
                i = self._expect(items, i + 1, "do")
                body, i = self._block(items, i, ("done",))
                post = self._end(items, i, "done")
                nodes.append(("for", conn, m.group(1), m.group(2) or "", body, post))
                i += 1
            elif kw in ("while", "until"):
                items = items[:i] + [(conn, [rest] + pipe[1:])] + items[i + 1:]
                cond, i = self._block(items, i, ("do",))
                i = self._expect(items, i, "do")
                body, i = self._block(items, i, ("done",))
                post = self._end(items, i, "done")
                nodes.append(("while", conn, cond, body, post, kw == "until"))
                i += 1
            elif kw == "if":
                items = items[:i] + [(";", [rest] + pipe[1:])] + items[i + 1:]
                clauses, other = [], None
                while True:
                    cond, i = self._block(items, i, ("then",))
                    i = self._expect(items, i, "then")
                    body, i = self._block(items, i, ("elif", "else", "fi"))
                    clauses.append((cond, body))
                    if i >= len(items):
                        raise _Syntax("syntax error: unexpected end of file")
                    k, r2 = self._kw(items[i][1][0])
                    if k == "elif":
                        items = items[:i] + [(";", [r2] + items[i][1][1:])] + items[i + 1:]
                        continue
                    if k == "else":
                        items = items[:i] + [(";", [r2] + items[i][1][1:])] + items[i + 1:]
                        other, i = self._block(items, i, ("fi",))
                    break
                post = self._end(items, i, "fi")
                nodes.append(("if", conn, clauses, other, post))
                i += 1
            elif kw in ("do", "done", "then", "elif", "else", "fi"):
                raise _Syntax(f"syntax error near unexpected token `{kw}'")
            else:
                if any(self._kw(s)[0] in ("done", "fi") for s in pipe[1:]):
                    raise _Syntax("syntax error near unexpected token `|'")
                nodes.append(("cmd", conn, pipe))
                i += 1
        if stop:
            raise _Syntax("syntax error: unexpected end of file")
        return nodes, i

    def _expect(self, items, i, kw):
        if i >= len(items):
            raise _Syntax("syntax error: unexpected end of file")
        k, rest = self._kw(items[i][1][0])
        if k != kw:
            raise _Syntax(f"syntax error near unexpected token `{items[i][1][0].split()[0] if items[i][1][0].split() else 'newline'}'")
        pipe = [rest] + items[i][1][1:]
        if rest.strip() or len(pipe) > 1:
            items[i] = (";", pipe)
            return i
        return i + 1

    def _end(self, items, i, kw):
        if i >= len(items):
            raise _Syntax("syntax error: unexpected end of file")
        k, rest = self._kw(items[i][1][0])
        if rest.strip() and not rest.strip().startswith(("<", ">", "2>")):
            raise _Syntax(f"syntax error near unexpected token `{rest.split()[0]}'")
        return items[i][1][1:]

    def run(self, line, depth=0):
        """Return output text for one command line (no execution, simulated). "\\x04" = logout."""
        if depth == 0:
            self._begin_line()
            if line.strip():
                self.hist.append(line.strip()[:500])
                self.hist = self.hist[-500:]
            try:
                return self._run(line, depth)
            finally:
                self._end_line()
        return self._run(line, depth)

    def _run(self, line, depth):
        try:
            items = self._split(line.strip()[:4096])
            nodes, _ = self._block(list(items), 0, ())
        except _Syntax as e:
            self.rc = 2
            return f"-bash: {e}\n"
        out = self._exec(nodes, depth, top=depth == 0)
        if depth and self.pending:                    # a prompt inside $(…): no terminal to answer it
            self.pending = None
        if depth == 0:
            out += self._killed_tail()
        return out

    def _killed_tail(self):
        """RC-103: a line past its CPU budget ends like a job killed by the kernel."""
        if not self._killed:
            return ""
        self.rc, self.pending = 137, None
        return "Killed\n"

    def _exec(self, nodes, depth, top=False):
        out = []
        for k, node in enumerate(nodes):
            if self.pending or self._outlen > self.MAX_OUT or self._killed:
                break
            conn = node[1]
            if (conn == "&&" and self.rc != 0) or (conn == "||" and self.rc == 0):
                continue
            kind = node[0]
            try:
                self._tick()
                if kind == "cmd":
                    o = self._pipeline(node[2], depth)
                else:
                    o = self._compound(node, depth)
                    if node[-2 if kind == "while" else -1]:
                        o = self._pipeline(node[-2 if kind == "while" else -1], depth, stdin=o)
            except _Killed:                           # RC-103: past the line's CPU budget, nothing more runs
                break
            self._outlen += len(o)
            out.append(o)
            if "\x04" in o:
                break
            if self.pending and top:
                self.pending["rest"] = nodes[k + 1:]
                break
        return "".join(out)

    def _compound(self, node, depth):
        out = []
        if node[0] == "for":
            nw = [0]

            def brace(m):                            # RC-95: at most MAX_WORDS numbers per loop header
                r = self._range(int(m.group(1)), int(m.group(2)))
                nw[0] += len(r)
                if nw[0] > self.MAX_WORDS:
                    raise _ExpandError(self._nomem(nw[0] * 6))
                return " ".join(map(str, r))
            try:
                raw = re.sub(r"\{(-?\d+)\.\.(-?\d+)\}", brace, node[3])
                words = [w for t, w in self._tokens(raw, depth) if t == "w"]
            except _ExpandError as e:
                self.rc = 1
                return f"-bash: {e}\n"
            self.rc = 0
            for w in words:
                if self._iters >= self.MAX_ITER or self._outlen > self.MAX_OUT or self.pending or self._killed:
                    break
                self._tick()
                self._iters += 1
                try:
                    self._setvar(node[2], w)
                except _ExpandError as e:
                    self.rc = 1
                    out.append(f"-bash: {e}\n")
                    break
                o = self._exec(node[4], depth)
                self._outlen += len(o)
                out.append(o)
                if "\x04" in o:
                    break
        elif node[0] == "while":
            self.rc = 0
            last = 0
            while self._iters < self.MAX_ITER and self._outlen < self.MAX_OUT and not self.pending and not self._killed:
                self._tick()
                self._iters += 1
                o = self._exec(node[2], depth)
                out.append(o)
                if (self.rc == 0) == node[5]:
                    break
                o = self._exec(node[3], depth)
                last = self.rc
                self._outlen += len(o)
                out.append(o)
                if "\x04" in o:
                    break
            self.rc = last
        else:
            for cond, body in node[2]:
                o = self._exec(cond, depth)
                out.append(o)
                if self.rc == 0:
                    out.append(self._exec(body, depth))
                    return "".join(out)
            if node[3] is not None:
                out.append(self._exec(node[3], depth))
            else:
                self.rc = 0
        return "".join(out)

    @staticmethod
    def _range(a, b):
        step = 1 if b >= a else -1
        return range(a, b + step, step)[:2000]

    def _pipeline(self, pipe, depth, stdin=None):
        out, o, e, rc = [], "", "", 0
        self._stages = pipe if len(pipe) > 1 else []
        for k, raw in enumerate(pipe):
            self._piped = k < len(pipe) - 1
            try:
                toks = self._tokens(raw, depth)
            except _Killed:
                raise
            except _ExpandError as ex:
                o, e, rc = "", f"-bash: {ex}\n", 1
                if k < len(pipe) - 1:
                    out.append(e)
                    stdin = ""
                    continue
                break
            except Exception:
                toks = [("w", x) for x in raw.split()]
            o, e, rc = self._simple(toks, stdin, depth)
            if self.pending:
                return "".join(out) + o + e
            if k < len(pipe) - 1:
                out.append(e)
                stdin = o
        self._piped = False
        out.append(o + e)
        self.rc = rc
        return "".join(out)

    def _simple(self, toks, stdin, depth=0):
        argv = [t[1] for t in toks if t[0] == "w"]
        redirs = [t[1] for t in toks if t[0] == "r"]
        assign = {}
        while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0]):        # VAR=value [cmd]
            k, _, v = argv.pop(0).partition("=")
            assign[k] = v
        if not argv:
            try:
                for k, v in assign.items():
                    self._setvar(k, v)
            except _ExpandError as ex:
                return "", f"-bash: {ex}\n", 1
        for fd, op, tgt in redirs:
            if op == "<<<":
                stdin = tgt + "\n"
            elif op == "<" and tgt:
                t, err = self._read(tgt, "-bash")
                if err:
                    return "", err, 1
                stdin = t
        for fd, op, tgt in redirs:                   # bash opens the targets before running the command
            if op in (">", ">>") and tgt.startswith(("/dev/tcp/", "/dev/udp/")):
                return self._devtcp(tgt)
            p = self._abs(tgt) if tgt else ""
            if op in (">", ">>") and not p.startswith("/dev/") and self._too_long(p):
                return "", f"-bash: {tgt}: File name too long\n", 1
            if op in (">", ">>") and not (p.startswith("/dev/") or self._writable(p)):
                n = self._node(p)
                return "", f"-bash: {tgt}: {'Is a directory' if n and n.kind == 'dir' else ('No such file or directory' if not n and self._node(posixpath.dirname(p)) is None else 'Permission denied')}\n", 1
        if not argv:
            return "", "", 0
        try:
            r = self._one(argv, stdin, depth)
        except _Killed:
            raise
        except _ExpandError as ex:
            r = ("", f"-bash: {ex}\n", 1)
        except _TooBig:
            r = ("", f"-bash: {self._nomem(self.MAX_DATA)}\n", 1)
        except RecursionError:
            r = ("", "", 1)
        except Exception:
            r = ("", "", 0)
        o, e, rc = r if isinstance(r, tuple) else (r, "", 0)
        o, e = o[:self.MAX_DATA], e[:self.MAX_DATA]  # RC-95: no stage passes on more than the data budget
        dest = {"1": "out", "2": "err"}             # fd table, applied left to right like bash
        files = {}                                  # target path → (append?) for the session file store
        for fd, op, tgt in redirs:
            if op == ">&" and tgt in ("1", "2"):
                dest[fd] = dest[tgt]
            elif op in (">", ">>", ">&"):
                p = self._abs(tgt or "")
                key = "null" if (op == ">&" or p.startswith("/dev/")) else "f:" + p
                if key != "null":
                    files[key] = op == ">>"
                for f in (("1", "2") if fd == "&" or op == ">&" else (fd,)):
                    dest[f] = key
        res = {"out": "", "err": "", "null": ""}
        res.update({k: "" for k in files})
        res[dest.get("1", "out")] += o
        res[dest.get("2", "err")] += e
        for k, app in files.items():                # `echo x > /tmp/f && cat /tmp/f` must work within the session
            p = k[2:]
            if p in self.vfs or (len(self.vfs) < 50 and sum(map(len, self.vfs.values())) < 65536):
                self.vfs[p] = ((self.vfs.get(p, "") if app else "") + res[k])[-65536:]
                self.gone.discard(p)
        return res["out"], res["err"], rc

    def _devtcp(self, tgt):
        time.sleep(self.NET_DELAY)
        return "", f"-bash: connect: Connection timed out\n-bash: {tgt}: Connection timed out\n", 1

    # ---------------------------------------------------------------------------------- dispatch
    ALSO_BIN = {"true", "false", "echo", "printf", "kill", "test", "[", "pwd", "printenv", "env"}

    def _which(self, name):
        """Path of an installed program, or None."""
        if name in self.ALSO_BIN:
            return f"/usr/bin/{name}"
        if name in self._cmds() and name not in BUILTINS or name in SILENT or name in VERSIONS:
            if self.H.debian and name in ("nc", "netcat", "dig", "nslookup", "host", "lsb_release", "git", "php", "mysql",
                                         "tmux", "screen", "snap", "zip", "unzip"):
                return None
            if not self.H.web and name in ("php", "mysql", "mysqldump"):
                return None
            if name in ("ip", "ss", "ping", "mount", "umount", "su"):
                return f"/usr/bin/{name}" if self.H.ubuntu or name != "ip" else "/usr/bin/ip"
            if name in ("agetty", "sshd", "cron"):
                return f"/usr/sbin/{name}"
            return f"/usr/bin/{name}"
        return None

    def _cmds(self):
        return {
            "whoami": self._whoami, "id": self._id, "groups": self._groups, "hostname": self._hostname, "pwd": self._pwd,
            "true": lambda a, s: ("", "", 0), ":": lambda a, s: ("", "", 0), "false": lambda a, s: ("", "", 1),
            "uname": self._uname, "arch": lambda a, s: "x86_64\n", "nproc": lambda a, s: f"{self.H.cpus}\n",
            "cd": self._cd, "ls": self._ls, "dir": self._ls, "ll": self._ls, "cat": self._cat, "head": self._cat,
            "tail": self._cat, "tac": self._cat, "grep": self._grep,
            "egrep": lambda a, s: self._grep(["-E"] + a, s), "fgrep": lambda a, s: self._grep(["-F"] + a, s),
            "wc": self._wc, "sort": self._sort, "uniq": self._uniq, "cut": self._cut, "tr": self._tr, "awk": self._awk,
            "mawk": self._awk, "sed": self._sed, "env": self._env, "printenv": self._env, "export": self._export,
            "unset": self._unset, "set": self._set, "ip": self._ip, "ss": self._ss, "ps": self._ps, "top": self._top,
            "w": self._w, "who": self._who, "last": self._last, "uptime": self._uptime, "free": self._free,
            "df": self._df, "du": self._du, "mount": self._mount, "lsblk": self._lsblk, "lscpu": self._lscpu,
            "hostnamectl": self._hostnamectl, "lsb_release": self._lsb, "date": self._date, "sudo": self._sudo,
            "su": self._su, "passwd": self._passwd, "wget": self._fetch, "curl": self._fetch, "echo": self._echo,
            "printf": self._printf, "which": self._whichc, "type": self._type, "command": self._command,
            "exit": lambda a, s: "\x04", "logout": lambda a, s: "\x04", "history": self._history,
            "alias": self._alias, "unalias": lambda a, s: "", "test": self._test, "[": self._test, "[[": self._test,
            "let": self._let, "expr": self._expr, "read": lambda a, s: ("", "", 1 if not s else 0),
            "source": self._source, ".": self._source, "umask": lambda a, s: "0002\n" if not a else "",
            "ulimit": lambda a, s: "unlimited\n" if not a or a == ["-f"] else ("1024\n" if "-n" in a else "unlimited\n"),
            "jobs": lambda a, s: "", "wait": lambda a, s: "", "hash": lambda a, s: "hash: hash table empty\n",
            "kill": self._kill, "eval": self._eval, "exec": self._execc, "shopt": lambda a, s: "", "declare": self._set,
            "typeset": self._set, "find": self._find, "getent": self._getent, "seq": self._seq, "basename": self._basename,
            "dirname": self._dirname, "realpath": self._realpath, "readlink": self._realpath, "sleep": self._sleep,
            "timeout": self._timeout, "xargs": self._xargs, "tee": self._tee, "base64": self._base64,
            "md5sum": self._sum, "sha1sum": self._sum, "sha256sum": self._sum, "bash": self._bash, "sh": self._bash,
            "dash": self._bash, "rm": self._rm, "cp": self._cp, "mv": self._cp, "stat": self._stat,
            "crontab": self._crontab, "systemctl": self._systemctl, "service": self._service, "ping": self._ping,
            "nc": self._nc, "netcat": self._nc, "ssh": self._ssh, "scp": self._ssh, "python3": self._python,
            "perl": self._perl, "php": self._php, "mysql": self._mysql, "mysqldump": self._mysql, "git": self._git,
            "dig": self._dns, "nslookup": self._dns, "host": self._dns, "openssl": self._openssl, "file": self._file,
            "journalctl": self._journal, "dmesg": lambda a, s: ("", "dmesg: read kernel buffer failed: Operation not permitted\n", 1),
            "apt": self._apt, "apt-get": self._apt, "dpkg": self._dpkg, "chown": self._chown, "ln": self._ln,
            "whereis": self._whereis, "locale": self._locale, "tty": lambda a, s: "/dev/pts/0\n" if self.tty else ("not a tty\n", "", 1),
            "users": lambda a, s: self.user + "\n", "lastlog": self._lastlog, "pgrep": self._pgrep,
            "pkill": lambda a, s: ("", "", 1), "touch": self._touch, "killall": lambda a, s: ("", "", 1), "help": lambda a, s: "",
        }

    DEPTH_CMDS = {"bash", "sh", "dash", "eval", "exec", "xargs", "timeout", "source", ".", "sudo", "find", "command"}

    def _one(self, argv, stdin=None, depth=0):
        self._tick()                                  # RC-103: every command (xargs, find -exec, eval, ...) counts
        prev = self._cur
        try:
            return self._dispatch(argv, stdin, depth)
        finally:
            self._cur = prev

    def _dispatch(self, argv, stdin=None, depth=0):
        c, a = argv[0], argv[1:]
        self._cur = c
        if "/" in c:                                              # /usr/bin/id, ./x, /tmp/x.sh
            p = self._abs(c)
            base = posixpath.basename(p)
            if posixpath.dirname(p) in ("/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin") and self._which(base):
                c = self._cur = base
            else:
                n = self._node(p)
                if n is None:
                    return "", f"-bash: {c}: No such file or directory\n", 127
                if n.kind == "dir":
                    return "", f"-bash: {c}: Is a directory\n", 126
                if p in self.vfs:
                    return "", f"-bash: {c}: Permission denied\n", 126       # written with >: not executable
                return "", f"-bash: {c}: Permission denied\n", 126
        if c in ("ll", "la", "l"):
            return self._ls(([] if c != "ll" else ["-alF"]) + (["-A"] if c == "la" else []) + (["-CF"] if c == "l" else []) + a, stdin)
        if c in ("python", "pip"):
            if self.H.ubuntu:
                return "", ("\nCommand 'python' not found, did you mean:\n\n  command 'python3' from deb python3\n"
                            "  command 'python' from deb python-is-python3\n\n" if c == "python" else
                            "\nCommand 'pip' not found, but can be installed with:\n\napt install python3-pip\n"
                            "Please ask your administrator.\n\n"), 127
            return "", f"-bash: {c}: command not found\n", 127
        if a[:1] in (["--version"], ["-V"]) and c in VERSIONS and self._which(c):
            return VERSIONS[c](self), "", 0
        cmds = self._cmds()
        if c in cmds and (c in BUILTINS or c not in ("nc", "netcat", "dig", "nslookup", "host", "lsb_release", "git", "php",
                                                     "mysql", "mysqldump") or self._which(c)):
            f = cmds[c]
            return f(a, stdin, depth) if c in self.DEPTH_CMDS else f(a, stdin)
        if c in SILENT and self._which(c):
            if c == "clear" or c == "reset":
                return "\x1b[H\x1b[2J\x1b[3J"
            return ""
        if self.H.ubuntu and c in CNF_UBUNTU:
            pkg = CNF_UBUNTU[c]
            if pkg:
                return "", (f"\nCommand '{c}' not found, but can be installed with:\n\napt install {pkg}\n"
                            "Please ask your administrator.\n\n"), 127
        return "", f"-bash: {c}: command not found\n", 127

    # ---------------------------------------------------------------------------------- identity
    def _whoami(self, a, s):
        return self.user + "\n"

    def _id(self, a, s):
        names = [x for x in a if not x.startswith("-")]
        user = names[0] if names else self.user
        row = next((x for x in self.H.users if x[0] == user), None) if names else self.H.user(self.user)
        if row is None:
            return "", f"id: ‘{user}’: no such user\n", 1
        gs = self.H.groups_of(row[0])
        flags = "".join(x[1:] for x in a if x.startswith("-") and not x.startswith("--"))
        if "u" in flags:
            return (row[0] if "n" in flags else str(row[2])) + "\n"
        if "G" in flags:
            return " ".join(g if "n" in flags else str(i) for i, g in gs) + "\n"
        if "g" in flags:
            return (gs[0][1] if "n" in flags else str(gs[0][0])) + "\n"
        return (f"uid={row[2]}({row[0]}) gid={gs[0][0]}({gs[0][1]}) groups=" +
                ",".join(f"{i}({g})" for i, g in gs) + "\n")

    def _groups(self, a, s):
        if a:
            out = []
            for u in a:
                if not any(x[0] == u for x in self.H.users):
                    return "", f"groups: ‘{u}’: no such user\n", 1
                out.append(f"{u} : " + " ".join(g for _, g in self.H.groups_of(u)))
            return "\n".join(out) + "\n"
        return " ".join(g for _, g in self.H.groups_of(self.user)) + "\n"

    def _hostname(self, a, s):
        f = "".join(x.lstrip("-") for x in a if x.startswith("-"))
        if any(not x.startswith("-") for x in a):
            return "", "hostname: you must be root to change the host name\n", 1
        if "fqdn" in f or "long" in f or "f" in f.replace("fqdn", "") or "A" in f:
            return self.H.fqdn + ("" if "A" not in f else " ") + "\n"
        if "I" in f or "all-ip" in f:
            return self.H.ip() + " \n"
        if "i" in f or "ip-address" in f:
            return "127.0.1.1\n"
        if "d" in f or "domain" in f:
            return self.H.domain + "\n"
        return self.host + "\n"

    def _pwd(self, a, s):
        return self.cwd + "\n"

    def _uname(self, a, s):
        d = self.H.d
        f = "".join(x[1:] for x in a if x.startswith("-") and not x.startswith("--"))
        if "--all" in a:
            f += "a"
        if not f:
            f = "s"
        parts = []
        u = self.H.ubuntu
        for ch, val in (("s", "Linux"), ("n", self.host), ("r", d["kernel"]), ("v", d["kver"]), ("m", "x86_64"),
                        ("p", "x86_64" if u else "unknown"), ("i", "x86_64" if u else "unknown"), ("o", "GNU/Linux")):
            if ch in f or ("a" in f and (u or ch not in "pi")):
                parts.append(val)
        bad = set(f) - set("snrvmpioa")
        if bad:
            return "", f"uname: invalid option -- '{sorted(bad)[0]}'\nTry 'uname --help' for more information.\n", 1
        return " ".join(parts) + "\n"

    def _lsb(self, a, s):
        if not self.H.ubuntu:
            return "", "-bash: lsb_release: command not found\n", 127
        f = "".join(x.lstrip("-") for x in a)
        short = "s" in f.replace("description", "").replace("release", "").replace("codename", "") and "short" not in f or "short" in f
        rows = [("i", "Distributor ID", "Ubuntu"), ("d", "Description", self.H.pretty()), ("r", "Release", "22.04"),
                ("c", "Codename", "jammy")]
        sel = [r for r in rows if "a" in f or r[0] in f.replace("all", "a")] or [r for r in rows if r[0] == "v"]
        err = "No LSB modules are available.\n" if ("a" in f or not sel) else ""
        if not f:
            return "", "No LSB modules are available.\n", 0
        out = " ".join(v for _, _, v in sel) + "\n" if short and sel else "".join(f"{k}:\t{v}\n" for _, k, v in sel)
        return out, err, 0

    def _hostnamectl(self, a, s):
        virt, vendor, model = self._virt()
        boot_id = hashlib.sha256(self.H.mid.encode() + str(int(self.H.boot())).encode()).hexdigest()[:32]
        return (f" Static hostname: {self.host}\n       Icon name: computer-vm\n         Chassis: vm\n"
                f"      Machine ID: {self.H.mid}\n         Boot ID: {boot_id}\n  Virtualization: {virt}\n"
                f"Operating System: {self.H.pretty()}\n          Kernel: Linux {self.H.d['kernel']}\n"
                f"    Architecture: x86-64\n Hardware Vendor: {vendor}\n  Hardware Model: {model}\n")

    def _virt(self):
        mac = self.H.mac().lower()
        if mac.startswith("08:00:27"):
            return "oracle", "innotek GmbH", "VirtualBox"
        if mac.startswith(("00:50:56", "00:0c:29", "00:05:69")):
            return "vmware", "VMware, Inc.", "VMware Virtual Platform"
        if mac.startswith("00:15:5d"):
            return "microsoft", "Microsoft Corporation", "Virtual Machine"
        return "kvm", "QEMU", "Standard PC _Q35 + ICH9, 2009_"

    def iface(self):
        return self.H.iface()

    # ---------------------------------------------------------------------------------- files
    def _cd(self, a, s):
        a = [x for x in a if x not in ("-L", "-P", "--")]
        if len(a) > 1:
            return "", "-bash: cd: too many arguments\n", 1
        target = a[0] if a else self.home
        if target == "-":
            target = self.env.get("OLDPWD", "")
            if not target:
                return "", "-bash: cd: OLDPWD not set\n", 1
        p = self._abs(target)
        n = self._node(p)
        if n is None:
            return "", f"-bash: cd: {target}: No such file or directory\n", 1
        if n.kind == "denied" and n.mode.startswith("d"):
            return "", f"-bash: cd: {target}: Permission denied\n", 1
        if n.kind != "dir":
            return "", f"-bash: cd: {target}: Not a directory\n", 1
        old, self.cwd = self.cwd, p
        for k, v in (("OLDPWD", old), ("PWD", p)):
            try:
                self._setvar(k, v)                    # RC-103: capped like every other write (a real dir path fits)
            except _ExpandError:
                pass
        return (p + "\n") if a and a[0] == "-" else ""

    def _link(self, p):
        k = self.H.d["kernel"]
        return {"/bin": "usr/bin", "/sbin": "usr/sbin", "/lib": "usr/lib", "/lib32": "usr/lib32", "/lib64": "usr/lib64",
                "/libx32": "usr/libx32", "/initrd.img": f"boot/initrd.img-{k}", "/vmlinuz": f"boot/vmlinuz-{k}",
                "/initrd.img.old": f"boot/initrd.img-{k}", "/vmlinuz.old": f"boot/vmlinuz-{k}",
                "/boot/initrd.img": f"initrd.img-{k}", "/boot/vmlinuz": f"vmlinuz-{k}",
                "/etc/resolv.conf": "../run/systemd/resolve/stub-resolv.conf", "/etc/os-release": "../usr/lib/os-release",
                "/etc/mtab": "../proc/self/mounts"}.get(p)

    def _ls(self, a, s=None):
        opts, targets = set(), []
        for x in a:
            if x == "--":
                continue
            if x.startswith("--"):
                if x == "--all":
                    opts.add("a")
                elif x == "--almost-all":
                    opts.add("A")
                elif x.startswith(("--color", "--group-directories-first", "--time-style", "--full-time")):
                    pass
                else:
                    return "", f"ls: unrecognized option '{x}'\nTry 'ls --help' for more information.\n", 2
            elif x.startswith("-") and len(x) > 1:
                opts.update(x[1:])
            else:
                targets.append(x)
        targets = targets or ["."]
        errs, files, dirs, rc = [], [], [], 0
        for t in targets:
            p = self._abs(t)
            n = self._node(p)
            if n is None:
                errs.append(f"ls: cannot access '{t}': No such file or directory\n")
                rc = 2
            elif n.kind == "denied" and n.mode.startswith("d") and "d" not in opts:
                errs.append(f"ls: cannot open directory '{t}': Permission denied\n")
                rc = 2
            elif n.kind == "dir" and "d" not in opts:
                dirs.append((t, p))
            else:
                files.append((t, p, n))
        long = bool(opts & set("lgno"))
        blocks = []
        if files:
            blocks.append(self._ls_fmt([(t, p, n) for t, p, n in files], opts, long, total=False))
        for t, p in dirs:
            names = self._listdir(p) or []
            if "a" not in opts and "A" not in opts:
                names = [x for x in names if not x.startswith(".")]
            ents = [(nm, posixpath.join(p, nm), self._node(posixpath.join(p, nm))) for nm in names]
            ents = [e for e in ents if e[2] is not None]
            if "a" in opts:
                ents = [(".", p, self._node(p)), ("..", posixpath.dirname(p) or "/", self._node(posixpath.dirname(p) or "/"))] + ents
            head = f"{t}:\n" if len(targets) > 1 or (files and dirs) else ""
            blocks.append(head + self._ls_fmt(ents, opts, long, total=True))
        return "\n".join(blocks), "".join(errs), rc

    def _ls_fmt(self, ents, opts, long, total):
        key = (lambda e: -(e[2].mtime or 0)) if "t" in opts else ((lambda e: -(self._size(e[2]))) if "S" in opts else
                                                                   (lambda e: e[0]))
        dots = [e for e in ents if e[0] in (".", "..")]
        rest = sorted([e for e in ents if e[0] not in (".", "..")], key=key)
        if "r" in opts:
            rest.reverse()
        ents = dots + rest

        def deco(name, n, p):
            if "F" not in opts and "p" not in opts:
                return name
            if n.kind in ("dir",) or (n.kind == "denied" and n.mode.startswith("d")):
                return name + "/"
            if "F" in opts and n.mode.startswith("l"):
                return name + "@"
            if "F" in opts and "x" in n.mode[1:4] and not n.mode.startswith("d"):
                return name + "*"
            return name
        if not long:
            names = [deco(nm, n, p) for nm, p, n in ents]
            if "1" in opts or self._piped or not self.tty:
                return "".join(x + "\n" for x in names)
            return self._columns(names)
        rows = []
        for nm, p, n in ents:
            mode = n.mode
            size = self._size(n)
            sz = human(size) if "h" in opts else str(size)
            link = self._link(p) if mode.startswith("l") and nm not in (".", "..") else None
            nl = n.nlink
            if nl is None and mode.startswith("d") and n.kind == "dir":
                kids = self._listdir(p) or []
                nl = 2 + sum(1 for k in kids[:200] if (self._node(posixpath.join(p, k)) or n).mode.startswith("d"))
            rows.append((mode, str(nl or (2 if mode.startswith("d") else 1)), n.owner, n.group, sz,
                         ls_time(n.mtime or self.H.install), deco(nm, n, p) + (f" -> {link}" if link else "")))
        w = [max([len(r[i]) for r in rows] or [0]) for i in range(5)]
        lines = []
        for r in rows:
            cols = [r[0], r[1].rjust(w[1])]
            if "g" not in opts:
                cols.append(r[2].ljust(w[2]))
            if "o" not in opts:
                cols.append(r[3].ljust(w[3]))
            cols += [r[4].rjust(w[4]), r[5], r[6]]
            lines.append(" ".join(cols))
        tot = sum(int(math.ceil(self._size(n) / 4096.0)) * 4 for _, _, n in ents if not n.mode.startswith("l"))
        head = f"total {human(tot * 1024) if 'h' in opts else tot}\n" if total else ""
        return head + "".join(x + "\n" for x in lines)

    @staticmethod
    def _size(n):
        if n.mode.startswith("d"):
            return 4096
        return n.size if n.size is not None else 0

    def _columns(self, names, width=80):
        if not names:
            return ""
        n = len(names)
        for cols in range(min(n, width // 3 or 1), 0, -1):
            rows = -(-n // cols)
            grid = [names[c * rows:(c + 1) * rows] for c in range(cols)]
            grid = [g for g in grid if g]
            ws = [max(len(x) for x in g) + 2 for g in grid]
            if sum(ws) - 2 <= width or cols == 1:
                out = []
                for r in range(rows):
                    line = ""
                    for c, g in enumerate(grid):
                        if r < len(g):
                            line += g[r].ljust(ws[c]) if c < len(grid) - 1 else g[r]
                    out.append(line.rstrip())
                return "\n".join(out) + "\n"
        return "\n".join(names) + "\n"

    def _cat(self, a, stdin):
        return self._catlike(self._cur or "cat", a, stdin)

    def _catlike(self, c, a, stdin):
        if c in ("cat", "tac"):
            number = any(x.startswith("-") and not x.startswith("--") and "n" in x for x in a) or "--number" in a
            files = [x for x in a if x == "-" or not x.startswith("-")]
            o, e, rc = self._cut_lines(c, files, 0, False, stdin, [], [])
            if number:
                o = "".join(f"{i:>6}\t{ln}" for i, ln in enumerate(o.splitlines(True), 1))
            return o, e, rc
        outs, errs, n, files, bytes_mode = [], [], 10, [], False
        it = iter(a)
        for x in it:                                   # head -2 / head -n 2 / tail -n2 / head -c 100
            if x in ("-n", "--lines"):
                x = "-" + next(it, "10")
            elif x in ("-c", "--bytes"):
                x, bytes_mode = "-" + next(it, "0"), True
            elif x.startswith("-c") and x[2:].isdigit():
                x, bytes_mode = "-" + x[2:], True
            if x.startswith("-n"):
                x = "-" + x[2:]
            if x.startswith("-") and x[1:].lstrip("+").isdigit():
                n = int(x[1:].lstrip("+"))
            elif x.startswith("+") and x[1:].isdigit():
                n = -int(x[1:])
            elif x in ("-f", "-F", "-q", "-v", "-s", "-E", "-A", "-e", "-T"):
                continue
            elif x == "-" or not x.startswith("-"):
                files.append(x)
        return self._cut_lines(c, files, n, bytes_mode, stdin, outs, errs)

    def _cut_lines(self, c, files, n, bytes_mode, stdin, outs, errs):
        def cut(text):
            if c == "tac":
                return "".join(reversed(text.splitlines(True)))
            if c not in ("head", "tail"):
                return text
            if bytes_mode:
                return text[:n] if c == "head" else (text[-n:] if n else "")
            ls = text.splitlines(True)
            if c == "head":
                return "".join(ls[:n])
            if n < 0:
                return "".join(ls[-n - 1:])
            return "".join(ls[-n:] if n else [])
        if not files:
            return cut(stdin or ""), "", 0
        size = 0
        for f in files:
            if size > self.MAX_DATA:                   # RC-95: `cat a a a …` stops at the data budget
                break
            if f == "-":
                outs.append(cut(stdin or ""))
                size += len(outs[-1])
                continue
            text, err = self._read(f, c)
            if err:
                errs.append(err)
            else:
                outs.append((f"==> {f} <==\n" if len(files) > 1 and c in ("head", "tail") else "") + cut(text)
                            + ("\n" if len(files) > 1 and c in ("head", "tail") and f != files[-1] else ""))
                size += len(outs[-1])
        return "".join(outs)[:self.MAX_DATA], "".join(errs), 1 if errs else 0

    def _grep(self, a, stdin, cmd="grep"):
        flags, pat, files, it = set(), None, [], iter(a)
        for x in it:
            if x in ("-e", "--regexp"):
                pat = next(it, "")
            elif x.startswith("--"):
                if x in ("--color=auto", "--color", "--colour=auto", "--color=never"):
                    continue
                flags.add({"--ignore-case": "i", "--invert-match": "v", "--count": "c", "--recursive": "r",
                           "--line-number": "n", "--files-with-matches": "l"}.get(x, ""))
            elif x.startswith("-") and len(x) > 1 and pat is None:
                flags.update(x[1:])
            elif pat is None:
                pat = x
            else:
                files.append(x)
        if pat is None:
            return "", "Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", 2
        if "F" in flags:
            pat = re.escape(pat)
        elif "E" not in flags and "P" not in flags:
            pat = pat.replace(r"\|", "|").replace(r"\(", "(").replace(r"\)", ")")
        fl = re.I if "i" in flags else 0
        try:
            rx = _Rx(self, pat[:200], fl)
        except (re.error, RecursionError, OverflowError):
            rx = _Rx(self, re.escape(pat[:200]), fl)
        for f, wrap in (("x", r"^(?:{})\Z"), ("w", r"\b(?:{})\b")):   # one bounded matcher per mode (RC-95)
            if f in flags:
                try:
                    rx = _Rx(self, wrap.format(rx.rx.pattern), fl)
                except (re.error, RecursionError, OverflowError):
                    rx = _Rx(self, wrap.format(re.escape(pat[:200])), fl)
                break
        srcs, errs, size = [], "", 0
        if not files:
            srcs.append(("(standard input)", stdin or ""))
        rec = "r" in flags or "R" in flags
        for f in files:
            p = self._abs(f)
            n = self._node(p)
            if n is not None and n.kind == "dir":
                if not rec:
                    errs += f"grep: {f}: Is a directory\n"
                    continue
                for path, shown in self._walk(p, f, 6, errs_out := []):
                    nn = self._node(path)
                    if nn is not None and nn.kind == "file" and size <= self.MAX_DATA:
                        t, e = self._read(path, "grep")
                        if e is None:
                            srcs.append((shown, t))
                            size += len(t)
                        elif "Permission" in e:
                            errs += f"grep: {shown}: Permission denied\n"
                errs += "".join(f"grep: {x}: Permission denied\n" for x in errs_out)
                continue
            if size > self.MAX_DATA:                   # RC-95: text scanned by one grep is capped
                continue
            t, e = self._read(f, "grep")
            if e:
                errs += e
            else:
                srcs.append((f, t))
                size += len(t)
        out, hits = [], 0
        multi = len(srcs) > 1 or rec
        try:
            hits = self._grep_scan(rx, flags, srcs, multi, out)
        except _TooBig:                               # GNU grep's xalloc_die()
            return "" if "q" in flags else "".join(out)[:self.MAX_DATA], errs + "grep: memory exhausted\n", 2
        if "s" in flags:
            errs = ""
        if "q" in flags:
            return "", errs, 0 if hits else (2 if errs else 1)
        return "".join(out), errs, 0 if hits else (2 if errs else 1)

    def _grep_scan(self, rx, flags, srcs, multi, out):
        hits, size = 0, 0
        for name, text in srcs:
            k = 0
            for i, line in enumerate(text.splitlines(), 1):
                if size > self.MAX_DATA:                # RC-95: output of one grep is capped
                    return hits + k
                m = rx.find(line) if "o" in flags else rx.search(line)
                if bool(m) != ("v" in flags):
                    k += 1
                    if "c" not in flags and "l" not in flags and "q" not in flags:
                        if "o" in flags and m:
                            out.append((f"{name}:" if multi and "h" not in flags else "") + m.group(0) + "\n")
                        else:
                            out.append((f"{name}:" if multi and "h" not in flags else "") + (f"{i}:" if "n" in flags else "") + line + "\n")
                        size += len(out[-1])
            if "c" in flags:
                out.append((f"{name}:" if multi else "") + f"{k}\n")
            elif "l" in flags and k:
                out.append(f"{name}\n")
            hits += k
        return hits

    def _walk(self, p, shown, maxdepth, denied, depth=0, budget=None):
        """(path, shown) of everything below p (not p itself), bounded."""
        budget = budget if budget is not None else [3000]
        names = self._listdir(p) or []
        for nm in names:
            if budget[0] <= 0:
                return
            budget[0] -= 1
            path = posixpath.join(p, nm)
            sh = (shown.rstrip("/") + "/" + nm) if shown != "/" else "/" + nm
            n = self._node(path)
            if n is None:
                continue
            yield path, sh
            if n.kind == "denied" and n.mode.startswith("d"):
                denied.append(sh)
            elif n.kind == "dir" and depth + 1 < maxdepth and not (path.startswith("/proc/") and path.count("/") > 2):
                yield from self._walk(path, sh, maxdepth, denied, depth + 1, budget)

    def _wc(self, a, stdin):
        flags = "".join(x[1:] for x in a if x.startswith("-") and not x.startswith("--"))
        flags += "".join({"--lines": "l", "--words": "w", "--bytes": "c", "--chars": "m"}.get(x, "") for x in a if x.startswith("--"))
        flags = flags or "lwc"
        files = [x for x in a if not x.startswith("-")]
        srcs = [("", stdin or "")] if not files else []
        err = ""
        for f in files:
            t, e = self._read(f, "wc")
            if e:
                err += e
            else:
                srcs.append((f, t))
        out = []
        tot = [0, 0, 0]
        for name, t in srcs:
            nums = [n for k, n in (("l", t.count("\n")), ("w", len(t.split())), ("c", len(t.encode())), ("m", len(t))) if k in flags]
            w = 1 if len(nums) == 1 and (not name or len(srcs) == 1) else 7
            out.append(" ".join(f"{n:>{w}}" for n in nums) + (f" {name}" if name else "") + "\n")
            tot = [tot[0] + t.count("\n"), tot[1] + len(t.split()), tot[2] + len(t.encode())]
        if len(srcs) > 1:
            nums = [n for k, n in zip("lwc", tot) if k in flags]
            out.append(" ".join(f"{n:>7}" for n in nums) + " total\n")
        return "".join(out), err, 1 if err else 0

    def _inputs(self, a, stdin, cmd):
        files = [x for x in a if not x.startswith("-") or x == "-"]
        if not files:
            return stdin or "", ""
        out, err, size = [], "", 0
        for f in files:
            if size > self.MAX_DATA:                   # RC-95: input of one command is capped
                break
            if f == "-":
                out.append(stdin or "")
                size += len(out[-1])
                continue
            t, e = self._read(f, cmd)
            if e:
                err += e
            else:
                out.append(t)
                size += len(t)
        return "".join(out)[:self.MAX_DATA], err

    def _sort(self, a, stdin):
        flags, key, sep, files, it = set(), None, None, [], iter(a)
        for x in it:
            if x == "-k":
                key = next(it, "1")
            elif x.startswith("-k"):
                key = x[2:]
            elif x == "-t":
                sep = next(it, None)
            elif x.startswith("-t"):
                sep = x[2:]
            elif x.startswith("-") and len(x) > 1:
                flags.update(x[1:])
            else:
                files.append(x)
        text, err = self._inputs(files, stdin, "sort")
        lines = text.splitlines()

        def k(line):
            v = line
            if key:
                n = int(re.match(r"\d+", key).group(0)) if re.match(r"\d+", key) else 1
                parts = line.split(sep) if sep else line.split()
                v = (sep or " ").join(parts[n - 1:]) if len(parts) >= n else ""
            if "n" in flags or "h" in flags:
                m = re.match(r"\s*(-?\d+(?:\.\d+)?)", v)
                return (0, float(m.group(1)) if m else 0.0, v)
            return (0, 0, v.lower() if "f" in flags else v)
        lines = sorted(lines, key=k, reverse="r" in flags)
        if "u" in flags:
            seen, out = set(), []
            for x in lines:
                kk = k(x)
                if kk not in seen:
                    seen.add(kk)
                    out.append(x)
            lines = out
        return "".join(x + "\n" for x in lines), err, 1 if err else 0

    def _uniq(self, a, stdin):
        flags = "".join(x[1:] for x in a if x.startswith("-"))
        text, err = self._inputs([x for x in a if not x.startswith("-")], stdin, "uniq")
        groups = []
        for x in text.splitlines():
            if groups and groups[-1][0] == x:
                groups[-1][1] += 1
            else:
                groups.append([x, 1])
        if "d" in flags:
            groups = [g for g in groups if g[1] > 1]
        if "u" in flags:
            groups = [g for g in groups if g[1] == 1]
        if "c" in flags:
            return "".join(f"{n:>7} {x}\n" for x, n in groups)
        return "".join(x + "\n" for x, _ in groups)

    @staticmethod
    def _fields(spec, n):
        out = []
        for part in spec.split(","):
            if "-" in part:
                a, _, b = part.partition("-")
                a = int(a) if a.isdigit() and len(a) < 12 else 1
                b = min(int(b), n) if b.isdigit() and len(b) < 12 else n     # RC-95: never range(1, 10**9)
                out += list(range(a, b + 1))
            elif part.isdigit():
                out.append(int(part))
        return [x for x in out if 1 <= x <= n]

    def _cut(self, a, stdin):
        d, f, ch, files, it = "\t", None, None, [], iter(a)
        for x in it:
            if x == "-d":
                d = next(it, "\t")
            elif x.startswith("-d"):
                d = x[2:]
            elif x == "-f":
                f = next(it, "1")
            elif x.startswith("-f"):
                f = x[2:]
            elif x == "-c":
                ch = next(it, "1")
            elif x.startswith("-c"):
                ch = x[2:]
            else:
                files.append(x)
        if f is None and ch is None:
            return "", "cut: you must specify a list of bytes, characters, or fields\nTry 'cut --help' for more information.\n", 1
        if f is not None and len(d) != 1:
            return "", "cut: the delimiter must be a single character\nTry 'cut --help' for more information.\n", 1
        text, err = self._inputs(files, stdin, "cut")
        out = []
        for line in text.splitlines():
            if ch is not None:
                out.append("".join(line[i - 1] for i in self._fields(ch, len(line))))
            elif d not in line:
                out.append(line)
            else:
                parts = line.split(d)
                out.append(d.join(parts[i - 1] for i in self._fields(f, len(parts))))
        return "".join(x + "\n" for x in out), err, 1 if err else 0

    @staticmethod
    def _trset(s):
        s = s.replace("[:upper:]", "A-Z").replace("[:lower:]", "a-z").replace("[:digit:]", "0-9").replace("[:space:]", " \t\n")
        s = s.replace("\\n", "\n").replace("\\t", "\t").replace("\\\\", "\\")
        out, i = [], 0
        while i < len(s):
            if i + 2 < len(s) and s[i + 1] == "-":
                out += [chr(c) for c in range(ord(s[i]), ord(s[i + 2]) + 1)][:256]
                i += 3
            else:
                out.append(s[i])
                i += 1
        return out

    def _tr(self, a, stdin):
        flags = "".join(x[1:] for x in a if x.startswith("-") and len(x) > 1)
        sets = [self._trset(x) for x in a if not (x.startswith("-") and len(x) > 1)]
        t = stdin or ""
        if not sets:
            return "", "tr: missing operand\nTry 'tr --help' for more information.\n", 1
        if "d" in flags:
            return "".join(c for c in t if c not in sets[0])
        if "s" in flags and len(sets) == 1:
            return re.sub("([" + re.escape("".join(sets[0])) + "])\\1+", r"\1", t)
        if len(sets) < 2:
            return "", f"tr: missing operand after ‘{a[-1]}’\nTry 'tr --help' for more information.\n", 1
        src, dst = sets[0], sets[1]
        dst = dst + [dst[-1]] * (len(src) - len(dst)) if dst else dst
        m = dict(zip(src, dst))
        return "".join(m.get(c, c) for c in t)

    def _awk(self, a, stdin):
        """The awk one-liners of recon: [-F sep] '[pattern] {print …}' with $N, $NF, NR, NF, strings."""
        sep, prog, files, it = None, None, [], iter(a)
        for x in it:
            if x == "-F":
                sep = next(it, " ")
            elif x.startswith("-F"):
                sep = x[2:]
            elif prog is None:
                prog = x
            else:
                files.append(x)
        if prog is None:
            return "", "usage: awk [-F value] [-v var=value] [--] 'program text' [file ...]\n", 2
        sep = {"\\t": "\t", "t": "\t"}.get(sep, sep)
        m = re.fullmatch(r"\s*(BEGIN|END)?\s*(.*?)\s*(\{(.*)\})?\s*", prog, re.S)
        if not m:
            return "", f"awk: line 1: syntax error at or near {prog[:1]}\n", 2
        special, pattern, action = m.group(1), m.group(2), m.group(4)
        text, err = self._inputs(files, stdin, "awk")
        lines = text.splitlines()
        out, rxs, size, nr = [], {}, 0, 0

        def rx(p):                                     # RC-95: bounded regex
            if p not in rxs:
                rxs[p] = _Rx(self, p)
            return rxs[p]

        def fields(line):
            return line.split(sep) if sep and sep != " " else line.split()

        def val(tok, line, f, nr):
            tok = tok.strip()
            if tok.startswith('"') and tok.endswith('"') and len(tok) >= 2:
                return tok[1:-1].replace("\\t", "\t").replace("\\n", "\n")
            if tok == "$0":
                return line
            if tok == "$NF":
                return f[-1] if f else ""
            if tok == "NF":
                return str(len(f))
            if tok == "NR":
                return str(nr)
            mm = re.fullmatch(r"\$(\d+)", tok)
            if mm:
                i = int(mm.group(1))
                return line if i == 0 else (f[i - 1] if i <= len(f) else "")
            if re.fullmatch(r"-?\d+(\.\d+)?", tok):
                return tok
            if tok == "$(NF-1)":
                return f[-2] if len(f) > 1 else ""
            raise ValueError(tok)

        def matches(line, f, nr, p=None):
            p = pattern.strip() if p is None else p.strip()
            if not p:
                return True
            if "||" in p:
                return any(matches(line, f, nr, x) for x in p.split("||"))
            if "&&" in p:
                return all(matches(line, f, nr, x) for x in p.split("&&"))
            mm = re.fullmatch(r"!?/(.*)/", p)
            if mm:
                r = rx(mm.group(1)).search(line)
                return r != p.startswith("!")
            mm = re.fullmatch(r"(\$\w+|NR|NF|\$NF)\s*(~|!~)\s*/(.*)/", p)
            if mm:
                r = rx(mm.group(3)).search(val(mm.group(1), line, f, nr))
                return r if mm.group(2) == "~" else not r
            mm = re.fullmatch(r"(\$\w+|NR|NF|\$NF)\s*(==|!=|>=|<=|>|<)\s*(\"[^\"]*\"|-?\d+)", p)
            if mm:
                lhs, op, rhs = val(mm.group(1), line, f, nr), mm.group(2), mm.group(3)
                if rhs.startswith('"'):
                    lhs_v, rhs_v = lhs, rhs[1:-1]
                else:
                    try:
                        lhs_v, rhs_v = float(lhs), float(rhs)
                    except ValueError:
                        lhs_v, rhs_v = lhs, rhs
                return {"==": lhs_v == rhs_v, "!=": lhs_v != rhs_v, ">=": lhs_v >= rhs_v, "<=": lhs_v <= rhs_v,
                        ">": lhs_v > rhs_v, "<": lhs_v < rhs_v}[op]
            raise ValueError(p)

        def do(line, f, nr):
            act = (action or "print").strip().rstrip(";").strip()
            if act in ("print", "print $0", ""):
                return line + "\n"
            mm = re.fullmatch(r"print\s+(.*)", act, re.S)
            if not mm:
                raise ValueError(act)
            parts, n = [], 0
            for chunk in re.split(r",(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)", mm.group(1)):
                toks = re.findall(r"\"[^\"]*\"|\$\(NF-1\)|\$?\w+", chunk)
                vals = [val(t, line, f, nr) for t in toks]
                n += sum(map(len, vals)) + 1
                if n > self.MAX_DATA:                  # RC-95: `print $0,$0,…` on a long record
                    raise _TooBig()
                parts.append("".join(vals))
            return " ".join(parts) + "\n"
        try:
            if special == "BEGIN":
                if action and re.fullmatch(r"\s*print\s+\"[^\"]*\"\s*;?\s*", action):
                    return val(re.search(r"\"[^\"]*\"", action).group(0), "", [], 0) + "\n"
                return ""
            if special == "END":
                f = fields(lines[-1]) if lines else []
                return do(lines[-1] if lines else "", f, len(lines))
            for nr, line in enumerate(lines, 1):
                if size > self.MAX_DATA:               # RC-95: output of one awk is capped
                    break
                if not nr & 255:
                    self._tick()                       # RC-103
                f = fields(line)
                if matches(line, f, nr):
                    out.append(do(line, f, nr))
                    size += len(out[-1])
        except (ValueError, re.error, IndexError, RecursionError, OverflowError):
            return "", f"awk: line 1: syntax error at or near {prog.strip()[:1] or 'end of file'}\n", 2
        except _TooBig:                                # mawk's out_of_mem() → rt_error
            return ("".join(out)[:self.MAX_DATA], f"{self._cur or 'awk'}: run time error: out of memory\n"
                    f"\tFILENAME=\"{files[-1] if files else ''}\" FNR={nr} NR={nr}\n", 2)
        return "".join(out), err, 2 if err else 0

    def _sed(self, a, stdin):
        quiet, scripts, files, it = False, [], [], iter(a)
        for x in it:
            if x == "-n":
                quiet = True
            elif x == "-e":
                scripts.append(next(it, ""))
            elif x in ("-E", "-r"):
                continue
            elif x.startswith("-i"):
                return "", "sed: couldn't open temporary file: Permission denied\n" if files else "", 4
            elif not scripts:
                scripts.append(x)
            else:
                files.append(x)
        text, err = self._inputs(files, stdin, "sed")
        lines = text.splitlines()
        cmds = []
        for s in ";".join(scripts).split(";"):
            s = s.strip()
            if not s:
                continue
            m = re.fullmatch(r"s(.)(.*?)\1(.*?)\1([gip0-9]*)", s, re.S)
            if m:
                cmds.append(("s", m.group(2), m.group(3), m.group(4)))
                continue
            m = re.fullmatch(r"(\d+|\$)?(?:,(\d+|\$))?\s*([pdq])", s) or re.fullmatch(r"/(.*)/\s*([pd])", s)
            if m and len(m.groups()) == 3:
                cmds.append(("a", m.group(1), m.group(2), m.group(3)))
                continue
            if m:
                cmds.append(("r", m.group(1), None, m.group(2)))
                continue
            return "", f"sed: -e expression #1, char {len(s)}: unknown command: `{s[-1:]}'\n", 1
        try:
            return self._sed_run(cmds, lines, quiet, err)
        except _TooBig:                                # GNU sed's panic() on a pattern space it cannot grow
            return "", "sed: couldn't re-allocate memory\n", 4

    def _sed_run(self, cmds, lines, quiet, err):
        out, rxs, size = [], {}, 0

        def rx(p, fl=0):                               # RC-95: bounded regex
            if (p, fl) not in rxs:
                rxs[p, fl] = _Rx(self, p, fl)
            return rxs[p, fl]
        for i, line in enumerate(lines, 1):
            if size > self.MAX_DATA:                   # RC-95: output of one sed is capped
                break
            deleted = False
            for c in cmds:
                if c[0] == "s":
                    pat = c[1].replace(r"\(", "(").replace(r"\)", ")").replace(r"\+", "+")
                    rep = re.sub(r"\\(\d)", r"\\\1", c[2]).replace("&", r"\g<0>")
                    try:
                        line, k = rx(pat, re.I if "i" in c[3] else 0).subn(rep, line, 0 if "g" in c[3] else 1,
                                                                           self.MAX_DATA - len(line))
                    except (re.error, IndexError, RecursionError, OverflowError):
                        return "", "sed: -e expression #1, char 0: unterminated `s' command\n", 1
                    if len(line) > self.MAX_DATA:
                        raise _TooBig()
                    if "p" in c[3] and k:
                        out.append(line)
                        size += len(line)
                    continue
                if c[0] == "a":
                    lo = len(lines) if c[1] == "$" else int(c[1] or 1)
                    hi = lo if c[2] is None else (len(lines) if c[2] == "$" else int(c[2]))
                    hit = (c[1] is None) or lo <= i <= hi
                else:
                    try:
                        hit = rx(c[1]).search(line)
                    except (re.error, RecursionError, OverflowError):
                        hit = False
                if hit and c[3] == "p":
                    out.append(line)
                    size += len(line)
                elif hit and c[3] == "d":
                    deleted = True
                    break
                elif hit and c[3] == "q":
                    if not quiet:
                        out.append(line)
                    return "".join(x + "\n" for x in out), err, 0
            if not deleted and not quiet:
                out.append(line)
                size += len(line)
        return "".join(x + "\n" for x in out), err, 2 if err else 0

    # ---------------------------------------------------------------------------------- environment
    def _env(self, a, s):
        if a and self is not None and a[0] not in ("-0",) and not a[0].startswith("-") and "=" not in a[0] and \
                not any(x in self.env or x == "PWD" for x in a):
            return "", "", 1
        if a:
            v = [self._var(x) for x in a if x in self.env or x == "PWD"]
            return "".join(x + "\n" for x in v), "", 0 if v else 1
        env = dict(self.env)
        env["PWD"] = self.cwd
        env["_"] = "/usr/bin/env"
        return "".join(f"{k}={v}\n" for k, v in env.items())

    def _export(self, a, s):
        if not a or a == ["-p"]:
            return "".join(f'declare -x {k}="{v}"\n' for k, v in sorted(self.env.items()))
        for x in a:
            k, eq, v = x.partition("=")
            if eq and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", k):
                self._setvar(k, v)
            elif eq:
                return "", f"-bash: export: `{x}': not a valid identifier\n", 1
        return ""

    def _unset(self, a, s):
        for x in a:
            if x not in ("HOME", "USER", "PATH") and not x.startswith("-"):
                self.env.pop(x, None)
        return ""

    def _set(self, a, s):
        if a:
            return ""
        env = dict(self.env, BASH="/usr/bin/bash", BASH_VERSION=self.H.d["bash"], HISTFILE=f"{self.home}/.bash_history",
                   HISTSIZE="1000", HISTFILESIZE="2000", HOSTTYPE="x86_64", IFS="$' \\t\\n'", MACHTYPE="x86_64-pc-linux-gnu",
                   OSTYPE="linux-gnu", PPID=str(self.pids["sshd"]), PS1="'\\u@\\h:\\w\\$ '", UID=str(self.uid),
                   EUID=str(self.uid), PWD=self.cwd)
        return "".join(f"{k}={v}\n" for k, v in sorted(env.items()))

    def _alias(self, a, s):
        if not a:
            return "".join(f"alias {k}='{v}'\n" for k, v in sorted(ALIASES.items()))
        out, rc = [], 0
        for x in a:
            if "=" in x:
                continue
            if x in ALIASES:
                out.append(f"alias {x}='{ALIASES[x]}'\n")
            else:
                return "".join(out), f"-bash: alias: {x}: not found\n", 1
        return "".join(out), "", rc

    def _history(self, a, s):
        if a and a[0] == "-c":
            self.hist = []
            return ""
        h = self.hist[-int(a[0]):] if a and a[0].isdigit() else self.hist
        start = len(self.hist) - len(h) + 1
        return "".join(f"{i:>5}  {x}\n" for i, x in enumerate(h, start))

    def _whichc(self, a, s):
        names = [x for x in a if not x.startswith("-")]
        out, ok = [], True
        for x in names:
            if x in ALIASES and x not in ("grep", "ls"):
                ok = False
                continue
            p = self._which(x)
            if p and x not in BUILTINS or x in ("echo", "printf", "kill", "test", "[", "pwd", "true", "false"):
                out.append(f"/usr/bin/{x}\n" if not p else p + "\n")
            else:
                ok = False
        return "".join(out), "", 0 if ok else 1

    def _type(self, a, s):
        out, err, rc = [], [], 0
        tflag = "-t" in a
        for x in [y for y in a if not y.startswith("-")]:
            if x in ALIASES:
                out.append("alias\n" if tflag else f"{x} is aliased to `{ALIASES[x]}'\n")
            elif x in self.KEYWORDS or x == "[[":
                out.append("keyword\n" if tflag else f"{x} is a shell keyword\n")
            elif x in BUILTINS:
                out.append("builtin\n" if tflag else f"{x} is a shell builtin\n")
            elif self._which(x):
                out.append("file\n" if tflag else f"{x} is {self._which(x)}\n")
            else:
                err.append(f"-bash: type: {x}: not found\n")
                rc = 1
        return "".join(out), "".join(err) if not tflag else "", rc

    def _command(self, a, s, depth=0):
        if a and a[0] in ("-v", "-V"):
            out, rc = [], 0
            for x in a[1:]:
                if x in ALIASES:
                    out.append(f"alias {x}='{ALIASES[x]}'\n")
                elif x in BUILTINS or x in self.KEYWORDS:
                    out.append(x + "\n")
                elif self._which(x):
                    out.append(self._which(x) + "\n")
                else:
                    rc = 1
            return "".join(out), "", rc
        if a:
            return self._one(a, s, depth)
        return ""

    def _test(self, a, s):
        a = list(a)
        if a and a[-1] in ("]", "]]"):
            a = a[:-1]
        neg = False
        while a and a[0] == "!":
            neg, a = not neg, a[1:]

        def num(x):
            try:
                return int(x)
            except ValueError:
                raise _ExpandError(f"[: {x}: integer expression expected")
        r = False
        if not a:
            r = False
        elif len(a) == 1:
            r = a[0] != ""
        elif len(a) == 2:
            op, x = a
            p = self._abs(x) if x else ""
            n = self._node(p) if x else None
            r = {"-z": x == "", "-n": x != "", "-e": n is not None, "-f": n is not None and n.kind == "file",
                 "-d": n is not None and (n.kind == "dir" or (n.kind == "denied" and n.mode.startswith("d"))),
                 "-r": n is not None and n.kind != "denied", "-w": n is not None and self._writable(p),
                 "-x": n is not None and (n.mode.startswith("d") or "x" in n.mode[1:4]) and n.kind != "denied",
                 "-s": n is not None and (self._size(n) > 0), "-L": n is not None and n.mode.startswith("l"),
                 "-h": n is not None and n.mode.startswith("l")}.get(op, False)
        elif len(a) >= 3:
            x, op, y = a[0], a[1], a[2]
            if op in ("=", "=="):
                r = fnmatch.fnmatchcase(x, y) if len(a) == 3 and any(c in y for c in "*?") else x == y
            elif op == "!=":
                r = x != y
            elif op in ("-eq", "-ne", "-lt", "-le", "-gt", "-ge"):
                xi, yi = num(x), num(y)
                r = {"-eq": xi == yi, "-ne": xi != yi, "-lt": xi < yi, "-le": xi <= yi, "-gt": xi > yi, "-ge": xi >= yi}[op]
            elif op == "=~":
                try:
                    r = _Rx(self, y).search(x)              # RC-95: bounded regex
                except (re.error, RecursionError, OverflowError):
                    r = False
                except _TooBig:
                    raise _ExpandError(self._nomem(len(x)))
            elif op in ("&&", "-a"):
                r = self._test([x], s)[2] == 0 and self._test(a[2:], s)[2] == 0
            elif op in ("||", "-o"):
                r = self._test([x], s)[2] == 0 or self._test(a[2:], s)[2] == 0
        return "", "", 0 if r != neg else 1

    def _let(self, a, s):
        v = 0
        for x in a:
            k, eq, e = x.partition("=")
            if eq and re.fullmatch(r"[A-Za-z_]\w*", k) and not e.startswith("="):
                v = Arith(e, self._var).value()
                try:
                    self._setvar(k, str(v))           # RC-103 (M-A): the session caps apply to let as well
                except _ExpandError as ex:
                    return "", f"-bash: {ex}\n", 1
            else:
                v = Arith(x, self._var).value()
        return "", "", 0 if v else 1

    def _expr(self, a, s):
        if not a:
            return "", "expr: missing operand\nTry 'expr --help' for more information.\n", 2
        if len(a) == 1:
            return a[0] + "\n", "", 0 if a[0] not in ("", "0") else 1
        if len(a) == 2 and a[0] == "length":
            return f"{len(a[1])}\n"
        if len(a) == 3:
            x, op, y = a
            try:
                xi, yi = int(x), int(y)
            except ValueError:
                if op in ("=", "!="):
                    r = int((x == y) == (op == "="))
                    return f"{r}\n", "", 0 if r else 1
                return "", "expr: non-integer argument\n", 2
            if op in ("/", "%") and yi == 0:
                return "", "expr: division by zero\n", 2
            ops = {"+": lambda: xi + yi, "-": lambda: xi - yi, "*": lambda: xi * yi,
                   "/": lambda: int(xi / yi), "%": lambda: xi - int(xi / yi) * yi, "<": lambda: int(xi < yi),
                   ">": lambda: int(xi > yi), "=": lambda: int(xi == yi), "!=": lambda: int(xi != yi),
                   "<=": lambda: int(xi <= yi), ">=": lambda: int(xi >= yi)}
            if op not in ops:
                return "", "expr: syntax error: unexpected argument ‘" + y + "’\n", 2
            r = _wrap(ops[op]())
            return f"{r}\n", "", 0 if r else 1
        return "", f"expr: syntax error: unexpected argument ‘{a[3] if len(a) > 3 else a[-1]}’\n", 2

    def _source(self, a, s, depth=0):
        if not a:
            return "", "-bash: source: filename argument required\nsource: usage: source filename [arguments]\n", 2
        t, e = self._read(a[0], "-bash")
        if e:
            return "", e, 1
        if a[0].endswith((".bashrc", ".profile", ".bash_logout")) or depth >= 3:
            return ""
        return self.run(t, depth + 1) if depth < 3 else ""

    def _eval(self, a, s, depth=0):
        return self.run(" ".join(a), depth + 1) if depth < 3 else ""

    def _execc(self, a, s, depth=0):
        if not a:
            return ""
        if a[0] in ("bash", "sh", "/bin/bash", "/bin/sh", "zsh"):
            return ""
        return self._one(a, s, depth)

    def _kill(self, a, s):
        pids = [x for x in a if x.lstrip("-").isdigit() and not x.startswith("-")]
        if a and a[0] == "-l":
            return (" 1) SIGHUP\t 2) SIGINT\t 3) SIGQUIT\t 4) SIGILL\t 5) SIGTRAP\n 6) SIGABRT\t 7) SIGBUS\t 8) SIGFPE\t"
                    " 9) SIGKILL\t10) SIGUSR1\n11) SIGSEGV\t12) SIGUSR2\t13) SIGPIPE\t14) SIGALRM\t15) SIGTERM\n")
        if not pids:
            return "", "kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]\n", 2
        mine = {r[1] for r in self._procs(self.pid_next, "") if r[0].rstrip("+") == self.user[:7]}
        err = ""
        for p in pids:
            if int(p) == self.pids["bash"] or int(p) == self.pids["sshd"]:
                return "\x04"
            if int(p) not in {r[1] for r in self._procs(self.pid_next, "")}:
                err += f"-bash: kill: ({p}) - No such process\n"
            elif int(p) not in mine:
                err += f"-bash: kill: ({p}) - Operation not permitted\n"
        return "", err, 1 if err else 0

    # ---------------------------------------------------------------------------------- system state
    def _procs(self, own_pid, own_cmd):
        return self.H.processes(self.user, self.t0, self.pids, own_pid, own_cmd)

    def _ps(self, a, s):
        self.pid_next += 1 + self.H.r % 3
        own = self.pid_next
        argstr = " ".join(a)
        rows = self._procs(own, ("ps " + argstr).strip())
        me = self.user if len(self.user) <= 8 else self.user[:7] + "+"
        for j, st in enumerate(x for x in (getattr(self, "_stages", None) or []) if not x.split()[:1] == ["ps"]):
            w = st.split()
            if not w:
                continue
            cmd = (ALIASES.get(w[0], w[0]) if w[0] in ("grep", "egrep", "fgrep") else w[0]) + (" " + " ".join(w[1:]) if w[1:] else "")
            rows.append((me, own + 1 + j, self.pids["bash"], 6432 + j * 211, 2200 + j * 97, "pts/0", "S+", time.time(), 0, cmd))
        self.pid_next += len(getattr(self, "_stages", None) or [])
        flags = "".join(x.lstrip("-") for x in a)
        bsd = any(not x.startswith("-") for x in a)
        now = time.time()
        t, *_ = self.H.mem()

        def start(ep):
            if now - ep < DAY:
                return time.strftime("%H:%M", time.gmtime(ep))
            if now - ep < 365 * DAY:
                return time.strftime("%b%d", time.gmtime(ep))
            return time.strftime("%Y", time.gmtime(ep))

        def ctime(sec, long=False):
            sec = int(sec)
            if long:
                return f"{sec // 3600:02d}:{sec % 3600 // 60:02d}:{sec % 60:02d}"
            return f"{sec // 60}:{sec % 60:02d}"
        if "-u" in a or "-U" in a:
            who = a[a.index("-u" if "-u" in a else "-U") + 1] if len(a) > a.index("-u" if "-u" in a else "-U") + 1 else self.user
            rows = [r for r in rows if r[0] == (who[:7] + "+" if len(who) > 8 else who)]
            flags = flags.replace("u", "")
        if "p" in flags and any(x.isdigit() for x in a):
            want = {int(x) for x in re.split(r"[ ,]", " ".join(a)) if x.isdigit()}
            rows = [r for r in rows if r[1] in want]
        elif not any(ch in flags for ch in "aeAx"):
            rows = [r for r in rows if r[5] == "pts/0"]
        elif "x" in flags and not any(ch in flags for ch in "aeA"):
            rows = [r for r in rows if r[0] == (self.user if len(self.user) <= 8 else self.user[:7] + "+")]
        if (bsd and "u" in flags) or (not bsd and "aux" in argstr):
            out = ["USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND"]
            for u, pid, pp, vsz, rss, tty, st, ep, cpu, cmd in rows:
                el = max(1.0, now - ep)
                out.append(f"{u:<8} {pid:>7} {min(99.9, cpu * 100 / el):>4.1f} {rss * 100.0 / t:>4.1f} {vsz:>6} {rss:>5} "
                           f"{tty:<8} {st:<4} {start(ep):>5} {ctime(cpu):>6} {cmd}")
            return "\n".join(out) + "\n"
        if "f" in flags or "e" in flags or "A" in flags or "-ef" in a:
            out = ["UID          PID    PPID  C STIME TTY          TIME CMD"]
            for u, pid, pp, vsz, rss, tty, st, ep, cpu, cmd in rows:
                out.append(f"{u:<8} {pid:>7} {pp:>7}  0 {start(ep):<5} {tty:<12} {ctime(cpu, True)} {cmd}")
            return "\n".join(out) + "\n"
        if bsd and ("a" in flags or "x" in flags):
            out = ["    PID TTY      STAT   TIME COMMAND"]
            for u, pid, pp, vsz, rss, tty, st, ep, cpu, cmd in rows:
                out.append(f"{pid:>7} {tty:<8} {st:<6} {ctime(cpu):>5} {cmd}")
            return "\n".join(out) + "\n"
        out = ["    PID TTY          TIME CMD"]
        for u, pid, pp, vsz, rss, tty, st, ep, cpu, cmd in rows:
            name = cmd.split()[0].lstrip("-").split("/")[-1] if not cmd.startswith("[") else cmd.strip("[]")
            out.append(f"{pid:>7} {tty:<8} {ctime(cpu, True)} {name[:15]}")
        return "\n".join(out) + "\n"

    def _pgrep(self, a, s):
        pat = next((x for x in a if not x.startswith("-")), None)
        if pat is None:
            return "", "pgrep: no matching criteria specified\nTry `pgrep --help' for more information.\n", 2
        full = "-f" in a
        rows = self._procs(self.pid_next, "")
        hits = []
        try:
            rx = _Rx(self, pat)                                # RC-95: bounded regex
        except (re.error, RecursionError, OverflowError):
            return "", "pgrep: invalid regular expression\n", 2
        for r in rows:
            name = r[9] if full else (r[9].strip("[]").split()[0].split("/")[-1].lstrip("-"))
            try:
                if rx.search(name):
                    hits.append(f"{r[1]}" + (f" {name}" if "-l" in a else ""))
            except _TooBig:
                return "", "pgrep: cannot allocate 4096 bytes\n", 3
        return "".join(x + "\n" for x in hits), "", 0 if hits else 1

    def _uptime_line(self):
        up = self.H.uptime_s()
        d, h, m = up // 86400, up % 86400 // 3600, up % 3600 // 60
        span = (f"{d} day{'s' if d != 1 else ''}, " if d else "") + (f"{h:2d}:{m:02d}" if h else f"{m} min")
        la = self.H.loadavg()
        return (f" {time.strftime('%H:%M:%S', time.gmtime())} up {span},  1 user,  "
                f"load average: {la[0]:.2f}, {la[1]:.2f}, {la[2]:.2f}\n")

    def _uptime(self, a, s):
        if "-p" in a or "--pretty" in a:
            up = self.H.uptime_s()
            w, d, h, m = up // (7 * DAY), up % (7 * DAY) // DAY, up % DAY // 3600, up % 3600 // 60
            parts = ([f"{w} week{'s' if w != 1 else ''}"] if w else []) + ([f"{d} day{'s' if d != 1 else ''}"] if d else []) + \
                    ([f"{h} hour{'s' if h != 1 else ''}"] if h else []) + ([f"{m} minute{'s' if m != 1 else ''}"] if m else [])
            return "up " + ", ".join(parts) + "\n"
        if "-s" in a or "--since" in a:
            return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(self.H.boot())) + "\n"
        return self._uptime_line()

    def _src(self):
        return self.addr[0] if self.addr else "10.0.1.15"

    def _w(self, a, s):
        login = time.strftime("%H:%M", time.gmtime(self.t0))
        idle = "0.00s"
        out = "" if "-h" in a else self._uptime_line() + "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
        return out + f"{self.user:<8} pts/0    {self._src():<16} {login}    {idle}  0.04s  0.00s w\n"

    def _who(self, a, s):
        if "-b" in a:
            return f"         system boot  {time.strftime('%Y-%m-%d %H:%M', time.gmtime(self.H.boot()))}\n"
        if "-r" in a:
            return f"         run-level 5  {time.strftime('%Y-%m-%d %H:%M', time.gmtime(self.H.boot()))}\n"
        return f"{self.user:<8} pts/0        {time.strftime('%Y-%m-%d %H:%M', time.gmtime(self.t0))} ({self._src()})\n"

    def _last(self, a, s):
        def ts(e):
            return time.strftime("%a %b ", time.gmtime(e)) + f"{time.gmtime(e).tm_mday:>2} " + time.strftime("%H:%M", time.gmtime(e))
        prev = self.t0 - 3 * DAY
        rows = [f"{self.user:<8} pts/0        {self._src():<16} {ts(self.t0)}   still logged in",
                f"{self.user:<8} pts/0        10.0.1.15        {ts(prev)} - {time.strftime('%H:%M', time.gmtime(prev + 1460))}  (00:24)"]
        boot = self.H.boot()
        if boot < prev:
            rows.append(f"reboot   system boot  {self.H.d['kernel'][:16]:<16} {ts(boot)}   still running")
        else:
            rows.insert(1, f"reboot   system boot  {self.H.d['kernel'][:16]:<16} {ts(boot)}   still running")
        first = min(prev, boot) - 9 * DAY
        return "\n".join(rows) + f"\n\nwtmp begins {time.strftime('%a %b %d %H:%M:%S %Y', time.gmtime(first))}\n"

    def _lastlog(self, a, s):
        out = ["Username         Port     From                                       Latest"]
        for u in self.H.users:
            if u[0] == self.user:
                out.append(f"{u[0]:<16} pts/0    {self._src():<42} {time.strftime('%a %b %d %H:%M:%S +0000 %Y', time.gmtime(self.t0))}")
            elif u[2] == 1000:
                out.append(f"{u[0]:<16} tty1                                                {time.strftime('%a %b %d %H:%M:%S +0000 %Y', time.gmtime(self.H.install + 600))}")
            else:
                out.append(f"{u[0]:<16}                                            **Never logged in**")
        return "\n".join(out) + "\n"

    def _free(self, a, s):
        f = "".join(x.lstrip("-") for x in a)
        t, used, free, shared, bc, avail = self.H.mem()
        st, su, sf = self.H.swap()
        if "h" in f or "human" in f:
            conv = free_human
        else:
            div = {"b": 1 / 1024.0, "k": 1, "m": 1024, "g": 1048576}.get(next((c for c in f if c in "bkmg"), "k"), 1)
            conv = (lambda v: str(int(v / div)))
        hdr = f"{'':<8}{'total':>12}{'used':>12}{'free':>12}{'shared':>12}{'buff/cache':>12}{'available':>12}"
        out = [hdr, f"{'Mem:':<8}" + "".join(f"{conv(v):>12}" for v in (t, used, free, shared, bc, avail)),
               f"{'Swap:':<8}" + "".join(f"{conv(v):>12}" for v in (st, su, sf))]
        if "t" in f:
            out.append(f"{'Total:':<8}" + "".join(f"{conv(v):>12}" for v in (t + st, used + su, free + sf)))
        return "\n".join(x.rstrip() if x.startswith("Swap") else x for x in out) + "\n"

    def _df(self, a, s):
        f = "".join(x.lstrip("-") for x in a if x.startswith("-"))
        paths = [x for x in a if not x.startswith("-")]
        rows = self.H.mounts(self.uid)
        if paths:
            sel, err = [], ""
            for p in paths:
                ap = self._abs(p)
                if self._node(ap) is None:
                    err += f"df: {p}: No such file or directory\n"
                    continue
                best = max((r for r in rows if ap == r[5] or ap.startswith(r[5].rstrip("/") + "/")), key=lambda r: len(r[5]))
                sel.append(best)
            rows = sel
            if not rows:
                return "", err, 1
        else:
            err = ""
        if "x" in f and "squashfs" in a:
            rows = [r for r in rows if r[1] != "squashfs"]
        hum = "h" in f or "human" in f
        si = "H" in f
        typ = "T" in f
        hdr = ["Filesystem"] + (["Type"] if typ else []) + (["Size" if (hum or si) else "1K-blocks", "Used",
                                                             "Avail" if (hum or si) else "Available", "Use%", "Mounted on"])
        mins = [14] + ([4] if typ else []) + [5, 5, 5, 4]
        data = []
        for src, fs, size, used, avail, tgt in rows:
            pct = "-" if size == 0 else f"{int(math.ceil(used * 100.0 / (used + avail))) if used + avail else 0}%"
            nums = [human(v * 1024) if hum else (human(v * 1000) if si else str(v)) for v in (size, used, avail)]
            data.append([src] + ([fs] if typ else []) + nums + [pct, tgt])
        widths = [max([len(hdr[i])] + [len(r[i]) for r in data] + [mins[i]]) for i in range(len(hdr) - 1)]
        lines = []
        for r in [hdr] + data:
            cells = [r[0].ljust(widths[0])]
            if typ:
                cells.append(r[1].ljust(widths[1]))
            k = 2 if typ else 1
            for i in range(k, len(r) - 1):
                cells.append(r[i].rjust(widths[i]))
            lines.append(" ".join(cells) + " " + r[-1])
        return "\n".join(lines) + "\n", err, 1 if err else 0

    def _du(self, a, s):
        targets = [x for x in a if not x.startswith("-")] or ["."]
        flags = "".join(x.lstrip("-") for x in a if x.startswith("-"))
        h = "h" in flags
        summ = "s" in flags
        out, err = [], ""
        for t in targets:
            p = self._abs(t)
            n = self._node(p)
            if n is None:
                err += f"du: cannot access '{t}': No such file or directory\n"
                continue
            if n.kind == "denied":
                err += f"du: cannot read directory '{t}': Permission denied\n"
                out.append(f"{'4.0K' if h else 4}\t{t}\n")
                continue
            denied, total = [], 4 if n.kind == "dir" else max(4, (self._size(n) + 4095) // 4096 * 4)
            lines = []
            if n.kind == "dir":
                for path, shown in self._walk(p, t, 8, denied):
                    nn = self._node(path)
                    if nn is not None and nn.kind == "file":
                        total += (self._size(nn) + 4095) // 4096 * 4
                    elif nn is not None:
                        total += 4
                        if not summ and nn.kind == "dir" and "a" not in flags:
                            pass
                err += "".join(f"du: cannot read directory '{x}': Permission denied\n" for x in denied)
            fmt = (lambda kb: human(kb * 1024)) if h else str
            lines.append(f"{fmt(total)}\t{t}\n")
            out += lines
        return "".join(out), err, 1 if err else 0

    def _mount(self, a, s):
        if a and not a[0].startswith("-"):
            return "", "mount: only root can do that\n", 1
        mid = "rw,nosuid,nodev,noexec,relatime"
        rows = ["sysfs on /sys type sysfs (rw,nosuid,nodev,noexec,relatime)",
                "proc on /proc type proc (rw,nosuid,nodev,noexec,relatime)",
                f"udev on /dev type devtmpfs (rw,nosuid,relatime,size={self.H.mem_kb // 2 - 9000}k,nr_inodes={self.H.mem_kb // 8},mode=755,inode64)",
                "devpts on /dev/pts type devpts (rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000)"]
        for src, fs, size, used, avail, tgt in self.H.mounts(self.uid):
            if tgt == "/dev":
                continue
            opt = {"tmpfs": f"{mid},size={size}k,mode=755,inode64" if tgt == "/run" else "rw,nosuid,nodev,inode64",
                   "ext4": "rw,relatime" if tgt != "/" else "rw,relatime,errors=remount-ro" if self.H.debian else "rw,relatime",
                   "squashfs": "ro,nodev,relatime,errors=continue,threads=single"}.get(fs, "rw,relatime")
            rows.append(f"{src} on {tgt} type {fs} ({opt})")
        rows += ["securityfs on /sys/kernel/security type securityfs (rw,nosuid,nodev,noexec,relatime)",
                 "cgroup2 on /sys/fs/cgroup type cgroup2 (rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot)",
                 "mqueue on /dev/mqueue type mqueue (rw,nosuid,nodev,noexec,relatime)"]
        return "\n".join(rows) + "\n"

    def _lsblk(self, a, s):
        root = self.H.root_gib
        if self.H.ubuntu:
            disk = int(round(root * 2 + 2.5))
            return ("NAME                      MAJ:MIN RM  SIZE RO TYPE MOUNTPOINTS\n"
                    "loop0                       7:0    0   64M  1 loop /snap/core20/2434\n"
                    "loop1                       7:1    0 91.8M  1 loop /snap/lxd/29619\n"
                    "loop2                       7:2    0 38.8M  1 loop /snap/snapd/21759\n"
                    f"sda                         8:0    0 {str(disk) + 'G':>4}  0 disk \n"
                    "├─sda1                      8:1    0    1M  0 part \n"
                    "├─sda2                      8:2    0    2G  0 part /boot\n"
                    f"└─sda3                      8:3    0 {str(disk - 2) + 'G':>4}  0 part \n"
                    f"  └─ubuntu--vg-ubuntu--lv 253:0    0 {('%.1fG' % root) if root < 100 else str(int(root)) + 'G':>5}  0 lvm  /\n"
                    "sr0                        11:0    1 1024M  0 rom  \n")
        disk = int(round(root + 1))
        return ("NAME   MAJ:MIN RM  SIZE RO TYPE MOUNTPOINTS\n"
                f"sda      8:0    0 {str(disk) + 'G':>4}  0 disk \n"
                f"├─sda1   8:1    0 {str(disk - 1) + 'G':>4}  0 part /\n"
                "├─sda2   8:2    0    1K  0 part \n"
                "└─sda5   8:5    0  975M  0 part [SWAP]\n"
                "sr0     11:0    1 1024M  0 rom  \n")

    def _lscpu(self, a, s):
        n = self.H.cpus
        amd = "AMD" in self.H.cpu_model
        virt = {"oracle": "KVM", "vmware": "VMware", "microsoft": "Microsoft"}.get(self._virt()[0], "KVM")
        return (f"Architecture:            x86_64\n  CPU op-mode(s):        32-bit, 64-bit\n"
                f"  Address sizes:         40 bits physical, 48 bits virtual\n  Byte Order:            Little Endian\n"
                f"CPU(s):                  {n}\n  On-line CPU(s) list:   0-{n - 1}\n"
                f"Vendor ID:               {'AuthenticAMD' if amd else 'GenuineIntel'}\n  Model name:            {self.H.cpu_model}\n"
                f"    CPU family:          {23 if amd else 6}\n    Model:               {49 if amd else 85}\n"
                f"    Thread(s) per core:  1\n    Core(s) per socket:  1\n    Socket(s):           {n}\n"
                f"    Stepping:            {0 if amd else 7}\n    BogoMIPS:            {4788.74 if not amd else 5999.99}\n"
                f"Virtualization features: \n  Hypervisor vendor:     {virt}\n  Virtualization type:   full\n")

    def _date(self, a, s):
        now = time.time()
        fmt = next((x[1:] for x in a if x.startswith("+")), None)
        if fmt is None:
            if "-R" in a:
                return time.strftime("%a, %d %b %Y %H:%M:%S +0000", time.gmtime(now)) + "\n"
            if "-I" in a or "--iso-8601" in a:
                return time.strftime("%Y-%m-%d", time.gmtime(now)) + "\n"
            g = time.gmtime(now)
            return time.strftime("%a %b ", g) + f"{g.tm_mday:>2} " + time.strftime("%H:%M:%S UTC %Y", g) + "\n"
        if any(x.startswith(("-s", "--set")) for x in a):
            return "", "date: cannot set date: Operation not permitted\n", 1
        fmt = fmt.replace("%s", str(int(now))).replace("%N", f"{int((now % 1) * 1e9):09d}").replace("%Z", "UTC").replace("%z", "+0000")
        try:
            return time.strftime(fmt, time.gmtime(now)) + "\n"
        except ValueError:
            return fmt + "\n"

    # ---------------------------------------------------------------------------------- network
    def _ip(self, a, s):
        args = [x for x in a if not x.startswith("-")]
        flags = [x for x in a if x.startswith("-")]
        obj = args[0] if args else ""
        dev = self.iface()
        ip = self.H.ip()
        net, bcast, gw = self.H.net()
        pfx = net.prefixlen
        if not obj:
            return "", ("Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n       ip [ -force ] -batch filename\n"
                        "where  OBJECT := { address | addrlabel | amt | fou | help | ila | ioam | l2tp | link |\n"
                        "                   macsec | maddress | monitor | mptcp | mroute | mrule |\n"
                        "                   neighbor | neighbour | netconf | netns | nexthop | ntable |\n"
                        "                   ntbl | route | rule | sr | tap | tcpmetrics |\n"
                        "                   token | tunnel | tuntap | vrf | xfrm }\n"), 255
        if "address".startswith(obj) or obj in ("a", "addr"):
            if "-br" in flags or "-brief" in flags:
                return (f"lo               UNKNOWN        127.0.0.1/8 ::1/128 \n"
                        f"{dev:<16} UP             {ip}/{pfx} {self.H.ll6()}/64 \n")
            four = "-4" in flags
            out = ["1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000"]
            if not four:
                out.append("    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00")
            out += ["    inet 127.0.0.1/8 scope host lo", "       valid_lft forever preferred_lft forever"]
            if not four:
                out += ["    inet6 ::1/128 scope host ", "       valid_lft forever preferred_lft forever"]
            out.append(f"2: {dev}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc {'fq_codel' if self.H.ubuntu else 'pfifo_fast'} "
                       "state UP group default qlen 1000")
            if not four:
                out.append(f"    link/ether {self.H.mac()} brd ff:ff:ff:ff:ff:ff")
                if dev.startswith("ens") and self.H.ubuntu:
                    out.append(f"    altname enp{int(dev[3:]) // 32 if dev[3:].isdigit() else 0}s{int(dev[3:]) % 32 if dev[3:].isdigit() else 18}")
            out += [f"    inet {ip}/{pfx} brd {bcast} scope global {dev}", "       valid_lft forever preferred_lft forever"]
            if not four:
                out += [f"    inet6 {self.H.ll6()}/64 scope link ", "       valid_lft forever preferred_lft forever"]
            return "\n".join(out) + "\n"
        if "route".startswith(obj) or obj == "r":
            return (f"default via {gw} dev {dev} proto static \n"
                    f"{net} dev {dev} proto kernel scope link src {ip} \n")
        if "link".startswith(obj) or obj == "l":
            return ("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\n"
                    "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"
                    f"2: {dev}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc {'fq_codel' if self.H.ubuntu else 'pfifo_fast'} "
                    "state UP mode DEFAULT group default qlen 1000\n"
                    f"    link/ether {self.H.mac()} brd ff:ff:ff:ff:ff:ff\n")
        if obj in ("n", "neigh", "neighbor", "neighbour"):
            return ""
        return "", f'Object "{obj}" is unknown, try "ip help".\n', 1

    def _ss(self, a, s):
        f = "".join(x.lstrip("-") for x in a if x.startswith("-"))
        tcp, udp = "t" in f or not ("u" in f), "u" in f
        listen, allst = "l" in f, "a" in f
        rows = []
        for proto, addr, port in self.H.listening():
            if (proto == "tcp" and tcp) or (proto == "udp" and udp):
                if listen or allst:
                    peer = "[::]" if addr == "[::]" else ("*" if addr == "*" else "0.0.0.0")
                    rows.append((proto, "UNCONN" if proto == "udp" else "LISTEN", "0",
                                 {22: "128", 3306: "151", 33060: "70"}.get(port, "4096" if proto == "tcp" and port == 53 else "511"),
                                 addr, str(port), peer, "*"))
        if tcp and (allst or not listen) and self.addr:
            rows.append(("tcp", "ESTAB", "0", "0", self.H.ip(), str(self.port or 22), self._src(),
                         str(self.addr[1] if len(self.addr) > 1 else 50000)))
        if not listen and not allst:
            rows = [r for r in rows if r[1] == "ESTAB"]
        rows.sort(key=lambda r: (r[0] != "udp", r[1] != "UNCONN"))
        hdr_netid = "t" in f and "u" in f or "a" in f and not ("t" in f and "u" not in f)
        wl = max([len(r[4]) for r in rows] + [13])
        wp = max([len(r[6]) for r in rows] + [7])
        lines = [("Netid " if hdr_netid else "") + f"State  Recv-Q Send-Q {'Local Address:Port':>{wl + 6}} {'Peer Address:Port':>{wp + 7}}Process"]
        for r in rows:
            lines.append((f"{r[0]:<5} " if hdr_netid else "") + f"{r[1]:<6} {r[2]:<6} {r[3]:<6} {r[4]:>{wl}}:{r[5]:<5} {r[6]:>{wp}}:{r[7]:<6}")
        return "\n".join(lines) + "\n"

    def _fetch(self, a, s):
        """wget/curl: URL recorded (ssh.download), never fetched. A literal IP fails to connect after a short
        delay (egress filtered), a host name does not resolve (no DNS for the decoy) — as a locked-down server."""
        import ipaddress
        from urllib.parse import urlsplit
        c = self._cur
        cmd = " ".join([c] + a)
        val = ({"-o", "-H", "-d", "-u", "-X", "-A", "-e", "-b", "-c", "-T", "-F", "-m", "-x", "-w", "-r", "-C", "-E", "-K",
                "-Q", "-y", "-Y", "-z", "--output", "--header", "--data", "--data-raw", "--data-binary", "--user", "--request",
                "--user-agent", "--max-time", "--connect-timeout", "--proxy", "--cookie", "--referer", "--write-out"}
               if c == "curl" else {"-O", "-o", "-a", "-U", "-P", "-t", "-T", "-e", "-w", "--header", "--user", "--password",
                                    "--output-document", "--user-agent", "--tries", "--timeout"})
        plain, skip = [], False
        for x in a:
            if skip:
                skip = False
            elif x in val:
                skip = True
            elif not x.startswith("-") or x == "-":
                plain.append(x)
        urls = [x for x in a if re.match(r"(https?|ftp)://", x)] or [x for x in plain if x != "-"][:1]
        self.ctx.emit("ssh.download", self.addr, self.port, "ssh", self.session, urls=urls, cmd=cmd[:500])
        if not urls:
            return "", (f"{c}: missing URL\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options.\n"
                        if c == "wget" else "curl: try 'curl --help' or 'curl --manual' for more information\n"), (1 if c == "wget" else 2)
        u = urls[0] if "://" in urls[0] else "http://" + urls[0]
        sp = urlsplit(u)
        host = sp.hostname or ""
        try:
            port = sp.port or {"https": 443, "ftp": 21}.get(sp.scheme, 80)
        except ValueError:
            port = 80
        try:
            ipaddress.ip_address(host)
            literal = True
        except ValueError:
            literal = False
        silent = c == "curl" and any(x.startswith("-") and not x.startswith("--") and "s" in x and "S" not in x for x in a)
        if host in ("localhost", "127.0.0.1", "127.0.1.1", self.H.ip(), self.host, self.H.fqdn) and self.H.web and port in (80, 443):
            return self._local_web(c, a, u, sp, host, port, silent)
        if literal:
            time.sleep(self.NET_DELAY)
            ms = int(self.NET_DELAY * 1000) + 3
            if c == "curl":
                return "", "" if silent else f"curl: (7) Failed to connect to {host} port {port} after {ms} ms: Couldn't connect to server\n", 7
            return "", (f"--{time.strftime('%Y-%m-%d %H:%M:%S')}--  {u}\nConnecting to {host}:{port}... "
                        "failed: Connection timed out.\nRetrying.\n\n"), 4
        if c == "curl":
            return "", "" if silent else f"curl: (6) Could not resolve host: {host}\n", 6
        return "", (f"--{time.strftime('%Y-%m-%d %H:%M:%S')}--  {u}\nResolving {host} ({host})... failed: "
                    f"Temporary failure in name resolution.\nwget: unable to resolve host address ‘{host}’\n"), 4

    def _local_web(self, c, a, u, sp, host, port, silent):
        """The decoy's own Apache, asked from inside: the same pages the HTTP decoy serves (generated, no socket)."""
        from rpot.sensor.services import webthemes as W
        from rpot.sensor.services import http as Hm
        if sp.scheme == "https" and c == "curl" and not any(x in ("-k", "--insecure") or (x.startswith("-") and not x.startswith("--") and "k" in x) for x in a):
            return "", "" if silent else ("curl: (60) SSL certificate problem: self-signed certificate\nMore details here: "
                                         "https://curl.se/docs/sslcerts.html\n\ncurl failed to verify the legitimacy of the server and "
                                         "therefore could not\nestablish a secure connection to it. To learn more about this situation and\n"
                                         "how to fix it, please visit the web page mentioned above.\n"), 60
        if sp.scheme == "https" and c == "wget" and "--no-check-certificate" not in a:
            return "", (f"--{time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())}--  {u}\nConnecting to {host}:{port}... connected.\n"
                        f"ERROR: The certificate of ‘{host}’ is not trusted.\nERROR: The certificate of ‘{host}’ doesn't have a known issuer.\n"
                        f"To connect to {host} insecurely, use `--no-check-certificate'.\n"), 5
        cfg = getattr(self.ctx, "cfg", None) or {}
        co = cfg.get("company", {}) if isinstance(cfg, dict) else {}
        company = co.get("name", "Company")
        theme = co.get("web_theme") or "webmail"
        svc = next((x for x in self.H.services if x.get("type") == "http"), {})
        banner = svc.get("server", "Apache/2.4.52 (Ubuntu)")
        path = sp.path or "/"
        rel = path.lstrip("/")
        status, body, ctype, php = 200, None, "text/html; charset=UTF-8", True
        if path in ("/", "/index.php", "/index.html", "/login"):
            if theme == "helpdesk":
                body = W.helpdesk_login(company, co.get("netbios", "CORP"))
            elif theme == "intranet":
                body = (f"<!doctype html><html><head><meta charset=utf-8><title>{company} Intranet</title><style>{Hm.CSS}</style>"
                        f"</head><body><header>{company}</header><main><h2>Welcome to the {company} intranet</h2>"
                        "<p>Staff portal. Use your domain account to sign in to internal apps.</p>"
                        "<ul><li><a href='/admin/'>Portal administration</a></li><li>Helpdesk: ext. 200</li></ul></main>"
                        f"<footer>&copy; {company} &middot; Internal use only</footer></body></html>")
            else:
                body = W.webmail_login(company, co.get("email_domain") or co.get("domain", "example.com"))
        else:
            n = self.H.lookup("/var/www/portal/" + rel, self.user) if rel else None
            if n is not None and n.kind == "file" and not rel.endswith(".php") and not rel.startswith((".git", ".ht")):
                if n.real:
                    self.ctx.emit("file.read", self.addr, self.port, "ssh", self.session, path="/var/www/portal/" + rel, username=self.user)
                body = open(n.real, errors="replace").read() if n.real else n.text
                import mimetypes
                ctype, php = mimetypes.guess_type(rel)[0] or "application/octet-stream", False
            else:
                status = 403 if (rel.startswith((".git/", ".ht")) or "/.ht" in path) else 404
                body = Hm.apache_error_page(status, banner, host, port)
                ctype, php = "text/html; charset=iso-8859-1", False
        reason = {200: "OK", 403: "Forbidden", 404: "Not Found"}[status]
        now = time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime())
        hdr = (f"HTTP/1.1 {status} {reason}\nDate: {now}\nServer: {banner}\n" +
               (f"X-Powered-By: {svc.get('powered_by')}\n" if php and svc.get("powered_by") else "") +
               ("Cache-Control: no-store\n" if php else "") + f"Content-Length: {len(body.encode())}\nContent-Type: {ctype}\n\n")
        if c == "curl":
            fl = "".join(x[1:] for x in a if x.startswith("-") and not x.startswith("--"))
            if "I" in fl or "--head" in a:
                return hdr
            out = (hdr if ("i" in fl or "--include" in a) else "") + body
            if "o" in fl or "O" in fl:
                i = next((k for k, x in enumerate(a) if x == "-o"), None)
                dest = a[i + 1] if i is not None and i + 1 < len(a) else (posixpath.basename(path) or "index.html")
                p = self._abs(dest)
                if not self._writable(p) and not p.startswith("/dev/"):
                    return "", f"Warning: Failed to open the file {dest}: Permission denied\ncurl: (23) Failure writing output to destination\n", 23
                if not p.startswith("/dev/") and len(self.vfs) < 50:
                    self.vfs[p] = body[-65536:]
                return ""
            return out, "", 22 if status >= 400 and "f" in fl else 0
        q = any(x.startswith("-") and not x.startswith("--") and "q" in x for x in a)
        to_stdout = "-O-" in a or "-qO-" in a or ("-O" in a and a[a.index("-O") + 1:a.index("-O") + 2] == ["-"])
        log = (f"--{time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())}--  {u}\nConnecting to {host}:{port}... connected.\n"
               f"HTTP request sent, awaiting response... {status} {reason}\n")
        if status >= 400:
            return "", ("" if q else log + f"{time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())} ERROR {status}: {reason}.\n\n"), 8
        if to_stdout:
            return body, "" if q else log + f"Length: unspecified [{ctype.split(';')[0]}]\nSaving to: ‘STDOUT’\n\n", 0
        name = posixpath.basename(path) or "index.html"
        p = self._abs(name)
        if not self._writable(p):
            return "", ("" if q else log) + f"{name}: Permission denied\n\nCannot write to ‘{name}’ (Success).\n", 3
        if len(self.vfs) < 50:
            self.vfs[p] = body[-65536:]
        size = len(body.encode())
        return "", "" if q else (log + f"Length: unspecified [{ctype.split(';')[0]}]\nSaving to: ‘{name}’\n\n"
                                 f"{name:<23} [ <=>                ] {human(size):>7}  --.-KB/s    in 0s      \n\n"
                                 f"{time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())} (184 MB/s) - ‘{name}’ saved [{size}]\n\n"), 0

    def _ping(self, a, s):
        host = next((x for x in reversed(a) if not x.startswith("-") and not x.isdigit()), None)
        if not host:
            return "", "ping: usage error: Destination address required\n", 1
        cnt = 4
        for i, x in enumerate(a):
            if x == "-c" and i + 1 < len(a) and a[i + 1].isdigit():
                cnt = max(1, min(4, int(a[i + 1])))
            elif x.startswith("-c") and x[2:].isdigit():
                cnt = max(1, min(4, int(x[2:])))
        import ipaddress
        try:
            ipaddress.ip_address(host)
            addr = host
        except ValueError:
            if host in ("localhost", self.host, self.H.fqdn):
                addr = "127.0.0.1" if host == "localhost" else "127.0.1.1"
            else:
                time.sleep(min(self.NET_DELAY, 1.0))
                return "", f"ping: {host}: Temporary failure in name resolution\n", 2
        if addr.startswith("127.") or addr == self.H.ip():
            lines = [f"PING {host} ({addr}) 56(84) bytes of data."]
            lines += [f"64 bytes from {addr}: icmp_seq={i + 1} ttl=64 time=0.0{30 + i * 7} ms" for i in range(cnt)]
            lines += ["", f"--- {host} ping statistics ---",
                      f"{cnt} packets transmitted, {cnt} received, 0% packet loss, time {max(0, cnt - 1) * 1001}ms",
                      "rtt min/avg/max/mdev = 0.030/0.040/0.051/0.008 ms"]
            return "\n".join(lines) + "\n"
        time.sleep(self.NET_DELAY)
        return (f"PING {host} ({addr}) 56(84) bytes of data.\n\n--- {host} ping statistics ---\n"
                f"{cnt} packets transmitted, 0 received, 100% packet loss, time {max(0, cnt - 1) * 1000 + 31}ms\n\n", "", 1)

    def _nc(self, a, s):
        if any(x.startswith("-") and "e" in x[1:] and not x.startswith("--") for x in a):
            return "", ("nc: invalid option -- 'e'\nusage: nc [-46CDdFhklNnrStUuvZz] [-I length] [-i interval] [-M ttl]\n"
                        "\t  [-m minttl] [-O length] [-P proxy_username] [-p source_port]\n"
                        "\t  [-q seconds] [-s sourceaddr] [-T keyword] [-V rtable] [-W recvlimit]\n"
                        "\t  [-w timeout] [-X proxy_protocol] [-x proxy_address[:port]]\n"
                        "\t  [destination] [port]\n"), 1
        args = [x for x in a if not x.startswith("-")]
        if any("l" in x for x in a if x.startswith("-")):
            time.sleep(self.NET_DELAY)
            return "", "", 0
        if len(args) < 2:
            return "", "usage: nc [-46CDdFhklNnrStUuvZz] [-I length] [-i interval] [-M ttl]\n", 1
        time.sleep(self.NET_DELAY)
        return "", f"nc: connect to {args[0]} port {args[1]} (tcp) failed: Connection timed out\n", 1

    def _ssh(self, a, s):
        tgt = next((x for x in a if not x.startswith("-") and ("@" in x or "." in x or ":" in x)), None)
        if not tgt:
            return "", ("usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface]\n           [-b bind_address] [-c cipher_spec] "
                        "[-D [bind_address:]port]\n"), 255
        host = tgt.split("@")[-1].split(":")[0]
        import ipaddress
        try:
            ipaddress.ip_address(host)
        except ValueError:
            time.sleep(min(self.NET_DELAY, 1.0))
            return "", f"ssh: Could not resolve hostname {host}: Temporary failure in name resolution\n", 255
        time.sleep(self.NET_DELAY)
        return "", f"ssh: connect to host {host} port 22: Connection timed out\n", 255

    def _dns(self, a, s):
        if self.H.debian:
            return "", f"-bash: {self._cur}: command not found\n", 127
        time.sleep(self.NET_DELAY)
        name = next((x for x in a if not x.startswith(("-", "@", "+"))), "")
        if self._cur == "dig":
            return (f"\n; <<>> DiG 9.18.30-0ubuntu0.22.04.2-Ubuntu <<>> {' '.join(a)}\n;; global options: +cmd\n"
                    ";; connection timed out; no servers could be reached\n", "", 9)
        if self._cur == "host":
            return (";; connection timed out; no servers could be reached\n", "", 1)
        return (";; connection timed out; no servers could be reached\n\n", "", 1)

    # ---------------------------------------------------------------------------------- privilege
    def _sudoers(self):
        """NOPASSWD commands of this user (the deploy user reloads Apache after a `git pull`, per its history)."""
        if self.H.web and self.user == "deploy":
            return ["/usr/bin/systemctl reload apache2", "/usr/bin/systemctl restart apache2"]
        return []

    def _resolve(self, c):
        if "/" in c:
            return c
        p = self._which(c)
        return p

    def _sudo(self, a, stdin, depth=0):
        opts, i = [], 0
        while i < len(a) and a[i].startswith("-"):
            if a[i] in ("-u", "-g", "-C", "-p", "-h", "-U", "-r", "-t", "-D"):
                opts += a[i:i + 2]
                i += 2
                continue
            if a[i] == "--":
                i += 1
                break
            opts.append(a[i])
            i += 1
        cmd = a[i:]
        f = "".join(x.lstrip("-") for x in opts if x.startswith("-") and len(x) > 1 and x not in ("-u", "-g", "-p", "-h"))
        if "V" in f:
            return VERSIONS["sudo"](self)
        if "k" in f or "K" in f:
            if not cmd:
                return ""
        nopw = self._sudoers()
        if "l" in f:
            if nopw:
                return (f"Matching Defaults entries for {self.user} on {self.host}:\n"
                        "    env_reset, mail_badpass,\n"
                        f"    secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin{chr(92) + ':/snap/bin' if self.H.ubuntu else ''},\n"
                        "    use_pty\n\n"
                        f"User {self.user} may run the following commands on {self.host}:\n"
                        f"    (root) NOPASSWD: {', '.join(nopw)}\n")
            return self._sudo_auth(opts, cmd, stdin, "list")
        if not cmd and "v" not in f and "s" not in f and "i" not in f:
            return "", ("usage: sudo -h | -K | -k | -V\nusage: sudo -v [-ABknS] [-g group] [-h host] [-p prompt] [-u user]\n"
                        "usage: sudo -l [-ABknS] [-g group] [-h host] [-p prompt] [-U user] [-u user]\n"
                        "            [command [arg ...]]\n"
                        "usage: sudo [-ABbEHknPS] [-r role] [-t type] [-C num] [-D directory] [-g group]\n"
                        "            [-h host] [-p prompt] [-R directory] [-T timeout] [-u user] [VAR=value]\n"
                        "            [-i | -s] [command [arg ...]]\n"
                        "usage: sudo -e [-ABknS] [-r role] [-t type] [-C num] [-D directory] [-g group]\n"
                        "            [-h host] [-p prompt] [-R directory] [-T timeout] [-u user] file ...\n"), 1
        if cmd:
            path = self._resolve(cmd[0])
            if path is None:
                return "", f"sudo: {cmd[0]}: command not found\n", 1
            full = " ".join([path] + cmd[1:])
            if full in nopw and "-u" not in opts:
                return ""
        else:
            full = "/bin/bash" if ("s" in f or "i" in f) else None
        return self._sudo_auth(opts, cmd, stdin, full)

    def _sudo_auth(self, opts, cmd, stdin, full):
        f = "".join(x.lstrip("-") for x in opts if x.startswith("-") and len(x) > 1)
        if "n" in f:
            return "", "sudo: a password is required\n", 1
        if "S" in f:
            pw = (stdin or "").split("\n", 1)[0]
            r = self._sudo_answer(pw, {"kind": "sudo", "full": full, "tries": 0, "stdin": True})
            if isinstance(r, tuple) and not r[1].startswith("[sudo]"):
                return r[0], f"[sudo] password for {self.user}: " + r[1], r[2]
            return r
        if not self.tty:
            return "", ("sudo: a terminal is required to read the password; either use the -S option to read from standard input "
                        "or configure an askpass helper\nsudo: a password is required\n"), 1
        self.pending = {"kind": "sudo", "full": full, "tries": 0}
        return f"[sudo] password for {self.user}: "

    def _pw_ok(self, pw):
        tok = getattr(self.ctx, "tokens", None)
        try:
            tid, t = tok.credential(self.user, pw) if tok is not None else (None, None)
            return bool(tid) and tok.valid_on(t, self.ctx.name, "ssh")
        except Exception:
            return False

    def _check(self, pw, service):
        f = getattr(self.ctx, "check_cred", None)
        if callable(f) and pw:
            try:
                f(self.user, pw, service, self.addr, self.port, self.session, proto="ssh")
            except Exception:
                pass

    def _sudo_answer(self, pw, st):
        st["tries"] += 1
        self._check(pw, "sudo")
        ok = self._pw_ok(pw)
        if ok:
            self.pending = None
            if st["full"] == "list":
                return "", f"Sorry, user {self.user} may not run sudo on {self.host}.\n", 1
            if st["full"] is None:
                return ""
            return "", f"Sorry, user {self.user} is not allowed to execute '{st['full']}' as root on {self.H.fqdn}.\n", 1
        if st.get("stdin") or st["tries"] >= 3:
            self.pending = None
            time.sleep(min(self.NET_DELAY, 2.0))
            n = st["tries"]
            return "", (f"sudo: {n} incorrect password attempt{'s' if n != 1 else ''}\n" if not st.get("stdin") else
                        f"[sudo] password for {self.user}: Sorry, try again.\n[sudo] password for {self.user}: \n"
                        "sudo: no password was provided\nsudo: 1 incorrect password attempt\n"), 1
        time.sleep(min(self.NET_DELAY, 2.0))
        self.pending = st
        return f"Sorry, try again.\n[sudo] password for {self.user}: "

    def _su(self, a, s):
        target = next((x for x in a if not x.startswith("-")), "root")
        if target != "root" and not any(u[0] == target for u in self.H.users):
            return "", f"su: user {target} does not exist or the user entry does not contain all the required fields\n", 1
        if not self.tty:
            return "", "su: must be run from a terminal\n" if self.H.debian else "Password: su: Authentication failure\n", 1
        self.pending = {"kind": "su", "target": target, "tries": 0}
        return "Password: "

    def _passwd(self, a, s):
        if a and a[0] not in ("-S",) and a[0] != self.user:
            return "", f"passwd: You may not view or modify password information for {a[0]}.\n", 1
        if "-S" in a:
            return f"{self.user} P {time.strftime('%m/%d/%Y', time.gmtime(self.H.install + 40 * DAY))} 0 99999 7 -1\n"
        if not self.tty:
            return "", "passwd: Authentication token manipulation error\npasswd: password unchanged\n", 10
        self.pending = {"kind": "passwd", "tries": 0}
        return f"Changing password for {self.user}.\nCurrent password: "

    def answer(self, line):
        """The line typed at an open password prompt (not echoed, not logged as a command)."""
        st, self.pending = self.pending, None
        if not st:
            return ""
        rest = st.pop("rest", None)
        if st["kind"] == "sudo":
            r = self._sudo_answer(line, st)
        elif st["kind"] == "su":
            self._check(line, "su")
            time.sleep(min(self.NET_DELAY * 2, 3.0))
            r = ("", "su: Authentication failure\n", 1)
        else:
            self._check(line, "passwd")
            time.sleep(min(self.NET_DELAY, 2.0))
            r = ("", "passwd: Authentication token manipulation error\npasswd: password unchanged\n", 10)
        if isinstance(r, str):
            out = r
        else:
            out, self.rc = r[0] + r[1], r[2]
        if self.pending:
            self.pending["rest"] = rest
            return out
        if rest:
            self._begin_line()
            try:
                out += self._exec(rest, 0, top=True)
                out += self._killed_tail()
            finally:
                self._end_line()
        return out

    # ---------------------------------------------------------------------------------- misc tools
    def _echo(self, a, s):
        nl, esc = "\n", False
        while a and re.fullmatch(r"-[neE]+", a[0]):
            nl = "" if "n" in a[0] else nl
            esc = "e" in a[0] or esc
            a = a[1:]
        t = " ".join(a)
        if esc:
            t = self._escapes(t)
            if "\\c" in t:
                return t.split("\\c")[0]
        return t + nl

    @staticmethod
    def _escapes(t):
        rep = {"n": "\n", "t": "\t", "\\": "\\", "e": "\x1b", "a": "\a", "r": "\r", "0": "\0", "b": "\b", "v": "\v", "f": "\f"}
        out, i = [], 0
        while i < len(t):
            if t[i] == "\\" and i + 1 < len(t) and t[i + 1] in rep:
                out.append(rep[t[i + 1]])
                i += 2
            elif t[i] == "\\" and i + 1 < len(t) and t[i + 1] == "x" and re.match(r"[0-9a-fA-F]{1,2}", t[i + 2:i + 4]):
                m = re.match(r"[0-9a-fA-F]{1,2}", t[i + 2:i + 4])
                out.append(chr(int(m.group(0), 16)))
                i += 2 + len(m.group(0))
            else:
                out.append(t[i])
                i += 1
        return "".join(out)

    def _printf(self, a, s):
        if not a:
            return "", "printf: usage: printf [-v var] format [arguments]\n", 2
        fmt, args = self._escapes(a[0]), list(a[1:])
        out, guard, size, total = [], 0, [0], 0
        while True:
            guard += 1
            used = [0]

            def sub(m):
                spec = m.group(0)
                if spec == "%%":
                    return "%"
                v = args.pop(0) if args else ""
                used[0] += 1
                conv = spec[-1]
                room = max(0, self.MAX_DATA - size[0])         # RC-95: '%100000000s' must not build 100 MB
                fl, w, prec = re.fullmatch(r"%([-+ 0#]*)(\d*)(?:\.(\d+))?.", spec).groups()
                w = str(min(int(w), room)) if w and len(w) < 12 else (str(room) if w else "")
                prec = None if prec is None else (str(min(int(prec), room)) if len(prec) < 12 else str(room))
                spec = "%" + fl + w + ("" if prec is None else "." + prec) + conv
                try:
                    if conv in "di":
                        return (spec[:-1] + "d") % int(v or 0)
                    if conv in "xXo":
                        return spec % int(v or 0)
                    if conv == "c":
                        return v[:1]
                    if conv == "b":
                        return self._escapes(v)
                    return spec % v
                except (ValueError, TypeError):
                    return "0"
            out.append(re.sub(r"%[-+ 0#]*\d*(?:\.\d+)?[sdixXocb%]", lambda m: self._room(sub(m), size), fmt))
            size[0] = total = total + len(out[-1])
            if not args or not used[0] or guard > 200 or size[0] >= self.MAX_DATA:
                break
        return "".join(out)[:self.MAX_DATA]

    def _room(self, piece, size):
        """Keep a running output size (RC-95): past the data budget the rest is dropped."""
        piece = piece[:max(0, self.MAX_DATA - size[0])]
        size[0] += len(piece)
        return piece

    def _seq(self, a, s):
        sep = "\n"
        nums = []
        it = iter(a)
        for x in it:
            if x == "-s":
                sep = self._escapes(next(it, "\n"))
            elif x.startswith("-s"):
                sep = self._escapes(x[2:])
            elif x == "-w":
                continue
            else:
                nums.append(x)
        try:
            n = [int(x) for x in nums]
        except ValueError:
            return "", f"seq: invalid floating point argument: ‘{nums[0] if nums else ''}’\nTry 'seq --help' for more information.\n", 1
        if not n:
            return "", "seq: missing operand\nTry 'seq --help' for more information.\n", 1
        first, inc, last = (1, 1, n[0]) if len(n) == 1 else ((n[0], 1, n[1]) if len(n) == 2 else (n[0], n[1], n[2]))
        if inc == 0:
            return "", "seq: invalid Zero increment value: ‘0’\nTry 'seq --help' for more information.\n", 1
        vals = []
        v = first
        size = 0
        while (v <= last if inc > 0 else v >= last) and len(vals) < 10000 and size <= self.MAX_DATA:
            if not len(vals) & 1023:
                self._tick()                            # RC-103
            vals.append(str(v))
            size += len(vals[-1]) + len(sep)
            v += inc
        return sep.join(vals) + ("\n" if vals else "")

    def _basename(self, a, s):
        names = [x for x in a if not x.startswith("-")]
        if not names:
            return "", "basename: missing operand\nTry 'basename --help' for more information.\n", 1
        b = posixpath.basename(names[0].rstrip("/")) or "/"
        if len(names) > 1 and b.endswith(names[1]) and b != names[1]:
            b = b[:-len(names[1])]
        return b + "\n"

    def _dirname(self, a, s):
        names = [x for x in a if not x.startswith("-")]
        if not names:
            return "", "dirname: missing operand\nTry 'dirname --help' for more information.\n", 1
        return "".join((posixpath.dirname(x.rstrip("/")) or ".") + "\n" for x in names)

    def _realpath(self, a, s):
        names = [x for x in a if not x.startswith("-")]
        if self._cur == "readlink" and "-f" not in a and "-e" not in a and "-m" not in a:
            out = []
            for x in names:
                lk = self._link(self._abs(x))
                if lk:
                    out.append(lk + "\n")
            return "".join(out), "", 0 if out else 1
        out, err = [], ""
        for x in names:
            p = self._abs(x)
            lk = self._link(p)
            if lk:
                p = posixpath.normpath(posixpath.join(posixpath.dirname(p), lk))
            if self._node(p) is None and self._cur == "realpath":
                err += f"realpath: {x}: No such file or directory\n"
                continue
            out.append(p + "\n")
        return "".join(out), err, 1 if err else 0

    def _sleep(self, a, s):
        try:
            n = float(a[0].rstrip("smhd")) if a else 0
        except ValueError:
            return "", f"sleep: invalid time interval ‘{a[0]}’\nTry 'sleep --help' for more information.\n", 1
        time.sleep(max(0.0, min(n, 3.0)))
        return ""

    def _timeout(self, a, s, depth=0):
        rest = [x for x in a if not x.startswith("-")]
        if len(rest) < 2:
            return "", "timeout: missing operand\nTry 'timeout --help' for more information.\n", 125
        return self._one(rest[1:], s, depth)

    def _xargs(self, a, s, depth=0):
        rep, n, cmd, it = None, None, [], iter(a)
        for x in it:
            if not cmd and x == "-I":
                rep = next(it, "{}")
            elif not cmd and x.startswith("-I"):
                rep = x[2:]
            elif not cmd and x == "-n":
                n = int(next(it, "1") or 1)
            elif not cmd and x.startswith("-n") and x[2:].isdigit():
                n = int(x[2:])
            elif not cmd and x in ("-r", "-0", "--no-run-if-empty"):
                continue
            else:
                cmd.append(x)
        cmd = cmd or ["echo"]
        words = (s or "").split() if rep is None else [x for x in (s or "").splitlines() if x.strip()]
        if not words and rep is None:
            return self._one(cmd, None, depth) if cmd != ["echo"] else "\n"
        out, err, rc = [], [], 0
        if rep is not None:
            batches = [[x] for x in words]
        else:
            batches = [words[i:i + n] for i in range(0, len(words), n)] if n else [words]
        size = 0
        for b in batches[:256]:
            if size > self.MAX_DATA:                   # RC-95
                break
            if rep is not None and sum(len(x) + x.count(rep) * len(b[0]) for x in cmd) > self.MAX_DATA:
                err.append("xargs: argument line too long\n")
                rc = 1
                break
            argv = [x.replace(rep, b[0]) for x in cmd] if rep is not None else cmd + b
            r = self._one(argv, None, depth)
            o, e, c = r if isinstance(r, tuple) else (r, "", 0)
            size += len(o) + len(e)
            out.append(o)
            err.append(e)
            rc = 123 if c else rc
        return "".join(out), "".join(err), rc

    def _tee(self, a, s):
        files = [x for x in a if not x.startswith("-")]
        err = ""
        for f in files:
            p = self._abs(f)
            if p.startswith("/dev/"):
                continue
            if not self._writable(p):
                err += f"tee: {f}: Permission denied\n"
                continue
            if len(self.vfs) < 50:
                self.vfs[p] = ((self.vfs.get(p, "") if "-a" in a else "") + (s or ""))[-65536:]
        return s or "", err, 1 if err else 0

    def _base64(self, a, s):
        files = [x for x in a if not x.startswith("-")]
        text = s or ""
        if files:
            t, e = self._read(files[0], "base64")
            if e:
                return "", e, 1
            text = t
        if "-d" in a or "--decode" in a:
            try:
                raw = base64.b64decode("".join(text.split()), validate=False)
                return raw.decode("utf-8", "replace")
            except (binascii.Error, ValueError):
                return "", "base64: invalid input\n", 1
        enc = base64.b64encode(text.encode()).decode()
        if "-w0" in a or "-w" in a and "0" in a:
            return enc
        return "".join(enc[i:i + 76] + "\n" for i in range(0, len(enc), 76))

    def _sum(self, a, s):
        alg = {"md5sum": hashlib.md5, "sha1sum": hashlib.sha1, "sha256sum": hashlib.sha256}[self._cur]
        files = [x for x in a if not x.startswith("-")]
        if not files:
            return f"{alg((s or '').encode()).hexdigest()}  -\n"
        out, err = [], ""
        for f in files:
            t, e = self._read(f, self._cur)
            if e:
                err += e
            else:
                out.append(f"{alg(t.encode()).hexdigest()}  {f}\n")
        return "".join(out), err, 1 if err else 0

    def _bash(self, a, s, depth=0):
        if depth >= 3:
            return ""
        if "-c" in a:
            i = a.index("-c")
            return self.run(a[i + 1] if i + 1 < len(a) else "", depth + 1) if i + 1 < len(a) else \
                ("", f"-bash: -c: option requires an argument\n", 2)
        files = [x for x in a if not x.startswith("-")]
        if files:
            t, e = self._read(files[0], self._cur)
            if e:
                return "", e.replace(f"{self._cur}: ", f"{self._cur}: ", 1), 127
            return self.run(t, depth + 1)
        if s:                                                    # `… | bash`
            return self.run(s, depth + 1)
        return ""

    def _rm(self, a, s):
        files = [x for x in a if not x.startswith("-")]
        force = any("f" in x for x in a if x.startswith("-"))
        rec = any("r" in x.lower() for x in a if x.startswith("-"))
        err = ""
        for f in files:
            p = self._abs(f)
            n = self._node(p)
            if n is None:
                if not force:
                    err += f"rm: cannot remove '{f}': No such file or directory\n"
                continue
            if n.kind == "dir" and not rec:
                err += f"rm: cannot remove '{f}': Is a directory\n"
                continue
            if p in self.vfs:
                self.vfs.pop(p)
                continue
            if self._writable(p) or (p.startswith(self.home + "/")):
                self.gone.add(p)
                continue
            err += f"rm: cannot remove '{f}': Permission denied\n"
        return "", err, 1 if err else 0

    def _cp(self, a, s):
        args = [x for x in a if not x.startswith("-")]
        c = self._cur
        if len(args) < 2:
            return "", f"{c}: missing destination file operand after '{args[0] if args else ''}'\nTry '{c} --help' for more information.\n", 1
        dst = self._abs(args[-1])
        err = ""
        for f in args[:-1]:
            t, e = self._read(f, c)
            if e:
                err += e.replace(f"{c}: {f}:", f"{c}: cannot stat '{f}':")
                continue
            d = posixpath.join(dst, posixpath.basename(f)) if (self._node(dst) and self._node(dst).kind == "dir") else dst
            if not self._writable(d):
                err += f"{c}: cannot create regular file '{args[-1]}': Permission denied\n"
                continue
            if len(self.vfs) < 50:
                self.vfs[d] = t[-65536:]
                self.gone.discard(d)
                if c == "mv":
                    sp = self._abs(f)
                    if sp in self.vfs:
                        self.vfs.pop(sp)
        return "", err, 1 if err else 0

    def _stat(self, a, s):
        files = [x for x in a if not x.startswith("-")]
        if not files:
            return "", "stat: missing operand\nTry 'stat --help' for more information.\n", 1
        out, err = [], ""
        for f in files:
            p = self._abs(f)
            n = self._node(p)
            if n is None:
                err += f"stat: cannot statx '{f}': No such file or directory\n"
                continue
            size = self._size(n)
            kind = "directory" if n.mode.startswith("d") else ("symbolic link" if n.mode.startswith("l") else
                                                                ("character special file" if n.mode.startswith("c") else
                                                                 ("regular empty file" if size == 0 else "regular file")))
            perm = sum(v for ch, v in zip(n.mode[1:], (256, 128, 64, 32, 16, 8, 4, 2, 1)) if ch != "-")
            if n.mode[9:10] == "t":
                perm += 512
            uid = next((u[2] for u in self.H.users if u[0] == n.owner), 0)
            gid = next((int(g.split(":")[2]) for g in self.H.group_text().splitlines() if g.split(":")[0] == n.group), 0)
            ino = int.from_bytes(hashlib.sha256(p.encode()).digest()[:3], "big") + 131072
            ts = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(n.mtime or self.H.install))
            frac = f".{int.from_bytes(hashlib.sha256((p + 'n').encode()).digest()[:4], 'big') % 1000000000:09d} +0000"
            out.append(f"  File: {f}{(' -> ' + self._link(p)) if n.mode.startswith('l') and self._link(p) else ''}\n"
                       f"  Size: {size:<10}\tBlocks: {(size + 4095) // 4096 * 8:<10} IO Block: 4096   {kind}\n"
                       f"Device: {'fd00h/64768d' if self.H.ubuntu else '801h/2049d'}\tInode: {ino:<11} Links: {2 if n.mode.startswith('d') else 1}\n"
                       f"Access: ({perm:04o}/{n.mode})  Uid: ({uid:>5}/{n.owner:>8})   Gid: ({gid:>5}/{n.group:>8})\n"
                       f"Access: {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(max(n.mtime or 0, time.time() - 3 * DAY)))}{frac}\n"
                       f"Modify: {ts}{frac}\nChange: {ts}{frac}\n Birth: {ts}{frac}\n")
        return "".join(out), err, 1 if err else 0

    def _crontab(self, a, s):
        if "-l" in a:
            return "", f"no crontab for {self.user}\n", 1
        if "-r" in a:
            return "", f"no crontab for {self.user}\n", 1
        if "-e" in a:
            return f"no crontab for {self.user} - using an empty one\ncrontab: installing new crontab\n"
        return "", "crontab: usage error: file name or - (for stdin) must be specified\n", 1

    def _units(self):
        u = [("ssh", "OpenBSD Secure Shell server"), ("cron", "Regular background program processing daemon"),
             ("dbus", "D-Bus System Message Bus"), ("systemd-journald", "Journal Service"),
             ("systemd-logind", "User Login Management"), ("systemd-timesyncd", "Network Time Synchronization"),
             ("systemd-udevd", "Rule-based Manager for Device Events and Files"), ("getty@tty1", "Getty on tty1")]
        if self.H.ubuntu:
            u += [("systemd-networkd", "Network Configuration"), ("systemd-resolved", "Network Name Resolution"),
                  ("rsyslog", "System Logging Service"), ("snapd", "Snap Daemon"), ("multipathd", "Device-Mapper Multipath Device Controller"),
                  ("polkit", "Authorization Manager"), ("unattended-upgrades", "Unattended Upgrades Shutdown"),
                  ("udisks2", "Disk Manager"), ("ModemManager", "Modem Manager"), ("atd", "Deferred execution scheduler"),
                  ("networkd-dispatcher", "Dispatcher daemon for systemd-networkd")]
        if self.H.web:
            u += [("apache2", "The Apache HTTP Server"), ("mysql", "MySQL Community Server")]
        if self.H.dns:
            u += [("named", "BIND Domain Name Server")]
        if self.H.ftp:
            u += [("vsftpd", "vsftpd FTP server")]
        return sorted(u)

    def _systemctl(self, a, s):
        args = [x for x in a if not x.startswith("-")]
        verb = args[0] if args else "list-units"
        units = dict(self._units())
        names = [x[:-8] if x.endswith(".service") else x for x in args[1:]]
        if verb in ("start", "stop", "restart", "reload", "enable", "disable", "daemon-reload", "kill", "mask", "edit"):
            if not self.tty or True:
                return "", (f"Failed to {verb} {(names[0] + '.service') if names else 'unit'}: Interactive authentication required.\n"
                            f"See system logs and 'systemctl status {(names[0] + '.service') if names else ''}' for details.\n"
                            if verb not in ("daemon-reload",) else "Failed to reload daemon: Interactive authentication required.\n"), 1
        if verb == "is-active":
            out = "".join(("active" if n in units else "inactive") + "\n" for n in names)
            return out, "", 0 if all(n in units for n in names) else 3
        if verb == "is-enabled":
            out = "".join(("enabled" if n in units else "not-found") + "\n" for n in names)
            return out, ("" if all(n in units for n in names) else f"Failed to get unit file state for {names[-1]}.service: No such file or directory\n"), 0 if all(n in units for n in names) else 1
        if verb == "status":
            if not names:
                return (f"● {self.host}\n    State: running\n     Jobs: 0 queued\n   Failed: 0 units\n"
                        f"    Since: {time.strftime('%a %Y-%m-%d %H:%M:%S UTC', time.gmtime(self.H.boot()))}; {self._ago(self.H.boot())}\n"
                        "   CGroup: /\n")
            out, rc = [], 0
            for n in names:
                if n not in units:
                    out.append(f"Unit {n}.service could not be found.\n")
                    rc = 4
                    continue
                rows = [r for r in self._procs(self.pid_next, "") if n in r[9] or (n == "ssh" and "sshd: /usr/sbin" in r[9])
                        or (n == "mysql" and "mysqld" in r[9]) or (n == "named" and "named" in r[9])]
                main = rows[0] if rows else None
                since = self.H.boot() + 20
                mem = sum(r[4] for r in rows) / 1024.0
                out.append(f"● {n}.service - {units[n]}\n"
                           f"     Loaded: loaded (/lib/systemd/system/{n}.service; enabled; {'vendor preset' if self.H.ubuntu else 'preset'}: enabled)\n"
                           f"     Active: active (running) since {time.strftime('%a %Y-%m-%d %H:%M:%S UTC', time.gmtime(since))}; {self._ago(since)}\n"
                           + (f"   Main PID: {main[1]} ({main[9].split()[0].split('/')[-1].rstrip(':')})\n" if main else "")
                           + f"      Tasks: {max(1, len(rows))} (limit: {self.H.mem_kb // 864})\n     Memory: {mem:.1f}M\n"
                           f"        CPU: {int(sum(r[8] for r in rows))}.{self.H.r % 1000:03d}s\n"
                           f"     CGroup: /system.slice/{n}.service\n"
                           + "".join(f"             {'└─' if i == len(rows) - 1 else '├─'}{r[1]} {r[9]}\n" for i, r in enumerate(rows)))
            return "".join(out), "", rc
        if verb in ("list-units", "list-unit-files"):
            lines = ["  UNIT                                      LOAD   ACTIVE SUB     DESCRIPTION"]
            for n, d in self._units():
                lines.append(f"  {(n + '.service'):<41} loaded active running {d}")
            lines += ["", "LOAD   = Reflects whether the unit definition was properly loaded.",
                      "ACTIVE = The high-level unit activation state, i.e. generalization of SUB.",
                      "SUB    = The low-level unit activation state, values depend on unit type.",
                      f"{len(self._units())} loaded units listed."]
            return "\n".join(lines) + "\n"
        return "", f"Unknown command verb {verb}.\n", 1

    def _ago(self, ep):
        d = time.time() - ep
        days = int(d // DAY)
        if days >= 7:
            return f"{days // 7} week{'s' if days // 7 != 1 else ''} {days % 7} day{'s' if days % 7 != 1 else ''} ago"
        if days:
            return f"{days} day{'s' if days != 1 else ''} {int(d % DAY // 3600)}h ago"
        return f"{int(d // 3600)}h {int(d % 3600 // 60)}min ago"

    def _service(self, a, s):
        if a and a[0] == "--status-all":
            return "".join(f" [ + ]  {n}\n" for n, _ in self._units() if "@" not in n and not n.startswith("systemd"))
        if len(a) >= 2:
            return self._systemctl([a[1], a[0]], s)
        return "", "Usage: service < option > | --status-all | [ service_name [ command | --full-restart ] ]\n", 1

    def _journal(self, a, s):
        return ("Hint: You are currently not seeing messages from other users and the system.\n"
                "      Users in groups 'adm', 'systemd-journal' can see all messages.\n"
                "      Pass -q to turn off this notice.\n-- No entries --\n")

    def _python(self, a, s):
        if not a:
            return ""
        if "-c" in a:
            code = a[a.index("-c") + 1] if a.index("-c") + 1 < len(a) else ""
            if "pty" in code and "spawn" in code:
                return ""
            if "socket" in code or "connect" in code:
                time.sleep(self.NET_DELAY)
                return "", ("Traceback (most recent call last):\n  File \"<string>\", line 1, in <module>\n"
                            "TimeoutError: [Errno 110] Connection timed out\n"), 1
            m = re.fullmatch(r"\s*print\((['\"])(.*)\1\)\s*", code)
            if m:
                return m.group(2) + "\n"
            return ""
        f = next((x for x in a if not x.startswith("-")), None)
        if f:
            t, e = self._read(f, "python3")
            if e:
                return "", f"python3: can't open file '{self._abs(f)}': [Errno 2] No such file or directory\n", 2
        return ""

    def _perl(self, a, s):
        if "-v" in a:
            return VERSIONS["perl"](self)
        if "-e" in a and "socket" in " ".join(a).lower():
            time.sleep(self.NET_DELAY)
        return ""

    def _php(self, a, s):
        if "-v" in a:
            return VERSIONS["php"](self)
        if "-r" in a or "-a" in a:
            return ""
        return ""

    def _mysql(self, a, s):
        user = None
        pw = None
        it = iter(a)
        for x in it:
            if x == "-u":
                user = next(it, None)
            elif x.startswith("-u"):
                user = x[2:]
            elif x.startswith("--user="):
                user = x[7:]
            elif x.startswith("-p") and len(x) > 2:
                pw = x[2:]
            elif x.startswith("--password="):
                pw = x[11:]
        user = user or self.user
        if pw is not None:
            f = getattr(self.ctx, "check_cred", None)
            if callable(f):
                try:
                    f(user, pw, "mysql", self.addr, self.port, self.session, proto="ssh")
                except Exception:
                    pass
        if pw is None and any(x == "-p" for x in a):
            if not self.tty:
                return "", f"ERROR 1045 (28000): Access denied for user '{user}'@'localhost' (using password: NO)\n", 1
        tool = self._cur
        msg = f"ERROR 1045 (28000): Access denied for user '{user}'@'localhost' (using password: {'YES' if pw else 'NO'})\n"
        if tool == "mysqldump":
            msg = f"mysqldump: Got error: 1045: Access denied for user '{user}'@'localhost' (using password: {'YES' if pw else 'NO'}) when trying to connect\n"
            return "", msg, 2
        return "", ("mysql: [Warning] Using a password on the command line interface can be insecure.\n" if pw else "") + msg, 1

    def _git(self, a, s):
        sub = next((x for x in a if not x.startswith("-")), "")
        inrepo = self.cwd == "/var/www/portal" or self.cwd.startswith("/var/www/portal/")
        if not sub:
            return "", "usage: git [--version] [--help] [-C <path>] [-c <name>=<value>]\n", 1
        if not inrepo or not self.H.web:
            return "", "fatal: not a git repository (or any of the parent directories): .git\n", 128
        if sub == "status":
            return "On branch main\nYour branch is up to date with 'origin/main'.\n\nnothing to commit, working tree clean\n"
        if sub == "remote":
            url = f"git@git.{self.H.domain}:web/portal.git"
            return f"origin\t{url} (fetch)\norigin\t{url} (push)\n" if "-v" in a else "origin\n"
        if sub == "branch":
            return "* main\n"
        if sub in ("pull", "fetch", "push"):
            time.sleep(min(self.NET_DELAY, 1.0))
            return "", (f"ssh: Could not resolve hostname git.{self.H.domain}: Temporary failure in name resolution\n"
                        "fatal: Could not read from remote repository.\n\nPlease make sure you have the correct access rights\n"
                        "and the repository exists.\n"), 128
        if sub == "log":
            users = ((getattr(self.ctx, "cfg", None) or {}).get("company", {}).get("users") or []) if isinstance(getattr(self.ctx, "cfg", None), dict) else []
            names = [(u.get("full_name", "Deploy"), u.get("email", "deploy@localhost")) for u in users if isinstance(u, dict) and u.get("dept") == "IT"][:2] \
                or [(self.H.admin[1] or "Administrator", f"{self.H.admin[0]}@{self.H.domain}")]
            base = max(v[1] for v in self.H.site_files().values()) if self.H.site_files() else self.H.install
            msgs = ["Fix session lifetime on admin login", "Update LDAP settings", "Portal: new staff page layout",
                    "Initial import"]
            out = []
            for i, m in enumerate(msgs):
                nm, em = names[i % len(names)]
                ep = base - i * 23 * DAY - i * 3711
                h = hashlib.sha1(f"{self.H.mid}{i}".encode()).hexdigest()
                if "--oneline" in a:
                    out.append(f"{h[:7]} {'(HEAD -> main, origin/main) ' if i == 0 else ''}{m}\n")
                else:
                    out.append(f"commit {h}{' (HEAD -> main, origin/main)' if i == 0 else ''}\nAuthor: {nm} <{em}>\n"
                               f"Date:   {time.strftime('%a %b %d %H:%M:%S %Y +0000', time.gmtime(ep))}\n\n    {m}\n\n")
            return "".join(out).rstrip("\n") + "\n"
        return ""

    def _openssl(self, a, s):
        if a[:1] == ["version"]:
            return VERSIONS["openssl"](self).split(" (")[0] + "\n"
        if a[:1] in (["s_client"],):
            time.sleep(self.NET_DELAY)
            return "", "connect: Connection timed out\nconnect:errno=110\n", 1
        return ""

    def _file(self, a, s):
        out = []
        for f in [x for x in a if not x.startswith("-")]:
            n = self._node(self._abs(f))
            if n is None:
                out.append(f"{f}: cannot open `{f}' (No such file or directory)\n")
            elif n.kind == "dir" or n.mode.startswith("d"):
                out.append(f"{f}: directory\n")
            elif n.mode.startswith("l"):
                out.append(f"{f}: symbolic link to {self._link(self._abs(f))}\n")
            elif f.endswith(".php"):
                out.append(f"{f}: PHP script, ASCII text\n")
            elif "x" in n.mode[1:4]:
                out.append(f"{f}: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, "
                           "interpreter /lib64/ld-linux-x86-64.so.2, stripped\n")
            elif self._size(n) == 0:
                out.append(f"{f}: empty\n")
            else:
                out.append(f"{f}: ASCII text\n")
        return "".join(out)

    def _apt(self, a, s):
        sub = next((x for x in a if not x.startswith("-")), "")
        if sub in ("install", "remove", "update", "upgrade", "purge", "autoremove"):
            if sub == "update":
                return "", ("Reading package lists... Done\nE: Could not open lock file /var/lib/apt/lists/lock - open (13: Permission denied)\n"
                            "E: Unable to lock directory /var/lib/apt/lists/\n"), 100
            return "", ("E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\n"
                        "E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?\n"), 100
        if sub == "list":
            return "Listing... Done\n", "", 0
        return ""

    def _dpkg(self, a, s):
        if "-l" in a or "--list" in a:
            pk = [("adduser", "3.118ubuntu5"), ("apache2", "2.4.52-1ubuntu4.12"), ("bash", "5.1-6ubuntu1.1"),
                  ("coreutils", "8.32-4.1ubuntu1.2"), ("curl", "7.81.0-1ubuntu1.18"), ("git", "1:2.34.1-1ubuntu1.11"),
                  ("libapache2-mod-php8.1", "8.1.2-1ubuntu2.19"), ("mysql-server-8.0", "8.0.40-0ubuntu0.22.04.1"),
                  ("openssh-server", "1:8.9p1-3ubuntu0.10"), ("php8.1-cli", "8.1.2-1ubuntu2.19"),
                  ("python3", "3.10.6-1~22.04.1"), ("sudo", "1.9.9-1ubuntu2.4"), ("wget", "1.21.2-2ubuntu1.1")]
            if not self.H.web:
                pk = [p for p in pk if not p[0].startswith(("apache", "libapache", "mysql", "php"))]
            if self.H.debian:
                pk = [("adduser", "3.134"), ("bash", "5.2.15-2+b7"), ("coreutils", "9.1-1"), ("curl", "7.88.1-10+deb12u8"),
                      ("openssh-server", "1:9.2p1-2+deb12u3"), ("python3", "3.11.2-1+b1"), ("sudo", "1.9.13p3-1+deb12u1"),
                      ("vsftpd", "3.0.3-13+b2"), ("wget", "1.21.3-1+b2")]
            out = ["Desired=Unknown/Install/Remove/Purge/Hold",
                   "| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend",
                   "|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)",
                   "||/ Name                          Version                        Architecture Description",
                   "+++-=============================-==============================-============-================================="]
            out += [f"ii  {n:<29} {v:<30} amd64        {n} package" for n, v in pk]
            return "\n".join(out) + "\n"
        return ""

    def _touch(self, a, s):
        err = ""
        for f in [x for x in a if not x.startswith("-")]:
            p = self._abs(f)
            if self._node(p) is not None and p not in self.gone:
                continue
            if not self._writable(p):
                err += f"touch: cannot touch '{f}': Permission denied\n"
            elif len(self.vfs) < 50:
                self.vfs[p] = ""
                self.gone.discard(p)
        return "", err, 1 if err else 0

    def _chown(self, a, s):
        files = [x for x in a if not x.startswith("-")][1:]
        return "", "".join(f"chown: changing ownership of '{f}': Operation not permitted\n" for f in files), 1 if files else 0

    def _ln(self, a, s):
        args = [x for x in a if not x.startswith("-")]
        if len(args) >= 2 and not self._writable(self._abs(args[-1])):
            return "", f"ln: failed to create symbolic link '{args[-1]}': Permission denied\n", 1
        return ""

    def _whereis(self, a, s):
        out = []
        for x in a:
            p = self._which(x)
            out.append(f"{x}: {p} /usr/share/man/man1/{x}.1.gz\n" if p else f"{x}:\n")
        return "".join(out)

    def _locale(self, a, s):
        keys = ["LANG", "LANGUAGE", "LC_CTYPE", "LC_NUMERIC", "LC_TIME", "LC_COLLATE", "LC_MONETARY", "LC_MESSAGES",
                "LC_PAPER", "LC_NAME", "LC_ADDRESS", "LC_TELEPHONE", "LC_MEASUREMENT", "LC_IDENTIFICATION"]
        return "".join(("LANG=C.UTF-8" if k == "LANG" else ("LANGUAGE=" if k == "LANGUAGE" else f'{k}="C.UTF-8"')) + "\n"
                       for k in keys) + "LC_ALL=\n"

    def _getent(self, a, s):
        if not a:
            return "", "Usage: getent [OPTION...] database [key ...]\n", 1
        db, keys = a[0], a[1:]
        if db == "passwd":
            rows = self.H.passwd_text().splitlines()
            sel = [r for r in rows if not keys or r.split(":")[0] in keys or r.split(":")[2] in keys]
        elif db == "group":
            rows = self.H.group_text().splitlines()
            sel = [r for r in rows if not keys or r.split(":")[0] in keys or r.split(":")[2] in keys]
        elif db in ("hosts", "ahosts"):
            table = {"localhost": "127.0.0.1", self.host: "127.0.1.1", self.H.fqdn: "127.0.1.1"}
            if not keys:
                return f"127.0.0.1       localhost\n127.0.1.1       {self.H.fqdn} {self.host}\n127.0.0.1       ip6-localhost ip6-loopback\n"
            sel = [f"{table[k]:<15} {self.H.fqdn if table[k] == '127.0.1.1' else k} {self.host if table[k] == '127.0.1.1' else ''}".rstrip()
                   for k in keys if k in table]
            if not sel:
                time.sleep(min(self.NET_DELAY, 1.0))
        elif db == "shadow":
            return "", "", 2
        else:
            return "", f"Unknown database: {db}\nTry `getent --help' or `getent --usage' for more information.\n", 1
        return "".join(x + "\n" for x in sel), "", 0 if sel else 2

    def _find(self, a, s, depth=0):
        paths, i = [], 0
        while i < len(a) and not a[i].startswith(("-", "(", "!")):
            paths.append(a[i])
            i += 1
        paths = paths or ["."]
        expr = a[i:]
        name = iname = typ = perm = user = None
        maxd, writable, execc = 20, False, None
        j = 0
        while j < len(expr):
            x = expr[j]
            nx = expr[j + 1] if j + 1 < len(expr) else ""
            if x == "-name":
                name, j = nx, j + 2
            elif x == "-iname":
                iname, j = nx, j + 2
            elif x == "-type":
                typ, j = nx, j + 2
            elif x == "-perm":
                perm, j = nx, j + 2
            elif x == "-user":
                user, j = nx, j + 2
            elif x == "-maxdepth":
                maxd, j = int(nx) if nx.isdigit() else 20, j + 2
            elif x == "-writable":
                writable, j = True, j + 1
            elif x in ("-exec", "-execdir"):
                k = j + 1
                cmd = []
                while k < len(expr) and expr[k] not in (";", "\\;", "+"):
                    cmd.append(expr[k])
                    k += 1
                execc, j = cmd, k + 1
            else:
                j += 1
        out, err = [], []
        suid = perm in ("-4000", "/4000", "-u=s", "/u=s", "-u+s", "4000", "/6000", "-6000")
        sgid = perm in ("-2000", "/2000", "-g=s", "/g=s")
        ww = perm in ("-2", "-o+w", "/o+w", "-o=w", "-0002", "/002", "-002") or writable
        denied_list = ["/root", "/lost+found", "/etc/ssl/private", "/etc/sudoers.d", "/var/lib/mysql", "/var/log/apache2",
                       "/var/spool/cron/crontabs", "/var/cache/ldconfig", "/var/lib/private", f"/home/{self.H.admin[0]}",
                       "/proc/tty/driver", "/var/lib/polkit-1", "/var/lib/snapd/void", "/var/lib/sudo", "/snap/core20/2434/etc/ssl/private"]
        if suid or sgid or ww:
            if suid:
                cand = (SUID_UBUNTU if self.H.ubuntu else SUID_DEBIAN).splitlines()
            elif sgid:
                cand = SGID.splitlines()
            else:
                cand = ["/tmp", "/var/tmp", "/dev/shm", "/dev/mqueue", "/run/lock"] + (["/var/crash"] if self.H.ubuntu else []) + \
                       sorted(self.vfs) + [self.home] + [posixpath.join(self.home, x) for x in (self._listdir(self.home) or [])]
            for p in paths:
                ap = self._abs(p)
                pref = ap.rstrip("/") + "/"
                for c in cand:
                    if (c == ap or c.startswith(pref) or ap == "/") and (not name or fnmatch.fnmatch(posixpath.basename(c), name)):
                        if typ == "d" and not (self._node(c) and self._node(c).kind == "dir") and not ww:
                            continue
                        out.append(c if ap == "/" or not p.startswith(("/",)) and False else c)
                if ap == "/":
                    err += [f"find: '{d}': Permission denied" for d in denied_list if d.startswith(pref) or ap == "/"]
                    err += [f"find: '/proc/{r[1]}/task/{r[1]}/fd': Permission denied" for r in self._procs(self.pid_next, "")[:6] if r[0] == "root"]
        else:
            for p in paths:
                ap = self._abs(p)
                n = self._node(ap)
                if n is None:
                    err.append(f"find: ‘{p}’: No such file or directory")
                    continue
                denied = []
                items = [(ap, p, n)] + [(x, sh, self._node(x)) for x, sh in self._walk(ap, p, maxd, denied)] if maxd > 0 else [(ap, p, n)]
                for path, shown, nn in items:
                    if nn is None:
                        continue
                    if name and not fnmatch.fnmatchcase(posixpath.basename(path), name):
                        continue
                    if iname and not fnmatch.fnmatch(posixpath.basename(path).lower(), iname.lower()):
                        continue
                    isdir = nn.mode.startswith("d")
                    if typ == "f" and (isdir or nn.mode.startswith("l")) or typ == "d" and not isdir or typ == "l" and not nn.mode.startswith("l"):
                        continue
                    if user and nn.owner != user:
                        continue
                    out.append(shown)
                err += [f"find: ‘{d}’: Permission denied" for d in denied]
        if execc:
            res, e2 = [], []
            for f in out[:100]:
                argv = [f if x == "{}" else x.replace("{}", f) for x in execc]
                r = self._one(argv, None, depth)
                o, e, _ = r if isinstance(r, tuple) else (r, "", 0)
                res.append(o)
                e2.append(e)
            return "".join(res), "".join(x + "\n" for x in err) + "".join(e2), 1 if err else 0
        return "".join(x + "\n" for x in out), "".join(x + "\n" for x in err), 1 if err else 0

    # ---------------------------------------------------------------------------------- `top`
    def _top(self, a, s):
        rows = self._procs(self.pid_next + 1, "top")
        t, used, free, shared, bc, avail = self.H.mem()
        st, su, sf = self.H.swap()
        la = self.H.loadavg()
        up = self.H.uptime_s()
        d, h, m = up // DAY, up % DAY // 3600, up % 3600 // 60
        span = (f"{d} day{'s' if d != 1 else ''}, " if d else "") + (f"{h:2d}:{m:02d}" if h else f"{m} min")
        hdr = (f"top - {time.strftime('%H:%M:%S', time.gmtime())} up {span},  1 user,  load average: {la[0]:.2f}, {la[1]:.2f}, {la[2]:.2f}\n"
               f"Tasks: {len(rows):>3} total,   1 running, {len(rows) - 1:>3} sleeping,   0 stopped,   0 zombie\n"
               "%Cpu(s):  0.0 us,  0.0 sy,  0.0 ni,100.0 id,  0.0 wa,  0.0 hi,  0.0 si,  0.0 st\n"
               f"MiB Mem : {t / 1024:8.1f} total, {free / 1024:8.1f} free, {used / 1024:8.1f} used, {bc / 1024:8.1f} buff/cache\n"
               f"MiB Swap: {st / 1024:8.1f} total, {sf / 1024:8.1f} free, {su / 1024:8.1f} used. {avail / 1024:8.1f} avail Mem \n\n"
               "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n")
        out = []
        for u, pid, pp, vsz, rss, tty, stt, ep, cpu, cmd in sorted(rows, key=lambda r: -r[8])[:40]:
            name = cmd.strip("[]").split()[0].split("/")[-1].lstrip("-").rstrip(":") if not cmd.startswith("[") else cmd.strip("[]")
            out.append(f"{pid:>7} {u:<8}  20   0 {vsz:>7} {rss:>6} {rss // 3:>6} {stt[0]}   0.0 {rss * 100.0 / t:>5.1f} "
                       f"{int(cpu) // 60:>5}:{int(cpu) % 60:02d}.{int(cpu * 100) % 100:02d} {name[:15]}")
        return hdr + "\n".join(out) + "\n"

    # tool name of the command being dispatched (shared handlers: curl/wget, md5sum/sha*sum, cp/mv, dig/host …)
    _cur = ""
