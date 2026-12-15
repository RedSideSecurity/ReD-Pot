"""Event model + sensor→console transport.

Every sensor action is an event dict:
    {ts, sensor, role, sensor_ip, src_ip, src_port, dst_port, proto, type, session, data}
The console assigns the severity level (see rpot.console.scoring); sensors only describe
what happened. Delivery: background thread POSTs batches over HTTPS to the manager's sensor API
(/api/ingest), pinned to the manager certificate fingerprint and authenticated with the
sensor's own key.

Manager unreachable (Community Edition, decisions D-5/D-9): the batch in flight is retried in
memory for at most RETRY_WINDOW seconds. After that it, the in-memory queue and every event of
the outage go to a write-only local log `<data>/undelivered-<NAME>.jsonl` that this code never
reads back: nothing stored is ever sent later. On reconnect the sensor sends one
`sensor.gap {undelivered, first_ts, last_ts}` metadata event (counts and timestamps only).
The manager answers with its config version; when it changes, `on_version(v)` fires so the
sensor can pull fresh honeytokens without a restart.
"""
import ipaddress
import json
import math
import os
import queue
import re
import socket
import stat
import threading
import time
import uuid
from datetime import datetime, timezone

from rpot.common.iputil import norm_ip
from rpot.console.scoring import BASE, GATE_L3, SAMPLED_L3, SAMPLED_TOP, gate_level   # stdlib-only: the level map


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def new_session():
    return uuid.uuid4().hex[:12]


_CTRL = {c: " " for c in list(range(0, 32)) + [127]}


# A lone surrogate (U+D800-U+DFFF; a valid pair is already one code point in a str) cannot be encoded as UTF-8: one
# in a key or value made the console's INSERT fail and rolled back the whole batch. It becomes U+FFFD, the same
# result as the decoys' decode with errors="replace" (the evidence of bad bytes stays visible).
_SURR = re.compile("[\ud800-\udfff]")
_DEPTH, _ITEMS, _VAL, _KEY = 4, 50, 2000, 64


def _text(s, cap):
    """Cap, strip control chars, lone surrogate -> U+FFFD (both map one character to one, so capping first gives the
    same result for less work). ASCII fast path: no surrogate search."""
    s = s[:cap].translate(_CTRL)
    return s if s.isascii() else _SURR.sub("\ufffd", s)


def clean_key(k):
    """A dict key of an event: same cleaning as a value, capped at 64 characters."""
    return _text(k if isinstance(k, str) else str(k), _KEY)


def clean(v, depth=0):
    """Attacker-controlled strings: strip control chars (no CR/LF log or alert-line injection), replace lone
    surrogates with U+FFFD, cap size; dict keys get the same treatment. A container nested deeper than the depth
    limit becomes its ASCII JSON text (cleaned, capped), so no unchecked string reaches the database."""
    if isinstance(v, str):
        return _text(v, _VAL)
    if isinstance(v, float) and not math.isfinite(v):   # R-4: NaN / Infinity are not JSON (a browser refuses them)
        return None
    if isinstance(v, (dict, list, tuple)) and depth >= _DEPTH:
        try:
            return _text(json.dumps(v, ensure_ascii=True, default=str), _VAL)
        except (ValueError, TypeError, RecursionError):
            return "[nested]"
    if isinstance(v, dict):
        return {clean_key(k): clean(x, depth + 1) for k, x in list(v.items())[:_ITEMS]}
    if isinstance(v, (list, tuple)):
        return [clean(x, depth + 1) for x in list(v)[:_ITEMS]]
    return v


RETRY_WINDOW = 60.0       # D-9: seconds the in-flight batch is retried in memory, then it goes to the local log
QUEUE_MAX = 10000         # events held in memory (queue) at any time, retry window included; overflow → local log
DRAIN_MAX_EVENTS = 500    # while a backlog is queued, one POST takes up to this many events ...
DRAIN_MAX_BYTES = 2 * 1024 * 1024   # ... and at most this many bytes of request body
_DRAIN_RESERVE = 4096     # bytes kept free for {"events":[...]}, a heartbeat and a sensor.gap note
HEARTBEAT = "sensor.heartbeat"
GAP = "sensor.gap"
_NOT_LOGGED = (HEARTBEAT, GAP)


def undelivered_max_bytes():
    """Local log cap from RPOT_UNDELIVERED_MAX_MB (default 50; bad values fall back to the default)."""
    try:
        mb = int(os.environ.get("RPOT_UNDELIVERED_MAX_MB", "50"))
    except ValueError:
        mb = 50
    return (mb if mb > 0 else 50) * 1024 * 1024


# -- FloodGate: the decoy-side logging gate -------------------------------------------------------------------------
# One decoy logs one event per keep-alive request / command line, so one source can push 1-2k events/s. The gate
# runs in emit() BEFORE stdout and the queue, after the protocol logic: what the client sees never changes. An event
# over a cap is not printed, queued or sent; it is counted, and every SAMPLE_EVERY s the emitter thread sends one
# counts-only `sensor.sampled` per gated type.
# RC-58 (security review 1.0.2 H1): a spoofed-source UDP flood must not hide anybody else. So:
#   * never gated: GATE_EXEMPT (honeytokens, auth.success), the decoy-health types (HEALTH_TYPES: conn.flood,
#     resource.exhaustion, smb.pipe_flood), an event that names a bait (data honey/bait) and every sensor.* type;
#     except (RC-70, security review 1.0.2 re-check N-M1): a honeytoken.attempt (or a bait-flagged event that is not
#     proof of the secret) born in the udp lane, i.e. from a source that may be forged (Kerberos AS-REQ over UDP 88
#     naming a bait account). Only the first HONEY_UDP_PER_MIN per bait account per minute pass; the rest is counted
#     in sensor.sampled (top sources, no `l3` list: the console opens no incident per forged address). The same
#     events over TCP (a finished handshake: the source is real) and honeytoken.used / canary.hit / auth.success
#     (they need the secret) stay ungated;
#   * RC-80 (QA N-2): every event born in the udp lane from an UNCONFIRMED source also needs an admission first. A
#     source is confirmed ("known") for KNOWN_TTL s after this decoy logged a TCP-thread event of it (a finished
#     handshake: the address is real) or after it was admitted; at most UDP_NEW_PER_MIN new unconfirmed source blocks
#     are admitted per decoy and minute. An event of a source that is neither known nor admitted is counted in
#     sensor.sampled (top sources, no `l3` list) and never sent: forged UDP (Kerberos AS-REQ/TGS-REQ, CLDAP, DNS, NBNS,
#     NTP) opens no incident, host row, alert line or map node beyond the first few sources per minute. An admitted
#     or known source then goes through the normal udp-lane budgets below (and the RC-70 bait cap). Only the
#     decoy-health types and sensor.* skip the admission;
#   * RC-89 (pentest 1.0.2 P-1): the admission budget is split by traffic class (UDP_CLASSES): "disc" (the discovery
#     chatter SPOOFABLE_TYPES: DNS, CLDAP ping, NBNS, NTP; NBNS broadcasts of a busy LAN land here) and "auth"
#     (everything else: Kerberos, auth.failed, honeytoken.attempt, ...). Each class admits UDP_NEW_PER_MIN new source
#     blocks per minute and an admission is valid for its own class only, so a DNS/NBNS flood cannot use up the
#     budget of the Kerberos events. A proof of the secret (SECRET_TYPES: honeytoken.used / canary.hit /
#     auth.success) from an unconfirmed udp source does not need an admission at all: the first SECRET_UDP_PER_MIN
#     per bait account and minute pass (a forger needs the bait secret to make one, and then it is bounded per
#     account, not per forged address); the rest is counted in sensor.sampled and the console raises an L5 decoy
#     incident for any suppressed secret type (rpot.console.engine._sampled_secret), so a real use is never silent;
#   * L4+ types (CAPPED_L4, D-250): only a high per-(type, source block) cap, L4_PER_SEC events per second (the first
#     of each second always passes); the rest is counted like L3 (own table per lane and type, listed in `l3`, so
#     the console opens/extends the source's incident). No decoy-wide bucket: one source cannot starve another;
#   * two lanes with nothing shared: "udp" (an event born in a serve_udp thread, or a SPOOFABLE_TYPES type: the source
#     address may be forged) and "tcp" (everything else: the source finished a handshake). Each lane has its own bulk
#     bucket, other bucket, per-source minute tables and suppressed counters;
#   * per lane: bulk types (BASE <= 2, never lifted above 2): PER_SOURCE_MIN per minute per (type, source block) and
#     BULK_RATE/s; other types: OTHER_RATE/s. Per-source share: OTHER_RATE x OTHER_SHARE_MIN per minute per source
#     block once the lane's other bucket is below half its burst;
#   * L3 types (GATED_L3): the first L3_FIRST_MIN events per minute per (type, source block) pass even with the other
#     bucket empty, from a floor bucket of their OWN (one per lane and L3 type; udp floors are smaller). Their
#     suppressed source blocks are counted in a table of their own (L3_COUNT_KEYS per lane and type), listed in
#     sensor.sampled `l3`, and the console opens/extends an incident for each.
# Upper bound of what one decoy passes from FORGED sources (defaults; the console's low-disk caps rely on it): the udp
# lane's events of at most UDP_NEW_PER_MIN new source blocks per minute and traffic class (RC-80/RC-89; before:
# BULK_RATE + OTHER_RATE + the udp floors of the L3 types flooded) and of the sources already known, inside the udp-lane
# budgets, plus SECRET_UDP_PER_MIN secret events per bait account per minute (RC-89; they need the bait secret). TCP-lane
# sources are real: L4+ is capped per source (D-250), honeytoken
# events are not (one attacker = one source = one incident; the console caps their rows in low disk states).
# Limits come from RPOT_EMIT_BULK_RATE / RPOT_EMIT_OTHER_RATE / RPOT_EMIT_PER_SOURCE_MIN (install.sh decoy-limits).
SAMPLED = "sensor.sampled"
BULK_TYPES = frozenset({"tcp.connect", "tls.failed", "proto.interaction", "http.request", "http.notfound",
                        "smb.negotiate", "ssh.client", "dns.query", "cldap.ping", "nbns.query", "ntp.query",
                        "ldap.rootdse"})
SPOOFABLE_TYPES = frozenset({"dns.query", "dns.version", "cldap.ping", "nbns.query", "ntp.query"})   # UDP-born
GATE_EXEMPT = frozenset({"honeytoken.used", "honeytoken.attempt", "canary.hit", "auth.success"})   # + every sensor.*
HONEY_TYPES = frozenset({"honeytoken.used", "honeytoken.attempt", "canary.hit"})   # = rpot.console.noise (a test)
HONEY_NO_L3 = frozenset({"honeytoken.attempt"})   # their sensor.sampled has no `l3` list (forged sources only)
SECRET_TYPES = frozenset({"honeytoken.used", "canary.hit", "auth.success"})    # proof of the secret: capped only
# per bait account when born in the udp lane from an unconfirmed source (RC-89), never per source
HONEY_UDP_PER_MIN = 5       # RC-70: udp lane honeytoken.attempt / bait events per bait account per minute
HONEY_UDP_KEYS = 1024       # per-lane account table; pruned to the current minute when full, overflow -> one "*" key
SECRET_UDP_PER_MIN = 5      # RC-89: udp lane SECRET_TYPES events of unconfirmed sources per bait account per minute
HEALTH_TYPES = frozenset({"conn.flood", "resource.exhaustion", "smb.pipe_flood"})   # decoy saturation: never gated
UDP_NEW_PER_MIN = 5         # RC-80: new unconfirmed UDP source blocks admitted per decoy, minute and traffic class
UDP_CLASSES = ("disc", "auth")   # RC-89: admission classes (udp_class); each has its own UDP_NEW_PER_MIN budget
KNOWN_TTL = 600.0           # RC-80: s a TCP-confirmed or admitted source block stays known (seen again: longer)
KNOWN_KEYS = 20000          # RC-80: known-source table; expired entries pruned when full; full -> not admitted
GATE_L4 = frozenset(t for t in BASE if gate_level(t) >= 4)
UNGATED = GATE_EXEMPT | HEALTH_TYPES
CAPPED_L4 = GATE_L4 - UNGATED
GATED_L3 = GATE_L3 - UNGATED - GATE_L4
L4_PER_SEC = 10             # D-250: L4+ events per second per (type, source block)
L4_SOURCE_KEYS = 20000      # per-lane (type, block) table of the L4 cap; pruned to the current second when full
BULK_BURST = 3000           # bulk token bucket depth per lane
OTHER_BURST = 20000         # other types: only scripted floods empty it
SAMPLE_EVERY = 60.0         # s between sensor.sampled rounds
GATE_COUNT_KEYS = 4096      # suppressed counters (type, block) of non-L3 types per lane; overflow -> (type, "*")
L3_COUNT_KEYS = 1024        # suppressed counters (block) per lane and L3 type; overflow -> "*"
GATE_SOURCE_KEYS = 20000    # per-source minute table (type, block) per lane; pruned to the current minute when full
L3_FIRST_MIN = 30           # first events per minute per (L3 type, source block) that always pass
L3_FLOOR_RATE = 50          # tcp lane: floor bucket per L3 type (events/s) when the other bucket is empty
L3_FLOOR_BURST = 3000
L3_FLOOR_RATE_UDP = 10      # udp lane: forged sources are all "first", so the floor itself is what a flood gets
L3_FLOOR_BURST_UDP = 600
OTHER_SHARE_MIN = 12        # per-source non-bulk share per minute = other_rate x this
SHARE_BELOW = 0.5           # the share applies while the other bucket is below this fraction of its burst
GATE_ENV = {                # env var -> (min, max, default); not an integer or out of range -> default + a log line
    "RPOT_EMIT_BULK_RATE": (10, 2000, 50),
    "RPOT_EMIT_OTHER_RATE": (10, 5000, 100),
    "RPOT_EMIT_PER_SOURCE_MIN": (15, 6000, 60),
}

_UDP = threading.local()


def udp_class(type_):
    """RC-89: admission class of a udp-born event type: "disc" (DNS / CLDAP ping / NBNS / NTP discovery chatter, often
    broadcast) or "auth" (everything else)."""
    return "disc" if type_ in SPOOFABLE_TYPES else "auth"


def mark_udp_thread(on=True):
    """Called by a UDP receive loop (rpot.sensor.base.serve_udp): every event emitted from this thread has a
    source address that may be forged, so the gate counts it in its udp lane."""
    _UDP.on = bool(on)


def in_udp_thread():
    return getattr(_UDP, "on", False)


def src_block(ip):
    """Gate key of a source: IPv4 /32 (the address), IPv6 /64 ("2001:db8:1:2::/64"), "-" without a source."""
    if not ip:
        return "-"
    ip = str(ip)
    if ":" not in ip:
        return ip[:64]
    try:
        return f"{ipaddress.IPv6Network((ip, 64), strict=False).network_address}/64"
    except ValueError:
        return ip[:64]


def _wall_iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def gate_env(environ=None, log=None):
    """-> {bulk_rate, other_rate, per_source_min} from the decoy environment, each inside its GATE_ENV bounds. A value
    that is not an integer or is out of range is replaced by the default and logged (there is no "off")."""
    environ = os.environ if environ is None else environ
    out = {}
    for name, (lo, hi, default) in GATE_ENV.items():
        raw = environ.get(name)
        v = default
        if raw not in (None, ""):
            try:
                v = int(str(raw).strip())
            except ValueError:
                v = None
            if v is None or not lo <= v <= hi:
                if log:
                    log(f"[ReD-Pot] {name}={str(raw)[:32]!r} is not an integer in {lo}..{hi}: using {default}")
                v = default
        out[name] = v
    return {"bulk_rate": out["RPOT_EMIT_BULK_RATE"], "other_rate": out["RPOT_EMIT_OTHER_RATE"],
            "per_source_min": out["RPOT_EMIT_PER_SOURCE_MIN"]}


class _Bucket:
    __slots__ = ("rate", "burst", "tokens", "t")

    def __init__(self, rate, burst, now):
        self.rate, self.burst = float(rate), float(max(burst, rate))
        self.tokens, self.t = self.burst, now

    def level(self, now):
        if now > self.t:
            self.tokens = min(self.burst, self.tokens + (now - self.t) * self.rate)
            self.t = now
        return self.tokens

    def take(self, now):
        if self.level(now) >= 1.0:
            self.tokens -= 1.0
            return True
        return False


class _Lane:
    """One independent set of budgets, source tables and counters (tcp or udp)."""

    def __init__(self, name, bulk_rate, other_rate, now):
        self.name = name
        self.bulk = _Bucket(bulk_rate, BULK_BURST, now)
        self.other = _Bucket(other_rate, OTHER_BURST, now)
        self.floor_rate, self.floor_burst = ((L3_FLOOR_RATE_UDP, L3_FLOOR_BURST_UDP) if name == "udp"
                                             else (L3_FLOOR_RATE, L3_FLOOR_BURST))
        self.floors = {}            # L3 type -> its own floor bucket (at most len(GATED_L3))
        self.win = {}               # bulk: (type, block) -> [minute index, events passed in that minute]
        self.pruned = None
        self.owin = {}              # non-bulk: (L3 type, block) / ("", block) -> [minute index, events passed]
        self.opruned = None
        self.sup = {}               # non-L3 (type, block) -> suppressed count since the last summary
        self.sup3 = {}              # L3 / L4 type -> {block: suppressed count}
        self.l4 = {}                # L4 cap: (type, block) -> [second index, events passed in that second]
        self.l4pruned = None
        self.honey = {}             # RC-70 udp honey cap: bait account -> [minute index, events passed]
        self.hpruned = None
        self.secret = {}            # RC-89 udp secret cap: bait account -> [minute index, events passed]
        self.spruned = None
        self.supu = {}              # RC-70/RC-80: type -> {block: suppressed count} of possibly forged sources (no l3)

    def floor(self, type_, now):
        b = self.floors.get(type_)
        if b is None:
            b = self.floors[type_] = _Bucket(self.floor_rate, self.floor_burst, now)
        return b


class FloodGate:
    """Decoy-side rate gate for logging. allow() is O(1) (dicts + buckets, one lock, no I/O); memory is bounded per
    lane by 2 x GATE_SOURCE_KEYS + GATE_COUNT_KEYS + L4_SOURCE_KEYS + 2 x HONEY_UDP_KEYS
    + len(GATED_L3 | CAPPED_L4) x (L3_COUNT_KEYS + 1) + (udp-born types) x (L3_COUNT_KEYS + 1), plus KNOWN_KEYS for
    the whole gate. `clock` = monotonic seconds
    (buckets, summary cadence); `wall` = epoch seconds (the per-source calendar minute; first/last ts). A wall-clock
    jump only starts a new minute early."""

    def __init__(self, bulk_rate=50, other_rate=100, per_source_min=60, clock=time.monotonic, wall=time.time):
        self.bulk_rate, self.other_rate, self.per_source_min = bulk_rate, other_rate, per_source_min
        self._clock, self._wall = clock, wall
        now = clock()
        self._tcp = _Lane("tcp", bulk_rate, other_rate, now)
        self._udp = _Lane("udp", bulk_rate, other_rate, now)
        self.other_per_source_min = other_rate * OTHER_SHARE_MIN
        self._span = {}             # type -> [first wall ts, last wall ts] of suppressed events
        self._known = {}            # RC-80: source block -> wall ts it was last confirmed (TCP) / admitted / seen
        self._kpruned = None
        self._admit = {c: [None, 0] for c in UDP_CLASSES}   # RC-80/89: class -> [minute, new sources admitted in it]
        self._last = now
        self._lock = threading.Lock()

    @classmethod
    def from_env(cls, environ=None, log=None, clock=time.monotonic, wall=time.time):
        return cls(clock=clock, wall=wall, **gate_env(environ, log))

    def describe(self):
        return (f"flood gate: bulk {self.bulk_rate}/s per decoy and {self.per_source_min}/min per source, "
                f"other {self.other_rate}/s per decoy and {self.other_per_source_min}/min per source "
                f"(UDP and TCP sources budgeted apart), first {L3_FIRST_MIN}/min per L3 type and source always "
                f"logged, L4+ at most {L4_PER_SEC}/s per type and source, at most {UDP_NEW_PER_MIN} new unconfirmed UDP "
                f"sources/min (per traffic class: {'/'.join(UDP_CLASSES)}), bait-account attempts over UDP at most "
                f"{HONEY_UDP_PER_MIN}/min per account, bait secrets from unconfirmed UDP sources at most "
                f"{SECRET_UDP_PER_MIN}/min per account (the rest is summarised and alerted), "
                f"other honeytoken / decoy-health events never gated")

    def lanes(self):
        return (self._tcp, self._udp)

    def allow(self, type_, src=None, udp=False, honey=False, bait=None):
        """-> True when the event may be printed/queued; False = suppressed (counted for sensor.sampled).
        udp: the event was born in a UDP receive loop (forgeable source); honey: it names a bait; bait: the bait
        account it names (the key of the RC-70 udp honey cap)."""
        if not isinstance(type_, str) or type_.startswith("sensor."):
            return True
        if not udp:
            if src:
                with self._lock:                    # RC-80: a TCP-thread source is real: its UDP events get admitted
                    self._remember(src_block(src), self._wall())
        elif type_ not in HEALTH_TYPES:
            blk = src_block(src)
            with self._lock:
                if type_ in SECRET_TYPES:           # RC-89: proof of the secret: per bait account, no admission
                    if not self._is_known(blk):
                        return self._allow_account_udp(self._udp, type_, bait, blk, secret=True)
                elif not self._known_or_admit(blk, udp_class(type_)):   # RC-80: unconfirmed, over the class budget
                    return self._suppress(self._udp, type_, blk, own=True)
        if honey or type_ in UNGATED:
            if udp and (type_ == "honeytoken.attempt" or (honey and type_ not in SECRET_TYPES
                                                          and type_ not in HEALTH_TYPES)):
                with self._lock:
                    return self._allow_account_udp(self._udp, type_, bait, src_block(src))
            return True
        lane = self._udp if udp or type_ in SPOOFABLE_TYPES else self._tcp
        blk = src_block(src)
        with self._lock:
            now = self._clock()
            if type_ in CAPPED_L4:
                return self._allow_l4(lane, type_, blk, now)
            if type_ not in BULK_TYPES:
                return self._allow_other(lane, type_, blk, now)
            key = (type_, blk)
            m = int(self._wall() // 60)
            ent = lane.win.get(key)
            if ent is not None and ent[0] == m and ent[1] >= self.per_source_min:
                return self._suppress(lane, type_, blk)
            if ent is None and len(lane.win) >= GATE_SOURCE_KEYS and not self._prune(lane, m):
                return self._suppress(lane, type_, blk)     # table full of this minute's sources: the new one waits
            if not lane.bulk.take(now):
                return self._suppress(lane, type_, blk)
            if ent is None or ent[0] != m:
                lane.win[key] = [m, 1]
            else:
                ent[1] += 1
            return True

    def _allow_l4(self, lane, type_, blk, now):
        """D-250: at most L4_PER_SEC per (type, block) per second. A key that cannot be tracked (table full of this
        second's keys after one prune) passes: its first event always goes through."""
        sec = int(now)
        key = (type_, blk)
        ent = lane.l4.get(key)
        if ent is None:
            if len(lane.l4) >= L4_SOURCE_KEYS:
                if lane.l4pruned != sec:
                    lane.l4pruned = sec
                    lane.l4 = {k: v for k, v in lane.l4.items() if v[0] == sec}
                if len(lane.l4) >= L4_SOURCE_KEYS:
                    return True
            lane.l4[key] = [sec, 1]
            return True
        if ent[0] != sec:
            ent[0], ent[1] = sec, 1
            return True
        if ent[1] >= L4_PER_SEC:
            return self._suppress(lane, type_, blk)
        ent[1] += 1
        return True

    def _remember(self, blk, now):
        """RC-80: mark blk known at wall time now. -> False when the table is full of unexpired entries (pruned at most
        once per second)."""
        if blk in self._known or len(self._known) < KNOWN_KEYS:
            self._known[blk] = now
            return True
        sec = int(now)
        if self._kpruned != sec:
            self._kpruned = sec
            self._known = {k: t for k, t in self._known.items() if 0 <= now - t < KNOWN_TTL}
        if len(self._known) < KNOWN_KEYS:
            self._known[blk] = now
            return True
        return False

    def _is_known(self, blk):
        """RC-89: blk was confirmed over TCP or admitted in any udp class within KNOWN_TTL (refreshes the entry)."""
        now = self._wall()
        for k in (blk,) + tuple((c, blk) for c in UDP_CLASSES):
            t = self._known.get(k)
            if t is not None and 0 <= now - t < KNOWN_TTL:
                self._known[k] = now
                return True
        return False

    def _known_or_admit(self, blk, cls="auth"):
        """RC-80: a udp-born event of blk may go on when blk is known (confirmed over TCP, or admitted in this traffic
        class (RC-89) within KNOWN_TTL; seen again = known longer) or when this minute's new-source budget of its
        class admits it. An admission is remembered as (class, blk): it does not open the other class."""
        now = self._wall()
        for k in (blk, (cls, blk)):
            t = self._known.get(k)
            if t is not None and 0 <= now - t < KNOWN_TTL:
                self._known[k] = now
                return True
        m = int(now // 60)
        adm = self._admit[cls]
        if adm[0] != m:
            adm[0], adm[1] = m, 0
        if adm[1] >= UDP_NEW_PER_MIN or not self._remember((cls, blk), now):
            return False
        adm[1] += 1
        return True

    def _allow_account_udp(self, lane, type_, bait, blk, secret=False):
        """RC-70: the first HONEY_UDP_PER_MIN events per bait account and (wall) minute pass, whatever the (forged)
        source; the rest is suppressed into the type's own per-source table (sensor.sampled top sources). A full
        account table (only reachable with > HONEY_UDP_KEYS baits) shares one "*" budget.
        RC-89 secret=True: the same for SECRET_TYPES of unconfirmed sources, with a table and cap
        (SECRET_UDP_PER_MIN) of their own, so attempt floods (no secret needed) never use up the secret budget."""
        m = int(self._wall() // 60)
        key = str(bait).lower()[:64] if bait else "-"
        attr, pattr, cap = ("secret", "spruned", SECRET_UDP_PER_MIN) if secret else ("honey", "hpruned",
                                                                                      HONEY_UDP_PER_MIN)
        tab = getattr(lane, attr)
        ent = tab.get(key)
        if ent is None:
            if len(tab) >= HONEY_UDP_KEYS:
                if getattr(lane, pattr) != m:
                    setattr(lane, pattr, m)
                    tab = {k: v for k, v in tab.items() if v[0] == m}
                    setattr(lane, attr, tab)
                if len(tab) >= HONEY_UDP_KEYS:
                    key = "*"
            ent = tab.get(key)
            if ent is None:
                ent = tab[key] = [m, 0]
        if ent[0] != m:
            ent[0], ent[1] = m, 0
        if ent[1] >= cap:
            return self._suppress(lane, type_, blk, own=True)
        ent[1] += 1
        return True

    def _allow_other(self, lane, type_, blk, now):
        """Non-bulk types: (1) L3 type: the first L3_FIRST_MIN per minute per (type, block) pass (the lane's other
        bucket, else the type's own floor bucket); (2) per-source share per minute over all non-bulk types of the
        lane, enforced while its other bucket is below SHARE_BELOW of its burst; (3) the lane's other bucket. A full
        source table falls back to (3)."""
        m = int(self._wall() // 60)
        ent = self._oslot(lane, (type_, blk), m) if type_ in GATED_L3 else None
        share = self._oslot(lane, ("", blk), m)
        if ent is not None and ent[1] < L3_FIRST_MIN and (lane.other.take(now) or lane.floor(type_, now).take(now)):
            ent[1] += 1
            if share is not None:
                share[1] += 1
            return True
        if (share is not None and share[1] >= self.other_per_source_min
                and lane.other.level(now) < lane.other.burst * SHARE_BELOW):
            return self._suppress(lane, type_, blk)
        if not lane.other.take(now):
            return self._suppress(lane, type_, blk)
        if ent is not None:
            ent[1] += 1
        if share is not None:
            share[1] += 1
        return True

    @staticmethod
    def _oslot(lane, key, m):
        """-> this minute's [m, n] entry of key in the lane's non-bulk table (new = [m, 0]); None when the table is
        full of this minute's keys (one O(n) prune per minute at most)."""
        ent = lane.owin.get(key)
        if ent is None:
            if len(lane.owin) >= GATE_SOURCE_KEYS:
                if lane.opruned != m:
                    lane.opruned = m
                    lane.owin = {k: v for k, v in lane.owin.items() if v[0] == m}
                if len(lane.owin) >= GATE_SOURCE_KEYS:
                    return None
            ent = lane.owin[key] = [m, 0]
        elif ent[0] != m:
            ent[0], ent[1] = m, 0
        return ent

    @staticmethod
    def _prune(lane, m):
        if lane.pruned != m:
            lane.pruned = m
            lane.win = {k: v for k, v in lane.win.items() if v[0] == m}
        return len(lane.win) < GATE_SOURCE_KEYS

    def _suppress(self, lane, type_, blk, own=False):
        """own: a possibly forged source (RC-70 bait cap, RC-80 admission): a table of its own, never listed in `l3`."""
        if own or type_ in GATED_L3 or type_ in CAPPED_L4:   # a table per lane and type: no other flood evicts them
            group = lane.supu if own else lane.sup3
            tab = group.get(type_)
            if tab is None:
                tab = group[type_] = {}
            if blk not in tab and len(tab) >= L3_COUNT_KEYS:
                blk = "*"
            tab[blk] = tab.get(blk, 0) + 1
        else:
            key = (type_, blk)
            if key not in lane.sup and len(lane.sup) >= GATE_COUNT_KEYS:
                key = (type_, "*")
            lane.sup[key] = lane.sup.get(key, 0) + 1
        w = self._wall()
        sp = self._span.get(type_)
        if sp is None:
            self._span[type_] = [w, w]
        else:
            sp[1] = w
        return False

    def suppressed(self):
        with self._lock:
            return sum(sum(ln.sup.values()) + sum(sum(t.values()) for t in ln.sup3.values())
                       + sum(sum(t.values()) for t in ln.supu.values()) for ln in self.lanes())

    def drain_summaries(self, now=None, force=False):
        """Every SAMPLE_EVERY s (or force): one `sensor.sampled` data dict per gated type {type, suppressed, first_ts,
        last_ts, top: [[block, n]] <= 8, other}; an L3 type also gets `l3`: its suppressed source blocks, smallest
        counts first (the quiet sources a flooder would push out of `top`), at most SAMPLED_L3. Both lanes are merged
        per type. Possibly forged sources (RC-70 / RC-80 `supu`) count in `top` and `suppressed`, never in `l3`.
        Nothing -> []."""
        with self._lock:
            now = self._clock() if now is None else now
            if not force and now - self._last < SAMPLE_EVERY:
                return []
            self._last = now
            if not any(ln.sup or ln.sup3 or ln.supu for ln in self.lanes()):
                return []
            per, real = {}, {}          # real: type -> {block: n} from the L3/L4 tables only (the `l3` candidates)
            for ln in self.lanes():
                for (t, blk), n in ln.sup.items():
                    d = per.setdefault(t, {})
                    d[blk] = d.get(blk, 0) + n
                for group, l3 in ((ln.sup3, True), (ln.supu, False)):
                    for t, tab in group.items():
                        d = per.setdefault(t, {})
                        r = real.setdefault(t, {}) if l3 else None
                        for blk, n in tab.items():
                            d[blk] = d.get(blk, 0) + n
                            if r is not None:
                                r[blk] = r.get(blk, 0) + n
                ln.sup, ln.sup3, ln.supu = {}, {}, {}
            span, self._span = self._span, {}
        out = []
        for t in sorted(per):
            rows = list(per[t].items())
            total = sum(n for _, n in rows)
            top = sorted((r for r in rows if r[0] != "*"), key=lambda r: (-r[1], r[0]))[:SAMPLED_TOP]
            first, last = span.get(t, (None, None))
            d = {"type": t, "suppressed": total,
                 "first_ts": _wall_iso(first) if first is not None else None,
                 "last_ts": _wall_iso(last) if last is not None else None,
                 "top": [[b, n] for b, n in top], "other": total - sum(n for _, n in top)}
            l3rows = real.get(t)
            if t in GATE_L3 and t not in HONEY_NO_L3 and l3rows:   # RC-70/80: forged sources open no incident
                quiet = sorted((r for r in l3rows.items() if r[0] not in ("*", "-")),
                               key=lambda r: (r[1], r[0]))[:SAMPLED_L3]
                d["l3"] = [[b, n] for b, n in quiet]
            out.append(d)
        return out


def _log(msg):
    print(msg, flush=True)


class Emitter:
    def __init__(self, sensor, role, console_url, key, sensor_ip=None, data_dir="/var/lib/rpot",
                 batch=50, interval=1.0, stdout=True, fingerprint=None, on_version=None, relay_socket=None,
                 queue_max=QUEUE_MAX, retry_window=RETRY_WINDOW, log_max_bytes=None,
                 clock=time.monotonic, sleep=None, start=True, gate=None):
        self.sensor, self.role = sensor, role
        self.console_url = (console_url or "").rstrip("/")
        self.key = key
        self.client = None
        if relay_socket:                       # remote sensor: talk to the relay sidecar over a Unix socket
            from rpot.sensor.relay import UnixClient
            self.client = UnixClient(relay_socket, auth=key)
        elif self.console_url:
            from rpot.common.tlsutil import PinnedClient
            self.client = PinnedClient(self.console_url, fingerprint, auth=key)
        self.on_version = on_version
        self.version = None
        self.last_error = None
        self._seen = {}
        self.sensor_ip = sensor_ip or _local_ip()
        self.q = queue.Queue(maxsize=queue_max)
        self.batch, self.interval, self.stdout = batch, interval, stdout
        self.retry_window = retry_window
        self.log_max = log_max_bytes or undelivered_max_bytes()
        self._clock = clock
        if gate is None:                        # caps from the decoy environment (bounded), logged once at start
            gate = FloodGate.from_env(log=_log, clock=clock)
            if stdout:
                _log(f"[ReD-Pot] {sensor}: {gate.describe()}")
        self.gate = gate
        self._stop = threading.Event()
        self._sleep = sleep or self._stop.wait
        try:
            os.makedirs(data_dir, exist_ok=True)
        except OSError as e:                    # disk problems never stop the decoy
            self.last_error = f"{type(e).__name__}: {e}"[:200]
        self.local_log = os.path.join(data_dir, f"undelivered-{sensor}.jsonl")
        self._lock = threading.Lock()           # local log + undelivered counters (emit() may write too)
        self.undelivered, self._first_ts, self._last_ts = 0, None, None
        self._pending = None                    # in-flight batch being retried in memory
        self._carry = None                      # an event that did not fit the last batch: it leads the next one
        self._fail_since = None                 # clock() of the first failed POST of this batch
        self._backoff = 0.0
        self.down = False                       # retry window expired: everything goes to the local log
        self._next_probe = 0.0
        self._recovered = False                 # reconnect seen → next delivered POST carries sensor.gap
        self._last_gap = None
        self._last_hb = None
        self.thread = threading.Thread(target=self._run, name="emitter", daemon=True)
        if start:
            self.thread.start()

    # -- public ---------------------------------------------------------------
    def emit(self, type_, src=None, dst_port=None, proto=None, session=None, **data):
        ev = {
            "ts": now_iso(), "sensor": self.sensor, "role": self.role, "sensor_ip": self.sensor_ip,
            "src_ip": norm_ip(src[0]) if src else None, "src_port": src[1] if src else None,
            "dst_port": dst_port, "proto": proto, "type": type_, "session": session,
            "data": clean({k: v for k, v in data.items() if v is not None}),
        }
        if type_ == "tcp.connect" and src and self._dup(src[0], dst_port):
            return ev
        honey = bool(data.get("honey") or data.get("bait"))     # names a bait: never gated (RC-58) except over UDP
        udp = in_udp_thread()
        if (honey or type_ in HONEY_TYPES) and isinstance(ev["data"], dict):
            ev["data"]["transport"] = "udp" if udp else "tcp"   # RC-70: the console caps only possibly forged ones
        if not self.gate.allow(type_, ev["src_ip"], udp=udp, honey=honey,
                               bait=data.get("token") or data.get("username")):   # over a cap: counted only
            return ev
        if self.stdout:
            print(json.dumps(ev, ensure_ascii=False), flush=True)
        try:
            self.q.put_nowait(ev)
        except queue.Full:                      # memory cap reached: never grow, keep it locally instead
            self._log_local([ev])
        return ev

    def _dup(self, ip, port, window=60):
        """Connection floods: report a bare TCP connect once per source+port per minute."""
        now = time.time()
        k = (ip, port)
        if now - self._seen.get(k, 0) < window:
            return True
        self._seen[k] = now
        if len(self._seen) > 20000:
            self._seen = {kk: t for kk, t in self._seen.items() if now - t < window}
        return False

    def close(self, timeout=5):
        self._stop.set()
        if self.thread.is_alive():
            self.thread.join(timeout)

    # -- internals ------------------------------------------------------------
    def _run(self):
        while not self._stop.is_set() or not self.q.empty() or self._pending or self._carry is not None:
            try:
                self._step()
            except Exception as e:                      # never let the sender thread die
                self.last_error = f"{type(e).__name__}: {e}"[:200]
                self._stop.wait(1)

    @staticmethod
    def _cost(ev):
        """Bytes one event adds to a POST body (default separators and ASCII escapes: never less than the client's
        compact encoding)."""
        try:
            return len(json.dumps(ev)) + 2
        except (TypeError, ValueError):
            return DRAIN_MAX_BYTES

    def _drain(self, block):
        """The next batch, in queue order. The first event is sent as soon as it arrives (never held for a fuller
        batch); while more are queued the batch keeps taking them, without waiting, up to DRAIN_MAX_EVENTS events /
        DRAIN_MAX_BYTES of body. An event that would pass the byte cap is carried over and leads the next batch:
        order kept, nothing dropped. A single event larger than the cap still goes alone."""
        items = []
        cap = DRAIN_MAX_BYTES - _DRAIN_RESERVE
        limit = max(self.batch, DRAIN_MAX_EVENTS)
        try:
            if self._carry is not None:
                first, self._carry = self._carry, None
            else:
                first = self.q.get(timeout=self.interval) if block else self.q.get_nowait()
            items.append(first)
            size = self._cost(first)
            while len(items) < limit:
                ev = self.q.get_nowait()
                c = self._cost(ev)
                if size + c > cap:
                    self._carry = ev
                    break
                items.append(ev)
                size += c
        except queue.Empty:
            pass
        return items

    def _drain_all(self):
        items = []
        if self._carry is not None:
            items.append(self._carry)
            self._carry = None
        while True:
            try:
                items.append(self.q.get_nowait())
            except queue.Empty:
                return items

    def _heartbeat_due(self):
        now = self._clock()
        if self._last_hb is None or now - self._last_hb > 25 + (hash(self.sensor) % 10):   # jitter: no fixed rhythm
            self._last_hb = now
            return True
        return False

    def _sampled(self, force=False):
        """The due `sensor.sampled` summaries (counts of gated events) as full events."""
        return [{"ts": now_iso(), "sensor": self.sensor, "role": self.role, "sensor_ip": self.sensor_ip,
                 "type": SAMPLED, "data": d} for d in self.gate.drain_summaries(self._clock(), force=force)]

    def _heartbeat(self):
        return {"ts": now_iso(), "sensor": self.sensor, "role": self.role,
                "sensor_ip": self.sensor_ip, "type": HEARTBEAT, "data": {}}

    def _step(self):
        """One send cycle. Normal: queue → POST. Failing: retry the same batch (≤ retry_window).
        Down: queue → local log, probe the manager with a bare heartbeat until it answers."""
        if self.down:
            return self._step_down()
        if self._pending is not None:
            items = self._pending
        else:
            items = self._drain(block=True)
            if self._heartbeat_due():
                items.append(self._heartbeat())
            items += self._sampled(force=self._stop.is_set())
        gap = self._gap_event()
        if not items and not (gap and self._recovered):    # after a reconnect the gap note goes out at once
            return
        if self._post(([gap] if gap else []) + items):
            if gap:
                self._gap_sent(gap)
            self._pending, self._fail_since, self._backoff = None, None, 0.0
            return
        now = self._clock()
        if self._fail_since is None:
            self._fail_since = now
        self._pending = [e for e in items if e.get("type") != HEARTBEAT]    # heartbeats are not retried
        left = self.retry_window - (now - self._fail_since)
        if left > 0 and not self._stop.is_set() and self._pending:
            self._backoff = min(max(self._backoff * 2, 1.0), 10.0)
            self._sleep(min(self._backoff, left))
            return
        if self._pending:                       # window over (or shutting down): batch + queue → local log
            self._log_local(self._pending + self._drain_all())
            self.down = True
            self._backoff = 0.0
            self._next_probe = self._clock()
        self._pending, self._fail_since = None, None

    def _step_down(self):
        items = self._drain(block=True)        # gate summaries wait in the gate (bounded) until the manager is back
        if items:                               # emitted during the outage → local log only, never sent
            self._log_local(items)
        if self._stop.is_set():
            return
        now = self._clock()
        if now < self._next_probe:
            return
        self._last_hb = now
        if self._post([self._heartbeat()]):
            self._log_local(self._drain_all())  # queued before the manager answered = outage events
            self.down, self._recovered, self._backoff = False, True, 0.0
        else:
            self._backoff = min(max(self._backoff * 2, 2.0), 30.0)
            self._next_probe = now + self._backoff

    def _gap_event(self):
        """One counts-only `sensor.gap` after a reconnect (or at most once a minute for queue overflow
        while connected). No event content: number undelivered + first/last event timestamp."""
        with self._lock:
            if not self.undelivered:
                return None
            if not self._recovered and self._last_gap is not None and self._clock() - self._last_gap < self.retry_window:
                return None
            n, first, last = self.undelivered, self._first_ts, self._last_ts
        return {"ts": now_iso(), "sensor": self.sensor, "role": self.role, "sensor_ip": self.sensor_ip,
                "type": GAP, "data": {"undelivered": n, "first_ts": first, "last_ts": last}}

    def _gap_sent(self, gap):
        with self._lock:
            self.undelivered -= gap["data"]["undelivered"]
            if self.undelivered <= 0:
                self.undelivered, self._first_ts, self._last_ts = 0, None, None
            else:                               # overflow logged during the POST: report it next time
                self._first_ts = self._last_ts
            self._recovered = False
            self._last_gap = self._clock()

    def _post(self, items):
        if not self.client:
            return False
        try:
            status, res = self.client.request("POST", "/api/ingest", {"events": items})
        except Exception as e:                      # includes PinError (wrong manager certificate)
            self.last_error = f"{type(e).__name__}: {e}"[:200]
            return False
        if status != 200:
            self.last_error = f"HTTP {status}"
            return False
        ref = res.get("refused") if isinstance(res, dict) else None
        if isinstance(ref, list) and ref:       # manager disk full (RC-58): what it did not take stays local (D-9)
            keep = sorted({i for i in ref if isinstance(i, int) and not isinstance(i, bool) and 0 <= i < len(items)})
            self._log_local([items[i] for i in keep])
        v = (res or {}).get("version") if isinstance(res, dict) else None
        if v and v != self.version:
            old, self.version = self.version, v
            if old is not None and self.on_version:
                try:
                    self.on_version(v)
                except Exception:
                    pass
        return True

    # -- local undelivered log (write-only; this code never reads it back) -----
    # O_RDWR only so _rotate can copy the newest tail of the same inode; nothing is ever parsed or sent
    _OPEN = os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    _TMP = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)

    @staticmethod
    def _open_regular(path, flags):
        """O_NOFOLLOW refuses a symlink, O_NONBLOCK keeps a FIFO from hanging the sender;
        anything that is not a regular file (FIFO, device, socket) is refused after fstat."""
        fd = os.open(path, flags, 0o600)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError(f"{path}: not a regular file — refused")
            if stat.S_IMODE(st.st_mode) != 0o600:
                os.fchmod(fd, 0o600)
            return fd, st
        except BaseException:
            os.close(fd)
            raise

    @staticmethod
    def _write_all(fd, data):
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            view = view[n:]

    def _log_local(self, items):
        items = [e for e in items if isinstance(e, dict) and e.get("type") not in _NOT_LOGGED]
        if not items:
            return
        data = b"".join(json.dumps(e, ensure_ascii=False).encode() + b"\n" for e in items)
        with self._lock:
            ts = [str(e.get("ts")) for e in items if e.get("ts")]
            self.undelivered += len(items)
            if ts:
                self._first_ts = min([self._first_ts] + ts) if self._first_ts else min(ts)
                self._last_ts = max([self._last_ts] + ts) if self._last_ts else max(ts)
            try:
                self._append(data)
            except OSError as e:                # disk full, refused path … — the decoy keeps running
                self.last_error = f"local log: {type(e).__name__}: {e}"[:200]

    def _append(self, data):
        half = self.log_max // 2
        if len(data) > half:                    # one huge batch: keep only its newest lines
            data = data[-half:].split(b"\n", 1)[-1]
        fd, st = self._open_regular(self.local_log, self._OPEN)
        try:
            if st.st_size + len(data) > self.log_max:
                fd = self._rotate(fd, st, half - len(data))
            self._write_all(fd, data)
        finally:
            os.close(fd)

    def _rotate(self, fd, st, keep):
        """Cap reached: keep the newest `keep` bytes (whole lines) via an O_EXCL temp file + os.replace.
        Returns an fd for appending to the new file; on failure the old file is left as it was."""
        keep = max(0, min(keep, st.st_size))
        tail = os.pread(fd, keep, st.st_size - keep) if keep else b""
        if keep < st.st_size:
            tail = tail.split(b"\n", 1)[-1] if b"\n" in tail else b""
        d, base = os.path.split(self.local_log)
        tmp = os.path.join(d, f".{base}.{uuid.uuid4().hex[:8]}.tmp")
        tfd, _ = self._open_regular(tmp, self._TMP)
        try:
            self._write_all(tfd, tail)
            os.replace(tmp, self.local_log)
        except BaseException:
            os.close(tfd)
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        os.close(fd)
        return tfd


def _local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"
