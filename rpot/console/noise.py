"""Console-side public-noise gate and low-disk states.

Public noise (D-232 Q2a): on an internet-facing decoy, every internet scanner produces events. An event is NOISE when
  * its decoy is internet-facing (Fleet.exposed_names()),
  * its source is public (not is_internal), not allow-listed and not taken from a proxy header (a claimed source is
    treated as a normal event),
  * its level is <= noise.max_level (1..2, default 2), its type is not GATE_EXEMPT and it is not synthetic.
Classification runs after the scorer's escalations, so scan.detected / auth.bruteforce / http.bruteforce are still
raised from noise (they are L3: never noise). Noise opens no incident, writes no host row and no alert. It is counted
in the rollups (ru_hour noise=1, pair tables: the world map keeps the sources). A row is stored only for the first
noise.sample_per_hour per (decoy, type, hour), and for the first event of each source per (decoy, type, hour) up to
noise.sources_per_hour sources; the rest is counted only. The sample state lives in writer memory, bounded
(STATE_SOURCES_MAX tracked sources, STATE_KEYS_MAX keys) and reset at each new hour. LAN decoys are unchanged.

Low disk (D-232 Q4a): Disk.check() reads statvfs of the data volume (every CHECK_EVERY s from a console thread):
  free < max(5 %, 1 GiB)    -> "low1": L0-L2 non-honeytoken events are counted, not stored as rows (answer 200);
                               RC-58: a source without a host row gets an incident / host row only for the first event
                               per (decoy, type, /24 or /64) per hour, at most LOW1_NEW_PER_HOUR per decoy per hour,
                               and L3 rows are capped at LOW1_L3_ROWS_PER_HOUR per decoy per hour (over: counted);
                               an event of a source over the new-source caps is counted in ru_hour only (no map
                               pair row: forged sources would add one each)
  free < max(2 %, 256 MiB)  -> "low2": only L4+, honeytoken, bait and decoy-health events are taken (L4+ rows capped
                               at LOW2_L4_PER_MIN per decoy, type and source per minute; honeytoken.used / canary.hit
                               rows are never capped); the rest of a batch is answered as `refused` (its indexes) and
                               the decoy keeps it in its undelivered log (D-9)
  free < max(0.5 %, 64 MiB) -> "stop" (RC-70, hard floor): /api/ingest answers 503 to everything, so the volume never
                               reaches 0 bytes free (SQLite would fail every write, and Docker / journald / the OS on
                               the same file system with it). Decoys retry for 60 s, then keep their events in their
                               undelivered log (D-9). Only the state-change incident is written.
RC-70 (security review 1.0.2 re-check N-M1): in low1 / low2 a possibly forged honeytoken event (honeytoken.attempt or
a bait-flagged event that is not proof of the secret, not marked transport=tcp by its decoy) from a source without a
host row opens an incident / host row only within new_source(pool="honey"): its own LOW_HONEY_NEW_PER_HOUR budget per
decoy, so a forged bait flood cannot use up the budget of other types, nor the other way round.
A state is left only with HYSTERESIS (1 % of the volume) more free space. Each state change calls on_change(old, new).
While the state is not "ok" the volume is checked every LOW_CHECK_EVERY s instead of CHECK_EVERY.
Growth bound in a low state: the decoy FloodGate caps what one decoy can send (rpot.common.events); LowDiskCaps caps
what of it becomes new rows here, per decoy and hour, whatever the source addresses.
"""
import ipaddress
import os
import threading
import time

from rpot.common.config import noise_config, public_min_level

GATE_EXEMPT = frozenset({"honeytoken.used", "honeytoken.attempt", "canary.hit", "auth.success"})
HONEY_TYPES = frozenset({"honeytoken.used", "honeytoken.attempt", "canary.hit"})
SECRET_TYPES = frozenset({"honeytoken.used", "canary.hit", "auth.success"})   # proof of the secret: never capped
UNCAPPED_HONEY = HONEY_TYPES & SECRET_TYPES         # low2: rows never capped (honeytoken.used, canary.hit)
HEALTH_TYPES = frozenset({"conn.flood", "resource.exhaustion", "smb.pipe_flood"})   # = rpot.common.events (a test)
STATE_KEYS_MAX = 50_000         # (decoy, type) sample keys per hour
STATE_SOURCES_MAX = 50_000      # tracked (decoy, type, source) entries per hour

GIB = 1 << 30
LOW1 = (0.05, 1 * GIB)
LOW2 = (0.02, 256 << 20)
STOP = (0.005, 64 << 20)        # RC-70 hard floor (see the module doc)
STATES = ("ok", "low1", "low2", "stop")     # best to worst
HYSTERESIS = 0.01
CHECK_EVERY = 60.0
LOW_CHECK_EVERY = 5.0           # a low state: check more often, so the stop floor is seen before the volume is full
LOW1_NEW_PER_HOUR = 200         # low1: new sources (incident + host row) per decoy per hour
LOW1_L3_ROWS_PER_HOUR = 5000    # low1: L3 event rows per decoy per hour (over: counted in the rollups)
LOW2_L4_PER_MIN = 30            # low2: L4+ event rows per (decoy, type, source) per minute (honeytoken.used /
                                # canary.hit: all)
LOW_HONEY_NEW_PER_HOUR = 100    # low1/low2 (RC-70): new sources of possibly forged honeytoken events per decoy per hour
LOWDISK_KEYS_MAX = 50_000       # LowDiskCaps state entries (reset every hour; full -> no new admissions)


class Gate:
    """classify(ev, lvl, allow) -> "normal" | "row" (noise, stored as a sample row) | "count" (noise, counted only)."""

    def __init__(self, cfg, fleet, is_internal, clock=time.time, log=print):
        self.cfg, self.fleet, self.is_internal, self.clock = cfg, fleet, is_internal, clock
        self.log = log
        self._hour, self._keys, self._n = None, {}, 0
        self._problems_logged = set()

    SETTINGS_TTL = 60.0

    def settings(self):
        now = time.monotonic()
        c = getattr(self, "_cached", None)
        if c is not None and now - c[0] < self.SETTINGS_TTL:
            return c[1]
        s, problems = noise_config(self.cfg)
        self._cached = (now, s)
        for p in problems:
            if p not in self._problems_logged and len(self._problems_logged) < 64:
                self._problems_logged.add(p)
                self.log(f"[ReD-Pot manager] rpot.json {p}", flush=True)
        return s

    def public_min_level(self):
        lvl, problems = public_min_level(self.cfg)
        for p in problems:
            if p not in self._problems_logged and len(self._problems_logged) < 64:
                self._problems_logged.add(p)
                self.log(f"[ReD-Pot manager] rpot.json {p}", flush=True)
        return lvl

    def public_event(self, ev):
        """A source address seen directly (not from a proxy header), public, on an internet-facing decoy."""
        src = ev.get("src_ip")
        return bool(src) and ev.get("src_via_proxy") is not True and not self.is_internal(src) \
            and ev.get("sensor") in self.fleet.exposed_names()

    def classify(self, ev, lvl, allow=False):
        s = self.settings()
        if not s.get("enabled") or allow or lvl > s["max_level"]:
            return "normal"
        t = ev.get("type")
        if not isinstance(t, str) or t in GATE_EXEMPT or t.startswith("sensor.") or (ev.get("data") or {}).get("synthetic"):
            return "normal"
        if not self.public_event(ev):
            return "normal"
        return "row" if self._sample(ev.get("sensor"), t, ev.get("src_ip"), ev.get("ts"), s) else "count"

    def _sample(self, decoy, t, src, ts, s):
        h = int(self.clock() // 3600)
        if h != self._hour:                     # a new hour: every sample starts again
            self._hour, self._keys, self._n = h, {}, 0
        k = (decoy, t)
        st = self._keys.get(k)
        if st is None:
            if len(self._keys) >= STATE_KEYS_MAX:
                return False
            st = self._keys[k] = [0, set()]
        new_src = src not in st[1]
        tracked = False
        if new_src and len(st[1]) < s["sources_per_hour"] and self._n < STATE_SOURCES_MAX:
            st[1].add(src)
            self._n += 1
            tracked = True
        if st[0] < s["sample_per_hour"] or tracked:
            st[0] += 1
            return True
        return False


class Disk:
    """Free-space state of the data volume: "ok" | "low1" | "low2" | "stop" (see the module doc)."""

    def __init__(self, path, on_change=None, statvfs=os.statvfs, log=print):
        self.path, self.on_change, self._statvfs, self.log = path, on_change, statvfs, log
        self._state = "ok"
        self.free = self.total = None
        self._lock = threading.Lock()

    def state(self):
        return self._state

    @staticmethod
    def _limit(total, rule):
        return max(total * rule[0], rule[1])

    def check(self):
        """Read statvfs once and move between states. -> the new state."""
        try:
            v = self._statvfs(self.path)
        except OSError:
            return self._state
        free, total = v.f_bavail * v.f_frsize, v.f_blocks * v.f_frsize
        with self._lock:
            self.free, self.total = free, total
            old, hyst = self._state, total * HYSTERESIS
            # limit below which a state is entered: low1, low2, stop (STATES[1:])
            lim = [self._limit(total, LOW1), self._limit(total, LOW2), self._limit(total, STOP)]
            raw = sum(1 for x in lim if free < x)           # 0 ok .. 3 stop, from the free space alone
            r = STATES.index(old) if old in STATES else 0
            if raw >= r:                                    # worse (or the same): at once
                r = raw
            else:                                           # better: one state at a time, each with hysteresis
                while r > raw and free >= lim[r - 1] + hyst:
                    r -= 1
            new = STATES[r]
            self._state = new
        if new != old and self.on_change:
            try:
                self.on_change(old, new, free, total)
            except Exception as e:                      # noqa: BLE001 - the state is kept; the note is best effort
                self.log(f"[ReD-Pot manager] disk state note failed ({type(e).__name__})", flush=True)
        return new

    def run(self, every=CHECK_EVERY, stop=None):
        while stop is None or not stop.is_set():
            st = self.check()
            time.sleep(every if st == "ok" else min(every, LOW_CHECK_EVERY))


def prefix(ip):
    """IPv4 /24 or IPv6 /64 of an address (the address itself when it does not parse)."""
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return str(ip)[:64]
    return str(ipaddress.ip_network((a, 24 if a.version == 4 else 64), strict=False))


class LowDiskCaps:
    """Writer-memory caps used while the disk is low (see the module doc). Bounded: at most LOWDISK_KEYS_MAX entries,
    all dropped at each new hour."""

    def __init__(self, clock=time.time):
        self.clock = clock
        self._hour, self._new, self._seen, self._rows, self._l4 = None, {}, set(), {}, {}

    def _tick(self):
        h = int(self.clock() // 3600)
        if h != self._hour:
            self._hour, self._new, self._seen, self._rows, self._l4 = h, {}, set(), {}, {}

    def _full(self):
        return len(self._seen) + len(self._l4) + len(self._new) + len(self._rows) >= LOWDISK_KEYS_MAX

    def new_source(self, decoy, t, src, pool=None):
        """low1: may this event of a source without a host row open an incident / host row? The first one per
        (decoy, type, /24 or /64) per hour, at most LOW1_NEW_PER_HOUR per decoy per hour. pool="honey" (RC-70):
        possibly forged honeytoken events, a budget of their own (LOW_HONEY_NEW_PER_HOUR per decoy per hour)."""
        self._tick()
        k = (decoy, t, prefix(src))
        b = decoy if pool is None else (decoy, pool)
        cap = LOW1_NEW_PER_HOUR if pool is None else LOW_HONEY_NEW_PER_HOUR
        if k in self._seen or self._new.get(b, 0) >= cap or self._full():
            return False
        self._seen.add(k)
        self._new[b] = self._new.get(b, 0) + 1
        return True

    def l3_row(self, decoy):
        """low1: may this L3 event be stored as a row? LOW1_L3_ROWS_PER_HOUR per decoy per hour."""
        self._tick()
        n = self._rows.get(decoy, 0)
        if n >= LOW1_L3_ROWS_PER_HOUR or (n == 0 and self._full()):
            return False
        self._rows[decoy] = n + 1
        return True

    def l4_row(self, decoy, t, src):
        """low2: may this L4+ event be stored as a row? LOW2_L4_PER_MIN per (decoy, type, source) per minute."""
        self._tick()
        k = (decoy, t, src, int(self.clock() // 60))
        n = self._l4.get(k, 0)
        if n >= LOW2_L4_PER_MIN or (n == 0 and self._full()):
            return False
        self._l4[k] = n + 1
        return True

