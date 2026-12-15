"""RC-80 (QA N-2, D-287): RC-70 capped only the honeytoken.attempt events of forged-source UDP Kerberos. Every other
event a decoy creates from a UDP packet (kerberos.as_req / tgs_req, auth.failed, CLDAP, DNS, NBNS, NTP, ...) still
reached the console one per forged source: 80 spoofed AS-REQs gave 55 incidents, 60 host rows and 65 alert lines.

Now the decoy FloodGate admits at most UDP_NEW_PER_MIN new UNCONFIRMED UDP source blocks per decoy and minute. A
source is confirmed for KNOWN_TTL s by a TCP-thread event of it on this decoy (a finished handshake) or by its
admission; everything else is counted in sensor.sampled (top sources, no `l3`: no incident per forged address)."""
import os
import random
import struct
import sys
import tempfile
import threading
import time
import unittest

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rpot import baits as B  # noqa: E402
from rpot.common import events as E  # noqa: E402
from rpot.common.config import TokenIndex, load_roles, sensor_token_view, zone_view  # noqa: E402
from rpot.sensor.base import Ctx  # noqa: E402
from test_rc48_noise import Base, count, gate  # noqa: E402

ATT = "203.0.113.9"                         # a real attacker
MINUTE = 1_700_000_040.0                    # a wall-clock minute boundary (1_700_000_040 / 60 is whole)
BAIT = "svc_print"


def run_udp(fn):
    """Run fn() in a thread marked like a serve_udp receive loop."""
    err = []

    def go():
        E.mark_udp_thread()
        try:
            fn()
        except BaseException as e:          # noqa: BLE001 - re-raised in the test thread
            err.append(e)
    t = threading.Thread(target=go)
    t.start()
    t.join(120)
    if err:
        raise err[0]


def drain(em):
    out = []
    while not em.q.empty():
        out.append(em.q.get_nowait())
    return out


def at_minute(w, c=None):
    w.t = MINUTE
    if c is not None:
        c.t += 61                           # the summary cadence (monotonic) is due again


class TestGateAdmission(unittest.TestCase):
    def test_new_unconfirmed_sources_per_minute_all_udp_types(self):
        """Forged sources over every UDP-born type share one budget per traffic class (RC-89: "disc" DNS/CLDAP/NBNS/
        NTP, "auth" the rest): UDP_NEW_PER_MIN new sources per minute and class; each admitted source keeps passing
        (normal udp-lane budgets) in its class for the rest of the flood."""
        g, c, w = gate()
        at_minute(w)
        types = ["kerberos.as_req", "kerberos.tgs_req", "kerberos.enum", "auth.failed", "proto.interaction",
                 "dns.query", "dns.version", "dns.axfr", "cldap.ping", "nbns.query", "ntp.query"]
        passed_src = {}
        for i in range(2000):
            src = f"198.51.{i // 250}.{i % 250 + 1}"
            if g.allow(types[i % len(types)], src, udp=True):
                passed_src[src] = types[i % len(types)]
            w.t += 0.02                     # 40 s: one minute
        self.assertEqual(len(passed_src), len(E.UDP_CLASSES) * E.UDP_NEW_PER_MIN)
        for cls in E.UDP_CLASSES:
            self.assertEqual(sum(E.udp_class(t) == cls for t in passed_src.values()), E.UDP_NEW_PER_MIN)
        self.assertTrue(all(g.allow(t, s, udp=True) for s, t in passed_src.items()))   # admitted = known
        self.assertEqual(g.suppressed(), 2000 - len(E.UDP_CLASSES) * E.UDP_NEW_PER_MIN)
        w.t = MINUTE + 60                   # next minute: a new budget
        self.assertTrue(g.allow("dns.query", "192.0.2.77", udp=True))

    def test_tcp_confirmed_source_is_never_capped_by_admission(self):
        """A source this decoy saw over TCP (any TCP-thread event) passes over UDP even with the budget used up;
        the confirmation lasts KNOWN_TTL s after its last event."""
        g, c, w = gate()
        at_minute(w)
        for i in range(100):
            g.allow("kerberos.as_req", f"198.51.100.{i + 1}", udp=True)
        self.assertFalse(g.allow("kerberos.as_req", ATT, udp=True))          # unknown, budget gone
        self.assertTrue(g.allow("tcp.connect", ATT))                        # TCP 88 handshake
        self.assertTrue(all(g.allow("kerberos.as_req", ATT, udp=True) for _ in range(20)))
        self.assertTrue(g.allow("honeytoken.used", ATT, udp=True, bait="tok1"))
        w.t += E.KNOWN_TTL + 1              # quiet for longer than the TTL: unknown again
        for i in range(10):
            g.allow("kerberos.as_req", f"198.51.101.{i + 1}", udp=True)
        self.assertFalse(g.allow("kerberos.as_req", ATT, udp=True))

    def test_tcp_events_unchanged(self):
        """The TCP path does not depend on the UDP budget: a forged flood uses none of it."""
        g, c, w = gate()
        at_minute(w)
        for i in range(5000):
            g.allow("kerberos.as_req", f"10.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}", udp=True)
        self.assertEqual(sum(g.allow("kerberos.as_req", ATT) for _ in range(E.L3_FIRST_MIN)), E.L3_FIRST_MIN)
        self.assertTrue(all(g.allow("honeytoken.attempt", ATT, bait="tok1") for _ in range(500)))
        self.assertTrue(all(g.allow(t, ATT) for t in ("honeytoken.used", "auth.success", "canary.hit")))
        self.assertFalse(g._tcp.sup or g._tcp.sup3 or g._tcp.supu)

    def test_secret_and_health_types_over_udp(self):
        """RC-89 (pentest P-1): honeytoken.used / auth.success born in a UDP thread from an unconfirmed source skip the
        admission (a flood must not hide a real secret use) and are capped per bait account instead
        (SECRET_UDP_PER_MIN, tests/test_rc89_udp_secrets.py); decoy-health and sensor.* are never gated."""
        g, c, w = gate()
        at_minute(w)
        for i in range(50):
            g.allow("kerberos.as_req", f"198.51.101.{i + 1}", udp=True)             # the admission budget is gone
        ok = sum(g.allow("honeytoken.used", f"198.51.100.{i + 1}", udp=True, bait="tok1") for i in range(50))
        self.assertEqual(ok, E.SECRET_UDP_PER_MIN)
        self.assertTrue(g.allow("auth.success", "198.51.100.200", udp=True))
        self.assertTrue(all(g.allow("conn.flood", f"198.51.102.{i}", udp=True) for i in range(1, 50)))
        self.assertTrue(g.allow("sensor.error", "198.51.103.1", udp=True))

    def test_summary_has_no_l3_for_forged_but_keeps_it_for_known_sources(self):
        """Suppressed forged sources show in `top` only; an L3 suppression of a known (admitted / confirmed) source
        still lists it in `l3` (RC-58: the console extends that source's incident)."""
        g, c, w = gate()
        at_minute(w)
        g.allow("tcp.connect", ATT)
        for i in range(300):
            g.allow("kerberos.as_req", f"198.51.100.{i % 250 + 1}", udp=True)
        for _ in range(12000):                               # a real source over its own share (udp lane)
            g.allow("kerberos.as_req", ATT, udp=True)
        out = {d["type"]: d for d in g.drain_summaries(force=True)}
        d = out["kerberos.as_req"]
        self.assertEqual([b for b, _ in d["l3"]], [ATT])
        self.assertEqual(d["top"][0][0], ATT)
        self.assertEqual(g.suppressed(), 0)                  # drained: counters are reset
        g2, c2, w2 = gate()
        at_minute(w2)
        for i in range(300):
            g2.allow("cldap.ping", f"198.51.100.{i % 250 + 1}", udp=True)
            g2.allow("kerberos.as_req", f"198.51.101.{i % 250 + 1}", udp=True)
        for d in g2.drain_summaries(force=True):
            self.assertNotIn("l3", d)
            self.assertEqual(len(d["top"]), E.SAMPLED_TOP)

    def test_known_table_bounded(self):
        g, c, w = gate()
        at_minute(w)
        for i in range(E.KNOWN_KEYS + 5000):              # real TCP sources fill the table
            g.allow("tcp.connect", f"10.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}")
        self.assertLessEqual(len(g._known), E.KNOWN_KEYS)
        self.assertFalse(g.allow("dns.query", "198.51.100.1", udp=True))   # full of live entries: not admitted
        w.t += E.KNOWN_TTL + 1                            # all expired: pruned, admission works again
        self.assertTrue(g.allow("dns.query", "198.51.100.1", udp=True))
        self.assertLessEqual(len(g._known), E.KNOWN_KEYS)

    def test_describe_mentions_the_cap(self):
        g, c, w = gate()
        self.assertIn(f"at most {E.UDP_NEW_PER_MIN} new unconfirmed UDP sources/min (per traffic class", g.describe())


def as_req(user, realm):
    """A Kerberos AS-REQ without pre-authentication (the QA flood packet, rc70flood.py)."""
    import datetime
    from impacket.krb5 import constants
    from impacket.krb5.asn1 import AS_REQ, seq_set, seq_set_iter
    from impacket.krb5.types import KerberosTime, Principal
    from pyasn1.codec.der import encoder
    from pyasn1.type.univ import noValue
    r = AS_REQ()
    r["pvno"] = 5
    r["msg-type"] = int(constants.ApplicationTagNumbers.AS_REQ.value)
    r["padata"] = noValue
    b = seq_set(r, "req-body")
    b["kdc-options"] = constants.encodeFlags([constants.KDCOptions.forwardable.value,
                                              constants.KDCOptions.renewable.value])
    seq_set(b, "cname", Principal(user, type=constants.PrincipalNameType.NT_PRINCIPAL.value).components_to_asn1)
    seq_set(b, "sname", Principal("krbtgt/" + realm,
                                  type=constants.PrincipalNameType.NT_PRINCIPAL.value).components_to_asn1)
    b["realm"] = realm
    t = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)
    b["till"] = KerberosTime.to_asn1(t)
    b["rtime"] = KerberosTime.to_asn1(t)
    b["nonce"] = random.getrandbits(31)
    seq_set_iter(b, "etype", (int(constants.EncryptionTypes.aes256_cts_hmac_sha1_96.value),
                              int(constants.EncryptionTypes.rc4_hmac.value)))
    return encoder.encode(r)


class TestForgedKerberosFloodEndToEnd(Base):
    """The QA reproduction: 80 forged-source UDP AS-REQs (no pre-auth, a bait account) from 192.168.56.150-.229,
    one every 0.5 s, through the real KDC, Emitter and FloodGate, then the console Engine."""

    def setUp(self):
        super().setUp()
        pytest.importorskip("impacket")
        co = B.make_persona("corp.ararat.am", "bank", seed=3)
        co["token_salt"] = "s4lt"
        sensors = [{"name": "DC01", "role": "windows-domain-controller", "ip": "10.9.0.10"}]
        tokens = B.generate({"company": co, "console": {}, "sensors": sensors}, os.path.join(self.tmp.name, "baits"))
        cfg = {"company": co, "tokens": sensor_token_view(tokens, "s4lt", "windows-domain-controller"),
               "sensors": sensors, **zone_view(sensors)}
        self.g, self.c, self.w = gate()
        at_minute(self.w)
        d = os.path.join(self.tmp.name, "dc-data")
        os.makedirs(d)
        # sensor name FS01: a decoy the console config knows (the engine test config has no DC)
        self.dem = E.Emitter("FS01", "windows-domain-controller", None, None, sensor_ip="172.30.0.21", data_dir=d,
                             stdout=False, start=False, gate=self.g, clock=self.c)
        ctx = Ctx(cfg, sensors[0], load_roles()["windows-domain-controller"], self.dem, TokenIndex(cfg),
                  os.path.join(self.tmp.name, "baits", "DC01"), d)
        from rpot.sensor.services.kerberos import KDC
        self.kdc = KDC(ctx)
        self.realm = self.kdc.realm
        self.assertIsNotNone(self.kdc._bait(BAIT))

    def flood(self, n=80, first=150, step=0.5):
        def go():
            for i in range(n):
                self.kdc.handle(as_req(BAIT, self.realm), (f"192.168.56.{first + i}", 40000 + i), 88, "kerberos",
                                udp=True)
                self.w.t += step
        run_udp(go)

    def ingest(self, evs):
        self.e.ingest(evs)

    def forged_rows(self):
        db = self.e.db
        like = "192.168.56.%"
        return (count(db, "SELECT COUNT(*) FROM incidents WHERE src_ip LIKE ?", like),
                count(db, "SELECT COUNT(*) FROM hosts WHERE ip LIKE ?", like),
                count(db, "SELECT COUNT(DISTINCT json_extract(record, '$.src_ip')) FROM alert_records "
                          "WHERE json_extract(record, '$.src_ip') LIKE ?", like),
                count(db, "SELECT COUNT(*) FROM events WHERE src_ip LIKE ?", like))

    def test_80_forged_packets_bounded_with_one_summary(self):
        self.flood()
        passed = drain(self.dem)
        srcs = {e["src_ip"] for e in passed}
        self.assertEqual(len(srcs), E.UDP_NEW_PER_MIN)                      # the first N sources stay visible
        self.assertEqual(srcs, {f"192.168.56.{150 + i}" for i in range(E.UDP_NEW_PER_MIN)})
        self.assertEqual(sorted({e["type"] for e in passed}), ["honeytoken.attempt", "kerberos.as_req"])
        self.assertLessEqual(len(passed), 2 * E.UDP_NEW_PER_MIN)
        self.c.t += 61
        summ = self.dem._sampled()
        self.assertEqual({s["data"]["type"] for s in summ}, {"kerberos.as_req", "honeytoken.attempt"})
        for s in summ:                                                      # one summary round, no per-source l3
            self.assertNotIn("l3", s["data"])
            self.assertEqual(s["data"]["suppressed"], 80 - E.UDP_NEW_PER_MIN)
        self.ingest(passed + summ)
        inc, hosts, alerts, rows = self.forged_rows()
        self.assertLessEqual(inc, E.UDP_NEW_PER_MIN)
        self.assertLessEqual(hosts, E.UDP_NEW_PER_MIN)
        self.assertLessEqual(alerts, E.UDP_NEW_PER_MIN)                    # sources with alert records (L3, L4)
        self.assertLessEqual(count(self.e.db, "SELECT COUNT(*) FROM alert_records"), 2 * E.UDP_NEW_PER_MIN)
        self.assertLessEqual(rows, 2 * E.UDP_NEW_PER_MIN)
        self.assertEqual(count(self.e.db, "SELECT COUNT(*) FROM events WHERE type='sensor.sampled' "
                                          "AND src_ip IS NULL"), 2)
        g = self.e.graph(hours=1, min_level=1, scope="all")
        ids = [str(n.get("id")) for n in g.get("nodes", [])]
        self.assertLessEqual(sum(i.startswith("h:192.168.56.") for i in ids), E.UDP_NEW_PER_MIN)

    def test_real_tcp_request_during_flood_and_single_udp_probe(self):
        """During the flood a real TCP AS-REQ is stored in full (RC-70 TCP path unchanged), and after it the same
        host's UDP requests pass too (confirmed). A lone UDP probe from a real host on a quiet decoy is visible."""
        self.flood(n=40, step=0.25)
        drain(self.dem)
        self.kdc.handle(as_req(BAIT, self.realm), (ATT, 50000), 88, "kerberos", "s1")       # TCP thread
        tcp = drain(self.dem)
        self.assertEqual(sorted(e["type"] for e in tcp), ["honeytoken.attempt", "kerberos.as_req"])
        self.assertTrue(all(e["src_ip"] == ATT for e in tcp))
        run_udp(lambda: self.kdc.handle(as_req("administrator", self.realm), (ATT, 50001), 88, "kerberos", udp=True))
        self.assertEqual([(e["type"], e["src_ip"]) for e in drain(self.dem)], [("kerberos.as_req", ATT)])
        self.ingest(tcp)
        self.assertEqual(count(self.e.db, "SELECT COUNT(*) FROM incidents WHERE src_ip=?", ATT), 1)
        # a quiet decoy, a new minute: one UDP probe from a real host shows up as usual
        self.w.t = MINUTE + 600
        run_udp(lambda: self.kdc.handle(as_req("administrator", self.realm), ("10.20.30.40", 1234), 88, "kerberos",
                                        udp=True))
        probe = drain(self.dem)
        self.assertEqual([(e["type"], e["src_ip"]) for e in probe], [("kerberos.as_req", "10.20.30.40")])
        self.ingest(probe)
        self.assertEqual(count(self.e.db, "SELECT COUNT(*) FROM incidents WHERE src_ip='10.20.30.40'"), 1)

    def test_other_udp_services_forged(self):
        """NTP, NBNS and DNS answers from forged sources: one shared budget per decoy and minute, answers unchanged
        (what the client sees never depends on the gate)."""
        from rpot.sensor.services import dcudp, dns
        ctx = self.kdc.ctx
        once = dcudp.Once(60)
        ntp = bytes([0x23]) + b"\0" * 47                                 # v4 client request
        q = struct.pack(">HHHHHH", 7, 0x0100, 1, 0, 0, 0) + b"\x04corp\x06ararat\x02am\x00" + struct.pack(">HH", 1, 1)
        nb = struct.pack(">HHHHHH", 9, 0x0010, 1, 0, 0, 0) + dcudp.nb_encode("*", 0) + struct.pack(">HH", 0x21, 1)
        replies = []

        def go():
            for i in range(60):
                src = (f"192.168.57.{i + 1}", 123)
                replies.append(dcudp.ntp_answer(ctx, ntp, src, 123, once) is not None)
                replies.append(dcudp.nbns_answer(ctx, nb, src, 137, once) is not None)
                replies.append(dns.answer(ctx, q, src, 53, "dns") is not None)
                self.w.t += 0.5
        run_udp(go)
        self.assertTrue(all(replies))
        passed = drain(self.dem)
        self.assertEqual(len({e["src_ip"] for e in passed}), E.UDP_NEW_PER_MIN)
        self.assertEqual({e["type"] for e in passed}, {"ntp.query", "nbns.query", "dns.query"})


if __name__ == "__main__":
    unittest.main()
