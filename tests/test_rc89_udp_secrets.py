"""RC-89 (pentest 1.0.2 P-1, P-7).

P-1: RC-80 admitted at most UDP_NEW_PER_MIN new unconfirmed UDP sources per decoy and minute for EVERY udp-born type,
honeytoken.used and auth.success included. About 5 forged DNS packets a minute (or NBNS broadcasts of a busy LAN)
used it up, and a real attacker's Kerberos AS-REQ over UDP with the right bait password then left only level-0
sensor.sampled rows: no event, no incident.

Now (rpot.common.events.FloodGate):
  * a proof of the secret (SECRET_TYPES) from an unconfirmed udp source needs no admission: the first
    SECRET_UDP_PER_MIN per bait account and minute pass (bounded per account, not per forged address);
  * the rest is counted in sensor.sampled, and the console raises the decoy's incident to L5 for any suppressed
    secret type (rpot.console.engine._sampled_secret): a real use is never silent;
  * the admission budget is split by traffic class: DNS/CLDAP/NBNS/NTP chatter ("disc") cannot use up the budget
    of Kerberos & co ("auth"), and an admission opens only its own class (the flood bound stays per class).
P-7: over UDP the KDC answers a right password with KRB_ERR_RESPONSE_TOO_BIG (no ticket): the events say so."""
import datetime
import os
import random
import struct
import sys
import unittest

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rpot import baits as B  # noqa: E402
from rpot.common import events as E  # noqa: E402
from rpot.common.config import TokenIndex, load_roles, sensor_token_view, zone_view  # noqa: E402
from rpot.console import scoring  # noqa: E402
from rpot.sensor.base import Ctx  # noqa: E402
from test_rc48_noise import Base, count, gate  # noqa: E402
from test_rc80_udp_admission import ATT, BAIT, MINUTE, as_req, at_minute, drain, run_udp  # noqa: E402


def exhaust(g, w, n=300):
    """Forged sources over both traffic classes (DNS + Kerberos) until both admission budgets are gone."""
    for i in range(n):
        g.allow("dns.query", f"198.51.100.{i % 250 + 1}", udp=True)
        g.allow("kerberos.as_req", f"198.51.101.{i % 250 + 1}", udp=True)
        g.allow("nbns.query", f"198.51.102.{i % 250 + 1}", udp=True)


class TestSecretAdmission(unittest.TestCase):
    def test_flood_then_real_secret_use_passes(self):
        """The P-1 case at gate level: both class budgets used up by forged sources, then a never-seen source uses
        the bait secret over UDP: honeytoken.used passes (and auth.success, also a secret type)."""
        g, c, w = gate()
        at_minute(w)
        exhaust(g, w)
        self.assertFalse(g.allow("kerberos.as_req", ATT, udp=True))          # its other events: still admission
        self.assertFalse(g.allow("honeytoken.attempt", ATT, udp=True, bait="tok1"))
        self.assertTrue(g.allow("honeytoken.used", ATT, udp=True, bait="tok1"))
        self.assertTrue(g.allow("auth.success", ATT, udp=True, bait="svc_print"))
        self.assertTrue(g.allow("canary.hit", ATT, udp=True, bait="tok9"))

    def test_secret_cap_is_per_bait_account(self):
        """A forger who knows a bait secret and spoofs uses from many addresses: SECRET_UDP_PER_MIN per account and
        minute pass; another account keeps its own budget; a new minute starts a new one."""
        g, c, w = gate()
        at_minute(w)
        ok = sum(g.allow("honeytoken.used", f"198.51.100.{i + 1}", udp=True, bait="TOK1") for i in range(100))
        self.assertEqual(ok, E.SECRET_UDP_PER_MIN)
        self.assertFalse(g.allow("honeytoken.used", ATT, udp=True, bait="tok1"))     # same account (case-folded)
        self.assertTrue(g.allow("honeytoken.used", ATT, udp=True, bait="tok2"))
        w.t = MINUTE + 60
        self.assertTrue(g.allow("honeytoken.used", ATT, udp=True, bait="tok1"))

    def test_attempt_flood_does_not_use_the_secret_budget(self):
        """honeytoken.attempt needs no secret: its RC-70 cap and the secret cap are separate tables."""
        g, c, w = gate()
        at_minute(w)
        for i in range(200):
            g.allow("honeytoken.attempt", f"198.51.100.{i % 250 + 1}", udp=True, bait="tok1")
        self.assertTrue(g.allow("honeytoken.used", ATT, udp=True, bait="tok1"))

    def test_known_source_secret_is_never_capped(self):
        g, c, w = gate()
        at_minute(w)
        g.allow("tcp.connect", ATT)                                             # TCP handshake: a real source
        self.assertTrue(all(g.allow("honeytoken.used", ATT, udp=True, bait="tok1") for _ in range(100)))
        self.assertEqual(g._udp.secret, {})

    def test_secret_table_bounded(self):
        g, c, w = gate()
        at_minute(w)
        for i in range(E.HONEY_UDP_KEYS + 500):
            g.allow("honeytoken.used", f"198.51.{i >> 8 & 255}.{i & 255}", udp=True, bait=f"acct{i}")
        self.assertLessEqual(len(g._udp.secret), E.HONEY_UDP_KEYS + 1)           # + the shared "*" key

    def test_suppressed_secret_summary(self):
        g, c, w = gate()
        at_minute(w)
        for i in range(50):
            g.allow("honeytoken.used", f"198.51.100.{i + 1}", udp=True, bait="tok1")
        out = {d["type"]: d for d in g.drain_summaries(force=True)}
        d = out["honeytoken.used"]
        self.assertEqual(d["suppressed"], 50 - E.SECRET_UDP_PER_MIN)
        self.assertNotIn("l3", d)                                               # forged: no per-source incident

    def test_disc_noise_does_not_starve_auth_class(self):
        """NBNS / DNS chatter from many hosts uses only the "disc" budget: a new Kerberos source is still admitted."""
        g, c, w = gate()
        at_minute(w)
        for i in range(500):
            g.allow("nbns.query", f"10.1.{i >> 8}.{i & 255}", udp=True)
            g.allow("dns.query", f"10.2.{i >> 8}.{i & 255}", udp=True)
        self.assertFalse(g.allow("nbns.query", "10.3.0.1", udp=True))
        self.assertTrue(g.allow("kerberos.as_req", ATT, udp=True))
        self.assertTrue(g.allow("auth.failed", ATT, udp=True))                  # admitted in "auth" = known there

    def test_admission_is_per_class(self):
        """A source admitted by a DNS query is not admitted for Kerberos (else the disc budget would double the
        forged-source bound of the L3 types)."""
        g, c, w = gate()
        at_minute(w)
        self.assertTrue(g.allow("dns.query", "198.51.100.1", udp=True))
        for i in range(50):
            g.allow("kerberos.as_req", f"198.51.101.{i + 1}", udp=True)
        self.assertFalse(g.allow("kerberos.as_req", "198.51.100.1", udp=True))
        self.assertTrue(g.allow("dns.query", "198.51.100.1", udp=True))          # still known in its own class

    def test_mixed_flood_stays_bounded(self):
        """10k forged events of every udp-born type incl. secrets of 3 bait accounts: what passes is bounded by
        the class budgets (each admitted source inside the lane budgets) plus SECRET_UDP_PER_MIN per account."""
        g, c, w = gate()
        at_minute(w)
        types = ["kerberos.as_req", "auth.failed", "dns.query", "nbns.query", "cldap.ping", "ntp.query",
                 "honeytoken.attempt", "honeytoken.used", "auth.success"]
        passed, srcs = 0, set()
        for i in range(10000):
            t = types[i % len(types)]
            src = f"10.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255}"
            if g.allow(t, src, udp=True, bait=f"b{i % 3}"):
                passed += 1
                srcs.add(src)
            w.t += 0.005                                                        # 50 s: one minute
        bound = len(E.UDP_CLASSES) * E.UDP_NEW_PER_MIN + 2 * 3 * E.SECRET_UDP_PER_MIN
        self.assertLessEqual(len(srcs), bound)
        self.assertLessEqual(passed, bound)                                     # each forged source sent one event

    def test_describe_mentions_classes_and_secret_cap(self):
        g, c, w = gate()
        self.assertIn("per traffic class", g.describe())
        self.assertIn(f"bait secrets from unconfirmed UDP sources at most {E.SECRET_UDP_PER_MIN}/min", g.describe())


def as_req_pre(user, realm, etype, key):
    """AS-REQ with PA-ENC-TIMESTAMP encrypted with the bait account's key (what krbudp.py 'pre' sends)."""
    from impacket.krb5 import constants
    from impacket.krb5.asn1 import AS_REQ, PA_ENC_TS_ENC, EncryptedData, seq_set, seq_set_iter
    from impacket.krb5.types import KerberosTime, Principal
    from pyasn1.codec.der import encoder
    from pyasn1.type.univ import noValue
    from rpot.sensor.services.kerberos import _crypt
    ts = PA_ENC_TS_ENC()
    now = datetime.datetime.now(datetime.timezone.utc)
    ts["patimestamp"] = KerberosTime.to_asn1(now)
    ts["pausec"] = now.microsecond
    ed = EncryptedData()
    ed["etype"] = etype
    ed["cipher"] = _crypt("enc", etype, key, 1, encoder.encode(ts))
    r = AS_REQ()
    r["pvno"] = 5
    r["msg-type"] = int(constants.ApplicationTagNumbers.AS_REQ.value)
    r["padata"] = noValue
    r["padata"][0] = noValue
    r["padata"][0]["padata-type"] = int(constants.PreAuthenticationDataTypes.PA_ENC_TIMESTAMP.value)
    r["padata"][0]["padata-value"] = encoder.encode(ed)
    b = seq_set(r, "req-body")
    b["kdc-options"] = constants.encodeFlags([constants.KDCOptions.forwardable.value,
                                              constants.KDCOptions.renewable.value])
    seq_set(b, "cname", Principal(user, type=constants.PrincipalNameType.NT_PRINCIPAL.value).components_to_asn1)
    seq_set(b, "sname", Principal("krbtgt/" + realm,
                                  type=constants.PrincipalNameType.NT_PRINCIPAL.value).components_to_asn1)
    b["realm"] = realm
    t = now + datetime.timedelta(days=1)
    b["till"] = KerberosTime.to_asn1(t)
    b["rtime"] = KerberosTime.to_asn1(t)
    b["nonce"] = random.getrandbits(31)
    seq_set_iter(b, "etype", (etype,))
    return encoder.encode(r)


def krb_code(rep):
    from rpot.sensor.services import ber
    tag, v = ber.one(rep)
    return ber.as_int(ber.find(v[0][1], 0xA6)[0][1]) if tag == 0x7E else None


class TestPentestP1EndToEnd(Base):
    """The RC-88 reproduction through the real KDC, DNS answerer, Emitter, FloodGate and console Engine."""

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
        self.dem = E.Emitter("FS01", "windows-domain-controller", None, None, sensor_ip="172.30.0.21", data_dir=d,
                             stdout=False, start=False, gate=self.g, clock=self.c)
        self.ctx = Ctx(cfg, sensors[0], load_roles()["windows-domain-controller"], self.dem, TokenIndex(cfg),
                       os.path.join(self.tmp.name, "baits", "DC01"), d)
        from rpot.sensor.services.kerberos import KDC
        self.kdc = KDC(self.ctx)
        self.realm = self.kdc.realm
        acct = self.kdc.keys.get(BAIT)
        self.assertTrue(acct and acct.get("valid"))
        self.etype = 18 if 18 in acct["keys"] else sorted(acct["keys"])[0]
        self.key = acct["keys"][self.etype]

    def noise(self, n=120):
        """Forged DNS (the pentester's udpforge.py) + forged no-preauth AS-REQs for the bait (rc70flood.py)."""
        from rpot.sensor.services import dns
        q = struct.pack(">HHHHHH", 7, 0x0100, 1, 0, 0, 0) + b"\x04corp\x06ararat\x02am\x00" + struct.pack(">HH", 1, 1)

        def go():
            for i in range(n):
                dns.answer(self.ctx, q, (f"192.168.56.{i % 98 + 2}", 40000 + i), 53, "dns")
                self.kdc.handle(as_req(BAIT, self.realm), (f"192.168.57.{i % 98 + 2}", 41000 + i), 88, "kerberos",
                                udp=True)
                self.w.t += 0.2
        run_udp(go)

    def real_use(self, src):
        codes = []

        def go():
            codes.append(krb_code(self.kdc.handle(as_req(BAIT, self.realm), (src, 50000), 88, "kerberos", udp=True)))
            codes.append(krb_code(self.kdc.handle(as_req_pre(BAIT, self.realm, self.etype, self.key), (src, 50001), 88,
                                                  "kerberos", udp=True)))
        run_udp(go)
        return codes

    def test_real_udp_honeytoken_use_during_flood_is_l5(self):
        self.noise()
        flood = drain(self.dem)
        self.assertEqual(self.real_use(ATT), [25, 52])                          # what the client sees: unchanged
        real = drain(self.dem)
        used = [e for e in real if e["type"] == "honeytoken.used"]
        self.assertEqual([e["src_ip"] for e in used], [ATT])
        self.assertEqual(used[0]["data"]["transport"], "udp")
        self.c.t += 61
        self.e.ingest(flood + real + self.dem._sampled())
        row = self.e.db.execute("SELECT level, title FROM incidents WHERE src_ip=?", (ATT,)).fetchone()
        self.assertEqual(row["level"], 5)
        self.assertIn("source address unverified (UDP)", row["title"])
        self.assertNotIn("successful login", row["title"])
        self.assertGreaterEqual(count(self.e.db, "SELECT COUNT(*) FROM alert_records WHERE level=5 AND "
                                                 "json_extract(record, '$.src_ip')=?", ATT), 1)
        # the flood itself stays bounded (RC-80): per class at most UDP_NEW_PER_MIN forged sources
        like = "192.168.5%"
        self.assertLessEqual(count(self.e.db, "SELECT COUNT(*) FROM incidents WHERE src_ip LIKE ?", like),
                             len(E.UDP_CLASSES) * E.UDP_NEW_PER_MIN)
        self.assertLessEqual(count(self.e.db, "SELECT COUNT(*) FROM hosts WHERE ip LIKE ?", like),
                             len(E.UDP_CLASSES) * E.UDP_NEW_PER_MIN)

    def test_forger_with_the_secret_is_bounded_and_still_alerted(self):
        """Somebody who holds the bait password spoofs right-password AS-REQs from 60 addresses: at most
        SECRET_UDP_PER_MIN per-source L5 events this minute, the rest is one summary and ONE L5 decoy incident."""
        self.noise(n=20)
        flood = drain(self.dem)

        def go():
            for i in range(60):
                self.kdc.handle(as_req_pre(BAIT, self.realm, self.etype, self.key), (f"192.168.58.{i + 2}", 42000 + i),
                                88, "kerberos", udp=True)
        run_udp(go)
        forged = drain(self.dem)
        self.assertEqual(sum(e["type"] == "honeytoken.used" for e in forged), E.SECRET_UDP_PER_MIN)
        self.c.t += 61
        summ = self.dem._sampled()
        s = [x for x in summ if x["data"]["type"] == "honeytoken.used"]
        self.assertEqual(s[0]["data"]["suppressed"], 60 - E.SECRET_UDP_PER_MIN)
        self.e.ingest(flood + forged + summ)
        self.assertLessEqual(count(self.e.db, "SELECT COUNT(*) FROM incidents WHERE src_ip LIKE '192.168.58.%'"),
                             E.SECRET_UDP_PER_MIN)
        inc = self.e.db.execute("SELECT * FROM incidents WHERE src_ip IS NULL AND subject='sensor:FS01'").fetchall()
        self.assertEqual(len(inc), 1)
        self.assertEqual(inc[0]["level"], 5)
        self.assertIn("Bait secret used on FS01 over UDP", inc[0]["title"])


class TestConsoleSampledSecret(Base):
    def summary(self, type_="honeytoken.used", n=7, top=None):
        return {"ts": "2026-12-14T13:09:50.538Z", "sensor": "FS01", "role": "windows-domain-controller",
                "sensor_ip": "172.30.0.21", "type": "sensor.sampled",
                "data": {"type": type_, "suppressed": n, "first_ts": "2026-12-14T13:09:26.850Z",
                         "last_ts": "2026-12-14T13:09:26.850Z", "top": top or [["192.168.1.192", n]], "other": 0}}

    def test_suppressed_secret_raises_one_l5_decoy_incident(self):
        self.e.ingest([self.summary()])
        inc = self.e.db.execute("SELECT * FROM incidents WHERE src_ip IS NULL AND subject='sensor:FS01'").fetchall()
        self.assertEqual(len(inc), 1)
        self.assertEqual((inc[0]["level"], inc[0]["alerted_level"]), (5, 5))
        self.assertIn("192.168.1.192", inc[0]["title"])
        recs = self.e.db.execute("SELECT level, record FROM alert_records WHERE incident_id=?", (inc[0]["id"],)).fetchall()
        self.assertEqual([r["level"] for r in recs], [5])
        self.assertIn('"honeytoken.suppressed"', recs[0]["record"])
        ev = self.e.db.execute("SELECT level, incident_id FROM events WHERE type='sensor.sampled'").fetchone()
        self.assertEqual((ev["level"], ev["incident_id"]), (0, inc[0]["id"]))
        # no incident or host row for the (unverified) listed source
        self.assertEqual(count(self.e.db, "SELECT COUNT(*) FROM incidents WHERE src_ip='192.168.1.192'"), 0)
        # the next summary: same incident, counted, no second alert inside the window
        self.e.ingest([self.summary(n=3)])
        inc2 = self.e.db.execute("SELECT * FROM incidents WHERE src_ip IS NULL AND subject='sensor:FS01'").fetchall()
        self.assertEqual(len(inc2), 1)
        self.assertEqual(inc2[0]["count"], 2)
        self.assertEqual(count(self.e.db, "SELECT COUNT(*) FROM alert_records"), 1)

    def test_other_and_empty_summaries_stay_level_0(self):
        self.e.ingest([self.summary("dns.query", 100), self.summary("honeytoken.attempt", 10),
                       self.summary("honeytoken.used", 0)])
        self.assertEqual(count(self.e.db, "SELECT COUNT(*) FROM incidents"), 0)
        self.assertEqual(count(self.e.db, "SELECT COUNT(*) FROM events WHERE type='sensor.sampled'"), 3)

    def test_auth_success_summary_is_l4(self):
        self.e.ingest([self.summary("auth.success", 2)])
        self.assertEqual(self.e.db.execute("SELECT level FROM incidents WHERE subject='sensor:FS01'").fetchone()[0], 4)

    def test_low2_keeps_secret_summaries(self):
        self.assertTrue(self.e._low2_keep(self.summary()))
        self.assertTrue(self.e._low2_keep(self.summary("canary.hit")))
        self.assertFalse(self.e._low2_keep(self.summary("dns.query")))


class TestP7Wording(unittest.TestCase):
    def ev(self, **d):
        return {"type": "honeytoken.used", "sensor": "DC01", "proto": "kerberos",
                "data": dict({"username": "svc_print", "planted": "DC01 baits"}, **d)}

    def test_udp_no_ticket_wording(self):
        t = scoring.describe(self.ev(success=False, password_ok=True, no_ticket=True, transport="udp",
                                     desc="bait account authenticated to Kerberos (correct password, no ticket sent: "
                                          "UDP reply too big)"))
        self.assertIn("correct password, no ticket issued (UDP)", t)
        self.assertIn("source address unverified (UDP)", t)
        self.assertNotIn("successful login", t)
        self.assertNotIn("TGT issued", t)
        self.assertEqual(scoring.score(self.ev(success=False, password_ok=True, no_ticket=True)), 5)

    def test_tcp_wording_unchanged(self):
        t = scoring.describe(self.ev(success=True, transport="tcp"))
        self.assertIn("successful login", t)
        self.assertNotIn("unverified", t)


if __name__ == "__main__":
    unittest.main()
