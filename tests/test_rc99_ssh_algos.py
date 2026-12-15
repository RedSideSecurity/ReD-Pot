"""RC-99 (re-test R-2): the SSH decoy must offer what a stock OpenSSH sshd offers, not paramiko's defaults.

The server KEXINIT is read off the wire (what nmap ssh2-enum-algos / ssh-audit see), then every offered algorithm is
negotiated once with a real login, and the honeytoken detection (password + key) is checked over the new lists."""
import glob
import os
import socket
import struct
import sys
import tempfile
import time
import unittest
import zlib

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import paramiko

from rpot import baits as B
from rpot.console import scoring
from rpot.sensor.services import ssh as S
from test_dc_dns import free_port
from test_sensor_services import ctx_for

SENSORS = [{"name": "FS01", "role": "windows-file-server", "ip": "10.9.0.20"},
           {"name": "DC01", "role": "windows-domain-controller", "ip": "10.9.0.10"},
           {"name": "WEB01", "role": "linux-web-hosting", "ip": "10.9.0.22"},
           {"name": "BKP01", "role": "ftp-backup-server", "ip": "10.9.0.23"}]

# OpenSSH 8.9p1 / 9.2p1 server defaults minus what paramiko cannot do (sntrup761, chacha20-poly1305, umac-*).
WANT = {
    "kex": ["curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512",
            "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256", "kex-strict-s-v00@openssh.com"],
    "hostkey": ["rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"],
    "cipher": ["aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"],
    "mac": ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha1-etm@openssh.com",
            "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"],
    "compression": ["none", "zlib@openssh.com"],
}


def server_kexinit(port):
    """Banner + the 10 name-lists of the server's first (cleartext) SSH_MSG_KEXINIT."""
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    try:
        f = s.makefile("rb")
        banner = f.readline().rstrip(b"\r\n").decode()
        s.sendall(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n")
        ln, pad = struct.unpack(">IB", f.read(5))
        payload = f.read(ln - 1)[:ln - 1 - pad]
    finally:
        s.close()
    assert payload[0] == 20, payload[:1]
    p, lists = 17, []
    for _ in range(10):
        n = struct.unpack(">I", payload[p:p + 4])[0]
        lists.append(payload[p + 4:p + 4 + n].decode().split(",") if n else [])
        p += 4 + n
    first_follows, reserved = payload[p], struct.unpack(">I", payload[p + 1:p + 5])[0]
    return banner, lists, first_follows, reserved


class Decoys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        co = B.make_persona("corp.ararat.am", "bank", seed=5)
        co["token_salt"] = "s4lt"
        tokens = B.generate({"company": co, "console": {}, "sensors": SENSORS}, os.path.join(cls.tmp.name, "baits"))
        cls.web, cls.em = ctx_for(cls.tmp.name, tokens, co, SENSORS, "WEB01", "linux-web-hosting")
        cls.bkp, cls.bem = ctx_for(cls.tmp.name, tokens, co, SENSORS, "BKP01", "ftp-backup-server")
        cls.deploy_pw = next(t["password"] for t in tokens.values() if t["kind"] == "credential"
                             and t["username"] == "deploy" and "WEB01:ssh" in (t.get("valid_on") or []))
        kf = glob.glob(os.path.join(cls.tmp.name, "baits", "*", "shares", "IT", "keys", "web01_deploy.key"))
        cls.deploy_key = paramiko.Ed25519Key(filename=kf[0])
        cls.ports = {}
        for ctx, role in ((cls.web, "linux-web-hosting"), (cls.bkp, "ftp-backup-server")):
            svc = next(x for x in ctx.role["services"] if x["type"] == "ssh")
            port = free_port()
            S.start_ssh(ctx, dict(svc, port=port))
            cls.ports[role] = (port, svc["banner"])
        time.sleep(0.3)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    # ---- what a pre-auth scan sees ----
    def test_kexinit_matches_openssh(self):
        for role, (port, banner) in self.ports.items():
            with self.subTest(role=role):
                got_banner, L, first_follows, reserved = server_kexinit(port)
                self.assertEqual(got_banner, banner)
                self.assertEqual(L[0], WANT["kex"])
                self.assertEqual(L[1], WANT["hostkey"])
                self.assertEqual(L[2], WANT["cipher"])
                self.assertEqual(L[3], WANT["cipher"])
                self.assertEqual(L[4], WANT["mac"])
                self.assertEqual(L[5], WANT["mac"])
                self.assertEqual(L[6], WANT["compression"])
                self.assertEqual(L[7], WANT["compression"])
                self.assertEqual(L[8:], [[], []])
                self.assertEqual((first_follows, reserved), (0, 0))

    def test_no_paramiko_tells(self):
        _, L, _, _ = server_kexinit(self.ports["linux-web-hosting"][0])
        offered = {a for lst in L for a in lst}
        for tell in ("mlkem768x25519-sha256", "aes128-cbc", "aes192-cbc", "aes256-cbc", "3des-cbc", "hmac-md5",
                     "hmac-md5-96", "hmac-sha1-96", "ssh-rsa", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "zlib"):
            self.assertNotIn(tell, offered)
        self.assertFalse(any("cert-v01" in a for a in offered))

    # ---- every offered algorithm really works, and login detection is unchanged ----
    def handshake(self, port, **opts):
        t = paramiko.Transport(socket.create_connection(("127.0.0.1", port), timeout=5))
        S.openssh_algorithms(t)              # the client must know the extra names (curve25519-sha256, group18, ...)
        t._modulus_pack = None
        so = t.get_security_options()
        for k, v in opts.items():
            setattr(so, k, v)
        t.start_client(timeout=20)
        return t

    def login_exec(self, t, cmd="id -un"):
        t.auth_password("deploy", self.deploy_pw)
        ch = t.open_session(timeout=5)
        ch.exec_command(cmd)
        rc = ch.recv_exit_status()
        return rc, ch.makefile().read().decode()

    @pytest.mark.slow
    def test_every_offered_algorithm_negotiates_and_logs_in(self):
        port = self.ports["linux-web-hosting"][0]
        cases = [("kex", (k,)) for k in WANT["kex"][:-1]]
        cases += [("ciphers", (c,)) for c in WANT["cipher"]]
        cases += [("digests", (m,)) for m in WANT["mac"]]
        cases += [("key_types", (k,)) for k in WANT["hostkey"]]
        for opt, val in cases:
            with self.subTest(opt=opt, val=val[0]):
                t = self.handshake(port, **{opt: val})
                try:
                    if opt == "key_types":
                        self.assertEqual(t.host_key_type, val[0])
                    if opt == "ciphers":
                        self.assertEqual((t.local_cipher, t.remote_cipher), (val[0], val[0]))
                    if opt == "digests" and "gcm" not in t.local_cipher:
                        self.assertEqual((t.local_mac, t.remote_mac), (val[0], val[0]))
                    self.assertEqual(self.login_exec(t), (0, "deploy\r\n"))
                finally:
                    t.close()

    @pytest.mark.slow
    def test_delayed_zlib_compression(self):
        t = self.handshake(self.ports["linux-web-hosting"][0], compression=("zlib@openssh.com",))
        try:
            self.assertEqual(t.local_compression, "zlib@openssh.com")
            rc, out = self.login_exec(t, "echo " + "A" * 1500)          # exec commands are capped at 2000 chars
            self.assertEqual((rc, out), (0, "A" * 1500 + "\r\n"))
        finally:
            t.close()

    @pytest.mark.slow
    def test_honeytoken_password_and_key_still_l5(self):
        port = self.ports["linux-web-hosting"][0]
        self.em.events.clear()
        t = self.handshake(port)                          # client default lists: the server picks as OpenSSH would
        try:
            rc, out = self.login_exec(t, "uname -n")
            self.assertEqual(rc, 0)
            self.assertTrue(out.strip())
        finally:
            t.close()
        used = self.em.of("honeytoken.used")
        self.assertTrue(used and used[-1]["username"] == "deploy")
        self.assertEqual(scoring.score(used[-1]), 5)
        self.assertTrue(self.em.of("auth.success"))
        self.assertEqual([e["cmd"] for e in self.em.of("cmd.exec")], ["uname -n"])

        self.em.events.clear()
        t = self.handshake(port)
        try:
            t.auth_publickey("deploy", self.deploy_key)
            self.assertTrue(t.is_authenticated())
        finally:
            t.close()
        used = self.em.of("honeytoken.used")
        self.assertTrue(used and used[-1]["success"] is True)
        self.assertEqual(scoring.score(used[-1]), 5)
        self.assertEqual(self.em.of("auth.success")[-1]["method"], "publickey")


class TestHelpers(unittest.TestCase):
    def test_group18_is_rfc3526(self):
        """Re-derive the RFC 3526 8192-bit prime from pi (checked on groups 14 and 16 against paramiko)."""
        from paramiko.kex_group14 import KexGroup14SHA256
        from paramiko.kex_group16 import KexGroup16SHA512

        def atan_inv(x, one):
            s = t = one // x
            n, sign = 1, -1
            while t:
                t //= x * x
                n += 2
                s += sign * (t // n)
                sign = -sign
            return s

        def modp(n, c):
            one = 1 << (n - 130 + 64)
            pi = (4 * (4 * atan_inv(5, one) - atan_inv(239, one))) >> 64
            return 2 ** n - 2 ** (n - 64) - 1 + 2 ** 64 * (pi + c)
        self.assertEqual(modp(2048, 124476), KexGroup14SHA256.P)
        self.assertEqual(modp(4096, 240904), KexGroup16SHA512.P)
        self.assertEqual(modp(8192, 4743158), S.P18)

    def test_gex_groups_and_heavy_budget(self):
        from paramiko.kex_group16 import KexGroup16SHA512
        m = S._Moduli()
        S._HeavyDH.stamps[:] = []
        self.assertEqual(m.get_modulus(2048, 2048, 8192)[1].bit_length(), 2048)
        self.assertEqual(m.get_modulus(2048, 3072, 8192)[1].bit_length(), 4096)
        for _ in range(S.HEAVY_DH_PER_MIN):
            self.assertEqual(m.get_modulus(2048, 8192, 8192)[1], S.P18)
        self.assertEqual(m.get_modulus(2048, 8192, 8192), (2, KexGroup16SHA512.P))   # over budget: 4096, in range
        S._HeavyDH.stamps[:] = []

    def test_short_exponent(self):
        for _ in range(20):
            x = S._short_x(S.P18)
            self.assertTrue(1 < x < 2 ** S.DH_EXP_BITS)

    def test_inflate_is_bounded(self):
        c = zlib.compressobj()
        bomb = c.compress(b"\0" * (S.MAX_INFLATE * 4)) + c.flush(zlib.Z_FULL_FLUSH)
        self.assertLess(len(bomb), 4096)
        with self.assertRaises(paramiko.SSHException):
            S._Inflate()(bomb)
        c = zlib.compressobj()
        ok = c.compress(b"x" * 1000) + c.flush(zlib.Z_FULL_FLUSH)
        self.assertEqual(S._Inflate()(ok), b"x" * 1000)


if __name__ == "__main__":
    unittest.main()
