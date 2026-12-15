"""SSH emulator (paramiko): realistic banner, password + public-key auth, simulated shell.

Nothing the attacker types is ever executed. The shell (fakeshell.FakeShell) answers from the persona
(linuxhost.Host: distribution, accounts, disks, memory, processes, web root) and the bait tree.
Events: ssh.client (2: version string), auth.failed (3), honeytoken.used (5),
auth.success (4), cmd.exec (4), ssh.download (4: wget/curl URL recorded, not fetched).
"""
import hashlib
import os
import secrets
import threading
import time

import logging

import paramiko
from paramiko.compress import ZlibCompressor, ZlibDecompressor
from paramiko.kex_curve25519 import KexCurve25519
from paramiko.kex_gex import KexGexSHA256
from paramiko.kex_group14 import KexGroup14SHA256
from paramiko.kex_group16 import KexGroup16SHA512
from paramiko.primes import ModulusPack

logging.getLogger("paramiko").setLevel(logging.CRITICAL)   # attacker garbage must not flood container logs

from rpot.sensor import base
from rpot.sensor.base import serve_tcp

# RC-31 (N-3 review): every SSH session channel is served by its own thread, so channels are capped like OpenSSH's
# MaxSessions (default 10) per connection and charged to the decoy-wide budget (base.take_aux, kind "ssh-channel":
# per source IP, decoy-wide, thread headroom). A refused channel open gets what OpenSSH answers over MaxSessions:
# SSH_OPEN_ADMINISTRATIVELY_PROHIBITED ("open failed").
MAX_CHANNELS = 10
CHANNEL_KIND = "ssh-channel"


# ---- RC-99 (re-test R-2): offer what a stock OpenSSH sshd offers, not paramiko's defaults --------------------------
# OpenSSH 8.9p1 (Ubuntu 22.04) and 9.2p1 (Debian 12) server defaults, in their order (myproposal.h KEX_SERVER_*,
# host keys rsa + ecdsa + ed25519 from list_hostkey_types()). Left out because paramiko cannot do them (a client would
# pick them and fail): sntrup761x25519-sha512@openssh.com, chacha20-poly1305@openssh.com and the umac-* MACs.
# paramiko appends kex-strict-s-v00@openssh.com itself, as a Terrapin-patched OpenSSH does.
SERVER_KEX = ("curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
              "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512",
              "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256")
SERVER_HOSTKEYS = ("rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519")
SERVER_CIPHERS = ("aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com")
SERVER_MACS = ("hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha1-etm@openssh.com",
               "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1")
SERVER_COMPRESSION = ("none", "zlib@openssh.com")

# RFC 3526 8192-bit MODP group (group 18), g = 2. tests/test_rc99_ssh_algos.py re-derives it from pi.
P18 = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B"
    "302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE6"
    "49286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7D"
    "B3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D788719A10BDBA5B26"
    "99C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2"
    "233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA993B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934028492"
    "36C3FAB4D27C7026C1D4DCB2602646DEC9751E763DBA37BDF8FF9406AD9E530EE5DB382F413001AEB06A53ED9027D831179727B0865A8918"
    "DA3EDBEBCF9B14ED44CE6CBACED4BB1BDB7F1447E6CC254B332051512BD7AF426FB8F401378CD2BF5983CA01C64B92ECF032EA15D1721D03"
    "F482D7CE6E74FEF6D55E702F46980C82B5A84031900B1C9E59E7C97FBEC7E8F323A97A7E36CC88BE0F1D45B7FF585AC54BD407B22B4154AA"
    "CC8F6D7EBF48E1D814CC5ED20F8037E0A79715EEF29BE32806A1D58BB7C5DA76F550AA3D8A1FBFF0EB19CCB1A313D55CDA56C9EC2EF29632"
    "387FE8D76E3C0468043E8F663F4860EE12BF2D5B0B7474D6E694F91E6DBE115974A3926F12FEE5E438777CB6A932DF8CD8BEC4D073B931BA"
    "3BC832B68D9DD300741FA7BF8AFC47ED2576F6936BA424663AAB639C5AE4F5683423B4742BF1C978238F16CBE39D652DE3FDB8BEFC848AD9"
    "22222E04A4037C0713EB57A81A23F0C73473FC646CEA306B4BCBC8862F8385DDFA9D4B7FA2C087E879683303ED5BDD3A062B3CF5B3A278A6"
    "6D2A13F83F44F82DDF310EE074AB6A364597E899A0255DC164F31CC50846851DF9AB48195DED7EA1B1D510BD7EE74D73FAF36BC31ECFA268"
    "359046F4EB879F924009438B481C6CD7889A002ED5EE382BC9190DA6FC026E479558E4475677E9AA9E3050E2765694DFC81F56E880B96E71"
    "60C980DD98EDD3DFFFFFFFFFFFFFFFFF"
    , 16)
DH_EXP_BITS = 512             # private exponent size for the 8192-bit groups (OpenSSH: 2 x the cipher strength)
HEAVY_DH_PER_MIN = 12         # 8192-bit DH costs ~0.5 s of CPU in Python: decoy-wide budget per minute
MAX_INFLATE = 256 * 1024      # zlib@openssh.com: one packet may not inflate past OpenSSH's 256 KiB packet limit


class _HeavyDH:
    """Decoy-wide rate budget for 8192-bit Diffie-Hellman (pre-auth CPU)."""
    lock, stamps = threading.Lock(), []

    @classmethod
    def take(cls):
        now = time.monotonic()
        with cls.lock:
            cls.stamps[:] = [s for s in cls.stamps if now - s < 60]
            if len(cls.stamps) >= HEAVY_DH_PER_MIN:
                return False
            cls.stamps.append(now)
            return True


def _short_x(p):
    while True:
        x = secrets.randbits(DH_EXP_BITS)
        if 1 < x < (p - 1) // 2:
            return x


class _KexGroup18(KexGroup16SHA512):
    name = "diffie-hellman-group18-sha512"
    P = P18

    def start_kex(self):
        if self.transport.server_mode and not _HeavyDH.take():
            raise paramiko.SSHException("group18 budget exhausted")
        super().start_kex()

    def _generate_x(self):
        self.x = _short_x(self.P)


class _KexGex(KexGexSHA256):
    def _generate_x(self):
        self.x = _short_x(self.p)


class _Moduli(ModulusPack):
    """No /etc/ssh/moduli in the image: the RFC 3526 groups 14/16/18, like sshd's fallback without a moduli file.
    The 8192-bit group counts against the heavy-DH budget; over it the client gets the 4096-bit group (in range)."""

    def __init__(self):
        super().__init__()
        self.pack = {2048: [(2, KexGroup14SHA256.P)], 4096: [(2, KexGroup16SHA512.P)], 8192: [(2, P18)]}

    def get_modulus(self, min, prefer, max):
        g, p = super().get_modulus(min, prefer, max)
        if p == P18 and not _HeavyDH.take():
            return 2, KexGroup16SHA512.P
        return g, p


class _Inflate(ZlibDecompressor):
    def __call__(self, data):
        out = self.z.decompress(data, MAX_INFLATE)
        if self.z.unconsumed_tail:
            raise paramiko.SSHException("compressed packet too large")
        return out


_MODULI = _Moduli()


def openssh_algorithms(t):
    """Make a server Transport negotiate like the stock OpenSSH sshd its banner claims (lists and order)."""
    T = paramiko.Transport
    t._kex_info = dict(T._kex_info, **{"diffie-hellman-group18-sha512": _KexGroup18,
                                       "diffie-hellman-group-exchange-sha256": _KexGex})
    if KexCurve25519.is_available():
        t._kex_info["curve25519-sha256"] = KexCurve25519          # same method as the @libssh.org name (RFC 8731)
    t._mac_info = dict(T._mac_info, **{"hmac-sha1-etm@openssh.com": {"class": hashlib.sha1, "size": 20}})
    t._compression_info = dict(T._compression_info, **{"zlib@openssh.com": (ZlibCompressor, _Inflate)})
    t._modulus_pack = _MODULI
    so = t.get_security_options()
    so.kex = tuple(k for k in SERVER_KEX if k in t._kex_info)
    so.key_types = SERVER_HOSTKEYS
    so.ciphers = SERVER_CIPHERS
    so.digests = SERVER_MACS
    so.compression = SERVER_COMPRESSION
    return t


class _Server(paramiko.ServerInterface):
    def __init__(self, ctx, addr, port, session):
        self.ctx, self.addr, self.port, self.session = ctx, addr, port, session
        self.user = None
        self.req = {}  # chanid -> {"event": Event, "exec": cmd or None}
        self.attempts = 0
        self.channels, self.lock, self.budget = set(), threading.Lock(), base.BUDGET   # open channel ids (slots held)

    def release(self, chanid):
        """Channel finished: give its slot back (once)."""
        with self.lock:
            if chanid not in self.channels:
                return
            self.channels.discard(chanid)
        self.budget.give_aux(self.addr[0], CHANNEL_KIND)
        self.req.pop(chanid, None)

    def release_all(self):
        for cid in list(self.channels):
            self.release(cid)

    def get_allowed_auths(self, username):
        return "publickey,password"

    def check_auth_password(self, username, password):
        self.attempts += 1
        if self.ctx.check_cred(username, password, "ssh", self.addr, self.port, self.session):
            self.user = username
            return paramiko.AUTH_SUCCESSFUL
        time.sleep(1.5)
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        fp = key.fingerprint  # "SHA256:..."
        tid, tok = self.ctx.tokens.key(fp)
        if tid:
            ok = self.ctx.tokens.valid_on(tok, self.ctx.name, "ssh") and self.ctx.tokens.key_user_ok(tok, username)
            self.ctx.emit("honeytoken.used", self.addr, self.port, "ssh", self.session, token=tid, username=username,
                          planted=tok.get("planted"), desc=tok.get("desc"), success=ok)
            if ok:
                self.user = username
                self.ctx.emit("auth.success", self.addr, self.port, "ssh", self.session, username=username, method="publickey")
                return paramiko.AUTH_SUCCESSFUL
        else:
            self.ctx.emit("auth.failed", self.addr, self.port, "ssh", self.session, username=username,
                          method="publickey", key_fp=fp)
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        if kind != "session":
            return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
        with self.lock:
            if len(self.channels) >= MAX_CHANNELS:
                why, limit = "per_connection", MAX_CHANNELS
            else:
                why = self.budget.take_aux(self.addr[0], CHANNEL_KIND)
                limit = self.budget.aux_limit(why)
                if why is None:
                    self.channels.add(chanid)
                    return paramiko.OPEN_SUCCEEDED
        if why in ("per_connection", "per_ip"):
            base.exhaustion(self.ctx, self.addr, self.port, "ssh", "ssh_channel", why, limit, session=self.session,
                            username=self.user)
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, *a):
        return True

    def _r(self, channel):
        return self.req.setdefault(channel.get_id(), {"event": threading.Event(), "exec": None})

    def check_channel_shell_request(self, channel):
        self._r(channel)["event"].set()
        return True

    def check_channel_exec_request(self, channel, command):
        r = self._r(channel)
        r["exec"] = command.decode("utf-8", "replace")[:2000]
        r["event"].set()
        return True

    def check_channel_env_request(self, *a):
        return True

    def check_channel_window_change_request(self, *a):
        return True


# The simulated bash (and the persona it shows) lives in fakeshell.py / linuxhost.py.
from rpot.sensor.services.fakeshell import FakeShell  # noqa: E402,F401  (re-exported: tests and callers use ssh.FakeShell)


def motd(sh):
    """Login banner of the persona: Ubuntu's update-motd (no network: no news/ESM lines), Debian's static motd."""
    h = sh.H
    last = time.strftime('%a %b %d %H:%M:%S %Y', time.gmtime(sh.t0 - 86400 * 3))
    if h.debian:
        return (f"Linux {sh.host} {h.d['kernel']} {h.d['kver']} x86_64\r\n\r\n"
                "The programs included with the Debian GNU/Linux system are free software;\r\n"
                "the exact distribution terms for each program are described in the\r\n"
                "individual files in /usr/share/doc/*/copyright.\r\n\r\n"
                "Debian GNU/Linux comes with ABSOLUTELY NO WARRANTY, to the extent\r\n"
                f"permitted by applicable law.\r\nLast login: {last} from 10.0.1.15\r\n")
    t, used, *_ = h.mem()
    st, su, _ = h.swap()
    disk = next((m for m in h.mounts(sh.uid) if m[5] == "/"), None)
    la = h.loadavg()
    procs = len(sh._procs(sh.pid_next, "ps"))
    now = time.gmtime()
    return (f"Welcome to {h.pretty()} (GNU/Linux {h.d['kernel']} x86_64)\r\n\r\n"
            " * Documentation:  https://help.ubuntu.com\r\n * Management:     https://landscape.canonical.com\r\n"
            " * Support:        https://ubuntu.com/pro\r\n\r\n"
            f" System information as of {time.strftime('%a %b ', now)}{now.tm_mday:>2} {time.strftime('%I:%M:%S %p UTC %Y', now)}\r\n\r\n"
            f"  System load:  {la[0]:<18.2f}Processes:               {procs}\r\n"
            f"  Usage of /:   {('%.1f%% of %.2fGB' % (disk[3] * 100.0 / disk[2], disk[2] / 1048576.0)):<18}"
            f"Users logged in:         0\r\n"
            f"  Memory usage: {str(round(used * 100.0 / t)) + '%':<18}IPv4 address for {sh.iface()}: {h.ip()}\r\n"
            f"  Swap usage:   {str(round(su * 100.0 / st)) + '%' if st else '0%'}\r\n\r\n"
            "Expanded Security Maintenance for Applications is not enabled.\r\n\r\n"
            "0 updates can be applied immediately.\r\n\r\n"
            "Enable ESM Apps to receive additional future security updates.\r\n"
            "See https://ubuntu.com/esm or run: sudo pro status\r\n\r\n\r\n"
            f"Last login: {last} from 10.0.1.15\r\n")


ACCEPT_WAIT = 60   # seconds to wait for another channel; an open shell keeps the connection regardless

def _host_keys(ctx):
    """Persistent per-decoy host keys of every type a stock Ubuntu/Debian sshd has."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519, ec
    keys = []
    rsa_f = os.path.join(ctx.data_dir, f"ssh_host_rsa_{ctx.name}")
    if not os.path.exists(rsa_f):
        paramiko.RSAKey.generate(3072).write_private_key_file(rsa_f)
    for kind, gen, cls in (("ed25519", ed25519.Ed25519PrivateKey.generate, paramiko.Ed25519Key),
                           ("ecdsa", lambda: ec.generate_private_key(ec.SECP256R1()), paramiko.ECDSAKey)):
        f = os.path.join(ctx.data_dir, f"ssh_host_{kind}_{ctx.name}")
        if not os.path.exists(f):
            pem = gen().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                      serialization.NoEncryption())
            with open(f, "wb") as fh:
                fh.write(pem)
            os.chmod(f, 0o600)
        try:
            keys.append(cls(filename=f))
        except Exception:
            pass
    keys.append(paramiko.RSAKey(filename=rsa_f))
    return keys


def start_ssh(ctx, svc):
    port = svc["port"]
    banner = svc.get("banner", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10")
    hostkeys = _host_keys(ctx)

    def h(conn, addr, session):
        t = paramiko.Transport(conn)
        t.local_version = banner
        openssh_algorithms(t)
        for k in hostkeys:            # like a real OpenSSH: ed25519 + ecdsa + rsa
            t.add_server_key(k)
        srv = _Server(ctx, addr, port, session)
        try:
            t.start_server(server=srv)
        except Exception:
            ctx.emit("proto.interaction", addr, port, "ssh", session, detail="handshake-failed")
            return
        ctx.emit("ssh.client", addr, port, "ssh", session, client_version=(t.remote_version or "")[:120])
        sh = None
        workers = []
        while t.is_active():
            chan = t.accept(ACCEPT_WAIT)
            if chan is None:
                workers = [x for x in workers if x.is_alive()]
                if workers:                            # an open shell/exec channel keeps the connection up
                    continue
                break
            if sh is None:
                sh = FakeShell(ctx, srv.user or "user", ctx.bait_dir, addr, port, session)
            w = threading.Thread(target=channel, args=(chan, srv, sh, addr, session), daemon=True)
            try:
                w.start()
            except RuntimeError:                       # out of threads: drop this channel, keep the connection
                srv.release(chan.get_id())
                chan.close()
                continue
            workers = [x for x in workers if x.is_alive()] + [w]
        for w in workers:
            w.join(1)
        t.close()
        srv.release_all()                              # channels paramiko opened that never reached accept()

    def channel(chan, srv, sh, addr, session):
        r = srv._r(chan)
        end = time.monotonic() + 10                    # shell / exec request; a closed channel frees its slot at once
        while not r["event"].wait(0.2) and time.monotonic() < end and not chan.closed and srv_active(chan):
            pass
        try:
            if r["exec"] is not None:                 # `ssh host cmd`: no terminal, real exit status
                ctx.emit("cmd.exec", addr, port, "ssh", session, cmd=r["exec"], username=srv.user)
                sh.tty = False
                out = sh.run(r["exec"])
                sh.pending = None
                chan.sendall(out.replace("\x04", "").replace("\n", "\r\n"))
                chan.send_exit_status(sh.rc & 0xff)
                return
            sh.tty = True
            chan.sendall(motd(sh))
            buf = ""
            chan.sendall(sh.prompt())
            chan.settimeout(300)
            while True:
                data = chan.recv(1024)
                if not data:
                    break
                for ch in data.decode("utf-8", "replace"):
                    if ch in ("\r", "\n") and sh.pending:   # password prompt: not echoed, not a command
                        chan.sendall("\r\n")
                        line, buf = buf, ""
                        out = sh.answer(line)
                        chan.sendall(out.replace("\n", "\r\n"))
                        if "\x04" in out:
                            return
                        if not sh.pending:
                            chan.sendall(sh.prompt())
                    elif ch in ("\r", "\n"):
                        chan.sendall("\r\n")
                        line = buf.strip()
                        buf = ""
                        if line:
                            ctx.emit("cmd.exec", addr, port, "ssh", session, cmd=line[:2000], username=srv.user)
                            out = sh.run(line)
                            if "\x04" in out:                 # `cmd1; cmd2; exit` → outputs, then logout
                                chan.sendall(out.split("\x04", 1)[0].replace("\n", "\r\n") + "logout\r\n")
                                return
                            chan.sendall(out.replace("\n", "\r\n"))
                            if sh.pending:
                                continue
                        chan.sendall(sh.prompt())
                    elif ch in ("\x7f", "\x08"):
                        if buf:
                            buf = buf[:-1]
                            if not sh.pending:
                                chan.sendall("\b \b")
                    elif ch == "\x03":
                        buf = ""
                        if sh.pending:
                            sh.pending = None
                            sh.rc = 1
                        chan.sendall("^C\r\n" + sh.prompt())
                    elif ch == "\x04":
                        return
                    elif ch >= " " or ch == "\t":
                        buf += ch
                        if not sh.pending:
                            chan.sendall(ch)
                        if len(buf) > 4096:
                            buf = buf[:4096]
        except Exception:
            pass
        finally:
            try:
                chan.close()
            except Exception:
                pass
            srv.release(chan.get_id())

    def srv_active(chan):
        t = chan.get_transport()
        return t is not None and t.is_active()

    serve_tcp(ctx, port, h, "ssh")
