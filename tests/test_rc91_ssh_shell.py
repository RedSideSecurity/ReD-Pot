"""RC-91 (pentest P-4): the WEB01 fake SSH shell must not give the decoy away after login.

Every check runs the simulated shell only (nothing is executed, no real host file is read) against a persona built
the way an install builds it (baits.generate + the role file)."""
import os
import re
import socket
import sys
import tempfile
import time
import unittest

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rpot import baits as B
from test_sensor_services import ctx_for

SENSORS = [{"name": "FS01", "role": "windows-file-server", "ip": "10.9.0.20"},
           {"name": "DC01", "role": "windows-domain-controller", "ip": "10.9.0.10"},
           {"name": "WEB01", "role": "linux-web-hosting", "ip": "10.9.0.22"},
           {"name": "BKP01", "role": "ftp-backup-server", "ip": "10.9.0.23"}]

BATTERY = ("cat /etc/os-release; uname -a; df -h; free -m; id; sudo -n true; echo $((1+1)); ls -la /var/www; "
           "wc -l /etc/passwd")


class Persona(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        co = B.make_persona("corp.ararat.am", "bank", seed=5)
        co["token_salt"] = "s4lt"
        cls.co = co
        cls.tokens = B.generate({"company": co, "console": {}, "sensors": SENSORS}, os.path.join(cls.tmp.name, "baits"))
        cls.web, cls.em = ctx_for(cls.tmp.name, cls.tokens, co, SENSORS, "WEB01", "linux-web-hosting")
        cls.em.sensor_ip = "10.9.0.22"
        cls.bkp, cls.bem = ctx_for(cls.tmp.name, cls.tokens, co, SENSORS, "BKP01", "ftp-backup-server")
        cls.bem.sensor_ip = "10.9.0.23"
        cls.deploy_pw = next(t["password"] for t in cls.tokens.values() if t["kind"] == "credential"
                             and t["username"] == "deploy" and "WEB01:ssh" in (t.get("valid_on") or []))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def shell(self, ctx=None, user="deploy"):
        from rpot.sensor.services.ssh import FakeShell
        ctx = ctx or self.web
        sh = FakeShell(ctx, user, ctx.bait_dir, ("10.9.0.99", 50123), 22, "s1")
        sh.NET_DELAY = 0
        return sh


class TestDistribution(Persona):
    def test_os_release_lsb_issue_match_the_role(self):
        r = self.shell().run
        osr = r("cat /etc/os-release")
        self.assertIn('PRETTY_NAME="Ubuntu 22.04.5 LTS"', osr)          # role "os"
        self.assertIn("VERSION_CODENAME=jammy", osr)
        self.assertIn("ID=ubuntu", osr)
        self.assertEqual(r("head -1 /usr/lib/os-release"), 'PRETTY_NAME="Ubuntu 22.04.5 LTS"\n')
        self.assertIn('DISTRIB_DESCRIPTION="Ubuntu 22.04.5 LTS"', r("cat /etc/lsb-release"))
        self.assertEqual(r("cat /etc/issue"), "Ubuntu 22.04.5 LTS \\n \\l\n\n")
        self.assertEqual(r("cat /etc/debian_version"), "bookworm/sid\n")
        both = r("cat /etc/*release")                                   # glob, as in recon one-liners
        self.assertIn("DISTRIB_ID=Ubuntu", both)
        self.assertIn("UBUNTU_CODENAME=jammy", both)
        self.assertEqual(r("lsb_release -sc"), "jammy\n")
        self.assertEqual(r("cat /proc/1/cgroup"), "0::/init.scope\n")    # not a container
        self.assertIn("No such file", r("ls /.dockerenv"))

    def test_kernel_is_the_same_everywhere(self):
        sh = self.shell()
        k = sh.run("uname -r").strip()
        self.assertEqual(k, "5.15.0-126-generic")
        self.assertRegex(sh.run("uname -a"), r"^Linux web01 5\.15\.0-126-generic #136-Ubuntu SMP \w{3} \w{3} +\d+ [\d:]+ UTC 2024 "
                                             r"x86_64 x86_64 x86_64 GNU/Linux\n$")
        self.assertIn(k, sh.run("cat /proc/version"))
        self.assertIn(f"Kernel: Linux {k}", sh.run("hostnamectl"))
        from rpot.sensor.services.ssh import motd
        self.assertIn(f"Welcome to Ubuntu 22.04.5 LTS (GNU/Linux {k} x86_64)", motd(sh))

    def test_debian_role_is_debian(self):
        r = self.shell(self.bkp, "backup").run
        self.assertIn('PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"', r("cat /etc/os-release"))
        self.assertIn("No such file", r("cat /etc/lsb-release"))
        self.assertEqual(r("cat /etc/debian_version"), "12.8\n")
        self.assertIn("6.1.0-27-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.1.115-1 (2024-11-01) x86_64 GNU/Linux", r("uname -a"))
        self.assertIn("command not found", r("lsb_release -a"))
        self.assertIn("/dev/sda1", r("df -h /"))
        self.assertNotIn("mapper", r("df"))
        self.assertIn("uid=34(backup) gid=34(backup)", r("id"))         # the system account, re-homed to /home/backup
        self.assertIn("backup:x:34:34:backup:/home/backup:/bin/bash", r("cat /etc/passwd"))


class TestAccounts(Persona):
    def test_passwd_is_realistic_and_consistent(self):
        sh = self.shell()
        pw = sh.run("cat /etc/passwd")
        rows = [x.split(":") for x in pw.splitlines()]
        self.assertGreaterEqual(len(rows), 30)
        self.assertEqual(sh.run("wc -l /etc/passwd").split()[0], str(len(rows)))
        names = [x[0] for x in rows]
        for sysacct in ("root", "daemon", "www-data", "sshd", "systemd-resolve", "syslog", "mysql", "nobody", "_apt"):
            self.assertIn(sysacct, names)
        dep = next(x for x in rows if x[0] == "deploy")
        self.assertEqual((dep[5], dep[6]), ("/home/deploy", "/bin/bash"))
        self.assertIn(f"uid={dep[2]}(deploy) gid={dep[3]}(deploy) groups={dep[3]}(deploy),33(www-data)", sh.run("id"))
        admin = next(x for x in rows if x[2] == "1000")
        homes = sh.run("ls /home").split()
        for x in rows:                                                   # every login account has its home in /home
            if x[6] == "/bin/bash" and x[5].startswith("/home/"):
                self.assertIn(x[5].split("/")[2], homes)
        self.assertIn(admin[0], homes)
        self.assertIn("Permission denied", sh.run(f"ls /home/{admin[0]}"))
        self.assertIn(admin[0], sh.run("getent group sudo"))
        self.assertIn("deploy", sh.run("getent group www-data"))
        self.assertEqual(sh.run("awk -F: '$3 >= 1000 && $3 < 60000 {print $1}' /etc/passwd"), f"{admin[0]}\ndeploy\n")
        self.assertEqual(sh.run("awk -F: '$3 == 1000 {print $1}' /etc/passwd"), admin[0] + "\n")
        self.assertEqual(sh.run("cut -d: -f1 /etc/passwd | grep -c deploy"), "1\n")
        self.assertIn("Permission denied", sh.run("cat /etc/shadow"))
        self.assertIn("Permission denied", sh.run("ls /root"))
        self.assertEqual(sh.run("echo ~deploy ~"), "/home/deploy /home/deploy\n")

    def test_home_has_skeleton_files(self):
        sh = self.shell()
        out = sh.run("ls -la ~")
        for f in (".bashrc", ".profile", ".bash_logout", ".bash_history", "notes.txt", ".", ".."):
            self.assertRegex(out, rf" {re.escape(f)}\n")
        self.assertIn("# ~/.bashrc: executed by bash(1) for non-login shells.", sh.run("head -1 ~/.bashrc"))
        self.assertRegex(out, r"-rw------- 1 deploy deploy +\d+ .* \.bash_history\n")


class TestResources(Persona):
    def test_df_free_proc_agree(self):
        sh = self.shell()
        df = sh.run("df -h")
        self.assertTrue(df.startswith("Filesystem"))
        self.assertRegex(df, r"\n/dev/mapper/ubuntu--vg-ubuntu--lv +\S+ +\S+ +\S+ +\d+% /\n")
        uid = sh.run("id -u").strip()
        self.assertIn(f"/run/user/{uid}\n", df)
        raw = sh.run("df /").splitlines()[1].split()
        size, used, avail = int(raw[1]), int(raw[2]), int(raw[3])
        self.assertLess(used + avail, size)                             # 5 % reserved, like ext4
        free = sh.run("free -k").splitlines()
        self.assertEqual(free[0].split(), ["total", "used", "free", "shared", "buff/cache", "available"])
        t, u, f, sh_, bc, av = map(int, free[1].split()[1:])
        self.assertEqual(t, u + f + bc)
        mem = sh.run("cat /proc/meminfo")
        self.assertIn(f"MemTotal:       {t:>8} kB", mem)
        self.assertEqual(int(sh.run("free -m").splitlines()[1].split()[1]), t // 1024)
        self.assertTrue(re.match(r"Mem: +\d+(\.\d)?Gi +\d+(\.\d)?[MG]i", sh.run("free -h").splitlines()[1]))
        n = int(sh.run("nproc"))
        self.assertEqual(sh.run("grep -c ^processor /proc/cpuinfo"), f"{n}\n")
        self.assertIn(f"CPU(s):                  {n}\n", sh.run("lscpu"))

    def test_uptime_ps_proc_agree(self):
        sh = self.shell()
        boot = self.web.boot_time()
        days = int((time.time() - boot) // 86400)
        self.assertIn(f"up {days} day", sh.run("uptime"))
        self.assertEqual(int(float(sh.run("cat /proc/uptime").split()[0]) // 86400), days)
        self.assertEqual(sh.run("uptime -s").strip(), time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(boot)))
        ps = sh.run("ps aux").splitlines()
        init = next(x for x in ps if x.split()[1] == "1").split()
        self.assertEqual(init[8], time.strftime("%b%d", time.gmtime(boot)))
        self.assertGreater(len(ps), 60)                                  # kernel threads + services, like a VM
        bash = next(x for x in ps if x.endswith(" -bash")).split()
        self.assertEqual(bash[1], sh.run("echo $$").strip())
        for svc in ("/usr/sbin/apache2 -k start", "/usr/sbin/mysqld", "sshd: deploy@pts/0", "[kthreadd]"):
            self.assertIn(svc, "\n".join(ps))
        own1 = int(next(x for x in sh.run("ps").splitlines() if x.endswith(" ps")).split()[0])
        own2 = int(next(x for x in sh.run("ps").splitlines() if x.endswith(" ps")).split()[0])
        self.assertGreater(own2, own1)
        self.assertIn(str(bash[1]), sh.run("ls /proc"))
        self.assertEqual(sh.run("w -h").split()[:3], ["deploy", "pts/0", "10.9.0.99"])

    def test_listening_ports_match_the_scan_surface(self):
        out = self.shell().run("ss -tln")
        for p in ("0.0.0.0:22", "*:80", "*:443", "127.0.0.1:3306"):
            self.assertIn(p, out.replace(" ", ""))
        self.assertIn("Command 'netstat' not found", self.shell().run("netstat -tulpn"))


class TestNetwork(Persona):
    def test_hostname_and_ip(self):
        r = self.shell().run
        self.assertEqual(r("hostname"), "web01\n")
        self.assertEqual(r("hostname -f"), self.web.fqdn + "\n")         # = the HTTPS certificate name
        self.assertEqual(r("hostname -d"), self.web.domain + "\n")
        self.assertEqual(r("hostname -I"), "10.9.0.22 \n")
        self.assertIn(f"127.0.1.1 {self.web.fqdn} web01", r("cat /etc/hosts"))
        ip = r("ip a")
        self.assertTrue(ip.startswith("1: lo: <LOOPBACK,UP,LOWER_UP>"))
        self.assertIn("inet 127.0.0.1/8 scope host lo", ip)
        self.assertRegex(ip, r"\n    link/ether ([0-9a-f]{2}:){5}[0-9a-f]{2} brd ff:ff:ff:ff:ff:ff\n")
        self.assertIn("inet 10.9.0.22/24 brd 10.9.0.255 scope global ", ip)
        self.assertRegex(ip, r"inet6 fe80::[0-9a-f:]+/64 scope link")
        self.assertIn("default via 10.9.0.1 dev ", r("ip r"))
        self.assertIn("Command 'ifconfig' not found", r("ifconfig"))     # net-tools is not installed on 22.04 server
        self.assertIn("Could not resolve host: evil.example", r("curl http://evil.example/x"))


class TestShellLanguage(Persona):
    def test_arithmetic(self):
        r = self.shell().run
        cases = {"$((1+1))": "2", "$((6*7))": "42", "$(( (3+4)*2 ))": "14", "$((7/2))": "3", "$((-7/2))": "-3",
                 "$((10%3))": "1", "$((2**10))": "1024", "$((1<2))": "1", "$((0x10))": "16", "$((010))": "8",
                 "$((2**63))": "-9223372036854775808", "$((5>3?1:0))": "1", "$((~0))": "-1", "$((1<<4))": "16"}
        for expr, want in cases.items():
            self.assertEqual(r(f"echo {expr}"), want + "\n", expr)
        self.assertEqual(r('X=4; echo "$((X+1)) $(($X*2))"'), "5 8\n")
        self.assertEqual(r("echo $((1/0)); echo $?"), '-bash: 1/0: division by 0 (error token is "0")\n1\n')
        self.assertIn("operand expected", r("echo $((1+))"))
        t = time.process_time()
        self.assertEqual(r("echo $((7**999999999999))"), r("echo $((7**999999999999))"))   # bounded: modular power
        self.assertLess(time.process_time() - t, 1.0)
        self.assertEqual(r("let x=5+5; echo $x"), "10\n")
        self.assertEqual(r("expr 6 \\* 7"), "42\n")

    def test_loops_conditions_and_builtins(self):
        r = self.shell().run
        self.assertEqual(r("for i in 1 2 3; do echo n$i; done"), "n1\nn2\nn3\n")
        self.assertEqual(r("for i in {1..3}; do echo $i; done | wc -l"), "3\n")
        self.assertEqual(r("if [ -f /etc/passwd ]; then echo yes; else echo no; fi"), "yes\n")
        self.assertEqual(r("if [ -d /nope ]; then echo yes; elif [ -d /tmp ]; then echo tmp; fi"), "tmp\n")
        self.assertEqual(r("[ -w /etc/passwd ] || echo ro"), "ro\n")
        self.assertEqual(r("test 3 -gt 2 && echo ok"), "ok\n")
        self.assertEqual(r("for u in $(cut -d: -f1 /etc/passwd | head -2); do id -u $u; done"), "0\n1\n")
        out = r("while true; do echo x; done")
        self.assertEqual(out.count("x"), self.shell().MAX_ITER)          # bounded
        self.assertIn("syntax error", r("for i in 1 2; do echo $i"))
        self.assertEqual(r("printf '%s-%d\\n' a 1 b 2"), "a-1\nb-2\n")
        self.assertEqual(r("seq 3 | tr '\\n' ' '"), "1 2 3 ")
        self.assertEqual(r("echo aGVsbG8K | base64 -d"), "hello\n")
        self.assertEqual(r("echo 'echo inner' | bash"), "inner\n")
        self.assertEqual(r("type cd ls id"), "cd is a shell builtin\nls is aliased to `ls --color=auto'\nid is /usr/bin/id\n")
        self.assertEqual(r("which df free sudo python3"), "/usr/bin/df\n/usr/bin/free\n/usr/bin/sudo\n/usr/bin/python3\n")
        self.assertEqual(r("command -v python3 perl"), "/usr/bin/python3\n/usr/bin/perl\n")
        self.assertIn("/usr/bin/sudo\n", r("find / -perm -4000 -type f 2>/dev/null"))
        self.assertIn("/usr/bin/passwd", r("find / -perm -u=s 2>/dev/null"))
        self.assertIn("/var/www/portal/.env", r("find /var/www -name '.env'"))
        self.assertEqual(r("echo ${HOME} ${#USER} ${NOPE:-dflt}"), "/home/deploy 6 dflt\n")
        self.assertEqual(r("crontab -l; echo $?"), "no crontab for deploy\n1\n")
        self.assertEqual(r("python3 --version"), "Python 3.10.12\n")

    def test_exec_channel_has_no_terminal(self):
        sh = self.shell()
        sh.tty = False
        self.assertIn("a terminal is required", sh.run("sudo id"))
        self.assertEqual(sh.rc, 1)
        self.assertEqual(sh.run("ls /var/www"), "html\nportal\n")       # not a terminal: one name per line


class TestSudo(Persona):
    def test_noninteractive_and_list(self):
        sh = self.shell()
        self.assertEqual(sh.run("sudo -n true; echo rc=$?"), "sudo: a password is required\nrc=1\n")
        lst = sh.run("sudo -l")
        self.assertIn("User deploy may run the following commands on web01:", lst)
        self.assertIn("(root) NOPASSWD: /usr/bin/systemctl reload apache2", lst)
        self.assertEqual(sh.run("sudo systemctl reload apache2; echo $?"), "0\n")   # what .bash_history shows
        self.assertEqual(sh.run("sudo -n systemctl reload apache2 && echo ok"), "ok\n")
        self.assertEqual(sh.run("sudo nope"), "sudo: nope: command not found\n")

    def test_password_prompt_retries_and_continues(self):
        sh = self.shell()
        out = sh.run("sudo id; echo after")
        self.assertEqual(out, "[sudo] password for deploy: ")
        self.assertIsNotNone(sh.pending)
        self.assertEqual(sh.answer("wrong1"), "Sorry, try again.\n[sudo] password for deploy: ")
        self.assertEqual(sh.answer("wrong2"), "Sorry, try again.\n[sudo] password for deploy: ")
        self.assertEqual(sh.answer("wrong3"), "sudo: 3 incorrect password attempts\nafter\n")
        self.assertIsNone(sh.pending)
        self.assertEqual(sh.run("sudo -i"), "[sudo] password for deploy: ")
        out = sh.answer(self.deploy_pw)
        self.assertEqual(out, f"Sorry, user deploy is not allowed to execute '/bin/bash' as root on {self.web.fqdn}.\n")
        self.assertEqual(sh.run(f"echo {self.deploy_pw} | sudo -S cat /etc/shadow"),
                         f"[sudo] password for deploy: Sorry, user deploy is not allowed to execute '/usr/bin/cat /etc/shadow' as root on {self.web.fqdn}.\n")
        types = [e["type"] for e in self.em.events]
        self.assertIn("auth.failed", types)                               # wrong sudo passwords are logged (masked)
        self.assertNotIn("wrong1", repr(self.em.events))

    def test_su_fails(self):
        sh = self.shell()
        self.assertEqual(sh.run("su -"), "Password: ")
        self.assertEqual(sh.answer("toor"), "su: Authentication failure\n")


class TestWebRoot(Persona):
    def test_var_www_matches_the_site(self):
        sh = self.shell()
        self.assertEqual(sh.run("ls /var/www"), "html  portal\n")
        listing = sh.run("ls -la /var/www/portal")
        for f in (".env", ".git", ".htaccess", "index.php", "config.php", "admin", "assets", "lib", "views", "robots.txt"):
            self.assertRegex(listing, rf" {re.escape(f)}\n")
        self.assertRegex(listing, r"-rw-r----- 1 deploy www-data +\d+ .* \.env\n")
        www = os.path.join(self.web.bait_dir, "www")
        for f in os.listdir(www):                                       # every file the HTTP decoy serves is there
            self.assertIn(f, listing)
            self.assertEqual(sh.run(f"cat /var/www/portal/{f}"), open(os.path.join(www, f)).read())
        self.assertTrue(any(e["type"] == "file.read" and e["path"] == "/var/www/portal/.env" for e in self.em.events))
        from rpot.baits import _site_files
        site = dict(_site_files(self.co, self.web.fqdn))                 # = the site backup tarball on BKP01
        self.assertEqual(sh.run("cat /var/www/portal/index.php"), site["index.php"])
        self.assertEqual(sh.run("cat /var/www/portal/admin/login.php"), site["admin/login.php"])
        self.assertIn("DocumentRoot /var/www/portal", sh.run("cat /etc/apache2/sites-enabled/portal.conf"))
        self.assertIn(f"ServerName {self.web.fqdn}", sh.run("cat /etc/apache2/sites-enabled/portal.conf"))
        self.assertEqual(sh.run("cd /var/www/portal && git remote -v | head -1").split()[0], "origin")
        self.assertIn("Apache2 Ubuntu Default Page", sh.run("cat /var/www/html/index.html"))

    def test_http_serves_the_same_static_files(self):
        import http.client
        from rpot.sensor.services.http import start_http
        from test_dc_dns import free_port
        port = free_port()
        start_http(self.web, {"type": "http", "port": port, "server": "Apache/2.4.52 (Ubuntu)"})
        time.sleep(0.3)
        css = self.shell().run("cat /var/www/portal/assets/css/site.css")

        def get(path):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request("GET", path)
            r = c.getresponse()
            body = r.read().decode()
            c.close()
            return r.status, body, r.getheader("Content-Type")
        st, body, ct = get("/assets/css/site.css")
        self.assertEqual((st, body, ct), (200, css, "text/css"))
        self.assertEqual(get("/robots.txt")[1], self.shell().run("cat /var/www/portal/robots.txt"))
        self.assertEqual(get("/.htaccess")[0], 403)                      # stock apache2.conf: ^\.ht denied
        self.assertEqual(get("/.htpasswd")[0], 403)
        self.assertEqual(get("/nope.css")[0], 404)


class TestLocalViews(Persona):
    def test_curl_localhost_is_the_decoy_site(self):
        sh = self.shell()
        page = sh.run("curl -s http://127.0.0.1/")
        from rpot.sensor.services import webthemes as W
        self.assertEqual(page, W.webmail_login(self.co["name"], self.co["email_domain"]))   # what port 80 serves
        head = sh.run("curl -I http://localhost/")
        self.assertTrue(head.startswith("HTTP/1.1 200 OK\nDate: "))
        self.assertIn("Server: Apache/2.4.52 (Ubuntu)\n", head)
        self.assertIn("X-Powered-By: PHP/8.1.2-1ubuntu2.19\n", head)
        self.assertIn("<address>Apache/2.4.52 (Ubuntu) Server at localhost Port 80</address>", sh.run("curl -s localhost/nope"))
        self.assertIn("(60) SSL certificate problem", sh.run(f"curl https://{self.web.fqdn}/"))
        self.assertEqual(sh.run("curl -sk https://localhost/robots.txt"), sh.run("cat /var/www/portal/robots.txt"))
        self.assertIn("‘index.html’ saved", sh.run("cd /tmp; wget http://localhost/; cd"))
        self.assertEqual(sh.run("cat /tmp/index.html"), page)

    def test_ps_shows_the_pipeline_and_proc_net(self):
        sh = self.shell()
        out = sh.run("ps aux | grep apache")
        self.assertIn("/usr/sbin/apache2 -k start", out)
        self.assertRegex(out, r"\ndeploy +\d+ .* grep --color=auto apache\n$")    # grep sees itself, like on a real box
        tcp = sh.run("cat /proc/net/tcp")
        self.assertIn(" 00000000:0016 00000000:0000 0A ", tcp)                       # sshd on 0.0.0.0:22
        self.assertIn(" 0100007F:0CEA 00000000:0000 0A ", tcp)                       # mysqld on 127.0.0.1:3306
        self.assertIn(" 1600090A:0016 6300090A:C3CB 01 ", tcp)                       # this session 10.9.0.22:22 <- .99:50123
        self.assertIn(" 00000000000000000000000000000000:0050 ", sh.run("cat /proc/net/tcp6"))   # apache *:80
        self.assertEqual(len(sh.run("cat ~/.bashrc")), 3771)                          # stock /etc/skel/.bashrc of 22.04


class TestDeterminismAndIsolation(Persona):
    def test_same_install_same_machine_other_install_differs(self):
        a, b = self.shell(), self.shell()
        for cmd in ("cat /etc/passwd", "df", "cat /etc/machine-id", "nproc", "ip a", "lsblk", "cat /etc/fstab"):
            self.assertEqual(a.run(cmd), b.run(cmd), cmd)
        with tempfile.TemporaryDirectory() as d:
            other, _ = ctx_for(d, self.tokens, self.co, SENSORS, "WEB01", "linux-web-hosting")
            other.bait_dir = self.web.bait_dir
            c = self.shell(other)
            self.assertNotEqual(a.run("cat /etc/machine-id"), c.run("cat /etc/machine-id"))

    def test_no_host_paths_are_read_and_nothing_is_written(self):
        sh = self.shell()
        for p in ("/proc/self/environ", "/proc/1/environ", "/sys/class/net/lo/address", "/.dockerenv",
                  "/opt/redpot/rpot.json", "/app/rpot/sensor/main.py"):
            out = sh.run(f"cat {p}")
            self.assertTrue(out.startswith("cat: ") and out.endswith(("No such file or directory\n", "Permission denied\n")), (p, out))
        self.assertEqual(sh.run("cat /dev/null; head -c 10 /dev/zero | wc -c"), "10\n")
        self.assertIn("PasswordAuthentication yes", sh.run("cat /etc/ssh/sshd_config"))
        before = set(os.listdir(self.web.bait_dir))
        sh.run("echo x > ~/new.txt; rm -f ~/notes.txt; cp /etc/passwd /tmp/p; mkdir /tmp/d; touch /tmp/t")
        self.assertEqual(set(os.listdir(self.web.bait_dir)), before)
        self.assertTrue(os.path.isfile(os.path.join(self.web.bait_dir, "home", "deploy", "notes.txt")))
        self.assertEqual(sh.run("cat ~/new.txt"), "x\n")
        self.assertIn("No such file", sh.run("cat ~/notes.txt"))          # gone for this session only

    def test_whole_tree_walks_are_bounded(self):
        sh = self.shell()
        t = time.process_time()
        out = sh.run("find / -name '*.zz' 2>/dev/null; grep -r zz_nothing / 2>/dev/null; du -sh / 2>/dev/null; ls -R / | wc -l")
        self.assertLess(time.process_time() - t, 10.0)                  # a few hundred ms in the lab; bounded walk
        self.assertLess(len(out), 4096)


class TestReconBattery(Persona):
    def test_the_pentest_one_liner_looks_like_ubuntu(self):
        sh = self.shell()
        out = sh.run(BATTERY)
        for tell in ("command not found", "No such file", "[sudo] password", "(1+1)"):
            self.assertNotIn(tell, out)
        lines = out.splitlines()
        self.assertTrue(lines[0].startswith('PRETTY_NAME="Ubuntu 22.04.5 LTS"'))
        self.assertIn("sudo: a password is required", out)
        self.assertIn("\n2\n", out)
        self.assertRegex(out, r"\ntotal \d+\ndrwxr-xr-x +\d+ root +root +4096 .* \.\n")
        self.assertRegex(out, r"\n(3\d|4\d) /etc/passwd\n$")


class TestSSHChannel(Persona):
    """Over a real SSH connection: exit status, password prompt without echo, events per command."""

    @pytest.mark.slow
    def test_exec_and_shell(self):
        import paramiko
        from rpot.sensor.services.ssh import start_ssh, _host_keys
        from test_dc_dns import free_port
        _host_keys(self.web)
        port = free_port()
        start_ssh(self.web, {"type": "ssh", "port": port})
        time.sleep(0.2)
        self.em.events.clear()
        t = paramiko.Transport(socket.create_connection(("127.0.0.1", port), timeout=5))
        try:
            t.start_client(timeout=10)
            t.auth_password("deploy", self.deploy_pw)
            ch = t.open_session(timeout=5)
            ch.exec_command("echo $((6*7)); false")
            self.assertEqual(ch.recv_exit_status(), 1)
            self.assertEqual(ch.makefile().read().decode(), "42\r\n")
            ch = t.open_session(timeout=5)
            ch.get_pty()
            ch.invoke_shell()
            ch.settimeout(5)

            def until(s):
                buf, end = b"", time.time() + 8
                while s.encode() not in buf and time.time() < end:
                    try:
                        buf += ch.recv(65536)
                    except socket.timeout:
                        break
                return buf.decode()
            banner = until("$ ")
            self.assertIn("Welcome to Ubuntu 22.04.5 LTS", banner)
            ch.sendall("sudo id\r")
            self.assertTrue(until("password for deploy: ").endswith("[sudo] password for deploy: "))
            ch.sendall("s3cr3t-wr0ng\r")
            got = until("password for deploy: ")
            self.assertNotIn("s3cr3t", got)                                   # not echoed
            self.assertIn("Sorry, try again.", got)
            ch.sendall("\x03")
            self.assertIn("^C", until("$ "))
            ch.sendall("echo done\r")
            self.assertIn("done", until("done\r\n"))
            ch.close()
        finally:
            t.close()
        cmds = [e.get("cmd") for e in self.em.events if e["type"] == "cmd.exec"]
        self.assertEqual(cmds, ["echo $((6*7)); false", "sudo id", "echo done"])
        self.assertNotIn("s3cr3t-wr0ng", repr(self.em.events))


if __name__ == "__main__":
    unittest.main()
