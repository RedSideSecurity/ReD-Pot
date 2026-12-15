"""Persona of a Linux decoy as seen from its fake SSH shell (pentest P-4): distribution files, accounts, disks,
memory, processes, network, the web root. Everything is derived from the role's "os" string, the company persona
and a per-install secret (ctx.persona_secret), so two logins see the same machine and two installs differ.

Nothing here reads the real host: the only real inputs are the bait tree (home dirs, the web root, the FTP tree)
and, on host-network installs, the MAC address and netmask of the decoy's OWN interface (both visible on that LAN).
"""
import hashlib
import math
import os
import posixpath
import socket
import struct
import time

from rpot.sensor.base import safe_join

DAY = 86400


# ------------------------------------------------------------------------------------------------ helpers
def _h(s):
    """Stable small hash (str hash() differs per process)."""
    return int.from_bytes(hashlib.sha256(str(s).encode()).digest()[:4], "big")


def _secret(ctx, label):
    f = getattr(ctx, "persona_secret", None)
    if callable(f):
        try:
            return f(label)
        except Exception:
            pass
    return hashlib.sha256(f"{getattr(ctx, 'name', 'HOST')}\0{label}".encode()).digest()


def human(n_bytes, unit_suffix=""):
    """coreutils -h: powers of 1024, rounded UP, one decimal below 10 (9.8G, 27G, 4.0K, 0)."""
    if n_bytes <= 0:
        return "0"
    units = ["", "K", "M", "G", "T", "P"]
    v, i = float(n_bytes), 0
    while v >= 1024 and i < len(units) - 1:
        v /= 1024.0
        i += 1
    if i == 0:
        return f"{int(v)}"
    if v < 10:
        v = math.ceil(v * 10) / 10.0
        if v >= 10:
            return f"{int(v)}{units[i]}{unit_suffix}"
        return f"{v:.1f}{units[i]}{unit_suffix}"
    v = math.ceil(v)
    if v >= 1024 and i < len(units) - 1:
        return f"1.0{units[i + 1]}{unit_suffix}"
    return f"{int(v)}{units[i]}{unit_suffix}"


def free_human(kb):
    """procps free -h: Bi/Ki/Mi/Gi, one decimal below 10, plain integer above."""
    b = kb * 1024
    if b == 0:
        return "0B"
    units = ["B", "Ki", "Mi", "Gi", "Ti"]
    v, i = float(b), 0
    while v >= 1024 and i < len(units) - 1:
        v /= 1024.0
        i += 1
    return f"{v:.1f}{units[i]}" if v < 10 else f"{int(round(v))}{units[i]}"


def ls_time(mtime, now=None):
    now = time.time() if now is None else now
    t = time.localtime(mtime)
    if now - mtime > 182 * DAY or mtime - now > 3600:
        return time.strftime("%b ", t) + f"{t.tm_mday:>2}  " + str(t.tm_year)
    return time.strftime("%b ", t) + f"{t.tm_mday:>2} " + time.strftime("%H:%M", t)


class Node:
    __slots__ = ("kind", "mode", "owner", "group", "mtime", "size", "real", "text", "bait", "nlink")

    def __init__(self, kind, mode, owner="root", group="root", mtime=0.0, size=None, real=None, text=None,
                 bait=False, nlink=None):
        self.kind, self.mode, self.owner, self.group, self.mtime = kind, mode, owner, group, mtime
        self.size, self.real, self.text, self.bait, self.nlink = size, real, text, bait, nlink


# ------------------------------------------------------------------------------------------------ distributions
DISTROS = {
    "jammy": {
        "id": "ubuntu", "kernel": "5.15.0-126-generic",
        "kver": "#136-Ubuntu SMP Wed Nov 6 10:38:22 UTC 2024",
        "kbuild": "(buildd@lcy02-amd64-074) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38)",
        "bash": "5.1.16(1)-release", "python": "3.10.12", "debian_version": "bookworm/sid",
        "path": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin",
        "sudo": "1.9.9",
    },
    "bookworm": {
        "id": "debian", "kernel": "6.1.0-27-amd64",
        "kver": "#1 SMP PREEMPT_DYNAMIC Debian 6.1.115-1 (2024-11-01)",
        "kbuild": "(debian-kernel@lists.debian.org) (gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40)",
        "bash": "5.2.15(1)-release", "python": "3.11.2", "debian_version": "12.8",
        "path": "/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games",
        "sudo": "1.9.13p3",
    },
}

UBUNTU_PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin
gnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
_apt:x:100:65534::/nonexistent:/usr/sbin/nologin
systemd-network:x:101:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin
systemd-resolve:x:102:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin
messagebus:x:103:104::/nonexistent:/usr/sbin/nologin
systemd-timesync:x:104:105:systemd Time Synchronization,,,:/run/systemd:/usr/sbin/nologin
pollinate:x:105:1::/var/cache/pollinate:/bin/false
sshd:x:106:65534::/run/sshd:/usr/sbin/nologin
syslog:x:107:113::/home/syslog:/usr/sbin/nologin
uuidd:x:108:114::/run/uuidd:/usr/sbin/nologin
tcpdump:x:109:115::/nonexistent:/usr/sbin/nologin
tss:x:110:116:TPM software stack,,,:/var/lib/tpm:/bin/false
landscape:x:111:117::/var/lib/landscape:/usr/sbin/nologin
fwupd-refresh:x:112:118:fwupd-refresh user,,,:/run/systemd:/usr/sbin/nologin
usbmux:x:113:46:usbmux daemon,,,:/var/lib/usbmux:/usr/sbin/nologin
lxd:x:999:100::/var/snap/lxd/common/lxd:/bin/false
"""

DEBIAN_PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin
_apt:x:42:65534::/nonexistent:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
systemd-network:x:998:998:systemd Network Management:/:/usr/sbin/nologin
systemd-timesync:x:997:997:systemd Time Synchronization:/:/usr/sbin/nologin
messagebus:x:100:107::/nonexistent:/usr/sbin/nologin
sshd:x:101:65534::/run/sshd:/usr/sbin/nologin
"""

UBUNTU_GROUP = """root:x:0:
daemon:x:1:
bin:x:2:
sys:x:3:
adm:x:4:syslog{admin}
tty:x:5:
disk:x:6:
lp:x:7:
mail:x:8:
news:x:9:
uucp:x:10:
man:x:12:
proxy:x:13:
kmem:x:15:
dialout:x:20:
fax:x:21:
voice:x:22:
cdrom:x:24:{admin0}
floppy:x:25:
tape:x:26:
sudo:x:27:{admin0}
audio:x:29:
dip:x:30:{admin0}
www-data:x:33:{www}
backup:x:34:
operator:x:37:
list:x:38:
irc:x:39:
src:x:40:
gnats:x:41:
shadow:x:42:
utmp:x:43:
video:x:44:
sasl:x:45:
plugdev:x:46:{admin0}
staff:x:50:
games:x:60:
users:x:100:
nogroup:x:65534:
systemd-journal:x:101:
systemd-network:x:102:
systemd-resolve:x:103:
messagebus:x:104:
systemd-timesync:x:105:
input:x:106:
sgx:x:107:
kvm:x:108:
render:x:109:
lxd:x:110:{admin0}
_ssh:x:111:
crontab:x:112:
syslog:x:113:
uuidd:x:114:
tcpdump:x:115:
tss:x:116:
landscape:x:117:
fwupd-refresh:x:118:
"""

DEBIAN_GROUP = """root:x:0:
daemon:x:1:
bin:x:2:
sys:x:3:
adm:x:4:
tty:x:5:
disk:x:6:
lp:x:7:
mail:x:8:
news:x:9:
uucp:x:10:
man:x:12:
proxy:x:13:
kmem:x:15:
dialout:x:20:
fax:x:21:
voice:x:22:
cdrom:x:24:{admin0}
floppy:x:25:{admin0}
tape:x:26:
sudo:x:27:{admin0}
audio:x:29:{admin0}
dip:x:30:{admin0}
www-data:x:33:{www}
backup:x:34:
operator:x:37:
list:x:38:
irc:x:39:
src:x:40:
shadow:x:42:
utmp:x:43:
video:x:44:{admin0}
sasl:x:45:
plugdev:x:46:{admin0}
staff:x:50:
games:x:60:
users:x:100:{admin0}
nogroup:x:65534:
systemd-journal:x:999:
systemd-network:x:998:
systemd-timesync:x:997:
input:x:996:
sgx:x:995:
kvm:x:994:
render:x:993:
netdev:x:101:{admin0}
messagebus:x:102:
_ssh:x:103:
"""

BASH_LOGOUT = """# ~/.bash_logout: executed by bash(1) when login shell exits.

# when leaving the console clear the screen to increase privacy

if [ "$SHLVL" = 1 ]; then
    [ -x /usr/bin/clear_console ] && /usr/bin/clear_console -q
fi
"""

PROFILE = """# ~/.profile: executed by the command interpreter for login shells.
# This file is not read by bash(1), if ~/.bash_profile or ~/.bash_login
# exists.
# see /usr/share/doc/bash/examples/startup-files for examples.
# the files are located in the bash-doc package.

# the default umask is set in /etc/profile; for setting the umask
# for ssh logins, install and configure the libpam-umask package.
#umask 022

# if running bash
if [ -n "$BASH_VERSION" ]; then
    # include .bashrc if it exists
    if [ -f "$HOME/.bashrc" ]; then
\t. "$HOME/.bashrc"
    fi
fi

# set PATH so it includes user's private bin if it exists
if [ -d "$HOME/bin" ] ; then
    PATH="$HOME/bin:$PATH"
fi

# set PATH so it includes user's private bin if it exists
if [ -d "$HOME/.local/bin" ] ; then
    PATH="$HOME/.local/bin:$PATH"
fi
""".replace("\\t", "\t")

BASHRC = """# ~/.bashrc: executed by bash(1) for non-login shells.
# see /usr/share/doc/bash/examples/startup-files (in the package bash-doc)
# for examples

# If not running interactively, don't do anything
case $- in
    *i*) ;;
      *) return;;
esac

# don't put duplicate lines or lines starting with space in the history.
# See bash(1) for more options
HISTCONTROL=ignoreboth

# append to the history file, don't overwrite it
shopt -s histappend

# for setting history length see HISTSIZE and HISTFILESIZE in bash(1)
HISTSIZE=1000
HISTFILESIZE=2000

# check the window size after each command and, if necessary,
# update the values of LINES and COLUMNS.
shopt -s checkwinsize

# If set, the pattern "**" used in a pathname expansion context will
# match all files and zero or more directories and subdirectories.
#shopt -s globstar

# make less more friendly for non-text input files, see lesspipe(1)
[ -x /usr/bin/lesspipe ] && eval "$(SHELL=/bin/sh lesspipe)"

# set variable identifying the chroot you work in (used in the prompt below)
if [ -z "${debian_chroot:-}" ] && [ -r /etc/debian_chroot ]; then
    debian_chroot=$(cat /etc/debian_chroot)
fi

# set a fancy prompt (non-color, unless we know we "want" color)
case "$TERM" in
    xterm-color|*-256color) color_prompt=yes;;
esac

# uncomment for a colored prompt, if the terminal has the capability; turned
# off by default to not distract the user: the focus in a terminal window
# should be on the output of commands, not on the prompt
#force_color_prompt=yes

if [ -n "$force_color_prompt" ]; then
    if [ -x /usr/bin/tput ] && tput setaf 1 >&/dev/null; then
\t# We have color support; assume it's compliant with Ecma-48
\t# (ISO/IEC-6429). (Lack of such support is extremely rare, and such
\t# a case would tend to support setf rather than setaf.)
\tcolor_prompt=yes
    else
\tcolor_prompt=
    fi
fi

if [ "$color_prompt" = yes ]; then
    PS1='${debian_chroot:+($debian_chroot)}\\[\\033[01;32m\\]\\u@\\h\\[\\033[00m\\]:\\[\\033[01;34m\\]\\w\\[\\033[00m\\]\\$ '
else
    PS1='${debian_chroot:+($debian_chroot)}\\u@\\h:\\w\\$ '
fi
unset color_prompt force_color_prompt

# If this is an xterm set the title to user@host:dir
case "$TERM" in
xterm*|rxvt*)
    PS1="\\[\\e]0;${debian_chroot:+($debian_chroot)}\\u@\\h: \\w\\a\\]$PS1"
    ;;
*)
    ;;
esac

# enable color support of ls and also add handy aliases
if [ -x /usr/bin/dircolors ]; then
    test -r ~/.dircolors && eval "$(dircolors -b ~/.dircolors)" || eval "$(dircolors -b)"
    alias ls='ls --color=auto'
    #alias dir='dir --color=auto'
    #alias vdir='vdir --color=auto'

    alias grep='grep --color=auto'
    alias fgrep='fgrep --color=auto'
    alias egrep='egrep --color=auto'
fi

# colored GCC warnings and errors
#export GCC_COLORS='error=01;31:warning=01;35:note=01;36:caret=01;32:locus=01:quote=01'

# some more ls aliases
alias ll='ls -alF'
alias la='ls -A'
alias l='ls -CF'

# Add an "alert" alias for long running commands.  Use like so:
#   sleep 10; alert
alias alert='notify-send --urgency=low -i "$([ $? = 0 ] && echo terminal || echo error)" "$(history|tail -n1|sed -e '\\''s/^\\s*[0-9]\\+\\s*//;s/[;&|]\\s*alert$//'\\'')"'

# Alias definitions.
# You may want to put all your additions into a separate file like
# ~/.bash_aliases, instead of adding them here directly.
# See /usr/share/doc/bash-doc/examples in the bash-doc package.

if [ -f ~/.bash_aliases ]; then
    . ~/.bash_aliases
fi

# enable programmable completion features (you don't need to enable
# this, if it's already enabled in /etc/bash.bashrc and /etc/profile
# sources /etc/bash.bashrc).
if ! shopt -oq posix; then
  if [ -f /usr/share/bash-completion/bash_completion ]; then
    . /usr/share/bash-completion/bash_completion
  elif [ -f /etc/bash_completion ]; then
    . /etc/bash_completion
  fi
fi
""".replace("\\t", "\t")

SYS_CRONTAB = """# /etc/crontab: system-wide crontab
# Unlike any other crontab you don't have to run the `crontab'
# command to install the new version when you edit this file
# and files in /etc/cron.d. These files also have username fields,
# that none of the other crontabs do.

SHELL=/bin/sh
# You can also override PATH, but by default, newer versions inherit it from the environment
#PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin

# Example of job definition:
# .---------------- minute (0 - 59)
# |  .------------- hour (0 - 23)
# |  |  .---------- day of month (1 - 31)
# |  |  |  .------- month (1 - 12) OR jan,feb,mar,apr ...
# |  |  |  |  .---- day of week (0 - 6) (Sunday=0 or 7) OR sun,mon,tue,wed,thu,fri,sat
# |  |  |  |  |
# *  *  *  *  * user-name command to be executed
17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly
25 6\t* * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }
47 6\t* * 7\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.weekly; }
52 6\t1 * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.monthly; }
#
""".replace("\\t", "\t")

SHELLS = """# /etc/shells: valid login shells
/bin/sh
/bin/bash
/usr/bin/bash
/bin/rbash
/usr/bin/rbash
/usr/bin/sh
/bin/dash
/usr/bin/dash
"""

ETC_NAMES = ("adduser.conf alternatives apache2 apparmor apparmor.d apt bash.bashrc bash_completion.d bindresvport.blacklist "
             "ca-certificates ca-certificates.conf cloud cron.d cron.daily cron.hourly cron.monthly cron.weekly crontab "
             "dbus-1 debconf.conf debian_version default deluser.conf dhcp dpkg environment fstab fwupd gai.conf group "
             "group- gshadow host.conf hostname hosts hosts.allow hosts.deny init.d inputrc issue issue.net kernel "
             "ld.so.cache ld.so.conf ld.so.conf.d legal libaudit.conf locale.alias locale.gen localtime logrotate.conf "
             "logrotate.d lsb-release machine-id magic mime.types mke2fs.conf modprobe.d modules motd mtab mysql netplan "
             "network networkd-dispatcher nsswitch.conf opt os-release pam.conf pam.d passwd passwd- php profile "
             "profile.d protocols python3 python3.10 rc0.d rc1.d rc2.d rc3.d rc4.d rc5.d rc6.d rcS.d resolv.conf rmt rpc "
             "rsyslog.conf rsyslog.d security selinux services shadow shadow- shells skel ssh ssl subgid subuid sudo.conf "
             "sudoers sudoers.d sysctl.conf sysctl.d systemd terminfo timezone tmpfiles.d ubuntu-advantage ucf.conf udev "
             "ufw update-motd.d vim wgetrc xattr.conf").split()

USR_BIN = ("apt apt-get awk base64 basename bash cat chgrp chmod chown cmp cp crontab curl cut date dd df diff dig "
           "dirname dmesg du echo env expr false find free ftp git grep groups gzip head hostname hostnamectl id ip "
           "journalctl kill last less ln locale logger ls lsb_release lsblk lscpu md5sum mkdir more mount mv nano nc "
           "netcat nproc openssl passwd perl ping printf ps pwd python3 readlink realpath rm rmdir rsync scp sed seq sh "
           "sha256sum sleep sort ssh ssh-keygen stat su sudo systemctl tail tar tee test timeout top touch tr true "
           "uname uniq uptime vi vim w wc wget whereis which who whoami xargs").split()


class Host:
    """The fake machine behind the SSH shell of one decoy."""

    def __init__(self, ctx, home_root):
        self.ctx, self.home_root = ctx, home_root
        self.name = str(getattr(ctx, "name", "host")).lower()
        fq = getattr(ctx, "fqdn", None)
        if not isinstance(fq, str) or not fq:
            dom = (getattr(ctx, "cfg", None) or {}).get("company", {}).get("domain") if isinstance(getattr(ctx, "cfg", None), dict) else None
            fq = f"{self.name}.{dom}" if dom else self.name
        self.fqdn = fq.lower()
        self.domain = self.fqdn.split(".", 1)[1] if "." in self.fqdn else ""
        os_ = str(getattr(ctx, "os", "") or "")
        self.os_name = os_ or "Ubuntu 22.04.5 LTS"
        self.debian = "debian" in os_.lower()
        self.ubuntu = not self.debian
        self.codename = "bookworm" if self.debian else "jammy"
        self.d = DISTROS[self.codename]
        role = getattr(ctx, "role", None) or {}
        rid = str(role.get("id", "")) if isinstance(role, dict) else ""
        self.services = [s for s in (role.get("services", []) if isinstance(role, dict) else []) if isinstance(s, dict)]
        self.web = "web" in rid or any(s.get("type") == "http" for s in self.services)
        self.ftp = "ftp" in rid or "backup" in rid
        self.dns = "dns" in rid
        r = int.from_bytes(_secret(ctx, "linux-host")[:8], "big")
        self.r = r
        self.cpus = (2, 2, 4, 4, 4, 8)[r % 6]
        gib = {2: 4, 4: 8, 8: 16}[self.cpus]
        self.mem_kb = int(gib * 1048576 * 0.9675) + (r >> 8) % 4096 * 4
        self.swap_kb = 4194300 if self.ubuntu else 998396
        self.root_gib = (19.0, 28.5, 38.2, 48.0, 78.2)[(r >> 20) % 5]
        self.root_used = 0.17 + ((r >> 24) % 23) / 100.0
        self.cpu_model = ("Intel(R) Xeon(R) Silver 4214R CPU @ 2.40GHz", "Intel(R) Xeon(R) Gold 6230R CPU @ 2.10GHz",
                          "Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz", "AMD EPYC 7302 16-Core Processor")[(r >> 28) % 4]
        self.install = 1696118400 + ((r >> 32) % 240) * DAY + 3600 * (9 + (r >> 40) % 8)   # Oct 2023 .. Jun 2024
        if self.debian:
            self.install = max(self.install, 1704067200)
        self.mid = hashlib.sha256(_secret(ctx, "machine-id")).hexdigest()[:32]
        self.admin = self._admin_user()
        self.users = self._users()
        self._mac = None

    # ------------------------------------------------------------------------------------------- facts
    def boot(self):
        bt = getattr(self.ctx, "boot_time", None)
        if callable(bt):
            try:
                return bt()
            except Exception:
                pass
        return time.time() - 41 * DAY - 3 * 3600

    def uptime_s(self):
        return max(60, int(time.time() - self.boot()))

    def ip(self):
        em = getattr(self.ctx, "em", None)
        ip = getattr(em, "sensor_ip", None)
        return ip if isinstance(ip, str) and ip.count(".") == 3 else "10.0.0.15"

    def prefix(self):
        """Netmask of the decoy's own interface (host-network installs), else /24."""
        try:
            from rpot.sensor.base import bind_device
            import fcntl
            dev = bind_device()
            if dev:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as so:
                    r = fcntl.ioctl(so.fileno(), 0x891b, struct.pack("256s", dev[:15].encode()))   # SIOCGIFNETMASK
                bits = bin(int.from_bytes(r[20:24], "big")).count("1")
                if 8 <= bits <= 30:
                    return bits
        except Exception:
            pass
        return 24

    def net(self):
        import ipaddress
        p = self.prefix()
        n = ipaddress.ip_network(f"{self.ip()}/{p}", strict=False)
        return n, str(n.broadcast_address), str(n.network_address + 1)

    def mac(self):
        """The decoy interface's real MAC on host-network installs (what ARP shows on that LAN); otherwise a
        stable per-install address with a hypervisor prefix."""
        if self._mac:
            return self._mac
        m = None
        try:
            from rpot.sensor.base import bind_device
            from rpot.sensor.services.dcudp import iface_mac
            dev = bind_device()
            m = iface_mac(dev) if dev else None
        except Exception:
            m = None
        if not m:
            s = _secret(self.ctx, "mac")
            m = bytes([0x52, 0x54, 0x00, s[0], s[1], s[2]])
        self._mac = ":".join(f"{b:02x}" for b in m)
        return self._mac

    def iface(self):
        """Interface name the hypervisor of this MAC gives a current Ubuntu/Debian guest."""
        mac = self.mac().lower()
        if mac.startswith("08:00:27"):
            return "enp0s3"
        if mac.startswith(("00:50:56", "00:0c:29")):
            return "ens160" if self.r % 2 else "ens33"
        if mac.startswith("00:15:5d"):
            return "eth0"
        return "ens18"

    def ll6(self):
        b = bytes.fromhex(self.mac().replace(":", ""))
        e = bytes([b[0] ^ 2]) + b[1:3] + b"\xff\xfe" + b[3:]
        g = [e[i] << 8 | e[i + 1] for i in range(0, 8, 2)]
        return "fe80::" + ":".join(f"{x:x}" for x in g)

    def _admin_user(self):
        """uid 1000: the admin who installed the box — an IT person of the company persona when there is one."""
        import re
        cfg = getattr(self.ctx, "cfg", None)
        users = (cfg.get("company", {}).get("users") or []) if isinstance(cfg, dict) else []
        it = [u for u in users if isinstance(u, dict) and u.get("dept") == "IT"] or [u for u in users if isinstance(u, dict)]
        for u in it:
            name = re.sub(r"[^a-z0-9._-]", "", str(u.get("username", "")).lower())[:24]
            if name and name[0].isalpha() and name not in self.bait_users():
                return name, str(u.get("full_name", ""))[:40].replace(":", "")
        return ("sysadmin", "System Administrator")

    def bait_users(self):
        d = safe_join(self.home_root, "home") if self.home_root else None
        try:
            return sorted(x for x in os.listdir(d) if os.path.isdir(os.path.join(d, x))) if d and os.path.isdir(d) else []
        except OSError:
            return []

    def _users(self):
        """passwd entries: (name, uid, gid, gecos, home, shell). Bait users get the homes their bait tree is in."""
        base = DEBIAN_PASSWD if self.debian else UBUNTU_PASSWD
        rows = [ln.split(":") for ln in base.splitlines() if ln]
        rows = [[a, b, int(c), int(d), e, f, g] for a, b, c, d, e, f, g in rows]
        nxt_sys = max(x[2] for x in rows if 100 <= x[2] < 900) + 1
        nxt_gid = 119 if self.ubuntu else 104                 # after the stock system groups
        for name, gecos, home, sh in (("mysql", "MySQL Server,,,", "/nonexistent", "/bin/false"),) * self.web + \
                (("bind", "", "/var/cache/bind", "/usr/sbin/nologin"),) * self.dns + \
                (("ftp", "ftp daemon,,,", "/srv/ftp", "/usr/sbin/nologin"),) * self.ftp:
            rows.append([name, "x", nxt_sys, nxt_gid, gecos, home, sh])
            nxt_sys += 1
            nxt_gid += 1
        an, af = self.admin
        rows.append([an, "x", 1000, 1000, f"{af},,,", f"/home/{an}", "/bin/bash"])
        uid = 1001
        for u in self.bait_users():
            hit = next((x for x in rows if x[0] == u), None)
            if hit:                                   # e.g. "backup": the admin re-homed the system account
                hit[5], hit[6] = f"/home/{u}", "/bin/bash"
                continue
            rows.append([u, "x", uid, uid, ",,,", f"/home/{u}", "/bin/bash"])
            uid += 1
        return rows

    def user(self, name):
        hit = next((x for x in self.users if x[0] == name), None)
        if hit:
            return hit
        uid = max(x[2] for x in self.users if x[2] < 60000) + 1
        row = [name, "x", uid, uid, ",,,", f"/home/{name}", "/bin/bash"]
        self.users.append(row)
        return row

    def groups_of(self, name):
        """[(gid, group)] of a user: primary first."""
        u = self.user(name)
        out = [(u[3], self.group_name(u[3]) or name)]
        for ln in self.group_text().splitlines():
            g, _, gid, mem = ln.split(":")
            if name in mem.split(",") and int(gid) != u[3]:
                out.append((int(gid), g))
        return out

    def group_name(self, gid):
        for ln in self.group_text().splitlines():
            g, _, i, _ = ln.split(":")
            if int(i) == gid:
                return g
        return None

    def uid_name(self, uid):
        return next((x[0] for x in self.users if x[2] == uid), str(uid))

    def passwd_text(self):
        return "".join(":".join(str(v) for v in x) + "\n" for x in self.users)

    def group_text(self):
        an = self.admin[0]
        www = ",".join(u for u in self.bait_users() if self.web and u == "deploy")
        txt = (DEBIAN_GROUP if self.debian else UBUNTU_GROUP).format(admin="," + an, admin0=an, www=www)
        rows = txt.splitlines()
        for x in self.users:
            if (x[0] in ("mysql", "bind", "ftp") or 1000 <= x[2] < 60000) and not any(r.split(":")[2] == str(x[3]) for r in rows):
                rows.append(f"{x[0]}:x:{x[3]}:")
        return "\n".join(rows) + "\n"

    # ------------------------------------------------------------------------------------------- memory / disk
    def mem(self):
        """kB figures (stable per install, a small drift per minute): total, used, free, shared, buff/cache, avail."""
        t = self.mem_kb
        j = int.from_bytes(hashlib.sha256(_secret(self.ctx, "mem") + str(int(time.time() // 60)).encode()).digest()[:2], "big")
        used = int(t * (0.13 + (self.r >> 44) % 9 / 100.0 + (0.06 if self.web else 0))) + j % 9000
        bc = int(t * (0.31 + (self.r >> 48) % 15 / 100.0)) + j % 5000
        shared = 1100 + (self.r >> 52) % 3000
        free = t - used - bc
        avail = free + int(bc * 0.82)
        return t, used, free, shared, bc, avail

    def swap(self):
        up_days = self.uptime_s() / DAY
        used = 0 if up_days < 10 or self.debian else 256 * (2 + (self.r >> 56) % 12)
        return self.swap_kb, used, self.swap_kb - used

    def mounts(self, uid):
        """(source, fstype, size_kb, used_kb, avail_kb, target) in df order."""
        t = self.mem_kb
        run = t // 10
        root_kb = int(self.root_gib * 1048576 * 0.978)
        used = int(root_kb * self.root_used)
        avail = max(0, int(root_kb * 0.95) - used)
        rows = [("tmpfs", "tmpfs", run, 1124 + self.r % 900, None, "/run")]
        if self.ubuntu:
            rows.append(("/dev/mapper/ubuntu--vg-ubuntu--lv", "ext4", root_kb, used, avail, "/"))
        else:
            rows.insert(0, ("udev", "devtmpfs", t // 2 - 9000, 0, None, "/dev"))
            rows.append(("/dev/sda1", "ext4", root_kb, used, avail, "/"))
        rows += [("tmpfs", "tmpfs", t // 2, 0, None, "/dev/shm"), ("tmpfs", "tmpfs", 5120, 0, None, "/run/lock")]
        if self.ubuntu:
            rows.append(("/dev/sda2", "ext4", 1992552, 258916 + self.r % 40000, None, "/boot"))
            rows += [("/dev/loop0", "squashfs", 65536, 65536, 0, "/snap/core20/2434"),
                     ("/dev/loop1", "squashfs", 93952, 93952, 0, "/snap/lxd/29619"),
                     ("/dev/loop2", "squashfs", 39552, 39552, 0, "/snap/snapd/21759")]
        rows.append(("tmpfs", "tmpfs", run, 4, None, f"/run/user/{uid}"))
        out = []
        for src, fs, size, u, a, tgt in rows:
            if a is None:
                a = size - u if fs in ("tmpfs", "devtmpfs") else max(0, int(size * 0.95) - u)
            out.append((src, fs, size, u, a, tgt))
        return out

    # ------------------------------------------------------------------------------------------- processes
    def session(self, user, t0):
        """PIDs of the attacker's login: sshd [priv], systemd --user, (sd-pam), sshd user, bash."""
        up_days = max(0.0, (t0 - self.boot()) / DAY)
        base = 1800 + int(up_days * (1650 + self.r % 900)) + (self.r >> 12) % 997
        return {"priv": base, "systemd": base + 3, "sdpam": base + 4, "sshd": base + 96, "bash": base + 97}

    def processes(self, user, t0, pids, own_pid, own_cmd):
        """Rows: (user, pid, ppid, vsz, rss, tty, stat, start_epoch, cpu_seconds, cmd)."""
        boot = self.boot()
        up = max(60, time.time() - boot)
        k = [("kthreadd", 2), ("rcu_gp", 3), ("rcu_par_gp", 4), ("slub_flushwq", 5), ("netns", 6),
             ("kworker/0:0H-events_highpri", 8), ("mm_percpu_wq", 10), ("rcu_tasks_rude_", 11),
             ("rcu_tasks_trace", 12), ("ksoftirqd/0", 13), ("rcu_sched", 14), ("migration/0", 15),
             ("idle_inject/0", 16), ("cpuhp/0", 18)]
        pid = 19
        for c in range(1, self.cpus):
            k += [(f"cpuhp/{c}", pid), (f"idle_inject/{c}", pid + 1), (f"migration/{c}", pid + 2), (f"ksoftirqd/{c}", pid + 3),
                  (f"kworker/{c}:0H-events_highpri", pid + 5)]
            pid += 6
        for n in ("kdevtmpfs", "inet_frag_wq", "kauditd", "khungtaskd", "oom_reaper", "writeback", "kcompactd0",
                  "ksmd", "khugepaged", "kintegrityd", "kblockd", "blkcg_punt_bio", "tpm_dev_wq", "ata_sff", "md",
                  "edac-poller", "devfreq_wq", "watchdogd", "kswapd0", "ecryptfs-kthrea", "kthrotld", "scsi_eh_0",
                  "scsi_tmf_0", "scsi_eh_1", "scsi_tmf_1", "vfio-irqfd-clea", "mld", "ipv6_addrconf", "kstrp",
                  "zswap-shrink", "charger_manager", "jbd2/dm-0-8" if self.ubuntu else "jbd2/sda1-8", "ext4-rsv-conver"):
            k.append((n, pid))
            pid += 1 + (pid % 3 == 0) * 2
        rows = [("root", 1, 0, 166624 + self.r % 3000, 11800 + self.r % 900, "?", "Ss", boot, up / 3200, "/sbin/init")]
        for n, p in k:
            st = "I<" if n.endswith(("wq", "_gp", "netns", "kblockd", "md", "mld", "kstrp", "highpri")) else "S"
            rows.append(("root", p, 2 if p != 2 else 0, 0, 0, "?", st, boot, up / 90000 if "ksoftirqd" in n or n == "rcu_sched" else 0,
                         f"[{n}]"))
        b = 300 + pid
        sysd = [("root", b + 38, "/lib/systemd/systemd-journald", 48100, 15800, "S<s", up / 5500)]
        if self.ubuntu:
            sysd += [("root", b + 81, "/sbin/multipathd -d -s", 289316, 27100, "SLsl", up / 2600),
                     ("root", b + 85, "/lib/systemd/systemd-udevd", 25300, 6300, "Ss", up / 21000),
                     ("systemd+", b + 236, "/lib/systemd/systemd-networkd", 16500, 8200, "Ss", up / 15000),
                     ("systemd+", b + 241, "/lib/systemd/systemd-timesyncd", 89300, 6700, "Ssl", up / 30000),
                     ("systemd+", b + 293, "/lib/systemd/systemd-resolved", 25500, 12600, "Ss", up / 9000),
                     ("message+", b + 330, "@dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only",
                      8800, 4900, "Ss", up / 40000),
                     ("root", b + 333, "/usr/bin/python3 /usr/bin/networkd-dispatcher --run-startup-triggers", 32600, 19000, "Ss", up / 400000),
                     ("root", b + 334, "/usr/libexec/polkitd --no-debug", 234500, 7300, "Ssl", up / 300000),
                     ("syslog", b + 336, "/usr/sbin/rsyslogd -n -iNONE", 222400, 6100, "Ssl", up / 60000),
                     ("root", b + 338, "/usr/lib/snapd/snapd", 1393700, 37800, "Ssl", up / 6000),
                     ("root", b + 341, "/lib/systemd/systemd-logind", 15200, 7400, "Ss", up / 50000),
                     ("root", b + 343, "/usr/libexec/udisks2/udisksd", 392900, 13400, "Ssl", up / 90000),
                     ("root", b + 372, "/usr/sbin/cron -f -P", 6800, 2800, "Ss", up / 30000),
                     ("daemon", b + 373, "/usr/sbin/atd -f", 3900, 2200, "Ss", 0),
                     ("root", b + 389, "/sbin/agetty -o -p -- \\u --noclear tty1 linux", 6200, 1100, "Ss+", 0),
                     ("root", b + 395, "/usr/sbin/ModemManager", 317000, 11800, "Ssl", up / 900000),
                     ("root", b + 402, "/usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal",
                      109800, 21400, "Ssl", 0)]
        else:
            sysd += [("root", b + 61, "/lib/systemd/systemd-udevd", 25900, 6900, "Ss", up / 21000),
                     ("systemd+", b + 205, "/lib/systemd/systemd-timesyncd", 90100, 6900, "Ssl", up / 30000),
                     ("root", b + 310, "dhclient -4 -v -i -pf /run/dhclient.{0}.pid -lf /var/lib/dhcp/dhclient.{0}.leases -I -df /var/lib/dhcp/dhclient6.{0}.leases {0}".format(self.iface()),
                      5900, 3900, "Ss", up / 600000),
                     ("root", b + 352, "/usr/sbin/cron -f", 5600, 2700, "Ss", up / 30000),
                     ("message+", b + 353, "/usr/bin/dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only",
                      9100, 5100, "Ss", up / 40000),
                     ("root", b + 356, "/lib/systemd/systemd-logind", 25400, 7900, "Ss", up / 50000),
                     ("root", b + 399, "/sbin/agetty -o -p -- \\u --noclear - linux", 5800, 1000, "Ss+", 0)]
        sshd_pid = b + 380
        sysd.append(("root", sshd_pid, "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", 15400, 9300, "Ss", up / 20000))
        if self.web:
            ap = b + 420
            sysd += [("mysql", b + 405, "/usr/sbin/mysqld", 1795300, 395000 + self.r % 40000, "Ssl", up / 260),
                     ("root", ap, "/usr/sbin/apache2 -k start", 202800, 22700, "Ss", up / 9000)]
            sysd += [("www-data", ap + 1 + i * 3, "/usr/sbin/apache2 -k start", 203600 + i * 117, 11200 + i * 431, "S", up / 40000)
                     for i in range(5)]
        if self.dns:
            sysd.append(("bind", b + 411, "/usr/sbin/named -f -u bind", 245100, 38900, "Ssl", up / 1500))
        if self.ftp:
            sysd.append(("root", b + 390, "/usr/sbin/vsftpd /etc/vsftpd.conf", 7400, 2600, "Ss", 0))
        for u, p, cmd, vsz, rss, st, cpu in sysd:
            rows.append((u, p, 1, vsz, rss, "?", st, boot, cpu, cmd))
        sh = user[:8] if len(user) <= 8 else user[:7] + "+"
        rows += [("root", pids["priv"], sshd_pid, 17200, 10900, "?", "Ss", t0, 0, f"sshd: {user} [priv]"),
                 (sh, pids["systemd"], 1, 17000, 9600, "?", "Ss", t0, 0, "/lib/systemd/systemd --user"),
                 (sh, pids["sdpam"], pids["systemd"], 169300, 4200, "?", "S", t0, 0, "(sd-pam)"),
                 (sh, pids["sshd"], pids["priv"], 17300, 7100, "?", "S", t0, 0, f"sshd: {user}@pts/0"),
                 (sh, pids["bash"], pids["sshd"], 8700, 5300, "pts/0", "Ss", t0, 0, "-bash"),
                 (sh, own_pid, pids["bash"], 10100, 3400, "pts/0", "R+", time.time(), 0, own_cmd)]
        return sorted(rows, key=lambda x: x[1])

    def listening(self):
        """(proto, local, port) the persona listens on — the role's ports (what a scan sees) + loopback services."""
        out = []
        for s in self.services:
            p = s.get("port")
            if isinstance(p, int):
                out.append(("tcp", "0.0.0.0" if s.get("type") in ("ssh", "ftp") else "*", p))
        if not any(p == 22 for _, _, p in out):
            out.append(("tcp", "0.0.0.0", 22))
        if self.web:
            out += [("tcp", "127.0.0.1", 3306), ("tcp", "127.0.0.1", 33060)]
        if self.ubuntu:
            out += [("tcp", "127.0.0.53%lo", 53), ("udp", "127.0.0.53%lo", 53)]
        if any(p == 22 for _, _, p in out):
            out.append(("tcp", "[::]", 22))
        return out

    peer = None          # (attacker ip, port, our port) of the shell session, set by the shell

    def proc_net(self, name):
        """/proc/net/{tcp,tcp6,route,arp} from the same listening list as `ss` (+ the attacker's own SSH session)."""
        import ipaddress

        def h4(ip, port):
            return f"{int.from_bytes(ipaddress.ip_address(ip).packed, 'little'):08X}:{port:04X}"

        def h6(ip, port):
            b = ipaddress.ip_address(ip).packed
            return "".join(f"{int.from_bytes(b[i:i + 4], 'little'):08X}" for i in range(0, 16, 4)) + f":{port:04X}"
        if name in ("tcp", "tcp6"):
            v6 = name == "tcp6"
            rows = []
            for proto, addr, port in self.listening():
                if proto != "tcp":
                    continue
                a = addr.split("%")[0].strip("[]")
                if (a in ("*", "::")) != v6:
                    continue
                rows.append((h6("::", port) if v6 else h4(a, port), h4("0.0.0.0", 0) if not v6 else h6("::", 0), "0A", 0))
            if not v6 and self.peer:
                rows.append((h4(self.ip(), self.peer[2]), h4(self.peer[0], self.peer[1]), "01", 0))
            hdr = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
                   if not v6 else "  sl  local_address                         remote_address                        st tx_queue "
                   "rx_queue tr tm->when retrnsmt   uid  timeout inode")
            out = [hdr]
            for i, (l, r, st, uid) in enumerate(rows):
                ino = 20000 + (self.r >> (i % 30)) % 9000
                out.append(f"{i:>4}: {l} {r} {st} 00000000:00000000 00:00000000 00000000 {uid:>5}        0 {ino} 1 "
                           f"0000000000000000 100 0 0 10 0")
            return "\n".join(out) + "\n"
        if name == "route":
            n, _, gw = self.net()
            dev = self.iface()
            return ("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
                    f"{dev}\t00000000\t{int.from_bytes(ipaddress.ip_address(gw).packed, 'little'):08X}\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
                    f"{dev}\t{int.from_bytes(n.network_address.packed, 'little'):08X}\t00000000\t0001\t0\t0\t0\t"
                    f"{int.from_bytes(n.netmask.packed, 'little'):08X}\t0\t0\t0\n")
        if name == "arp":
            return "IP address       HW type     Flags       HW address            Mask     Device\n"
        return ""

    # ------------------------------------------------------------------------------------------- files
    def os_release(self):
        if self.debian:
            return ('PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\n'
                    'VERSION="12 (bookworm)"\nVERSION_CODENAME=bookworm\nID=debian\nHOME_URL="https://www.debian.org/"\n'
                    'SUPPORT_URL="https://www.debian.org/support"\nBUG_REPORT_URL="https://bugs.debian.org/"\n')
        pretty = self.os_name if self.os_name.startswith("Ubuntu 22.04") else "Ubuntu 22.04.5 LTS"
        ver = pretty[len("Ubuntu "):]
        return (f'PRETTY_NAME="{pretty}"\nNAME="Ubuntu"\nVERSION_ID="22.04"\nVERSION="{ver} (Jammy Jellyfish)"\n'
                'VERSION_CODENAME=jammy\nID=ubuntu\nID_LIKE=debian\nHOME_URL="https://www.ubuntu.com/"\n'
                'SUPPORT_URL="https://help.ubuntu.com/"\nBUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"\n'
                'PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"\nUBUNTU_CODENAME=jammy\n')

    def pretty(self):
        for ln in self.os_release().splitlines():
            if ln.startswith("PRETTY_NAME="):
                return ln.split("=", 1)[1].strip('"')
        return self.os_name

    def lsb_release(self):
        return f'DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=22.04\nDISTRIB_CODENAME=jammy\nDISTRIB_DESCRIPTION="{self.pretty()}"\n'

    def hosts(self):
        return (f"127.0.0.1 localhost\n127.0.1.1 {self.fqdn} {self.name}\n\n"
                "# The following lines are desirable for IPv6 capable hosts\n::1     ip6-localhost ip6-loopback\n"
                "fe00::0 ip6-localnet\nff00::0 ip6-mcastprefix\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n")

    def resolv(self):
        if self.ubuntu:
            return ("# This is /run/systemd/resolve/stub-resolv.conf managed by man:systemd-resolved(8).\n"
                    "# Do not edit.\n#\n# This file might be symlinked as /etc/resolv.conf. If you're looking at\n"
                    "# /etc/resolv.conf and seeing this text, you have followed the symlink.\n#\n"
                    "# This is a dynamic resolv.conf file for connecting local clients to the\n"
                    "# internal DNS stub resolver of systemd-resolved. This file lists all\n# configured search domains.\n#\n"
                    "# Run \"resolvectl status\" to see details about the uplink DNS servers\n# currently in use.\n#\n"
                    "# Third party programs should typically not access this file directly, but only\n"
                    "# through the symlink at /etc/resolv.conf. To manage man:systemd-resolved(8) in a\n"
                    "# different way, configure /etc/resolv.conf as a symlink or a regular file.\n\n"
                    f"nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch {self.domain or '.'}\n")
        return f"domain {self.domain}\nsearch {self.domain}\nnameserver {self.net()[2]}\n"

    def fstab(self):
        u = hashlib.sha256(_secret(self.ctx, "fs-uuid")).hexdigest()
        uuid = f"{u[:8]}-{u[8:12]}-{u[12:16]}-{u[16:20]}-{u[20:32]}"
        if self.ubuntu:
            lv = hashlib.sha256(_secret(self.ctx, "lv-id")).hexdigest()
            return ("# /etc/fstab: static file system information.\n#\n# Use 'blkid' to print the universally unique identifier for a\n"
                    "# device; this may be used with UUID= as a more robust way to name devices\n"
                    "# that works even if disks are added and removed. See fstab(5).\n#\n"
                    "# <file system> <mount point>   <type>  <options>       <dump>  <pass>\n"
                    "# / was on /dev/ubuntu-vg/ubuntu-lv during curtin installation\n"
                    f"/dev/disk/by-id/dm-uuid-LVM-{lv[:64]} / ext4 defaults 0 1\n"
                    "# /boot was on /dev/sda2 during curtin installation\n"
                    f"/dev/disk/by-uuid/{uuid} /boot ext4 defaults 0 1\n/swap.img\tnone\tswap\tsw\t0\t0\n")
        return ("# /etc/fstab: static file system information.\n#\n# Use 'blkid' to print the universally unique identifier for a\n"
                "# device; this may be used with UUID= as a more robust way to name devices\n"
                "# that works even if disks are added and removed. See fstab(5).\n#\n"
                "# systemd generates mount units based on this file, see systemd.mount(5).\n"
                "# Please run 'systemctl daemon-reload' after making changes here.\n#\n"
                "# <file system> <mount point>   <type>  <options>       <dump>  <pass>\n"
                "# / was on /dev/sda1 during installation\n"
                f"UUID={uuid} /               ext4    errors=remount-ro 0       1\n"
                "# swap was on /dev/sda5 during installation\n"
                f"UUID={u[32:40]}-{u[40:44]}-{u[44:48]}-{u[48:52]}-{u[52:64]} none            swap    sw              0       0\n"
                "/dev/sr0        /media/cdrom0   udf,iso9660 user,noauto     0       0\n")

    def proc_version(self):
        return f"Linux version {self.d['kernel']} {self.d['kbuild']} {self.d['kver']}\n"

    def cpuinfo(self):
        out = []
        mhz = "2394.374" if "2.40" in self.cpu_model else ("2095.078" if "2.10" in self.cpu_model else "2999.998")
        amd = "AMD" in self.cpu_model
        for i in range(self.cpus):
            out.append(f"processor\t: {i}\nvendor_id\t: {'AuthenticAMD' if amd else 'GenuineIntel'}\n"
                       f"cpu family\t: {23 if amd else 6}\nmodel\t\t: {49 if amd else 85}\nmodel name\t: {self.cpu_model}\n"
                       f"stepping\t: {0 if amd else 7}\nmicrocode\t: 0x{'830104d' if amd else '5003604'}\ncpu MHz\t\t: {mhz}\n"
                       f"cache size\t: {'512 KB' if amd else '16384 KB'}\nphysical id\t: {i}\nsiblings\t: 1\ncore id\t\t: 0\n"
                       f"cpu cores\t: 1\napicid\t\t: {i}\ninitial apicid\t: {i}\nfpu\t\t: yes\nfpu_exception\t: yes\n"
                       "cpuid level\t: 13\nwp\t\t: yes\nflags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov "
                       "pat pse36 clflush mmx fxsr sse sse2 ss syscall nx pdpe1gb rdtscp lm constant_tsc arch_perfmon rep_good "
                       "nopl xtopology cpuid tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt "
                       "tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch cpuid_fault invpcid_single "
                       "ssbd ibrs ibpb stibp fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid xsaveopt arat md_clear\n"
                       f"bugs\t\t: spectre_v1 spectre_v2 spec_store_bypass swapgs\nbogomips\t: {float(mhz) * 2:.2f}\n"
                       "clflush size\t: 64\ncache_alignment\t: 64\naddress sizes\t: 40 bits physical, 48 bits virtual\n"
                       "power management:\n\n")
        return "".join(out)

    def meminfo(self):
        t, used, free, shared, bc, avail = self.mem()
        st, su, sf = self.swap()
        buf = bc // 14
        cached = bc - buf - bc // 9
        rows = [("MemTotal", t), ("MemFree", free), ("MemAvailable", avail), ("Buffers", buf), ("Cached", cached),
                ("SwapCached", su // 8), ("Active", used // 2 + cached // 3), ("Inactive", cached // 2),
                ("Active(anon)", used // 3), ("Inactive(anon)", used // 9), ("Active(file)", cached // 3),
                ("Inactive(file)", cached // 2), ("Unevictable", 27648), ("Mlocked", 27648), ("SwapTotal", st),
                ("SwapFree", sf), ("Dirty", 116), ("Writeback", 0), ("AnonPages", used // 2), ("Mapped", used // 6),
                ("Shmem", shared), ("KReclaimable", bc // 9), ("Slab", bc // 7), ("SReclaimable", bc // 9),
                ("SUnreclaim", bc // 30), ("KernelStack", 4096 + self.cpus * 600), ("PageTables", used // 60),
                ("NFS_Unstable", 0), ("Bounce", 0), ("WritebackTmp", 0), ("CommitLimit", t // 2 + st),
                ("Committed_AS", used * 2), ("VmallocTotal", 34359738367), ("VmallocUsed", 21000 + self.cpus * 500),
                ("VmallocChunk", 0), ("Percpu", 1600 * self.cpus), ("HardwareCorrupted", 0), ("AnonHugePages", 0),
                ("ShmemHugePages", 0), ("ShmemPmdMapped", 0), ("FileHugePages", 0), ("FilePmdMapped", 0)]
        out = "".join(f"{(k + ':'):<16}{v:>8} kB\n" for k, v in rows)
        out += ("HugePages_Total:       0\nHugePages_Free:        0\nHugePages_Rsvd:        0\nHugePages_Surp:        0\n"
                "Hugepagesize:       2048 kB\nHugetlb:               0 kB\n"
                f"DirectMap4k:      {t // 30:>8} kB\nDirectMap2M:    {t - t // 30:>10} kB\n")
        return out

    def loadavg(self):
        a = ((self.r >> 4) % 12) / 100.0
        return a + 0.02, a + 0.01, a

    def apache_site(self):
        return (f"<VirtualHost *:80>\n\tServerName {self.fqdn}\n\tServerAdmin webmaster@{self.domain or 'localhost'}\n"
                "\tDocumentRoot /var/www/portal\n\n\t<Directory /var/www/portal>\n\t\tOptions -Indexes +FollowSymLinks\n"
                "\t\tAllowOverride All\n\t\tRequire all granted\n\t</Directory>\n\n"
                "\tErrorLog ${APACHE_LOG_DIR}/portal_error.log\n\tCustomLog ${APACHE_LOG_DIR}/portal_access.log combined\n"
                "</VirtualHost>\n\n<VirtualHost *:443>\n"
                f"\tServerName {self.fqdn}\n\tDocumentRoot /var/www/portal\n\n\tSSLEngine on\n"
                f"\tSSLCertificateFile /etc/ssl/certs/{self.name}.crt\n\tSSLCertificateKeyFile /etc/ssl/private/{self.name}.key\n\n"
                "\t<Directory /var/www/portal>\n\t\tOptions -Indexes +FollowSymLinks\n\t\tAllowOverride All\n"
                "\t\tRequire all granted\n\t</Directory>\n\n\tErrorLog ${APACHE_LOG_DIR}/portal_error.log\n"
                "\tCustomLog ${APACHE_LOG_DIR}/portal_access.log combined\n</VirtualHost>\n")

    # ------------------------------------------------------------------------------------------- the tree
    def site_files(self):
        """The web root as files: the portal code (same as the backup tarball of this site) + the bait files the
        HTTP decoy serves from it (.env, robots.txt) + a git checkout (deploy history: `git pull`)."""
        if getattr(self, "_site", None) is not None:
            return self._site
        site = {}
        www = os.path.join(self.home_root or "", "www")
        anchor = self.install + 60 * DAY
        envf = os.path.join(www, ".env")
        if os.path.isfile(envf):
            anchor = os.path.getmtime(envf)
        cfg = getattr(self.ctx, "cfg", None)
        co = cfg.get("company") if isinstance(cfg, dict) else None
        if self.web and isinstance(co, dict) and co.get("name"):
            from rpot.baits import _site_files
            for i, (rel, text) in enumerate(_site_files(co, self.fqdn)):
                mt = anchor - (40 + (self.r >> (i % 40)) % 90) * DAY - (self.r >> i) % 30000
                site[rel] = (text, mt, None)
        if os.path.isdir(www):
            for dp, _, fs in os.walk(www):
                for f in fs:
                    p = os.path.join(dp, f)
                    rel = os.path.relpath(p, www).replace(os.sep, "/")
                    site[rel] = (None, os.path.getmtime(p), p)
        if site and self.web:
            url = f"git@git.{self.domain}:web/portal.git" if self.domain else "git@git:web/portal.git"
            g = anchor - 3 * DAY
            site[".git/HEAD"] = ("ref: refs/heads/main\n", g, None)
            site[".git/config"] = ("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
                                   f"\tlogallrefupdates = true\n[remote \"origin\"]\n\turl = {url}\n"
                                   "\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n"
                                   "\tremote = origin\n\tmerge = refs/heads/main\n", g, None)
            site[".git/description"] = ("Unnamed repository; edit this file 'description' to name the repository.\n", anchor - 300 * DAY, None)
            for d in ("branches", "hooks", "info", "logs", "objects", "refs"):
                site[f".git/{d}/"] = (None, g, None)
        self._site = site
        return site

    def system_files(self, uid):
        """Virtual system files (cached ~2 s: a `find /` or `grep -r` looks up thousands of paths)."""
        c = getattr(self, "_fcache", None)
        now = time.monotonic()
        if c and c[0] == uid and now - c[1] < 2.0:
            return c[2]
        files = self._system_files(uid)
        self._fcache = (uid, now, files)
        return files

    def _system_files(self, uid):
        inst, d = self.install, self.d
        F = {
            "/etc/os-release": self.os_release(), "/usr/lib/os-release": self.os_release(),
            "/etc/issue": f"{self.pretty() if self.ubuntu else 'Debian GNU/Linux 12'} \\n \\l\n\n",
            "/etc/issue.net": f"{self.pretty() if self.ubuntu else 'Debian GNU/Linux 12'}\n",
            "/etc/debian_version": d["debian_version"] + "\n", "/etc/hostname": self.name + "\n",
            "/etc/hosts": self.hosts(), "/etc/passwd": self.passwd_text(), "/etc/group": self.group_text(),
            "/etc/resolv.conf": self.resolv(), "/etc/crontab": SYS_CRONTAB, "/etc/fstab": self.fstab(),
            "/etc/shells": SHELLS, "/etc/timezone": "Etc/UTC\n", "/etc/machine-id": self.mid + "\n",
            "/proc/version": self.proc_version(), "/proc/cpuinfo": self.cpuinfo(), "/proc/meminfo": self.meminfo(),
            "/proc/1/cgroup": "0::/init.scope\n",
            "/proc/self/cgroup": f"0::/user.slice/user-{uid}.slice/session-{(self.r >> 3) % 400 + 20}.scope\n",
            "/proc/uptime": f"{self.uptime_s() + 0.37:.2f} {self.uptime_s() * self.cpus * 0.97:.2f}\n",
            "/proc/loadavg": "{:.2f} {:.2f} {:.2f} 1/{} {}\n".format(*self.loadavg(), 150 + self.cpus * 12, 2000 + self.r % 3000),
            "/proc/sys/kernel/hostname": self.name + "\n", "/proc/sys/kernel/osrelease": d["kernel"] + "\n",
            "/proc/1/comm": "systemd\n", "/proc/1/cmdline": "/sbin/init\0", "/proc/self/comm": "cat\n",
            "/etc/ssh/sshd_config": SSHD_CONFIG, "/etc/motd": "" if self.ubuntu else DEBIAN_MOTD,
        }
        if self.ubuntu:
            F["/etc/lsb-release"] = self.lsb_release()
        if self.web:
            F["/etc/apache2/sites-available/portal.conf"] = self.apache_site()
            F["/etc/apache2/sites-enabled/portal.conf"] = self.apache_site()
        return F

    DENIED = ("/root", "/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-", "/etc/sudoers", "/etc/sudoers.d",
              "/etc/ssl/private", "/var/log/auth.log", "/var/log/syslog", "/var/log/apache2", "/var/lib/mysql",
              "/etc/mysql/debian.cnf", "/proc/1/environ", "/proc/1/root", "/proc/1/cwd", "/var/spool/cron/crontabs",
              "/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_ecdsa_key", "/etc/ssh/ssh_host_ed25519_key", "/var/cache/bind")

    def dirs(self, user):
        """Virtual directory listings of the system tree (cached per user)."""
        c = getattr(self, "_dcache", None)
        if c is None:
            c = self._dcache = {}
        if user not in c:
            c[user] = self._dirs(user)
        return c[user]

    def _dirs(self, user):
        u = self.user(user)
        homes = sorted(set(self.bait_users() + [self.admin[0]] + ([user] if u[5].startswith("/home/") else [])))
        var = ["backups", "cache", "crash", "lib", "local", "lock", "log", "mail", "opt", "run", "snap", "spool", "tmp"]
        if self.web:
            var.append("www")
        if self.debian:
            var.remove("snap"), var.remove("crash")
        top = ["bin", "boot", "dev", "etc", "home", "lib", "lib32", "lib64", "libx32", "lost+found", "media", "mnt", "opt",
               "proc", "root", "run", "sbin", "snap", "srv", "swap.img", "sys", "tmp", "usr", "var"]
        if self.debian:
            top = ["bin", "boot", "dev", "etc", "home", "initrd.img", "initrd.img.old", "lib", "lib64", "lost+found", "media",
                   "mnt", "opt", "proc", "root", "run", "sbin", "srv", "sys", "tmp", "usr", "var", "vmlinuz", "vmlinuz.old"]
        k = self.d["kernel"]
        etc = [x for x in ETC_NAMES + ["motd"] * self.debian if (self.web or x not in ("apache2", "php", "mysql")) and (self.ubuntu or x not in (
            "lsb-release", "cloud", "netplan", "networkd-dispatcher", "ubuntu-advantage", "python3.10", "update-motd.d"))]
        if self.dns:
            etc.append("bind")
        if self.ftp:
            etc += ["vsftpd.conf", "ftpusers"]
        logs = ["alternatives.log", "apt", "auth.log", "btmp", "dpkg.log", "journal", "lastlog", "private", "syslog", "wtmp"]
        if self.ubuntu:
            logs += ["cloud-init.log", "cloud-init-output.log", "dist-upgrade", "kern.log", "landscape", "unattended-upgrades"]
        if self.web:
            logs += ["apache2", "mysql"]
        tmp = [f"systemd-private-{self.mid}-{s}.service-{hashlib.md5((self.mid + s).encode()).hexdigest()[:6]}"
               for s in (["systemd-logind", "systemd-resolved", "systemd-timesyncd"] if self.ubuntu else ["systemd-logind", "systemd-timesyncd"])
               + (["apache2"] if self.web else [])]
        if self.ubuntu:
            tmp.append("snap-private-tmp")
        D = {
            "/": top, "/home": homes, "/etc": sorted(etc), "/var": sorted(var), "/var/log": sorted(logs), "/tmp": sorted(tmp),
            "/boot": ([f"System.map-{k}", f"config-{k}", "grub", "initrd.img", f"initrd.img-{k}", "lost+found", "vmlinuz",
                       f"vmlinuz-{k}"]),
            "/usr": ["bin", "games", "include", "lib", "lib32", "lib64", "libexec", "libx32", "local", "sbin", "share", "src"],
            "/usr/bin": USR_BIN, "/usr/local": ["bin", "etc", "games", "include", "lib", "man", "sbin", "share", "src"],
            "/opt": [], "/mnt": ["public"] if self.web and any("mount -t cifs" in self._history(x) for x in self.bait_users()) else [],
            "/srv": ["ftp"] if self.ftp else [], "/media": [], "/usr/local/bin": [],
            "/etc/apache2": ["apache2.conf", "conf-available", "conf-enabled", "envvars", "magic", "mods-available",
                             "mods-enabled", "ports.conf", "sites-available", "sites-enabled"] if self.web else None,
            "/etc/apache2/sites-available": ["000-default.conf", "default-ssl.conf", "portal.conf"] if self.web else None,
            "/etc/apache2/sites-enabled": ["portal.conf"] if self.web else None,
            "/var/www": ["html", "portal"] if self.web else None, "/var/www/html": ["index.html"] if self.web else None,
            "/proc": ["acpi", "buddyinfo", "bus", "cgroups", "cmdline", "cpuinfo", "crypto", "devices", "diskstats",
                      "filesystems", "fs", "interrupts", "kallsyms", "loadavg", "meminfo", "modules", "mounts", "net",
                      "partitions", "self", "stat", "swaps", "sys", "sysvipc", "uptime", "version", "vmstat"],
            "/proc/1": ["cgroup", "cmdline", "comm", "cwd", "environ", "exe", "fd", "maps", "mounts", "root", "stat", "status"],
            "/proc/self": ["cgroup", "cmdline", "comm", "cwd", "environ", "exe", "fd", "maps", "mounts", "root", "stat", "status"],
            "/proc/sys": ["abi", "debug", "dev", "fs", "kernel", "net", "user", "vm"],
            "/proc/net": ["arp", "dev", "if_inet6", "route", "snmp", "sockstat", "tcp", "tcp6", "udp", "udp6", "unix"],
            "/proc/sys/kernel": ["hostname", "osrelease"],
        }
        return {k: v for k, v in D.items() if v is not None}

    def _history(self, user):
        p = safe_join(self.home_root, "home", user, ".bash_history") if self.home_root else None
        try:
            return open(p, errors="replace").read(65536) if p and os.path.isfile(p) else ""
        except OSError:
            return ""

    def lookup(self, path, user):
        """Node for an absolute path, or None (missing). kind "denied" = exists but not readable/listable."""
        p = posixpath.normpath(path)
        if p.startswith("//"):
            p = p[1:]
        u = self.user(user)
        uid = u[2]
        inst = self.install
        if p in self.DENIED or any(p.startswith(x + "/") for x in self.DENIED):
            return Node("denied", "drwx------" if p in ("/root", "/etc/sudoers.d", "/etc/ssl/private", "/var/lib/mysql",
                                                         "/var/spool/cron/crontabs", "/var/cache/bind") else "-rw-r-----",
                        "root", "root" if p != "/etc/shadow" else "shadow", inst)
        # homes (bait tree) + skeleton dot files
        if p.startswith("/home/"):
            parts = p.split("/")
            owner = parts[2]
            if owner not in self.bait_users() and owner != user:
                if owner == self.admin[0]:
                    return Node("denied", "drwxr-x---" if self.ubuntu else "drwx------", owner, owner, inst + 2 * DAY)
                return None
            real = safe_join(self.home_root, "home", *parts[2:]) if self.home_root else None
            if real and os.path.isdir(real):
                mode = "drwxr-x---" if len(parts) == 3 else ("drwx------" if parts[-1] == ".ssh" else "drwxrwxr-x")
                return Node("dir", mode, owner, owner, os.path.getmtime(real), real=real)
            if real and os.path.isfile(real):
                secret = parts[-1] in (".bash_history", ".smbcredentials", "authorized_keys") or ".ssh" in parts
                return Node("file", "-rw-------" if secret else "-rw-rw-r--", owner, owner, os.path.getmtime(real),
                            os.path.getsize(real), real=real, bait=True)
            if len(parts) == 4 and parts[3] in (".bashrc", ".profile", ".bash_logout"):
                txt = {".bashrc": BASHRC, ".profile": PROFILE, ".bash_logout": BASH_LOGOUT}[parts[3]]
                return Node("file", "-rw-r--r--", owner, owner, self._home_created(owner), len(txt.encode()), text=txt)
            if len(parts) == 4 and parts[3] == ".cache":
                return Node("dir", "drwx------", owner, owner, self._home_created(owner) + DAY)
            if len(parts) == 3 and owner == user:          # a login without a bait tree still has a home
                return Node("dir", "drwxr-x---", owner, owner, self._home_created(owner))
            return None
        # FTP tree (backup role)
        if p == "/srv/ftp" or p.startswith("/srv/ftp/"):
            ftp = os.path.join(self.home_root or "", "ftp")
            if os.path.isdir(ftp):
                real = safe_join(ftp, p[len("/srv/ftp"):])
                if real and os.path.isdir(real):
                    return Node("dir", "drwxr-xr-x", "ftp", "ftp", os.path.getmtime(real), real=real)
                if real and os.path.isfile(real):
                    return Node("file", "-rw-r--r--", "ftp", "ftp", os.path.getmtime(real), os.path.getsize(real), real=real, bait=True)
            return None
        # web root
        if self.web and (p == "/var/www/portal" or p.startswith("/var/www/portal/")):
            rel = p[len("/var/www/portal"):].lstrip("/")
            site = self.site_files()
            if not rel:
                return Node("dir", "drwxr-xr-x", "deploy" if "deploy" in self.bait_users() else "www-data", "www-data",
                            max([v[1] for v in site.values()] or [inst]))
            if rel in site:
                text, mt, real = site[rel]
                if real:
                    secret = rel == ".env"
                    return Node("file", "-rw-r-----" if secret else "-rw-r--r--", self._web_owner(), "www-data", mt,
                                os.path.getsize(real), real=real, bait=True)
                return Node("file", "-rw-r--r--", self._web_owner(), "www-data", mt, len(text.encode()), text=text)
            if rel + "/" in site or any(k.startswith(rel + "/") for k in site):
                mts = [v[1] for k, v in site.items() if k.startswith(rel + "/")]
                return Node("dir", "drwxr-xr-x", self._web_owner(), "www-data", max(mts or [inst]))
            return None
        if self.web and p == "/var/www/html/index.html":
            txt = APACHE_DEFAULT
            return Node("file", "-rw-r--r--", "root", "root", inst, len(txt.encode()), text=txt)
        F = self.system_files(uid)
        if p in F:
            mode = "-r--r--r--" if p.startswith("/proc/") else "-rw-r--r--"
            mt = time.time() if p.startswith("/proc/") else (inst + 1 * DAY if p in ("/etc/passwd", "/etc/group") else inst)
            if p in ("/etc/os-release", "/usr/lib/os-release", "/etc/lsb-release", "/etc/issue", "/etc/issue.net",
                     "/etc/debian_version"):
                mt = 1726055400 if self.ubuntu else 1730550000
            return Node("file", mode, "root", "root", mt, 0 if p.startswith("/proc/") else len(F[p].encode()), text=F[p])
        if p.startswith("/proc/") and p.count("/") == 2 and p[6:].isdigit() and int(p[6:]) in self.proc_pids(user):
            return Node("dir", "dr-xr-xr-x", "root", "root", self.boot())
        D = self.dirs(user)
        if p in D:
            mode = "drwxrwxrwt" if p == "/tmp" else ("dr-xr-xr-x" if p.startswith("/proc") else "drwxr-xr-x")
            return Node("dir", mode, "root", "root", time.time() - 600 if p == "/tmp" else inst)
        parent, name = posixpath.split(p)
        if parent == "/proc/net" and name in D.get(parent, []):
            return Node("file", "-r--r--r--", "root", "root", time.time(), 0, text=self.proc_net(name))
        if parent in ("/proc/1", "/proc/self") and name in D.get(parent, []):
            if name in ("root", "cwd", "exe"):
                return Node("denied", "lrwxrwxrwx", "root" if parent == "/proc/1" else user, "root" if parent == "/proc/1" else user,
                            self.boot(), 0)
            if parent == "/proc/1" or name in ("environ", "root", "cwd", "fd"):
                return Node("denied", "dr-x------" if name in ("fd", "root", "cwd") else "-r--------", "root", "root", self.boot())
            return Node("file", "-r--r--r--", user, user, time.time(), 0, text="")
        if parent in D and name in D[parent]:
            if parent == "/tmp":
                return Node("denied", "drwx------", "root", "root", self.boot() + 30)
            if parent in ("/usr/bin",) or (parent == "/" and name == "swap.img"):
                return Node("file", "-rwxr-xr-x" if parent == "/usr/bin" else "-rw-------", "root", "root", inst,
                            4 * 1048576 * 1024 if name == "swap.img" else 35328 + _h(name) % 90000, text="")
            if parent == "/boot" and not name.startswith(("grub", "lost")):
                return Node("file", "-rw-------" if name.startswith(("System.map", "vmlinuz-")) else "-rw-r--r--", "root",
                            "root", inst, 13000000 if "vmlinuz" in name else 260000, text="")
            if parent == "/" and name in ("initrd.img", "initrd.img.old", "vmlinuz", "vmlinuz.old"):
                return Node("file", "lrwxrwxrwx", "root", "root", inst, 30, text="")
            if parent == "/" and name in ("bin", "lib", "lib32", "lib64", "libx32", "sbin"):
                return Node("file", "lrwxrwxrwx", "root", "root", inst, 7, text="")
            if parent == "/" and name == "lost+found":
                return Node("denied", "drwx------", "root", "root", inst)
            if parent == "/etc" and name.endswith(("-", ".conf", ".cache", ".types", ".alias", ".gen", ".allow", ".deny",
                                                   "magic", "mtab", "environment", "inputrc", "rmt", "services", "protocols",
                                                   "rpc", "localtime", "modules", "ftpusers", "subuid", "subgid", "profile",
                                                   "bash.bashrc", "bindresvport.blacklist")):
                return Node("file", "-rw-r--r--", "root", "root", inst, 1024 + _h(name) % 9000, text=None)
            return Node("dir", "drwxr-xr-x", "root", "root", inst)
        return None

    proc_hook = None     # set by the shell: () -> pids it shows in ps

    def proc_pids(self, user):
        f = self.proc_hook
        return f() if callable(f) else [1]

    def _web_owner(self):
        return "deploy" if "deploy" in self.bait_users() else "www-data"

    def _home_created(self, user):
        return self.install + (30 + (_h(user) % 200)) * DAY if user != self.admin[0] else self.install

    def listdir(self, path, user):
        """Names in a directory (without . and ..), or None when it is not a listable directory."""
        p = posixpath.normpath(path)
        n = self.lookup(p, user)
        if n is None or n.kind != "dir":
            return None
        names = set()
        if n.real:
            try:
                names.update(os.listdir(n.real))
            except OSError:
                pass
            if posixpath.dirname(p) == "/home":
                names.update((".bashrc", ".profile", ".bash_logout", ".cache"))
        if p == "/var/www/portal" or p.startswith("/var/www/portal/"):
            rel = p[len("/var/www/portal"):].lstrip("/")
            pre = rel + "/" if rel else ""
            for k in self.site_files():
                if k.startswith(pre):
                    rest = k[len(pre):]
                    if rest:
                        names.add(rest.split("/")[0])
        D = self.dirs(user)
        if p in D:
            names.update(D[p])
        if p == "/proc":
            names.update(str(x) for x in self.proc_pids(user))
        if p == "/home" and posixpath.join("/home", user) and self.user(user)[5] == f"/home/{user}":
            names.add(user)
        return sorted(names)

    def read(self, path, user):
        """→ (text, node) for a readable file; raises FileNotFoundError / PermissionError / IsADirectoryError."""
        n = self.lookup(path, user)
        if n is None:
            raise FileNotFoundError(path)
        if n.kind == "denied":
            raise PermissionError(path)
        if n.kind == "dir":
            raise IsADirectoryError(path)
        if n.real:
            with open(n.real, "r", errors="replace") as f:
                return f.read(1 << 20), n
        if n.text is None:
            raise PermissionError(path)
        return n.text, n


SSHD_CONFIG = """
# This is the sshd server system-wide configuration file.  See
# sshd_config(5) for more information.

# This sshd was compiled with PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games

# The strategy used for options in the default sshd_config shipped with
# OpenSSH is to specify options with their default value where
# possible, but leave them commented.  Uncommented options override the
# default value.

Include /etc/ssh/sshd_config.d/*.conf

#Port 22
#AddressFamily any
#ListenAddress 0.0.0.0
#ListenAddress ::

#HostKey /etc/ssh/ssh_host_rsa_key
#HostKey /etc/ssh/ssh_host_ecdsa_key
#HostKey /etc/ssh/ssh_host_ed25519_key

# Ciphers and keying
#RekeyLimit default none

# Logging
#SyslogFacility AUTH
#LogLevel INFO

# Authentication:

#LoginGraceTime 2m
#PermitRootLogin prohibit-password
#StrictModes yes
#MaxAuthTries 6
#MaxSessions 10

#PubkeyAuthentication yes

# Expect .ssh/authorized_keys2 to be disregarded by default in future.
#AuthorizedKeysFile	.ssh/authorized_keys .ssh/authorized_keys2

#AuthorizedPrincipalsFile none

#AuthorizedKeysCommand none
#AuthorizedKeysCommandUser nobody

# To disable tunneled clear text passwords, change to no here!
PasswordAuthentication yes
#PermitEmptyPasswords no

# Change to yes to enable challenge-response passwords (beware issues with
# some PAM modules and threads)
KbdInteractiveAuthentication no

# Set this to 'yes' to enable PAM authentication, account processing,
# and session processing.
UsePAM yes

#AllowAgentForwarding yes
#AllowTcpForwarding yes
#GatewayPorts no
X11Forwarding yes
#X11DisplayOffset 10
#X11UseLocalhost yes
#PermitTTY yes
PrintMotd no
#PrintLastLog yes
#TCPKeepAlive yes
#PermitUserEnvironment no
#Compression delayed
#ClientAliveInterval 0
#ClientAliveCountMax 3
#UseDNS no
#PidFile /run/sshd.pid
#MaxStartups 10:30:100
#PermitTunnel no
#ChrootDirectory none
#VersionAddendum none

# no default banner path
#Banner none

# Allow client to pass locale environment variables
AcceptEnv LANG LC_*

# override default of no subsystems
Subsystem	sftp	/usr/lib/openssh/sftp-server
""".replace("\\t", "\t")

DEBIAN_MOTD = """
The programs included with the Debian GNU/Linux system are free software;
the exact distribution terms for each program are described in the
individual files in /usr/share/doc/*/copyright.

Debian GNU/Linux comes with ABSOLUTELY NO WARRANTY, to the extent
permitted by applicable law.
"""

APACHE_DEFAULT = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
  <!--
    Modified from the Debian original for Ubuntu
    Last updated: 2022-03-22
    See: https://launchpad.net/bugs/1966004
  -->
  <head>
    <meta http-equiv="Content-Type" content="text/html; charset=UTF-8" />
    <title>Apache2 Ubuntu Default Page: It works</title>
  </head>
  <body>
    <div class="main_page">
      <div class="page_header floating_element">
        <span class="floating_element">
          Apache2 Default Page
        </span>
      </div>
      <div class="content_section floating_element">
        <div class="section_header section_header_red">
          It works!
        </div>
        <div class="content_section_text">
          <p>
                This is the default welcome page used to test the correct
                operation of the Apache2 server after installation on Ubuntu systems.
                It is based on the equivalent page on Debian, from which the Ubuntu Apache
                packaging is derived.
                If you can read this page, it means that the Apache HTTP server installed at
                this site is working properly. You should <b>replace this file</b> (located at
                <tt>/var/www/html/index.html</tt>) before continuing to operate your HTTP server.
          </p>
        </div>
      </div>
    </div>
  </body>
</html>
"""
