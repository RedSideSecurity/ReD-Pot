# ReD-Pot Community Edition on a public VPS

ReD-Pot is built for internal networks, but many people also run it on an internet-facing server: a small VPS that
shows what the internet throws at a web server or a "Windows" host. This page covers what is different there and how
to set it up so that the manager stays fast and the disk does not fill up. It applies to ReD-Pot Community Edition
1.0.2.

- [What to expect](#what-to-expect)
- [Server](#server)
- [Install](#install)
- [Check that the decoy counts as internet-facing](#check-that-the-decoy-counts-as-internet-facing)
- [Settings worth a look](#settings-worth-a-look)
- [Disk space](#disk-space)
- [Updates on a one-disk VPS](#updates-on-a-one-disk-vps)
- [Legal and safety notes](#legal-and-safety-notes)

---

## What to expect

An internet-facing decoy is scanned all day. In the lab, a manager receiving 350,000 events a day was the reference
for this release. Most of it is background noise: connects, TLS handshakes, requests for `/`, banner grabs. With
1.0.1 every source of that noise opened an incident and a host entry, and after one to two weeks the console could
not load.

1.0.2 handles this in four ways:

| What | Effect on a public VPS | Details |
|---|---|---|
| Internet noise gate | public L1-L2 events open no incident, host or alert; they are counted on the maps and counters, and a sample is stored | [ADMIN.md](ADMIN.md#internet-noise-gate) |
| Alert level for public sources | public L3 (scans, password guessing) opens an incident, but `alerts.json` gets a line only from L4 | [ADMIN.md](ADMIN.md#alert-level-for-public-sources) |
| Retention | events 30 days, alert records 90 days, incidents and hosts 365 days | [ADMIN.md](ADMIN.md#retention) |
| Decoy flood limits and low-disk protection | a flood cannot make a decoy log thousands of events a second, and a full disk stops low-level storage before it stops the manager | [ADMIN.md](ADMIN.md#decoy-event-flood-limits) |

Scans of many ports, password guessing, exploit attempts, sensitive web paths and anything that uses a bait are still
incidents, and they show up with country and network on the world map.

## Server

| | Minimum | Recommended |
|---|---|---|
| CPU / RAM | 1 vCPU, 1 GB | 2 vCPU, 2-4 GB |
| Disk | 20 GB | 40-80 GB SSD (see [Disk space](#disk-space)) |
| Network | one public IPv4 address | the same; a second interface only if your provider offers one |
| OS | Ubuntu 22.04+ / Debian 12+ | Ubuntu 24.04 LTS |

The console is limited to 384 MB of RAM in any case.

## Install

A VPS usually has one network interface, so the decoy shares the address with the management services. The
installer handles this case (see "Choosing a setup" in the [README](../README.md#choosing-a-setup-where-the-manager-and-each-decoy-live)):

- host SSH **moves to a random port** (OpenSSH on port 22 would give away a "Windows" decoy). Your session stays open
  and the new port is printed, saved in `INSTALL-INFO.txt` and shown at login. Note it before you log out;
- the web UI and sensor API answer only to the networks in their allow-lists. They default to your own SSH client
  address (`/32`). Keep it that way, or use a VPN address range. Never open them to `0.0.0.0/0` on a public server;
- every other port on that address answers like a closed port, so other services on the VPS (a web server, a
  monitoring agent) become unreachable on it. The installer lists them first.

When the installer asks **"Does this server have a static PUBLIC IP?"**, enter it. This matters when the interface
itself has a private address and the provider translates it (NAT, common with cloud providers): without it the decoy
is not treated as internet-facing and the noise gate does not apply.

Unattended, with the public address `203.0.113.10` and your admin address `198.51.100.7`:

```bash
sudo ./install.sh manager --yes --mgmt-if eth0 --domain corp.example.com --profile it \
     --roles linux-web-hosting --names linux-web-hosting=WEB01 --public-ip 203.0.113.10 --geoip yes \
     --allow-ui 198.51.100.7/32 --allow-sensor 198.51.100.7/32 --allow-ssh 198.51.100.7/32
```

If the provider has its own firewall (security groups), allow the decoy's ports from anywhere and the web UI, sensor
API and the new SSH port only from your address. The ports are listed in `INSTALL-INFO.txt`.

Download GeoIP (`--geoip yes`, or later `sudo ./install.sh geoip`): the world attack map needs it.

## Check that the decoy counts as internet-facing

Open *Deception*. An internet-facing decoy shows a line "Internet noise last 24 h: N received, M stored" once the first
scans arrive (usually within minutes on a public address). If the line does not appear and the overview fills with
L1-L2 incidents from public addresses, the decoy is not seen as internet-facing:

- the interface has a private address and the install was made without a public IP. Set
  `"public_ip": "203.0.113.10"` in the `"console"` object of `/opt/redpot/manager/rpot.json`, then
  `sudo systemctl restart redpot`. The firewall rules do not change. New sensor join strings then point at this
  address, so remote sensors must be able to reach the manager's sensor port on it;
- the public range is listed in `internal_nets` in `rpot.json`, so the sources look internal;
- the gate is off: `sudo ./install.sh noise` shows its state.

## Settings worth a look

- **Alert level.** Public L3 does not reach `alerts.json` by default. If your SIEM should see scans and password
  guessing from the internet too: `sudo ./install.sh noise --alert-level 3`. Expect many lines a day.
- **Sample size.** By default 20 noise events per decoy, type and hour are stored, plus the first event of every
  source (up to 2,000 sources). To store fewer rows: `sudo ./install.sh noise --sources 200`. To store none, only
  counts: `--sample 0 --sources 0`.
- **Event retention.** 30 days is the default. With a small disk, shorten it:
  `sudo ./install.sh retention --events-days 14`.
- **Flood limits.** The defaults suit a small VPS. If one aggressive scanner fills the *Deception* counter
  "Flood limit last 24 h", that is the limit working; nothing needs to change. Lower the limits to store less:
  `sudo ./install.sh decoy-limits --bulk-rate 20`.
- **Allow-list.** If you run your own scanner against the decoy, add its address to `allowlist` in `rpot.json` so it
  opens no incidents.

## Disk space

On a public VPS the noise gate stores only a sample of the noise, so the database grows much slower than with 1.0.1.
The *Deception* tab shows how many events were received and how many were stored over the last 24 hours, and the
*Data retention and storage* card shows the database size and the free disk space. Use those numbers with the table
in [ADMIN.md → Sizing](ADMIN.md#sizing): about 350 bytes per stored event, times events per day, times retention days.

Keep in mind:

- the database file grows until it holds one retention period and then stays about the same size. It does not
  shrink when old rows are deleted; SQLite reuses the space;
- below 5 % free (at least 1 GiB) the manager stops storing L0-L2 events and samples new sources and L3 events per
  decoy and hour, below 2 % (at least 256 MiB) it stores only L4+, honeytoken and decoy-health events. Each step
  raises an L4 manager incident ([ADMIN.md](ADMIN.md#low-disk-protection));
- a spoofed-source UDP flood (forged DNS / NTP / CLDAP / NetBIOS packets from random addresses) is the fastest way to
  fill the disk: each forged source can become an event, an incident and a host entry (about 1.7 KB). With the
  default flood limits one decoy passes at most about 210 such events per second while the flood lasts (the UDP
  budget: 50/s low-level queries, 100/s other events, plus 10/s for each L3 UDP event type flooded, after a start-up
  burst), up to roughly 30 GB a day per decoy. Watch the free space on such a server; once it is low, the manager
  takes at most 200 new sources per decoy per hour;
- an update needs room for a copy of the database (next section).

## Updates on a one-disk VPS

`sudo ./install.sh update` copies the database before it changes anything, and on a VPS the copy lands on the same
disk. It needs about the database size × 1.05, plus 10 % of the database + 256 MiB, plus 5 % of the disk (at least
1 GiB) free. The updater prints these numbers and refuses before changing anything when they do not fit. Then:

1. free space: delete old update backups in `/var/backups/redpot` and unused images (`sudo docker image ls`);
2. or attach a block volume from your provider, mount it (owner root, mode 0700, a local file system such as ext4) and
   use `sudo ./install.sh update --backup-dir /mnt/volume`;
3. only as a last resort: `--no-db-backup`, with the typed confirmation. If the update damaged the database there
   would be no copy to go back to.

Full details: *Upgrading* in [INSTALL.md](INSTALL.md#upgrading).

## Legal and safety notes

- Run decoys only on servers you rent or own, and check your provider's terms. Some providers do not allow honeypots,
  or ask you to handle abuse reports.
- A public decoy attracts real attacks. ReD-Pot never executes what an attacker sends, and decoys run unprivileged in
  read-only containers, but keep the host itself patched and the admin ports restricted.
- Events contain the passwords attackers tried (stored masked) and their addresses. Treat the database, `alerts.json`
  and exports as sensitive data, and check what your local data-protection rules say about keeping IP addresses.
