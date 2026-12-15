# Running ReD-Pot: retention, internet noise, flood limits and disk space

This page is for the administrator of a ReD-Pot Community Edition 1.0.2 manager. It explains what the manager keeps,
for how long, what it does with internet background noise, and how much disk it needs. Every setting here is changed
with `install.sh` on the manager (or on a remote decoy host, for the flood limits). The console shows the values
read-only.

- [Retention](#retention)
- [Internet noise gate](#internet-noise-gate)
- [Alert level for public sources](#alert-level-for-public-sources)
- [Decoy event flood limits](#decoy-event-flood-limits)
- [Low-disk protection](#low-disk-protection)
- [Database size: freed space is reused, the file does not shrink](#database-size-freed-space-is-reused-the-file-does-not-shrink)
- [Sizing](#sizing)

Running on an internet-facing server? Read [PUBLIC-VPS.md](PUBLIC-VPS.md) as well.

---

## Retention

| Record | Kept | Can you change it? |
|---|---|---|
| Events | **30 days** by default | yes, 3 to 90 days: `sudo ./install.sh retention --events-days N` |
| Alert records (the rows behind `alerts.json` and the export) | 90 days | no (fixed in the Community Edition) |
| Incidents (L3+, and every incident someone touched) | 365 days after their last activity | no (fixed) |
| Hosts | 365 days after their last activity, once no incident of that source is left | no (fixed) |
| Incidents L1-L2 that nobody touched | as long as the events | no |
| Map and counter summaries | as long as the events (per-source hourly detail: 48 hours) | no |

"Nobody touched" means the incident is still *open*, has no note, was never acknowledged, closed or marked, and never
produced an alert record. Any of these keeps it for the full 365 days.

Map and counter ranges longer than the event retention (for example *90 days* with a 30-day retention) show only the
days that are kept. `alerts.json` and its rotated archives on disk are not affected by retention: `logs.keep` in
`rpot.json` sets how many archives stay.

```bash
sudo ./install.sh retention                     # show the current values
sudo ./install.sh retention --events-days 60    # keep events 60 days (asks, then restarts the console)
sudo ./install.sh retention --resume            # resume a paused clean-up (see below)
```

The setting is stored in `rpot.json` as `"console": {"retention": {"events": 60}}` and kept by updates. The older key
`console.retention_days` (1.0.0 / 1.0.1) is still read as the event retention, capped at 90 days; `install.sh retention`
replaces it. Other keys there (alert records, incidents) are ignored with a log line. Per-type retention is a ReD-Pot
Enterprise feature: `--alerts-days`, `--incidents-days` and other unknown options are refused with that message.

When you lower the retention, the command shows the age of the oldest stored event and what the next clean-up will
remove. The console restarts (a few seconds); decoys keep their events in memory and send them right after.

**How the clean-up runs.** The first run starts about 5 minutes after the console starts, then every 6 hours. Each
step is sized by time: it aims at about 0.25 seconds of database write time (at most 5,000 rows, fewer on a slow
or busy disk), with a short pause in between, so new events keep being stored. A normal run stops
after 500,000 rows or 5 minutes. If old data is left at the end (after an update or after you lowered the retention),
the clean-up runs every 15 minutes, with up to 2,000,000 rows or 10 minutes per run, until it has caught up. The
console shows "Retention is catching up" meanwhile.

**Clock-jump guard.** Each clean-up run compares the system clock with the kernel's boot clock, which no one can set.
If the system clock moved more than one day further than the time that really passed (in total, since the manager
booted), the clean-up deletes nothing and pauses. After a reboot the manager cannot know how long it was off: then it
pauses only when the unexplained part of the clock advance alone would delete more than half of the events or more
than half of the L3+ incidents. The guard covers every kind of data (events, alert records, incidents, hosts). The
console opens an L4 manager incident "Retention paused: the system clock jumped forward" (also written to
`alerts.json`) and shows a notice. Check the clock (`timedatectl`), then run `sudo ./install.sh retention --resume`.
The pause does **not** end by itself, even when the clock looks right again: only `install.sh retention --resume` or a
retention change made with `install.sh retention` ends it, and the clean-up then trusts the clock as it is. A
retention change never triggers the guard. The first run after an update is not checked either, because it has no
earlier run to compare with.

The *Deception* tab has a read-only card *Data retention and storage* with the values, the clean-up state, the
database size and the free space on the data disk.

## Internet noise gate

A decoy with a public address sees every internet scanner: thousands of connects, TLS handshakes and web requests a
day. In 1.0.1 each source opened an incident and a host entry. In 1.0.2 this low-level noise is **counted, not turned
into incidents**.

An event is noise when all of these hold:

- its decoy is **internet-facing**: the decoy's own address is public, or it is a decoy on the manager's own address
  and the install has a public IP (`--public-ip` / "static PUBLIC IP" in the installer), or it is a remote decoy whose
  address is public;
- its source is a **public** address, not in the allow-list, and not taken from a proxy header;
- its level is **L1 or L2** (up to `--max-level`), and it is not a honeytoken, bait-document or successful-logon
  event.

Noise opens no incident, writes no host entry and no alert. It is counted in the dashboard counters and on both maps
(the world map keeps the sources), and the *Deception* tab shows per decoy "Internet noise last 24 h: N received,
M stored". A sample is still stored as events: per decoy, event type and hour, the first 20 events, plus the first
event of each source up to 2,000 sources. The rest is only counted.

Detection is not lost:

- The escalation rules run before the noise decision. A port scan of the decoy (`scan.detected`), password guessing
  and web path brute force are L3 and open an incident as before.
- Anything at L3 or above is never noise: logon attempts, exploit payloads, sensitive web paths, file reads,
  honeytokens.
- Decoys on private addresses and sources inside your network are not affected at all.

```bash
sudo ./install.sh noise                        # show
sudo ./install.sh noise --off                  # every event handled as in 1.0.1 (asks, restarts the console)
sudo ./install.sh noise --on
sudo ./install.sh noise --max-level 1          # only L1 is noise; L2 opens incidents again
sudo ./install.sh noise --sample 50 --sources 5000
```

| Option | Meaning | Range | Default |
|---|---|---|---|
| `--on` / `--off` | noise gate on or off | | on |
| `--max-level N` | events up to this level are noise | 1..2 | 2 |
| `--sample N` | rows kept per decoy, type and hour | 0..1000 | 20 |
| `--sources N` | plus one row per source, up to this many sources per decoy, type and hour | 0..20000 | 2000 |
| `--alert-level N` | see the next section | 3..5 | 4 |

Only values that differ from the default are stored in `rpot.json` (`"noise"`, `"alerts": {"public_min_level"}`);
updates keep them. If `internal_nets` in `rpot.json` does not list all of your internal ranges, internal machines can
look public; check it when a decoy faces both the internet and your LAN.

## Alert level for public sources

On an internet-facing decoy, a public source that reaches **L3** (a scan, password guessing) still opens an incident,
but an alert record and an `alerts.json` line are written only from **L4** (compromise) by default. On a public
server L3 happens many times a day and would flood your SIEM.

```bash
sudo ./install.sh noise --alert-level 3    # alert on public L3 again
sudo ./install.sh noise --alert-level 5    # public sources alert only on honeytoken use
```

The higher of `alerts.min_level` (all sources, default 3) and this value applies to public sources on internet-facing
decoys. Decoys on private addresses and internal sources keep `alerts.min_level`.

## Decoy event flood limits

One source can make a decoy log a thousand or more events per second (HTTP keep-alive floods, scanner storms). Each
decoy limits how many events it **logs**; the protocol answers are not changed, so the limit cannot be seen from
outside.

| Limit | Default | Range | Option |
|---|---|---|---|
| bulk events per second per decoy (connects, TLS failures, web requests and 404s, SSH client banners, DNS / CLDAP / NetBIOS / NTP queries, ...) | 50 | 10..2000 | `--bulk-rate N` |
| bulk events per minute per event type and source | 60 | 15..6000 | `--per-source-min N` |
| other events per second per decoy | 100 | 10..5000 | `--other-rate N` |

- Honeytoken, bait-document and successful-logon events, decoy-health events (`conn.flood`, `resource.exhaustion`,
  `smb.pipe_flood`) and decoy status events are never limited. One exception: a bait account named in a request
  received over UDP (a Kerberos AS-REQ on UDP 88, whose source address can be forged) gives at most 5 "bait account
  targeted" events per bait account per minute; the rest is counted and reported with its top sources. The same
  request over TCP is never limited.
- L4+ events (commands, file reads, sensitive web paths, ...) are limited only per source: at most 10 per second per
  event type and source, and the first one always passes. The rest is counted, reported with the source, and the
  source's incident still opens or grows. One source's L4 events never use up another source's.
- The first 30 events per minute of each L3 event type from each source always pass, from a budget that belongs to
  that event type, so one flooding source or type cannot hide another source's attack. A source whose L3 events were
  skipped is still reported and gets an incident.
- Events received over UDP (DNS, CLDAP, NetBIOS, NTP, Kerberos over UDP) can carry a forged source address. They
  have their own copy of every limit above and their own counters, so a spoofed UDP flood cannot use up the budget
  of TCP events (connects, logins, commands) or hide their sources, and port-scan detection keeps working.
- A decoy also takes UDP events from at most 5 new sources per minute, counted separately for name-lookup traffic
  (DNS, CLDAP, NetBIOS, NTP) and for everything else (Kerberos & co), so NetBIOS broadcasts or a forged DNS flood
  cannot use up the Kerberos budget. A source it does not know yet (no TCP connection to this decoy in the last
  10 minutes, no UDP event of the same kind taken from it in the last 10 minutes) over that budget is only counted
  and reported with its top sources: no event, incident, host entry, alert or map node per forged address. Sources
  that connected over TCP, and sources already taken, are not affected.
- A correct bait password over UDP does not need that budget: it can only come from someone who has the secret.
  The first 5 per bait account and minute are reported as usual (L5, "source address unverified (UDP)": a forged
  source can replay a captured request). The rest is counted, and the manager raises the decoy's incident to L5
  ("Bait secret used on <decoy> over UDP", with the top sources) and writes an alert, so a use is never silent.
- An IPv6 source counts per /64 network.
- What a decoy skipped is counted and reported to the manager once a minute. The *Deception* tab shows it per decoy
  ("Flood limit last 24 h: N events suppressed"), and the counts are in the dashboard counters. While the manager is
  unreachable these summaries wait on the decoy and are sent later; they are not written to the undelivered log.

```bash
sudo ./install.sh decoy-limits                  # show (on the manager: its local decoys)
sudo ./install.sh decoy-limits --bulk-rate 100 --per-source-min 120
sudo ./install.sh decoy-limits reset            # back to the defaults
```

The setting is per host. On the manager it applies to the manager's own decoys and is stored in `rpot.json`
(`"floodgate"`). On a remote decoy host run the same command there; it is stored in
`/opt/redpot/sensor/conf/floodgate.json` and needs that host to run 1.0.2 (`sudo ./install.sh update` first). The
decoys are recreated with the new limits (a few seconds). Only values that differ from the default are written, and
updates keep them.

## Low-disk protection

The console checks the free space of the disk that holds its database once a minute (every 5 seconds while it is
in one of the states below).

| Free space on the data disk | State | What happens |
|---|---|---|
| less than 5 % of the disk or less than 1 GiB, whichever is larger | **low** | L0-L2 events are counted but not stored as event rows; incidents and hosts are still updated. A source not seen before gets an incident and a host entry only for its first event per decoy, event type and /24 (IPv6: /64) per hour, at most 200 new sources per decoy per hour; at most 5,000 L3 events per decoy per hour are stored as rows. The rest is counted (sources over the new-source limit only in the hourly counters, not on the world map). L4+ events and honeytokens are always stored |
| less than 2 % of the disk or less than 256 MiB, whichever is larger | **almost full** | only L4+, honeytoken, bait and decoy-health events are stored (L4+ and "bait account targeted" events at most 30 per minute per decoy, event type and source; the rest counted). The manager hands every other event back to its decoy, which writes it to its local undelivered log. Bait-document beacons are still accepted |
| less than 0.5 % of the disk or less than 64 MiB, whichever is larger | **full (stop)** | the manager stores nothing: it answers every decoy request with HTTP 503, and each decoy keeps its events in its local undelivered log after 60 s of retries. Bait-document beacons are not stored either. This floor keeps the disk from filling up completely, which would make every database write fail and also hit Docker and the system on the same disk |
| 1 % of the disk above a threshold again | one state back | events are stored again |

On a 40 GB disk the low state starts below 2 GB free (5 %), on a 10 GB disk below 1 GiB free.

In the low and almost-full states, "bait account targeted" events that may come from a forged address (received over
UDP, or from a decoy older than 1.0.2) open an incident and a host entry for a source not seen before only within a
budget of their own: the first per decoy and /24 (IPv6: /64) per hour, at most 100 new sources per decoy per hour.
The rest is counted. This budget is separate from the 200 new sources above, so a forged bait flood cannot use it up.
Bait-password use (honeytoken used), bait-document beacons, events of known sources and "bait account targeted" over
TCP are always stored.

Entering any of these states opens (or raises) an L4 manager incident with an alert record and an `alerts.json` line, and
writes one line to the console log (`sudo docker logs redpot-console-1`). Returning to normal adds a note to that
incident. The console shows a banner in each state. To get out of it, free space on the manager: old update backups
in `/var/backups/redpot`, unused Docker images (`sudo docker image ls`), or a shorter event retention. Deleted events
free space inside the database for new events, but the disk itself only gets free space back from other files.

The Community Edition stops storing low-level events before the disk is full. ReD-Pot Enterprise has a disk guard that
also keeps evidence and attributes the growth.

## Database size: freed space is reused, the file does not shrink

The database is one SQLite file, `rpot.db`, in the Docker volume `redpot_console-data`
(`sudo docker volume inspect -f '{{.Mountpoint}}' redpot_console-data`). When the clean-up deletes rows, SQLite keeps
the freed pages inside the file and reuses them for new data. The file does **not** get smaller, and 1.0.2 has no
compaction command. In practice the file grows until it holds one full retention period and then stays about the same
size. Lowering the retention stops further growth; it does not return disk space.

There is no supported way to compact the file in 1.0.2.

## Sizing

Disk use is driven by how many events the manager stores per day and how long it keeps them.

- **Per event:** about 340-360 bytes of database per stored event, incidents and hosts included (measured on a lab
  manager with 2.5 to 9.8 million events of internet noise: 833 MB for 2.45 million events, 3.26 GB for 9.82 million).
- **1.0.2 additions:** the hourly summaries and new indexes add to that. Watch the database size on the *Deception*
  tab during the first weeks to see the figure for your install.
- **Noise gate:** on an internet-facing decoy most events are L1-L2 noise and only a sample is stored, so the stored
  number is a fraction of the received number. The *Deception* tab shows both ("N received, M stored").

| Stored events per day | 30 days (default) | 90 days |
|---|---|---|
| 10,000 (an internal network) | about 0.1 GB | about 0.3 GB |
| 100,000 | about 1 GB | about 3 GB |
| 350,000 (a busy public server, noise gate off) | about 3.7 GB | about 11 GB |

Plan the disk with room on top of that:

- **Low-disk threshold:** keep more than 5 % (at least 1 GiB) free at full retention, or low-level events stop being
  stored.
- **Updates:** an update copies the database. With the copy on the same disk it needs the database size × 1.05, plus
  10 % of the database + 256 MiB, plus 5 % of the disk (at least 1 GiB) free. If that does not fit, `--backup-dir`
  puts the copy on another disk (see *Upgrading* in [INSTALL.md](INSTALL.md#upgrading)).
- **Update time:** after an update from 1.0.0 / 1.0.1 the console rebuilds its map history in the background. Plan for
  up to about 45 minutes for a 4-week database of about 10 million events (lab: 27 minutes for 9.8 million events;
  the installer's estimate errs on the long side). A server busy with other work can take two to three times longer.
- **Other files:** the image (about 290 MB per version kept), `alerts.json` archives, update backups in
  `/var/backups/redpot` (delete old ones).

A simple rule: plan for at least **2.5 × the database size at full retention + 2 GB** on the data disk.

**Memory.** The console container is limited to 384 MB of RAM, whatever the database size: lists and maps read
bounded pages and summaries, not whole tables. Each request gives its database cache back when it ends, so the
console's memory goes back down after heavy use (lab, 4-week database with dashboard reads plus 300 events per
second: about 110 MB). To check: `docker stats redpot-console-1`.
