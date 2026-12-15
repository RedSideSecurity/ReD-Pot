# Changelog

## 1.0.2 — Community Edition — 2026-12-15

Stability release for busy and internet-facing managers. A 1.0.1 manager on a public server stores every internet
scan as an event, and many of them also open an incident and a host entry. After one to two weeks the console could
no longer load its pages. 1.0.2 keeps the console fast on large databases, handles internet background noise, and
adds retention for every kind of record.

**Upgrading from 1.0.0 or 1.0.1:** in place, keeping persona, baits, admin token, enrolled sensors and the database.
On the manager first, then on every remote sensor: `git pull` (or check out v1.0.2), then `sudo ./install.sh update`.
The updater checks free disk space before it changes anything. The database is not rewritten: 1.0.2 adds tables and
indexes and rebuilds its map history in the background. See "Upgrading" in `docs/INSTALL.md`.

> **The update asks which event retention to use.** 1.0.2 keeps events 30 days by default (1.0.1: 90 days). Before
> "Update now?" the installer shows the stored events, the age of the oldest one and about how many events the first
> clean-up would delete, and offers 30 days or the current value (90 days, or `console.retention_days` from
> `rpot.json`, at most 90). Unattended: `sudo ./install.sh update --yes --events-days N` (3 to 90); without it an install
> that set `console.retention_days` keeps it and others switch to 30 days. The clean-up starts about 5 minutes after the
> console starts. Change it later with `sudo ./install.sh retention --events-days N`. The database file does not shrink
> when old rows are deleted: SQLite reuses the freed space for new data.

### Changed
- **Retention now covers every kind of record.** Events are kept 30 days by default (3 to 90 days, set with
  `sudo ./install.sh retention --events-days N`). Alert records are kept 90 days and incidents and hosts 365 days;
  these two are fixed in the Community Edition. Low-level incidents (L1-L2) that nobody acknowledged, closed or
  annotated are removed together with their events. In 1.0.1 incidents and hosts were never removed.
- **Old data is removed in small steps.** The clean-up runs about 5 minutes after the console starts and then every
  6 hours. Each step is sized by time, not by a fixed number of rows: it aims at about a quarter of a second of
  database write time (at most 5,000 rows) and then lets waiting event intake in, so intake and console changes keep
  running during a large clean-up even on a slow disk. When more old data is left at the end
  of a run (for example right after an update or after you lowered the retention), the clean-up repeats every
  15 minutes until it has caught up.
- **The clean-up pauses when the clock jumps.** Each run compares the system clock with the kernel's boot clock. If
  the clock moved more than one day further than the time that really passed (after a reboot: if the unexplained
  part alone would delete more than half of the events or of the L3+ incidents), nothing is deleted, an L4 manager
  incident ("Retention paused: the system clock jumped forward") opens, and the console shows a notice. The pause
  stays until you resume it: after you checked the clock, run `sudo ./install.sh retention --resume`. Changing the
  retention with `install.sh retention` does not trigger the pause and also ends it.
- **Incident, alert record and event numbers are never reused.** Before, the clean-up could delete the newest
  incident and the next one got the same number, so an old `alerts.json` / SIEM line or link pointed at a different
  incident.
- **Events, incidents and hosts load page by page.** Events show 100 per page, incidents 300 and hosts 200, each with
  *Load more*. A search that reads too much in one go stops early and offers *Continue search* ("searched back to
  &lt;time&gt;"). The incident detail shows its newest 500 events and the host detail its newest 200, each with
  *More events*. The Hosts list is sorted by last activity (1.0.1: by level).
- **Dashboard counters and maps use hourly summaries** instead of re-reading every event. After an update from
  1.0.0 / 1.0.1 these summaries are rebuilt in the background; until then the console shows "Map and counter history
  is being rebuilt in the background". On a large database the incident indexes can also be built a few minutes
  after the start ("The incident list is being indexed").
- The *Attackers* counter counts sources with an L3+ incident active in the selected range (1.0.1: sources that sent
  an L3+ event in the range).
- Maps keep higher levels first when they have to cut: with very many low-level sources in one hour, L1-L2
  source/decoy pairs are grouped, and the map says so. L3+ and honeytoken sources are always shown.
- **7-day and 30-day world maps are computed in the background.** On a busy database a 30-day map can take minutes
  to compute. The console now shows the last computed map at once and recomputes it in the background: a 7-day map is
  at most 5 minutes old, a 30-day map at most 15 minutes, and the map says "As of &lt;time&gt;". The first time a long
  range is opened after a start, the map says it is being computed and fills in on a later refresh. The live feed and
  the decoys on the map are always current. Maps up to 24 hours are unchanged.
- **Network map with Internet sources:** at most 300 public sources are drawn one by one (highest level first, then
  newest). The others are collapsed into one "+N Internet sources" node with one connection per decoy, and the map
  says so. Internal sources are never collapsed.
- **The console refreshes one request at a time** and waits longer when the manager is slow (up to 60 s between
  refreshes). A panel that the manager answers with "busy" shows "Manager busy, retrying" and keeps its data.
- Event intake writes fewer database statements per event (each source's incident and host entry is updated once
  per batch). Decoys send up to 500 events or 2 MiB per request while they have a backlog.
- **Event intake stays fast on a large database.** When several decoys send at the same time, the manager writes
  their batches in one database commit, waiting at most 150 ms for others to join. Each decoy's batch is still stored
  completely or not at all, and the decoy gets its answer only after the commit that holds its batch. A batch the
  manager cannot store within 8 s (for example while it builds an index after an update) is answered with an error
  before the decoy gives up (10 s) and is never stored later; the decoy resends it, so no event is counted twice. The
  "last seen" time of an incident or host is saved at most once a minute per entry while events keep arriving (the
  newest value is kept in memory and saved within a minute and when the manager stops), so incident and host lists
  can show a "last seen" up to one minute old. The daily map history is built once an hour instead of with every batch.
- Event fields nested deeper than 4 levels are stored as capped JSON text; invalid characters (lone UTF-16
  surrogates) are replaced with U+FFFD at the decoy and again at the manager, so one bad event can no longer make the
  manager refuse a whole batch.
- **The prebuilt image is now checked by its digest.** The installer used to download
  `ghcr.io/redsidesecurity/red-pot:<version>` by its tag and accept it when a label inside the image matched your
  checkout, a label that whoever builds the image sets. It now reads the image digest from `red-pot-image.json`,
  which the release publishes on the GitHub Release page after the image passed its checks, and downloads the image
  by that digest. Docker checks the content against it, so an image pushed later under the same tag is never used.
  The label check stays as an extra. If the digest cannot be read (no internet, GitHub unreachable, a version that
  was never released) or your checkout differs from the release, the installer builds the image locally from your
  checkout as before. To install a server without internet access, see "Servers without internet access" in
  `docs/INSTALL.md`.
- The image is built on a fixed `python:3.13-slim` base (pinned by digest), so a later change to that tag cannot
  change a release build.

### Added
- **Internet noise gate.** On a decoy with a public address (or on the manager's own address when the install has a
  public IP), low-level events (L1-L2) from public sources no longer open an incident, a host entry or an alert. They
  are counted on the dashboard, the maps and the *Deception* view ("Internet noise last 24 h: N received, M stored").
  A sample is still stored as events: the first 20 per decoy, event type and hour, plus the first event of each
  source, up to 2,000 sources per decoy, type and hour. Port scans, brute force and anything at L3 or above still open
  incidents. Decoys on private addresses and allow-listed sources are not affected. Configure it with
  `sudo ./install.sh noise` (`--off`, `--max-level 1..2`, `--sample 0..1000`, `--sources 0..20000`).
- **Alert level for public sources.** On internet-facing decoys, public L3 activity still opens an incident, but an
  alert record and an `alerts.json` line are written only from L4. Set it with
  `sudo ./install.sh noise --alert-level 3..5`; the higher of this and `alerts.min_level` applies. Decoys on private
  addresses and internal sources keep `alerts.min_level`.
- **Decoy event flood limits.** A decoy logs at most 50 events per second of bulk types (connects, TLS failures,
  web requests, ...) and 60 per minute per type and source, and 100 other events per second. What it skips is
  counted and reported once a minute (*Deception*: "Flood limit last 24 h: N events suppressed"). Honeytoken, bait
  and decoy-health events (`conn.flood`, `resource.exhaustion`, `smb.pipe_flood`) are never limited, except over UDP
  (Kerberos on UDP 88, forgeable source): a bait account named without its password, and a correct bait password from
  a source not seen over TCP, at most 5 events each per bait account per minute, the rest counted with its top
  sources (over TCP never limited). L4+ events
  (commands, file reads, sensitive web paths, ...) are limited only to 10 per second per event type and source (the
  first always passes; the rest is counted and the source still gets its incident), and the first 30 per minute of each L3 type and source always pass, from a
  budget of that type's own. UDP events (DNS, CLDAP, NetBIOS, NTP, Kerberos over UDP), whose source address can be
  forged, have budgets and counters apart from everything else, so a spoofed UDP flood cannot hide another source's
  connects, logins or commands, and port-scan detection keeps working during it. What the attacker sees does
  not change. Set the limits per host with `sudo ./install.sh decoy-limits` (`--bulk-rate`, `--other-rate`,
  `--per-source-min`, `reset`).
- **Low-disk protection.** The console checks the free space of its data volume every minute. Below 5 % (at least
  1 GiB) free, L0-L2 events are counted but not stored as event rows (incidents and hosts are still updated). A
  source the manager has not seen before gets an incident and a host entry only for its first event per decoy, event
  type and /24 (IPv6: /64) per hour, at most 200 new sources per decoy per hour, and at most 5,000 L3 events per
  decoy per hour are stored as rows; the rest is counted. L4+ events and honeytokens are always stored. Below 2 % (at
  least 256 MiB) free, the manager stores only L4+, honeytoken, bait and decoy-health events (L4+ at most 30 per
  minute per decoy, type and source); each decoy keeps the rest in its local undelivered log. In both states a
  "bait account targeted" event that may come from a forged (UDP) source opens an incident for a new source only
  within its own budget (100 new sources per decoy per hour). Below 0.5 % (at least 64 MiB) free, the manager
  refuses every decoy request with HTTP 503 and stores nothing, so the disk never fills up completely; decoys keep
  their events locally. Each step opens or raises an L4 manager incident and shows a notice. Normal operation
  resumes with 1 % more free space. In a low state the free space is checked every 5 seconds.
- **Safer updates.** `install.sh update` prints the database size, the free space and the estimated time before it
  asks, and refuses (with the numbers) when the backup would not fit. `--backup-dir PATH` puts the database copy on
  another disk. `--no-db-backup` skips the database copy as a last resort, only after you type
  `UPDATE WITHOUT DATABASE BACKUP` on a terminal (`--yes` never replaces it). The backup copy and its check (`PRAGMA quick_check`)
  run with a time limit based on the database size and the free memory, print a progress line every 30 seconds, and
  the estimate says honestly when the check may take long (on a slow disk without enough free memory about 15 minutes
  per GiB) and what makes it faster. Before it asks, it also estimates how many events the first clean-up would
  delete and lets you choose the event retention (`--events-days N` when unattended); the choice is written before the
  new console starts. After the update the installer says how long the background map history rebuild takes, from
  the number of kept events at a planning rate of about 4,000 events per second (with an upper bound for a busy
  server), and how to follow it: the console banner and the console log show the events left and the time left. The
  estimate errs on the long side: in the lab, a 4-week database with 9.8 million events was estimated at about
  42 minutes and rebuilt in 27 minutes.
- **A failed update cleans up after itself.** When the update stops before it changed anything (backup refused, out
  of time or failed, image download failed, Ctrl-C during the copy), the backup that attempt created is removed and
  the installer says so. After a rollback the backup is kept and the installer prints where it is, its size and the
  command to remove it later. Incomplete backups of earlier attempts are listed with the same command.
- Updates from 1.0.0 (also with the hotfix image `rpot:1.0.0-hotfix1`) and from 1.0.1 go directly to 1.0.2.
- `sudo ./install.sh retention`, `noise` and `decoy-limits` show the current values when run without options.
- `sudo ./install.sh version` prints the installer version and the version of each install it finds;
  `rpotctl.py version` (in the image: `docker run --rm rpot:1.0.2 ctl version`) prints the version and edition.
- The console header shows the version and edition to logged-in admins (not on the login page or wall screens).
- *Deception* has a read-only *Data retention and storage* card: retention per record type, clean-up state,
  database size and free disk space.
- Small gray "Available in Enterprise" labels next to features that ReD-Pot Enterprise adds (full-text search,
  alert rules and notifications, per-type retention, disk guard and more). They are plain links to
  https://redpot.redside.io/. Nothing is loaded until you click one, and they are hidden on wall screens.
- Console API: `/api/events`, `/api/incidents` and `/api/hosts` return pages (`rows`, `next`, `partial`,
  `scanned_to_ts`); `?v=1` returns the 1.0.1 list shape for this release. Too many parallel heavy requests get HTTP
  429 `{"error": "busy"}` with `Retry-After: 2`; a malformed cursor gets HTTP 400 `{"error": "bad_cursor"}`. See
  `docs/API.md`.

### Fixed
- **The console stopped loading on large databases.** On a busy public manager (lab: 350,000 events a day) the
  dashboard took minutes per refresh after 14 days and never finished after 28 days. The causes were full-table
  reads in the hosts list, the incident feed, the summary counters, the *Deception* tab, the event list and the
  maps, plus overlapping refreshes. Every list now reads an index range with a per-request budget, and counters and
  maps read hourly summaries.
- Retention held the database lock for one large `DELETE`, which could block event intake for minutes. Incidents
  and hosts were never removed, so the database grew without limit.
- **The first start after the update no longer risks the 90-second health check.** On a large database the new
  indexes were built before the console answered (lab, 4-week database: about 61 seconds), so a slightly bigger
  database or a slower disk made the update look failed and roll back. The console now spends at most 10 seconds on
  index builds before it answers. Any index that does not fit is built in the background a few minutes later
  (interrupted cleanly if it would hold the database for more than 45 seconds; nothing is half-built, and it is
  tried again 6 hours later).
- **Exporting one day from a large database is fast again.** On a 4-week database (about 545,000 incidents) a
  one-day export took 43 to 48 seconds, even for a day without data, because finding the day's incidents read almost
  every incident in the database. The export now reads only the incidents active on or after that day, using a new
  index that is built in the background after the update like the other new indexes. Until it is built, an export
  reads the incidents once in order, as in 1.0.1.
- **Forged-source UDP requests no longer flood the console.** Spoofed Kerberos requests over UDP 88 (and CLDAP,
  DNS, NetBIOS, NTP) opened an incident, a host entry and an alert per forged address; a decoy now takes UDP events
  from at most 5 new sources per minute and only counts the rest (top sources), while sources seen over TCP stay
  fully visible. Name-lookup traffic (DNS, CLDAP, NetBIOS, NTP) and Kerberos/login traffic have separate budgets, so
  NetBIOS broadcasts on a busy network or a forged DNS flood cannot use up the budget for Kerberos requests.
- **A stolen bait password used over UDP is always reported.** A few forged UDP packets a minute could use up the
  new-source budget above, and a Kerberos logon over UDP 88 with a correct bait password then produced no event and
  no incident. A correct bait secret over UDP no longer depends on that budget: the first 5 uses per bait account
  and minute are reported as usual (L5, marked "source address unverified (UDP)"). If someone who knows a bait
  password sends more from forged addresses, the rest is counted and the decoy's incident is raised to L5 ("Bait
  secret used on &lt;decoy&gt; over UDP") with an alert, so the use is visible even then.
- Kerberos over UDP: a correct bait password gets "response too big" (as on a real domain controller, the client then
  retries over TCP), so no ticket is issued. The events said "TGT issued" and "successful login"; they now say
  "correct password, no ticket issued (UDP)" and no login event is created. The alert level stays L5.
- **The console no longer outgrows its 384 MB memory limit.** Each of the console's request threads (about 50) kept
  its own database cache of up to 8 MB for as long as the console ran, and memory the database freed under event
  intake was not given back to the system. After dashboard use plus intake the console sat at its limit and did not
  go back down: with swap it became slow (intake, health check, the incidents tab), without swap the system could stop
  it. Now a request gives its database cache back when it ends, free memory is returned to the system every
  20 seconds, and the image uses fewer memory pools (`MALLOC_ARENA_MAX=2`). Lab, 4-week database (2.8 million events),
  dashboard reads plus 300 events per second: at most about 110 MB instead of about 375 MB.
- The update backup copied the whole database without checking free space, and on a server with one disk it could
  fill the disk under the running console.
- `uninstall --purge-image` now also removes the `ghcr.io/redsidesecurity/red-pot:<version>` tag of the installed
  and of the installer's version (only those tags; an image still in use is reported, not forced). The update's
  "previous image" hint lists both tags.
- **Unauthenticated requests can no longer fill the console's memory.** On the sensor API, a 32 KB compressed request
  was unpacked to 32 MB and parsed before any credential check: one request cost the console about 210 MB, and three
  at once pushed it to its memory limit and into swap. On the web UI, one 8 MB login form cost 240 MB or more. Now:
  - Event uploads are checked for a valid sensor key before their body is read. A compressed body is unpacked as a
    stream and refused (HTTP 413) as soon as it passes 4 MB, twice the largest batch a decoy sends. At most two large
    uploads are unpacked at a time; others get HTTP 503 and the decoy retries.
  - Enrollment requests (the one-time token is inside the body) are limited to 16 KB, also after unpacking.
  - The login form is limited to 4 KB and every other web UI request to 64 KB, checked before the body is read.
    The web server refuses larger bodies on their declared size, and a body the console did not need is discarded
    in small pieces instead of being read into memory at once.
  - Lab: each of these requests now adds no measurable memory to the console.
- **Exports use less memory and a too-large range is refused sooner.** The export streams in smaller pieces (lab,
  110 MB export: about 5 MB of extra console memory instead of about 34 MB). The size check stops as soon as the
  export is over its 200 MB limit (the row counts in the answer stay exact), so a too-large range answers quickly
  instead of reading every row of the range first. An export download that the browser or client cancels now leaves
  one short line in the console log instead of an error traceback.
- **The Linux decoys' SSH shell no longer gives itself away after login.** The first recon commands an intruder
  types showed it was not a real server: no `/etc/os-release`, no `df` or `free`, `$((1+1))` failed, `sudo -n`
  asked for a password, `/var/www` was empty and `/etc/passwd` had 4 lines. The shell now shows one consistent
  machine that matches the decoy's persona (Ubuntu 22.04 for the web and DNS decoys, Debian 12 for the backup
  decoy): distribution files, kernel, a full account list with the bait users and their homes, disks, memory,
  CPUs, processes and uptime from the same boot time, network interfaces with the FQDN of the HTTPS certificate,
  listening ports that match a scan, and a web root that holds the site the web decoy serves. It understands
  arithmetic, loops and `if`, wildcards and the common recon tools, and `sudo` behaves like a real `sudo` (no
  prompt with `-n`, the password is not echoed, three tries). The machine is the same on every login and differs
  between installs. As before, nothing typed is executed and every command is logged; mistyped `sudo`/`su`
  passwords are logged masked, like failed logins.
- **One command line in the decoys' SSH shell can no longer take the decoy down.** After login, an intruder could make
  the web decoy run out of memory (a huge `printf` field width, a variable doubled in a loop) or stall every service
  of the decoy with a regular expression that backtracks for a long time (`grep`, `sed`, `awk`, `[[ =~ ]]`, `pgrep`).
  Variables, expansions and the data one command reads or writes now have a size limit, and a regular expression
  that could run long is matched by a linear-time matcher, with a CPU limit per command line. Past a limit the
  command fails with the out-of-memory error the real tool prints. Every command is still logged. The variable
  limits also cover `let`, `cd` and very long variable names, and file names the shell keeps in memory are limited
  like on Linux. A whole command line (every command, loop pass, `find`, wildcard and regular expression) has a CPU
  time budget; a line that goes past it stops like a killed job (`Killed`, exit status 137) and the session goes
  on, and long lines give the decoy's other services regular turns to run. `find /` and `ls -l` over many paths
  also cost a lot less CPU.
- Web decoy: requests for `.htaccess`/`.htpasswd` get 403 like a stock Ubuntu Apache, and the portal's style sheet
  that the SSH shell shows is served.
- **Hidden admin ports no longer stand out by TTL.** When the manager shares its address with a Windows decoy, a
  scan from an address that is not on the admin allow-list got a reset with TTL 64 from the web UI and sensor API
  ports, while every other closed port of that "Windows" address answered with TTL 128. Allowed sources saw TTL 63
  on the console's answers. These packets now leave with TTL 128 too. Linux decoys keep TTL 64.
- **The Linux decoys' SSH service no longer gives itself away before login.** It announced OpenSSH 8.9p1 (9.2p1 on
  the backup decoy) but offered the algorithm lists of the Python SSH library, so one `nmap --script ssh2-enum-algos`
  showed it was not OpenSSH (CBC and 3DES ciphers, `hmac-md5`, a post-quantum key exchange from OpenSSH 9.9). It now
  offers the key exchange, host key, cipher, MAC and compression lists of a stock OpenSSH server in OpenSSH's order,
  including `curve25519-sha256`, `diffie-hellman-group18-sha512`, working group exchange, `hmac-sha1-etm@openssh.com`
  and delayed `zlib@openssh.com` compression, and RSA host key signatures first. Still missing, because the library
  cannot do them: `sntrup761x25519-sha512@openssh.com`, `chacha20-poly1305@openssh.com` and the `umac` MACs.
- **One bad event from a decoy key can no longer break the Events view.** The sensor API accepted `NaN` and
  `Infinity` as numbers and any text as the event source; the console then sent a bare `NaN` that the browser could
  not read, so "All events" failed until the row aged out, and alerts.json got lines that were not JSON. A batch with
  `NaN`/`Infinity` is now refused (HTTP 400), an event whose `src_ip` is not one IPv4/IPv6 address is dropped (the
  rest of the batch is stored), and both leave one line in the console log per decoy and minute. Rows stored before
  this fix are shown, with such values as text.

## 1.0.1 — Community Edition — 2026-11-16

Bug-fix release from the 1.0.0 live test. No configuration or database change (`rpot.json` schema version 2).

**Upgrading from 1.0.0:** in place, keeping persona, baits, admin token, enrolled sensors and the database: on the
manager and on every remote sensor, `git pull` (or check out v1.0.1), then `sudo ./install.sh update` (`--yes` for
unattended runs). See "Upgrading" in `docs/INSTALL.md`. Older versions (v0.3.x / v0.4.x): uninstall, then install.

### Fixed
- **Network map / console panels could fail with HTTP 500 and incoming events could be rejected under concurrent
  load.** The console used one database connection for every thread, and the read paths (network map, world map,
  summary, incidents ...) ran on it while events were being stored. Overlapping use broke statements
  (`InterfaceError: bad parameter or other API misuse`), and an event batch answered with HTTP 500 could already be
  partly stored, so the decoy's retry stored some events twice. A batch is now stored completely or not at all. Reads now use their own
  read-only connection per thread (WAL: they see the last committed data and never block event storage); writes
  keep the single connection under the lock. The network map and world map APIs also share one computation
  between identical requests and reuse it for up to 5 s, so many open screens no longer pile up 24 h scans (their
  time range is rounded up to the UI's presets: 15 min, 1 h, 24 h, 7 days, 30 days, 90 days).
- **Network map: HTTP 500 "database or disk is full" on busy managers.** The 24 h network map sorted every event of
  the range through an SQLite temp file (about 19 MB at 350k events a day), and the console's /tmp is a 16 MB tmpfs.
  SQLite's temp files now go to the data volume (`SQLITE_TMPDIR=/var/lib/rpot/tmp`, the same as the 1.0.0 hotfix),
  and the map query is bounded: the newest 20,000 source/decoy pairs, with a note when more exist; internal-only views
  are filtered in the query itself.
- **Attack map, "Live external activity" missed L4 events.** Internal sources were filtered out only after a 400-row
  window, so a burst of internal traffic (a vulnerability scan, our own attack test) could empty the external feed even
  right after an external L4. Internal and allow-listed sources are now left out before the limit. The newest 10 L4+
  events of the range always stay in the 40-row feed, so internet scanner noise (L2/L3) no longer pushes an L4/L5
  out. The feed follows the map's level selector (never below L2), and its caption shows the level. Its cost depends
  on the feed size, not on the number of sources: events are read newest first in pages and the scan stops when the
  feed is full or reaches the start of the time range (hard cap 25 000 rows per scan); source classification uses a
  bounded LRU cache.
- **IPv4-mapped IPv6 addresses** (`::ffff:192.168.1.10`, from a dual-stack socket) were classified as external and
  never matched IPv4 entries of `allowlist`, `internal_nets`, `wall_allow` or the manager's decoy-network UI deny
  list. They are now treated as the plain IPv4 address everywhere a source is classified, and stored as plain IPv4
  (decoys send it that way, and the manager normalises incoming events and bait-document beacons too).
- **Installer:** the admin token was printed twice at the end of a manager install (the `rpotctl init` line and the
  summary). It is printed once, in the summary, and kept in `INSTALL-INFO.txt`. `rpotctl init` run by hand still
  shows it.
- **Remote sensor on DHCP locked out after an address change.** The decoy follows a new lease, the manager's
  sensor-API allow-list did not, and there was no supported way to change it. The sensor installer now warns when
  the manager link is a DHCP lease (static address or DHCP reservation needed; confirm, default no), the L4 "stopped
  reporting" alert of a remote sensor points at the fix, and the new `install.sh set-access` changes the lists (see
  *Added*).
- **A clock jump on the manager raised false tamper alerts.** A forward step of the system clock (NTP after a snapshot
  restore, `date -s`) opened an L4 "stopped reporting — possible tampering" incident for every decoy. Decoy silence is
  now measured on the monotonic clock; a detected jump starts a grace period for decoys without a baseline and is
  logged once on the console output. Admin sessions still end on a large forward jump (cookie expiry is wall-clock
  time).

### Fixed (security)
- **Firewall apply had an open gap and could fail open.** `firewall.sh apply` removed every ReD-Pot chain first and
  hooked the new ones only at the end, while the console and the decoys kept running; Ctrl-C or a dropped SSH session
  during add-decoy / remove-decoy could leave them without rules. The rules are now swapped make-before-break: the
  new generation of the chains is built next to the one in effect and hooked only when complete, then the old one is
  removed; a failed build is dropped and the previous rules stay. After an interrupted run (even `kill -9`) the next
  apply recognises the complete generation by checking every hook point, never by name. `apply` ignores
  SIGHUP/SIGINT/SIGTERM; the installer ignores SIGINT/SIGHUP/SIGTERM from writing `firewall.sh` to applying it and
  runs it in its own session; when even the previous rules cannot be restored the stack is stopped before the rules
  are taken out, and a failed apply says so honestly when the host is not protected. ip6tables failures count only
  where IPv6 is on. The same script runs at boot.
- **Allow-lists widened silently.** A network with host bits set (`1.2.3.4/0`, `192.168.1.10/2`) was turned into its
  network (`0.0.0.0/0` = anyone, `192.0.0.0/2`). Such input is now refused with the network and the single-address
  form to type instead; interactive runs show the normalised list.
- **`trust_xff`:** the bait-document beacon trusted `X-Forwarded-For` from any client and took its leftmost entry, so
  a client could name an allow-listed address and mute the alert. It is now honoured only when the TCP peer is in
  the new `console.trusted_proxies` list (empty = never, even with `trust_xff`), only its rightmost entry (the one
  the proxy adds) is used, the proxy is recorded (`data.via_proxy`), and a source taken from it is never matched
  against the allow-list. Off by default; the installer never sets it.
- Allow-lists and ports read back from `installer.json` are validated again before they reach `firewall.sh`;
  `installer.json` and `INSTALL-INFO.txt` are written atomically and never through a symlink.

### Added
- `sudo ./install.sh update`: in-place update of a manager or remote sensor (1.0.0 → 1.0.1, also from a 1.0.0
  manager running the hotfix image `rpot:1.0.0-hotfix1`, which it supersedes). It refuses anything
  but a supported version step of the Community Edition (and says "already up to date" on 1.0.1), makes a backup
  first (database with the sqlite backup API, configuration, compose file, firewall.sh, unit, with owners and
  modes; `/var/backups/redpot/<time>-<kind>-<version>/`, root only), gets the new image the normal way (verified
  download or local build), rewrites compose, unit and firewall.sh (manager), restarts and checks that the console
  answers and the decoys run. On any failure (any error, also a dropped SSH session) it restores the previous image,
  configuration (owners and modes kept), unit and firewall rules, reports "rolled back" only once the service runs
  again, and otherwise says exactly what is wrong. An update cut off by a power loss is offered for rollback on the
  next run (`--resume-rollback` for unattended runs; refused if the files changed after it); until then add-decoy,
  remove-decoy and set-access refuse. Uninstall removes the update backups (kept with `--keep-data`).
  Signals are ignored during the critical part. The image now carries an `io.redside.edition` label.
- `sudo ./install.sh set-access`: change the web UI, sensor API and host SSH allow-lists of a manager install
  without reinstalling (persona, baits and admin token stay). Interactive with the current lists as defaults, or
  `--yes --allow-sensor 192.168.1.0/24` (only the named lists change). It applies the install's exposure checks: on
  an address a decoy shares, a list open to anyone or containing the decoy's own LAN is warned about and needs
  confirmation (default no); with `--yes` it is refused unless `--accept-exposure` is given. It runs the firewall
  preflight, rewrites `firewall.sh` and swaps the rules in (see above); if that fails, the previous `firewall.sh`
  stays on disk and `installer.json` is unchanged. Your current SSH client always stays allowed; open web UI /
  sensor API connections from removed addresses are cut when the `conntrack` tool is installed (otherwise they stay
  until they close); host SSH sessions are never cut automatically; unchanged lists change nothing.
- `set-access` warns when the new sensor-API list leaves out an enrolled remote sensor's address (it would be
  refused and go offline); interactive runs ask to confirm (default no).
- The remote-sensor relay logs one line (at most once a minute per kind) instead of full tracebacks while the
  manager is unreachable.
- `add-decoy` onto the management interface runs the same exposure checks (and needs `--accept-exposure` with
  `--yes` for an exposed list).

### Changed
- **Installer, web UI allow-list:** when the web UI allow-list is restricted (interactive or `--yes`), the installer
  warns that bait documents only report from addresses allowed to reach the console: the bait Word documents call
  home to the web UI port. This is how the Community Edition works; README ("Community Edition limits") and
  `docs/INSTALL.md` say the same. A separate beacon endpoint is planned for ReD-Pot Enterprise.
- "Live external activity" caption shows the level filter and that the newest L4+ events are always kept.
- Docs: remote sensors need a static address or a DHCP reservation; `set-access` in Day-2 operations and
  Troubleshooting.

## 1.0.0 — Community Edition — 2026-11-13

First release of **ReD-Pot Community Edition** (MIT), built from v0.4.0. It keeps every decoy role, the baits and
honeytokens, scoring, the dashboard and remote sensors, and sets the Community Edition limits: at most 3 decoys, one
decoy per network interface on that interface's own IP, a fixed persona and bait set, no outbound alerting and no
offline replay. See "Community Edition limits" in the README.

**Upgrading:** fresh installs only. Uninstall v0.3.x / v0.4.x (`sudo ./install.sh uninstall`), then install 1.0.0
(new persona, baits and admin token; remote sensors join again). Commands that change an existing install refuse a
configuration made by an older version.

### Added
- **Export:** *Incidents → Export JSON* downloads incidents and alert records for a date range (whole UTC days, *To*
  included, at most 366 days) as one JSON file with a `"complete": true` marker. Admin sessions only; one export at a
  time; larger than 200 MB is refused with the counts instead of being cut off.
  The same from the command line: `sudo ./install.sh export --from D --to D
  [-o FILE] [--force]` (file mode 0600, never follows symlinks, `--force` replaces only a regular file), and inside the
  console container `rpotctl export` (JSON on stdout) and `rpotctl slots` (decoy slot counts).
- **Decoy limit** (3 decoys: local decoys + remote sensors + pending joins), enforced by the installer, `rpotctl`,
  enrollment, the database and the sensor API. The dashboard shows "n of 3 decoys", disables *Add a sensor* when full
  and explains why; pending joins can be **cancelled**, which frees the slot at once. Revoking a remote sensor frees its
  slot; a local decoy frees its slot only with `install.sh remove-decoy`. A full manager answers a valid join with
  "decoy limit reached" and the token stays unused.
- Edition label in the dashboard header; `edition` in `/api/summary`, slot counts in `/api/fleet`.
- `sensor.gap` note: after an outage a remote sensor reports how many events it could not deliver (count and first/last
  timestamp only), shown on that decoy's incident.
- Alert records are stored in the database (`alert_records`) as the source for Export, whether or not `alerts.json`
  is enabled. They follow the event retention.
- `tests/lab_scenarios.sh setup|attack|all|down` builds a 3-decoy bridge lab (FS01, DC01, WEB01) and runs the simulated
  workstations; `DRY_RUN=1` prints the commands.
- **Release pipeline (GitHub Actions):** CI on every push and pull request (tests on Python 3.12/3.13, CE gate, shell
  syntax, dependency audit). A version tag builds the image for linux/amd64 and linux/arm64, publishes
  `ghcr.io/redsidesecurity/red-pot:<version>` with provenance and SBOM, checks the pushed image's source-hash label
  against the installer's `src_hash()`, then creates the GitHub Release from this changelog.

### Changed
- SSH decoy: an open interactive shell is no longer closed when no further channel is opened within 60 s.
- **Connection floods:** one decoy-wide connection budget for every TCP service, SMB and HTTP included
  (250 concurrent, 20 per source IP, thread ceiling 320 under the container's 384); SMB sessions without a named logon
  idle out after 60 s. A listener no longer dies when the decoy runs out of threads: that client is dropped and the
  listener keeps serving. Sources that hit a cap raise a level-3 `conn.flood` event (once a minute per source).
- **SMB named-pipe flood:** SMB named pipes (`\srvsvc`, `\wkssvc`) no longer start a thread each; RPC
  requests are answered in the SMB session's own thread. Every open pipe is charged to the decoy's connection budget:
  at most 8 per SMB session, 16 per source IP, 128 per decoy, and none once the decoy is within 32 threads of its
  thread ceiling (a pipe is refused before a new client is). A refused open gets `STATUS_INSUFFICIENT_RESOURCES`; the
  session keeps working. Idle pipes close after 60 s (null session) or 300 s (named logon), and all of a session's
  pipes close with the session. The SSH decoy allows 10 channels per connection (OpenSSH `MaxSessions`), charged the
  same way.
- **Resource-exhaustion detection:** a source that hits its own pipe cap raises `smb.pipe_flood` (level 4); its own
  SSH channel cap, or holding all its connection slots while the decoy is full, raises `resource.exhaustion` (level 4).
  When the decoy-wide thread or connection cap refuses a client, the manager opens or raises a level-4 decoy incident
  "Decoy NAME saturated - possible DoS". That incident names the top holders (source IPs and their counts), not the
  refused client, and always writes an alert record when it opens or rises (otherwise at most one per decoy per 5 min).
  Flood events now carry the total refused since the flood started (`refused`), the count since the last report
  (`new`) and `duration_s`. The first refusal is reported at once and a summary follows within 60 s.
- **Decoy service health:** every 30 s each decoy checks its listeners; a dead or unbound one is restarted and reported
  (`sensor.service_down` / `sensor.service_up`). The manager opens a level-4 "service down - possible DoS" incident on
  that decoy and `/api/sensors` shows `services_down` and per-service health; the dashboard marks a down service in red.
- **Persona:** the installer asks only the AD/DNS domain and the industry. Company name, NetBIOS name and mail domain
  are derived from the domain and shown on the review screen. Users come from a larger built-in name pool (70 first
  names × 72 last names), 14 picked per install by a random seed, which also picks the username format. Internationalised
  (`xn--`) domain labels are refused with a hint. `--domain` is required with `--yes` (no default domain).
  The NetBIOS name is the first domain label without hyphens (`corp.ararat-bank.am` → `ARARATBANK`); when that is
  longer than 15 characters, its first word (`northwind-traders-intl.com` → `NORTHWIND`). Before: `ARARAT-BANK`,
  or a 15-character cut such as `REDSIDE-SECURIT`.
- **Fewer honeypot tells** (found in a penetration test):
  - Bait files are dated per file at office-hours times with their own minutes and seconds (before, every file carried
    the install time's seconds). `.docx` baits have Word-like metadata: author and editor from the staff list, created
    and modified dates matching the file date, `app.xml`, and ZIP entries dated like Word's (no install time).
  - The DC's LDAP directory looks like a real Server 2019 domain: about 125 objects, including the default containers,
    `CN=Builtin` with the builtin groups, the default domain groups, the Default Domain (Controllers) Policy GPOs,
    a company OU tree with department OUs and groups, and one workstation per employee (also known to the KDC).
    Every `memberOf` points to an existing object, `member` matches it, and the primary group is not listed.
  - A null session can no longer list shares (Server 2019 default). Logged-on bait users still can.
  - The NetBIOS node-status reply carries the decoy interface's real MAC address instead of a made-up one.
- **One decoy per interface:** each decoy answers on its interface's own IP; the address question is gone. The
  installer offers each interface once and allows at most min(3, usable interfaces) decoys. A 1-NIC server holds one
  local decoy, which shares the management IP (host SSH moves to a random port). `--no-ssh-move` with a decoy on the
  management interface is an error. Interfaces with unusual names are listed as *Not usable*.
- `add-decoy` offers only interfaces without a decoy, checks the decoy count with the running manager first, and needs
  the manager to be running.
- Remote sensor install: no placement or address question; the decoy answers on the IP of the chosen decoy interface.
  On the manager-link interface host SSH moves (and the decoy follows DHCP there); on another interface the decoy binds
  that IP and host SSH is pinned to the manager-link IP. The decoy-interface firewall policy applies on sensors too.
- **Manager unreachable:** a sensor retries the batch in flight in memory for up to 60 s; after that, events go only to
  a write-only local log `undelivered-<NAME>.jsonl` on the sensor (mode 0600, `RPOT_UNDELIVERED_MAX_MB`, default 50) and
  are never sent later.
- Sensor timestamps older than 15 minutes (was 7 days) or more than 5 minutes in the future are replaced by the
  manager's time; the original is kept as `data.sensor_ts`, and the manager log warns once per sensor about clock skew.
- `rpot.json` format version 2. `alerts` keeps only `min_level` (the `alerts.json` threshold).
- `rpotctl init` takes `--domain` (required) and `--profile`; `--net-mode` is `host` (production,
  `--sensor NAME=role@IP%IFACE`) or `bridge` (isolated lab). At most 3 `--sensor` entries.
- The version (1.0.0) has a single source, `rpot/__init__.py`; the installer, `rpotctl` and the image tag read it.
- **DC DNS fingerprint:** the domain controller decoy's DNS now answers like a default Windows Server DNS: CHAOS
  queries (`version.bind`) get NOTIMP with no version, other answers have RA set (header bit only; the decoy still
  never recurses), and non-QUERY opcodes (DNS STATUS) get a 12-byte NOTIMP. `nmap -sV` reported it as
  "NLnet Labs NSD"; it now reports "Simple DNS Plus" (OS: Windows), as it does for most real domain controllers.
- **DNS zone apex:** the DC and Linux DNS decoys answered NXDOMAIN for the domain itself (SOA, NS, A) and for
  `_msdcs` / `_tcp` while names below them resolved, and negative answers had no SOA. The DC now serves the domain
  zone and an `_msdcs` zone with Windows defaults (SOA primary = the DC, `hostmaster.<domain>`, 900/600/86400/3600),
  NS and apex A = the DC, the Net Logon records (site, `pdc`/`gc`, DC and domain GUID records, `DomainDnsZones` /
  `ForestDnsZones`). The Linux DNS role gets a BIND-style SOA and NS. Empty names such as `_tcp` answer NOERROR with
  no data, NXDOMAIN/NODATA carry the SOA, zone transfers stay refused, and nothing is resolved outside the zone.
- **RDP fingerprint:** the RDP decoy now looks like Windows Server 2019 with Network Level Authentication required.
  TLS is capped at 1.2 (no TLS 1.3) with the Schannel cipher order and 2048-bit DHE. The certificate is a per-install
  self-signed one like the one Remote Desktop creates for itself: CN = host FQDN only, RSA 2048 / SHA-256, a 16-byte
  serial, 6-month validity (re-issued when it expires), EKU Server Authentication and Key Usage Key Encipherment +
  Data Encipherment, and no other extensions. A client that offers only Standard RDP Security or plain TLS gets an
  `RDP_NEG_FAILURE` with `HYBRID_REQUIRED_BY_SERVER` instead of a silent close. RDSTLS and CredSSP with Early User
  Authorization are accepted, and a bare TLS handshake on the RDP port shows the certificate, so `nmap -sC` reports
  `ssl-cert` on 3389 like on a Windows host.
- **LDAPS and HTTPS fingerprint:** the domain controller's LDAPS (636) and the new Global Catalog over SSL port
  (3269) present a certificate issued by a per-install fake enterprise CA named like the Active Directory Certificate
  Services default (`<domain>-<DC name>-CA`, its key stays in the sensor data directory, mode 0600). The certificate
  follows the "Domain Controller" template: CN and DNS name = the DC FQDN plus the DC object GUID, EKU Client +
  Server Authentication, template name `DomainController`, LDAP CRL and AIA locations, the DC account SID, an AD CS
  style 19-byte serial and a 1-year validity from a backdated issue date. TLS follows Windows Server 2019 (1.0 to 1.2,
  no 1.3, Schannel cipher order). The Linux web decoy's HTTPS now looks like Apache's default SSL site on Ubuntu
  22.04: the "snakeoil" self-signed certificate, TLS 1.2 and 1.3 only, `HIGH:!aNULL` with client cipher order.
- **Web decoy errors look like Apache:** unusual or malformed requests no longer get Python
  `http.server` pages. Error responses use Apache 2.4.52's error documents, reason phrases and header order
  (`Date`, `Server`, ..., `Content-Type: text/html; charset=iso-8859-1` last) with the `Apache/2.4.52 (Ubuntu) Server
  at <host> Port <port>` footer, where host and port come from the request's Host header. Request handling follows
  Ubuntu's Apache defaults: `TRACE` is 405 (`TraceEnable Off`); an unknown method is 501; `PUT`/`DELETE`/`PROPFIND`
  on a static or missing path is 405; `OPTIONS` on a static or missing path is 200 with `Allow` and no PHP headers;
  PHP pages answer every method except `TRACE`, as mod_php does; a malformed request line, bare-LF line endings,
  HTTP/1.1 without Host, or an invalid Host is 400 and the bad input is not echoed; a request line over 8190
  bytes is 414; oversized or too many header fields are 400 with Apache's note; HTTP/0.9 `GET` gets the body only.
  Keep-alive works as on Ubuntu (5 s, at most 100 requests per connection, `Keep-Alive` only when the client asks).
  Static bait files are served without PHP headers and with `Last-Modified`, `ETag` and `Accept-Ranges`.
  Malformed requests and unusual methods raise `http.scanner`.
- **Port scan detection on small decoys:** a source touching every port of one decoy within 10 minutes (roles with at
  least 3 ports: the 4-port file server, the web role) raises `scan.detected`, besides the existing rule (5 distinct
  decoy ports in 10 minutes). A full scan of the file-server decoy was not detected before. SMB plus RDP from one
  client (3 of the file server's 4 ports) is not a scan.
- Docs: README "Community Edition limits" and ATT&CK coverage; INSTALL §6 is now "alerts.json, events.json and Export";
  the lab guide uses `tests/lab_scenarios.sh`.

### Removed
- Telegram and JSON webhook alerting, the hourly alert cap, the alert delivery log (`alerts` table) and `GET /api/alerts`.
  `rpot.json` keys `alerts.telegram`, `alerts.webhook` and `alerts.public_url`.
- Offline spool replay: events from a manager outage are no longer queued and replayed (`RPOT_SPOOL_MAX_MB` is gone).
- Decoys on extra addresses: macvlan networks, new free IPs, VLAN placement, vendor MAC addresses and the free-IP
  check. Installer flags `--placement`, `--decoy-ips`, `--company`, `--nics`; `rpotctl` flags `--company`, `--netbios`,
  `--email-domain`, `--user-format`, `--macvlan`, `--gateway`, `--host-network`, `--decoy-net`, `--own-ip` and
  `--net-mode macvlan`; `rpot.json` keys `decoy_nets` and `hostnet`.
- `rpotctl persona` and `rpotctl setup`: the persona and the baits cannot be changed after install.
- `--roles all` (5 roles never fit the limit).
- Upgrade code for v0.3 databases and configurations.

### Security
- **SMB `IPC$` is pipe-only** (critical): before, an anonymous session could list and download the
  decoy's working directory (the ReD-Pot source) through `IPC$`. Now only the `srvsvc`/`wkssvc` pipes open there;
  any other name is "not found", the share root is "access denied" and a listing is refused. `IPC$` is backed by an
  empty directory, `ADMIN$`/`C$` are never mapped to a directory, the decoy process runs from an empty directory,
  and a share table that maps outside the bait tree stops the decoy. Every attempt to use `IPC$`, `ADMIN$` or `C$`
  as a disk is a new level-3 event `smb.admin_share` ("Tried to read admin share …").
- **Decoy interfaces show only the decoy:** on each decoy interface only that decoy's ports answer; every other port
  (IPv6 included) looks closed, and the interface answers ARP only for its own address. This also hides other host
  services on a decoy interface, including the management interface when a decoy shares it. Admin ports (web UI,
  sensor API, host SSH) are accepted only on the management interface.
- When a decoy shares the management interface, the web UI, sensor API and host SSH allow-lists default to the
  admin's own SSH client (`/32`), and `--yes` requires `--allow-ui`, `--allow-sensor` and `--allow-ssh`. An admin
  connected over IPv6 keeps SSH access through a `/128` rule.
- The same for remote sensors: when the decoy is on the interface that reaches the manager, the moved host SSH answers
  only the SSH allow-list (default: your own SSH client) and the current session; `--yes` requires `--allow-ssh`.
  Before, it was open to the whole decoy LAN and `--allow-ssh` was ignored on sensors.
- The sensor join string (a one-time token) is no longer put on any command line during the install: the enrollment
  container receives it in its environment. Give it to the installer by pasting it when asked, on standard input
  (`--join -`) or in a root-only file (`--join-file FILE`, mode 600). `--join 'redpot://…'` still works, but warns that
  local users can read it in the process list while the installer runs. The dashboard's *Add a sensor* now shows the
  command `sudo ./install.sh sensor` and, in its own copy box, the join string to paste; the API's `command` field no
  longer contains the join string.
- When a decoy shares the management interface, the installer first lists the host services that listen there and
  will become unreachable on that interface (for example a VPN server), and asks for confirmation. With `--yes` it stops
  unless `--close-other-services` is given.
- The server does not route for a decoy LAN. Forwarded traffic arriving on a decoy interface is refused, and traffic
  into a Docker network is accepted only for published ports, so a direct route to the console container's address
  (port 8740/8741) cannot bypass the allow-lists.
- The firewall fails closed: `firewall.sh apply` checks that every chain is hooked (iptables, ip6tables while IPv6 is on,
  `DOCKER-USER` or `FORWARD`). If a chain is missing, it exits with an error that names the chain and the rules are
  removed again. With Docker's nftables firewall backend the chain is hooked into `FORWARD` directly. The self-test
  reports whether the firewall is in effect.
  - Install: the installer first checks these prerequisites, before it stops services or moves SSH. If `apply` still
    fails, the installer stops and the decoys are not started. The check tests the egress guard's owner match in a
    temporary chain hooked from `OUTPUT` and the `FORWARD` hook with an empty chain (the kernel accepts the owner match
    only on the output path; mixing both made every install with a decoy fail), and removes its chains again.
  - `add-decoy` / `remove-decoy`: if the new rules fail, the previous rules are put back for the running console and
    decoys and the change is not started; if that fails too, the whole stack is stopped.
  - The `redpot` service first stops its containers, then applies the firewall, then starts them. After an unclean
    shutdown Docker restarts the containers on its own when it starts, so they run without the firewall until the
    service starts (after the network is online); if `apply` fails then, they are stopped and stay stopped.
- The NetBIOS name-service exception of the egress guard allows only small UDP answers from port 137, out of the decoy's
  own interface to a host in that interface's subnet, never to port 53.
- The installer refuses to install when uid 10001 (the containers' user) is used by a host account or host process.
- `add-decoy` next to a running domain controller decoy works: a socket bound to one interface (the DC's NetBIOS socket,
  `0.0.0.0%eth0` in `ss`) counts only for that interface's addresses when the installer checks for busy ports.
- Egress guard: decoy processes in the host network may only reply and report to the sensor API; the web UI,
  `127.0.0.1`, the LAN and the internet are refused.
- SMB share enumeration (`net view`, `smbclient -L`) works on host-mode decoys behind the egress guard: the
  `srvsvc`/`wkssvc` named pipes reach their RPC handlers inside the decoy process instead of over TCP `127.0.0.1`,
  so the guard keeps loopback closed and no RPC port listens on `127.0.0.1` any more.
- SMB `srvsvc` server info (NetrServerGetInfo) answers with the decoy's name, persona OS version and server type
  (domain controller bits on a DC); it used to fail and drop the pipe.
- The self-test lists host services that listen on all addresses.
- The console makes no outbound connections for alerting, so network monitoring sees no alert traffic from it.
- The undelivered log is opened write-only with `O_NOFOLLOW`, never read back, and capped.
- Enrollment validates the decoy IP; slot checks run inside the fleet lock, so concurrent join requests cannot exceed
  the limit. A sensor beyond the limit gets 403 on ingest and config.
- The export requires an admin session and the CSRF header, is sent with `Cache-Control: no-store`, and contains bait
  user names and attempted passwords: keep exported files private.
- The image has no setuid/setgid files. Local host-network decoys and the decoy of a remote sensor now also run with
  `no-new-privileges`:
  they start as root with only `NET_BIND_SERVICE`, `SETUID`, `SETGID` and `SETPCAP`, and the entrypoint drops at once
  to uid 10001 with `setpriv`, cutting the bounding set to `NET_BIND_SERVICE` and keeping only it (ambient) for ports
  22/445. The console, sensor and relay roles refuse to run as root without that drop.
- `sensor.gap` notes are rate-limited: at most one per decoy per 5 minutes (later reports in that window are merged
  into it, counts summed), and decoy-incident notes keep only their newest 20 lines / 4 KB. The first/last timestamps
  are the decoy's own clock and are dropped when older than 30 days or in the future.
- A remote sensor that follows its interface's address never listens on `0.0.0.0` when that interface has no IPv4
  address: it waits briefly, then exits and is restarted.

## v0.4.0 — 2026-11-11

A decoy must survive a careful attacker with real tools. This release fixes every finding of the 2026-11-11
live VM test (B1–B26, except B10) and the follow-up re-test (F1–F7), and adds `add-decoy` and a per-decoy world map.

**Upgrading:** Community Edition supports fresh installs only — uninstall v0.3.x, then install v0.4.0 (new persona,
baits and admin token; remote sensors enroll again). In-place upgrades are an Enterprise feature.

### New
- **`install.sh add-decoy` / `remove-decoy NAME`:** add a decoy on a new interface (its own IP) to a running
  install. Persona, admin token, existing decoys and every planted honeytoken stay valid; SSH is pinned/moved as
  needed; firewall, TTL, INSTALL-INFO and MOTD are updated; uninstall still restores everything.
- **World map per decoy:** each decoy is drawn at the GeoIP location of its own public IP (or `sensors[].public_ip`
  for NAT/VPS decoys); arcs go to the decoy that was attacked. No more fixed Armenia default — internal decoys use
  `rpotctl site`, else the manager's public IP, else "not placed".
- **Breadcrumb planner:** baits only reference deployed decoys by their real names; every decoy holds credentials
  for the others (a single decoy is self-contained); adding a decoy keeps existing tokens. Remote enrollment uses the
  same planner.
- **Real AD behaviour on the DC:** TGT/TGS for bait accounts (Kerberoast hashes crack to the bait password),
  Sicily + SASL GSS-SPNEGO NTLM LDAP binds (impacket GetUserSPNs/GetADUsers, BloodHound-style tools), real
  LDAP filter evaluation, CLDAP netlogon ping, NetBIOS name service and NTP.
- **Post-install self-test** (manager, sensor, add/remove-decoy): container, every TCP/UDP port, reachability.
- **TTL 128** for Windows decoys on host addresses (iptables mangle; xt_TTL or xt_HL).
- Join strings carry an optional `?role=` hint so the sensor installer plans SSH before enrolling.

### Fixed — the decoy could be unmasked
- Manager certificate is persona-styled (`CN=<host>.<domain>, O=<Company>`, issued by "<Company> Issuing CA");
  no "ReD-Pot", no lab `console_ip` in the SANs; UI/sensor `Server` header matches the host (B1).
- SMB: persona OS version (10.0.17763), stable per-install ServerGUID, SMB1 refused, no fake boot time,
  Windows-like share list (B2, B24).
- DC DNS answers like Microsoft DNS (REFUSED version.bind, SERVFAIL out of zone) (B6).
- Admin ports are rejected with a TCP reset (look closed, not filtered); the review warns when an allowlist
  includes a decoy's own LAN (B9).
- Fake shell: redirections, `$VAR`, pipes/filters, `ps aux` columns, realistic curl/wget failures, SSH and FTP
  views of the backup server match, session files readable (B8, F7). Real tar.gz backups, varied CSVs, aged
  folders, 404 for WordPress probes (B23). Per-install `pwdLastSet` (F4).

### Fixed — detection
- SMB/RDP accept only a correct bait password (NTLMv2/v1 verified); wrong passwords are logon failures and feed
  password-spraying detection; a bait name with a wrong secret is L4 `honeytoken.attempt`, never L5 (B3, B15).
- RDP captures user/domain/workstation via CredSSP/NLA (B12). SMB uploads are stored inert with an L4 event;
  uploads have a per-sensor quota (B13, B14).
- Tamper alerts (`sensor.offline`) are L4 incidents on Overview/Incidents/Events, noted when the decoy returns,
  also across a console restart; L5 and tamper alerts bypass the hourly alert cap (B11, F5, R1).
- KPI counts distinct baits used; per-token hits in `/api/tokens` (B16). Host labels use only trustworthy
  evidence; tried names and RDP cookies are listed separately (B17, B18).
- The dashboard keeps working (KPIs, incidents, error banner) if a script fails to load (B25); clock-skew banner
  and server-relative ages (B26).

### Fixed — installer
- `--yes` validates defaults (B7); `--roles all`, `--placement` for manager installs, no stray rpotctl hint (B19);
  sensor `--no-ssh-move` decided by role, correct dry-run role, friendly pin-mismatch message (B20); review
  ports stay fixed when jumping back (B22); TTL detection on new kernels (F1); UDP ports in the self-test (F2);
  `remove-decoy` reports removed tokens correctly (F3); world-map notice for public decoys (F6).

## v0.3.0 — 2026-11-10

A decoy must show **only** the ports the real server would have. This release closes every way the host itself could
give a decoy away.

### Fixed
- Bait descriptions on the Deception tab said "None deploy SSH password" when the manager had no local web/backup decoy.
- Remote sensor: the chosen "interface that reaches the manager" is now really used — with two NICs in one
  subnet the kernel could pick the other one (found on a Wi-Fi bridge where only one NIC reached the manager);
  a pinned /32 route is applied at every service start and removed by uninstall.
- Remote sensor enrollment retries for ~30 s on network errors and explains the problem instead of a traceback;
  the one-time join string stays valid.
- A sensor whose decoy uses the server's own address now reports its **current** address (follows DHCP changes);
  the manager's list, map and DNS view update by themselves.
- `uninstall` also removes a half-finished sensor install (enrollment never completed).

### New (sensors and addresses)
- **Delete a sensor:** a revoked remote sensor can be removed from the Deception list (its events stay).
- **DHCP warning:** if an address ReD-Pot binds to (management, a decoy's own address) is a DHCP lease, the
  review explains the risk (after a reboot the address may change and SSH may become unreachable) and asks to
  confirm; make it static or reserve it in the DHCP server.

### Changed
- **Address question: Enter = the interface's own address** (on the management interface: this server's address).
  No free-address scan any more; type an address to give the decoy its own extra IP (checked: in the subnet, not the
  gateway, nobody answers on it).
- **Host SSH moves whenever a decoy shares the management address** — for every role. OpenSSH on 22 at a
  "Windows Domain Controller" would reveal it. A decoy on another interface's own address makes SSH listen only on
  the management IP (also after a move), for every role.

### New
- **Other services on a decoy's address are found and removed.** Every listener on that address that the real
  server would not have (MySQL on a DC, Cockpit, nginx …) is listed with its service name; the installer offers to
  stop and disable them (default **yes**, shown on the review screen, turned back on by uninstall). Containers and
  hand-started programs are reported with a warning. DHCP client noise is ignored.
- **Three admin-port allowlists — web UI, sensor API, host SSH** — each its own list (`0.0.0.0/0` = anyone).
  Everyone else gets no answer: the firewall drops it (chains `REDPOT-IN` / `REDPOT-DOCKER`, applied by the
  `redpot` service at every start, removed by uninstall). Your current SSH client is always allowed. When a decoy
  shares the management address and a list is open, the review warns that a port scan shows that admin port.
  Unattended: `--allow-ui`, `--allow-sensor`, `--allow-ssh`.

## v0.2.2 — 2026-11-10

Found while testing v0.2.1 with all five decoy roles on one server (every bait exercised: 12 of 12).

### Fixed
- **SMB bait-account logons were not counted on the Deception tab.** NTLM never reveals the password, so the file
  server recognises a bait account by its name only; that alert (L5) fired, but it carried no token id, so the
  bait's hit counter stayed at 0 and the "planted at" text was a generic guess. It now names the real bait.
- When the prebuilt image cannot be downloaded the installer says why (not public / not published / offline).

## v0.2.1 — 2026-11-10

### Changed — clearer network questions
- **Management first, then each decoy decides.** The installer asks only *which interface is for management*.
  Every decoy then picks **any usable interface — the management one included** — and an address:
  the interface's / this server's **own address**, or a **new free address**. The old global
  "Where should the decoys live?" question and the one-NIC/two-NIC split are gone.
- **Host SSH moves only when it has to:** only if a decoy needing port 22 shares the management address
  (web, FTP, DNS roles). A file server or DC on the server's address leaves SSH on 22.
- Several decoys may share one address when their ports don't overlap; clashes are explained.
- Interfaces that are down, have no cable or no IPv4 address are listed as **Not usable** with the reason
  (they used to be silently hidden).
- Remote sensors: the address question uses the same plain words.

### New
- **Prebuilt Docker image** `ghcr.io/redsidesecurity/red-pot:<version>`: the installer downloads it instead of building
  (about a minute instead of several), and uses it **only if it was built from exactly your checkout** (SHA-256 of the
  source in the image label). Modified code, a newer commit or no internet → it builds locally as before.
  `--build` forces a local build.
- **World map notice:** when the attack map is empty the dashboard and the wall explain why — decoys only on
  internal addresses (internal attacks are on the Overview map), no GeoIP database, or simply no public attackers yet.
- `sudo ./install.sh geoip` downloads the GeoIP database later and restarts the console.
- Only **one installer at a time** (a second one, e.g. in another SSH session, is refused with the first one's pid).

### Fixed
- Wall header showed the company name twice; login page now points to `INSTALL-INFO.txt` / `reset-token`.

## v0.2.0 — 2026-11-10

Field-test release: everything below was found or verified on real Ubuntu 22.04 / 24.04 / 26.04 servers.

### New
- **Decoy on the interface's own IP.** With a dedicated decoy NIC the installer now offers that NIC's own address
  (press Enter). The decoy listens only on that IP; host SSH keeps port 22 but listens only on the management IP.
  Extra free IPs on the NIC still work as before.
- **Realistic web decoy.** The web server role shows a company **webmail** sign-in (default), an **IT service desk**
  with knowledge base, or the classic **intranet** — all in the client's name, with a per-company accent colour.
  A stolen bait password opens a believable inbox / ticket queue and raises an L5 honeytoken alert.
- **`sudo ./install.sh reset-token [--wall] [--wall-allow …]`** — new admin token (all admin browsers logged out),
  optionally a new wall link and a list of allowed wall screens.
- **Busy ports are handled.** If a decoy needs a port that a host service already uses (nginx, apache2, samba …),
  the installer names the service and offers to stop + disable it — shown on the review screen first, turned back
  on by `uninstall` (`--stop-conflicting` for unattended installs). Containers and hand-started programs are
  reported with a hint. VPS mode is checked too.
- **Wall screen security.** A wall session works only on the screen (IP) that opened the link, for 7 days
  (`console.wall_days`); a new wall link logs out every screen; optional screen allowlist (`console.wall_allow`);
  every use of the link is logged.
- **Damaged package database repair.** After a power cut `dpkg` file lists can be zero-filled, which blocks every
  `apt` install ("files list file … is missing final newline"). The installer detects this and rebuilds the lists.
- README: **choosing a setup** (one vs two interfaces), busy ports, going back in the wizard.
  New `docs/TEST-COMMANDS.md`: Ubuntu CLI commands to test every decoy role.

### Fixed
- **Host SSH did not move on Ubuntu 22.10+ (`ssh.socket`)**: `/run/sshd` did not exist yet, `sshd -t` failed and
  SSH stayed on 22. Also handled: `Port` lines in other `sshd_config.d` files (commented out, restored on
  uninstall), `ListenAddress` with a port (clear stop), systemd's restart rate limit (could leave SSH down after
  uninstall), Ubuntu 22.04's fixed-port `ssh.socket`; port 22 is now verified closed after the move.
- Management interface detected correctly when the installer runs under `sudo`.
- Pinning SSH never drops an address that carries a live SSH session (no lock-out).
- Docker is installed package by package and apt's real error is shown; a missing program is a clear error, not
  a traceback.
- Decoy interface list keeps the same numbers as the network step; the default avoids the internet-route NIC.

### Requirements
- Ubuntu **22.04+** (tested 22.04, 24.04, 26.04) or Debian 12+.

## v0.1.0 — 2026-11-09

First public release.
