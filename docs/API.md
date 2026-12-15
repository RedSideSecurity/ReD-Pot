# Console API: paged lists (1.0.2)

The web console reads its data from a JSON API on the web UI port. You can use the same API for scripts, for example
to pull new incidents into another tool. This page describes the list endpoints that changed in ReD-Pot Community
Edition 1.0.2. For bulk data, the JSON export (`sudo ./install.sh export`, see [INSTALL.md](INSTALL.md)) is usually the
better tool.

- [Authentication](#authentication)
- [What changed in 1.0.2](#what-changed-in-102)
- [Pages](#pages)
- [Endpoints](#endpoints)
- [The 1.0.1 list shape: `?v=1`](#the-101-list-shape-v1)
- [Errors](#errors)
- [Other new fields](#other-new-fields)

## Authentication

The API uses the admin session of the web console. The web UI allow-list applies, so run the calls from an address
that may open the console. Log in once with the admin token, keep the cookie, and send it with every call:

```bash
UI=https://10.0.0.5:59952                                  # web address from INSTALL-INFO.txt
read -rs TOKEN                                             # paste the admin token (not stored in the shell history)
curl -sk -c jar.txt --data-urlencode "token=$TOKEN" "$UI/login" -o /dev/null
curl -sk -b jar.txt "$UI/api/incidents?hours=24&min_level=3"
```

The session lasts 12 hours. `-k` accepts the manager's self-signed certificate; to check it instead, compare the
certificate fingerprint with the one in `INSTALL-INFO.txt`. Keep `jar.txt` private: it is a logged-in session. Failed
logins are throttled per address.

## What changed in 1.0.2

| | 1.0.1 | 1.0.2 |
|---|---|---|
| `/api/events`, `/api/incidents`, `/api/hosts` | a JSON list | a page object `{rows, next, partial, scanned_to_ts}` |
| more rows | a larger `limit` (events up to 2,000; incidents and hosts: everything in the range) | follow `next` with `cursor=` |
| hosts order | by level | by last activity, newest first |
| `/api/events` filters | `hours`, `min_level`, `src`, `limit` | also `incident`, `sensor`, `cursor` |
| `/api/incident/<id>`, `/api/host/<ip>` | the incident / host with its events | the newest 500 (incident) or 200 (host) events, plus `next` and `events_partial` |
| too many parallel requests | answered (slowly) | HTTP 429 `{"error": "busy"}` |
| 1.0.1 shape | | `?v=1` on the three lists, for this release only |

`?v=1` exists so that scripts written for 1.0.1 keep working for one release. Move them to pages: `?v=1` will be
removed in a later version.

## Pages

```json
{"rows": [ … ], "next": "WzQ1MTIzXQ", "partial": false}
```

| Field | Meaning |
|---|---|
| `rows` | the rows of this page, newest first (incidents: highest level first, then newest) |
| `next` | an opaque cursor for the next page, or `null` when there is nothing more |
| `partial` | `true` when the page stopped early because it reached the per-request read budget (see below) |
| `scanned_to_ts` | only on a partial page: how far back in time this page searched |

To get the next page, repeat the same request with the **same filters** and `cursor=<next>`. Stop when `next` is
`null`. A cursor is at most 64 characters; do not build or change it yourself.

**Read budget.** One request examines at most 50,000 rows, runs at most about 1 second and returns at most 4 MiB of
event data. A search with a rare filter over a long range can hit the budget before the page is full. The page is then
`partial`, may hold fewer rows (even none), and `next` continues exactly where it stopped. Keep following `next`
until it is `null`; that is how the console's *Continue search* button works.

A cursor that points to data the retention has removed gives an empty last page, not an error.

## Endpoints

All are `GET` and need the admin session.

| Endpoint | Parameters | Page size |
|---|---|---|
| `/api/events` | `hours` (0.25..2160, default 24), `min_level` (0..5, default 0), `src` (source IP), `incident` (incident id; ignores `hours`), `sensor` (decoy name), `limit`, `cursor` | `limit` 1..500, default 100 |
| `/api/incidents` | `hours` (1..8760, default 168), `min_level` (0..5, default 1), `status` (`open`, `ack`, `closed`, `false_positive`), `limit`, `cursor` | `limit` 1..300, default 300 |
| `/api/hosts` | `hours` (1..8760, default 168), `cursor` | 200 |
| `/api/incident/<id>` | | the incident, `events` (newest 500), `next`, `events_partial` |
| `/api/host/<ip>` | | the host, `events` (newest 200), `next`, `events_partial` |

More events of an incident or a host: `/api/events?incident=<id>&cursor=<next>` or
`/api/events?src=<ip>&hours=2160&cursor=<next>` with the `next` from the detail answer.

Example: every L3+ incident of the last 7 days.

```bash
url="$UI/api/incidents?hours=168&min_level=3"
cur=""
while :; do
  page=$(curl -sk -b jar.txt "$url${cur:+&cursor=$cur}")
  echo "$page" | jq -c '.rows[]'
  cur=$(echo "$page" | jq -r '.next // empty')
  [ -n "$cur" ] || break
done
```

## The 1.0.1 list shape: `?v=1`

`/api/events?v=1`, `/api/incidents?v=1` and `/api/hosts?v=1` return a plain JSON list, as in 1.0.1. They go through
the same read budget and return at most 500 rows (`limit` 1..500; defaults: events 100, incidents 300, hosts 200).
There is no cursor in this shape, so a list can be cut short by the limit or the budget without telling you. Use pages
for anything that must be complete.

## Errors

| HTTP | Body | Meaning | What to do |
|---|---|---|---|
| 400 | `{"error": "bad_cursor"}` | the cursor is longer than 64 characters or not one the console issued | start again without `cursor` |
| 401 / 403 | | no session, or a wall-screen session | log in again with the admin token |
| 429 | `{"error": "busy"}`, header `Retry-After: 2` | more than 2 heavy requests at once from your address, or more than 6 in total (lists, detail views, map refreshes) | wait 2 seconds and retry; do not run many requests in parallel |

## Other new fields

- `/api/summary`: `version` and `edition` (admin only); `retention` (`events`, `alerts`, `incidents` in days);
  `purge` (`backlog`, `paused`); `rebuilding` (`rollups_from`, `indexes_pending`, and while the map history rebuild runs
  `events_left` and `eta_s`: event ids still to read and seconds left at the rate of the last two minutes, `null`
  until measured) while the background work after an
  update runs; `db.size_bytes`; `disk` (`free_bytes`, `total_bytes` and `state`: `ok`, `low1`, `low2` or `stop`); `noise`
  (`received_24h`, `stored_24h`). A wall-screen session gets `disk.state` only, without sizes, and no `version`.
- `/api/graph`, `/api/worldmap`: `folded` (number of low-level source/decoy pairs grouped because there were too many)
  and `rebuilding` while the map history is rebuilt.
- `/api/sensors`: per decoy `noise_24h` (`received`, `stored`) and `suppressed_24h` (events the decoy's flood limit
  skipped).
- `/api/graph`: `collapsed` and `collapsed_events` (with `scope=all`: public sources beyond the first 300, drawn as one
  host node `h:*internet` with one edge per decoy).
- `/api/graph`, `/api/worldmap`: `now` is the server time of the answer and `as_of` the time the map was computed.
  `/api/worldmap` for 7 and 30 days (and longer) is recomputed in the background: `stale` is true while an older map
  is served during a refresh (at most 5 minutes old for 7 days, 15 minutes for 30 days), and `pending` is true (with
  empty `points`) while the first map of that range is still being computed. `feed`, `sensors` and `site` are always
  current.
- `/api/summary` is cached for a few seconds (the range counters of ranges above 24 hours for 60 seconds), and so are
  the map answers (longer ranges longer), so calling them more often does not give fresher data.
