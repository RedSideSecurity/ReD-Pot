/* ReD-Pot console — vanilla JS, no build step. */
"use strict";
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const LV = {0: "noise", 1: "touch", 2: "interaction", 3: "intent", 4: "compromise", 5: "honeytoken"};
const LCOL = {0: "#4a4a52", 1: "#6f6f78", 2: "#e3b341", 3: "#ff8a1f", 4: "#f12c35", 5: "#d63bff"};
const ROLE_TITLE = {"windows-file-server": "Windows File Server", "linux-web-hosting": "Linux Web Hosting",
  "ftp-backup-server": "FTP / Backup Server", "windows-domain-controller": "Windows Domain Controller",
  "linux-dns-server": "Linux DNS Server", "canary": "Bait documents"};
const st = {view: "overview", hours: 24, net: null, nodes: null, edges: null, focus: null, failed: 0, skew: 0, errs: {}, busy: {}};
{ const b = document.getElementById("bootfail"); if (b) b.remove(); }   // app.js runs → the static "did not start" banner goes

/* Server clock: every "ago" is computed against the server's time (incident timestamps come from it),
   so a wrong browser OR server clock never shows "1d ago" for a fresh incident. */
const srvNow = () => Date.now() + (st.skew || 0);

/* DOM builder (CE 1.0.2): every server value becomes a text node or a property, never HTML.
   props: class, text, title, data {k: v}, on {event: fn}; anything else is a fixed attribute set by our own code. */
function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === "class") e.className = String(v);
    else if (k === "text") e.textContent = String(v);
    else if (k === "title") e.title = String(v);
    else if (k === "data") for (const [dk, dv] of Object.entries(v)) e.dataset[dk] = String(dv);
    else if (k === "on") for (const [ev, fn] of Object.entries(v)) e.addEventListener(ev, fn);
    else e.setAttribute(k, String(v));
  }
  for (const c of kids.flat(Infinity)) if (c != null && c !== false && c !== "") e.append(c instanceof Node ? c : String(c));
  return e;
}
const fill = (box, ...kids) => { box.replaceChildren(); for (const c of kids.flat(Infinity)) if (c != null && c !== false) box.append(c instanceof Node ? c : String(c)); return box; };
const lvl = l => { const n = Math.trunc(Number(l)); return n >= 0 && n <= 5 ? n : 0; };
const fmtN = n => Number.isFinite(Number(n)) ? Math.max(0, Math.floor(Number(n))).toLocaleString("en-US") : "—";
const list = v => Array.isArray(v) ? v.map(x => String(x ?? "")) : [];

/* Errors per part of the page: one failing part (a script that did not load, the map, an API call) never
   blanks the rest; the banner names what is broken. A part that gets HTTP 429 (manager busy) is not an error:
   it keeps its last data and says "busy, retrying". */
function partErr(part, err) {
  if (err) { if (String(err && err.message) === "auth") return; st.errs[part] = String(err && err.message || err).slice(0, 160); console.warn(part, err); }
  else delete st.errs[part];
  const b = $("#jserr"), k = Object.keys(st.errs);
  if (!b) return;
  b.hidden = !k.length;
  fill(b, k.length ? [el("b", {text: "⚠ Part of the console is not working"}), " — ",
    k.map((x, i) => [i ? " · " : "", `${x}: `, el("span", {class: "mono", text: st.errs[x]})]),
    el("span", {class: "dim", text: " · the rest of the page still updates. Reload (Ctrl+F5); if it stays, check the manager log."})] : []);
}
function partBusy(part, on) {
  if (on) st.busy[part] = true; else delete st.busy[part];
  const b = $("#busy"), k = Object.keys(st.busy);
  if (!b) return;
  b.hidden = !k.length;
  b.textContent = k.length ? `Manager busy, retrying: ${k.join(", ")}. The last data stays on screen.` : "";
}
async function part(name, fn) {
  try { const r = await fn(); partErr(name, null); partBusy(name, false); return r; }
  catch (e) {
    if (e && e.status === 429) { partBusy(name, true); partErr(name, null); return; }
    partBusy(name, false); partErr(name, e); if (String(e && e.message) === "auth") throw e;
  }
}

const lv = l => `<span class="lv l${lvl(l)}" title="${LV[lvl(l)]}">L${lvl(l)} ${LV[lvl(l)]}</span>`;
const lvs = l => `<span class="lv l${lvl(l)}" title="${LV[lvl(l)]}">L${lvl(l)}</span>`;
const lvEl = (l, long) => el("span", {class: `lv l${lvl(l)}`, title: LV[lvl(l)], text: long ? `L${lvl(l)} ${LV[lvl(l)]}` : `L${lvl(l)}`});
function ago(ts) {
  if (!ts) return "—";
  const s = (srvNow() - Date.parse(ts)) / 1000;
  if (!isFinite(s)) return "—";
  if (s < 60) return Math.max(0, s | 0) + "s ago";
  if (s < 3600) return (s / 60 | 0) + "m ago";
  if (s < 86400) return (s / 3600 | 0) + "h ago";
  return (s / 86400 | 0) + "d ago";
}
const tfmt = ts => { if (!ts) return ""; const d = new Date(ts); return isNaN(d) ? "" : d.toLocaleString([], {month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit"}); };

/* API: 401 → login, 429 → error with .status 429 (+ Retry-After seconds), other non-2xx → error with .status. */
async function api(path, opt) {
  const r = await fetch(path, Object.assign({credentials: "same-origin"}, opt || {}));
  if (r.status === 401) { setTimeout(() => location.reload(), st.wall ? 30000 : 0); throw new Error("auth"); }
  if (!r.ok) {
    const e = new Error(path.split("?")[0] + " " + r.status);
    e.status = r.status;
    if (r.status === 429) { e.message = "busy"; const ra = Number(r.headers.get("Retry-After")); e.retry = ra > 0 && ra < 600 ? ra : 2; RF.retry = Math.max(RF.retry, e.retry); }
    throw e;
  }
  return r.json();
}

/* API v2 page {rows, next, partial, scanned_to_ts}; a 1.0.1 list answer is one complete page without a cursor.
   The cursor is opaque: only a short base64-ish string is ever sent back (the server checks it again). */
const CURSOR_RE = /^[A-Za-z0-9_=+\/.:-]{1,64}$/;
function asPage(d) {
  if (Array.isArray(d)) return {rows: d, next: null, partial: false, scanned_to_ts: null, legacy: true};
  const o = d && typeof d === "object" ? d : {};
  const nx = typeof o.next === "number" && Number.isSafeInteger(o.next) ? String(o.next) : o.next;
  return {rows: Array.isArray(o.rows) ? o.rows.filter(r => r && typeof r === "object") : [],
    next: typeof nx === "string" && CURSOR_RE.test(nx) ? nx : null, partial: o.partial === true,
    scanned_to_ts: typeof o.scanned_to_ts === "string" ? o.scanned_to_ts.slice(0, 40) : null, legacy: false};
}
const cur = c => c ? `&cursor=${encodeURIComponent(c)}` : "";

/* "community" → "Community Edition"; anything else is shown as plain text (set via textContent / esc()). */
function editionName(e) {
  const v = String(e ?? "").trim().slice(0, 40);
  if (!v) return "";
  return v.charAt(0).toUpperCase() + v.slice(1).toLowerCase() + " Edition";
}

/* "Available in Enterprise" pills. A plain link to one fixed address: no request until the user clicks,
   no popup, hidden on the wall (CSS body.wall .eepill). */
const EE_URL = "https://redpot.redside.io/";
const eePill = what => el("a", {class: "eepill", href: EE_URL, target: "_blank", rel: "noopener noreferrer",
  title: `${what}: available in ReD-Pot Enterprise`, text: "Available in Enterprise"});

/* ---------------- KPIs ---------------- */
/* Clock skew. The server reads its clock somewhere between our send (t0) and receive (t1); on a
   slow answer that is near the END (after the summary was computed), so a midpoint estimate added up to RTT/2 of
   false skew (a 4 min request showed "2 min ahead" for a real 1.7 s drift). Now:
   - the true skew lies in [srv - t1, srv - t0]; the banner shows only when that whole interval is beyond 2 min
     (offset shown = the smallest one consistent with the measurement);
   - the point estimate used for "ago" is updated only when the round trip is <= CLOCK_MAX_RTT (error <= RTT/2),
     otherwise the last good estimate stays. */
const CLOCK_MAX_RTT = 5000, CLOCK_WARN = 120e3;
function clockSkew(srv, t0, t1) {
  const rtt = t1 - t0;
  if (!isFinite(srv) || !isFinite(rtt) || rtt < 0) return null;
  const lo = srv - t1, hi = srv - t0;                  // every skew consistent with this answer
  const off = lo > 0 ? lo : hi < 0 ? hi : 0;           // closest to zero (0 when the interval contains it)
  return {rtt, est: rtt <= CLOCK_MAX_RTT ? (lo + hi) / 2 : null, off, bad: Math.abs(off) > CLOCK_WARN};
}
function clockCheck(s, t0, t1) {
  const srv = typeof s.server_time === "number" ? s.server_time * 1000 : Date.parse(s.now);
  const k = clockSkew(srv, t0, t1);
  if (!k) return;
  if (k.est !== null) st.skew = k.est;                 // slow answer: keep the last good estimate
  const b = $("#clockwarn"), off = Math.abs(k.off);
  const fmt = ms => ms >= 86400e3 ? `${(ms / 86400e3).toFixed(1)} days` : ms >= 3600e3 ? `${(ms / 3600e3).toFixed(1)} h` : `${Math.round(ms / 60e3)} min`;
  const bad = k.bad, unsync = s.clock_synced === false;
  b.hidden = !(bad || unsync);
  const ntp = el("span", {class: "mono", text: "timedatectl set-ntp true"});
  fill(b, bad ? [el("b", {text: "⚠ Clock mismatch:"}), " the manager's clock is ", el("b", {text: `${k.rtt > CLOCK_MAX_RTT ? "at least " : ""}${fmt(off)} ${k.off > 0 ? "ahead of" : "behind"}`}), " this browser. ",
    el("span", {class: "dim"}, "Times are shown relative to the manager clock. If the manager is wrong, enable NTP on it (", ntp, ") — a clock jump also ends login sessions.")] :
    unsync ? [el("b", {text: "⚠ The manager's clock is not NTP-synchronised."}), " ", el("span", {class: "dim"}, "Incident times may drift — enable NTP (", ntp, ").")] : []);
}

const VERSION_RE = /^\d{1,3}\.\d{1,3}\.\d{1,3}(?:[-+.][0-9A-Za-z.]{1,24})?$/;
function showVersion(s) {
  const v = $("#version");
  if (!v) return;
  const ok = typeof s.version === "string" && VERSION_RE.test(s.version);
  v.textContent = ok ? `v${s.version}` : "";
  v.title = ok ? `ReD-Pot ${s.version}${editionName(s.edition) ? " · " + editionName(s.edition) : ""}` : "";
  v.hidden = !ok;
}

async function loadSummary() {
  const t0 = Date.now();
  const s = await api(`/api/summary?hours=${st.hours}`);
  clockCheck(s, t0, Date.now());
  st.summary = s;
  $("#company").textContent = `${s.company} · ${s.domain}`;
  const ed = $("#edition");
  if (ed) { const t = editionName(s.edition); ed.textContent = t; ed.hidden = !t; }
  showVersion(s);
  const k = [
    {t: "Real incidents", n: s.real_incidents, s: "L3+ (intent or worse)", hot: s.real_incidents > 0},
    {t: "Critical", n: s.critical, s: "compromise / honeytoken", hot: s.critical > 0},
    {t: "Honeytokens hit", n: s.honeytokens, s: "different stolen baits used", ht: true, hotv: s.honeytokens > 0},
    {t: "Active attackers", n: s.attackers, s: "sources with L3+"},
    {t: "Touches", n: s.touches, s: "low-level, no alert"},
    {t: "Sensors online", n: `${fmtN(s.sensors_online)}/${fmtN(s.sensors_total)}`, s: `${fmtN(s.events)} events`},
  ];
  const off = Array.isArray(s.sensors_offline) ? s.sensors_offline : [];
  const ban = $("#offline");
  ban.hidden = !off.length;
  fill(ban, off.length ? [el("b", {text: `⚠ ${off.length === 1 ? "Sensor" : off.length + " sensors"} not reporting`}), " — ",
    off.map((x, i) => [i ? " · " : "", el("span", {class: "mono", text: x.name}), ` silent since ${ago(x.last_seen)}`]),
    el("span", {class: "dim", text: ` · someone may have stopped or isolated ${off.length === 1 ? "it" : "them"} (L4 tamper incident opened). Check Deception.`})] : []);
  fill($("#kpis"), k.map(x => el("div", {class: `kpi ${x.hot ? "hot" : ""} ${x.ht ? "ht" : ""} ${x.hotv ? "hotv" : ""}`},
    el("div", {class: "t", text: x.t}), el("div", {class: "n", text: typeof x.n === "number" ? fmtN(x.n) : String(x.n ?? "—")}), el("div", {class: "s", text: x.s}))));
  sysNotes(s);
  renderRetention(s);
}

/* ---------------- manager state notices (CE 1.0.2; all text, no HTML) ---------------- */
function etaText(sec) {
  if (sec >= 5400) { const m = Math.round(sec / 60), h = Math.floor(m / 60), r = m % 60; return r ? `${h} h ${r} min` : `${h} h`; }
  return `${Math.max(1, Math.round(sec / 60))} min`;
}
function sysNotes(s) {
  const box = $("#sysnotes");
  if (!box) return;
  const n = [], rb = s.rebuilding && typeof s.rebuilding === "object" ? s.rebuilding : {};
  const pg = s.purge && typeof s.purge === "object" ? s.purge : {};
  const disk = s.disk && typeof s.disk === "object" ? String(s.disk.state || "") : "";
  if (disk === "stop") n.push(["bad", "Disk critically full: the manager refuses ALL decoy events so the disk never fills up. Decoys keep them for 60 s, then write them to their undelivered log. Free disk space on the manager now."]);
  else if (disk === "low2") n.push(["bad", "Disk almost full: the manager is refusing new events. Decoys keep them for 60 s, then write them to their undelivered log. Free disk space on the manager now."]);
  else if (disk === "low1") n.push(["warn", "Low disk space: low-level events (L0-L2) are counted but no longer stored. L3+ events and honeytokens are still stored. Free disk space on the manager."]);
  if (pg.paused) n.push(["warn", "Retention is paused: the system clock jumped, so nothing is deleted. Check the manager incident and the clock, then run sudo ./install.sh retention --resume on the manager."]);
  else if (pg.backlog) n.push(["info", "Retention is catching up: old data is being removed in the background in small steps."]);
  const idx = Array.isArray(rb.indexes_pending) ? rb.indexes_pending.length : Number(rb.indexes_pending) || 0;
  if (idx > 0) n.push(["info", "The incident list is being indexed: incident and host lists may be partial until this finishes."]);
  const left = Number(rb.events_left) || 0, eta = Number(rb.eta_s);
  if (rb.rollups_from || left > 0) n.push(["info", `Map and counter history is being rebuilt in the background${tfmt(rb.rollups_from) ? ` (complete back to ${tfmt(rb.rollups_from)})` : ""}.${left > 0 ? ` About ${fmtN(left)} events left${Number.isFinite(eta) && eta >= 0 && rb.eta_s !== null ? `, about ${etaText(eta)} to go` : ""}.` : ""}`]);
  box.hidden = !n.length;
  fill(box, n.map(([k, t]) => el("div", {class: `sysnote ${k}`, text: t})));
}

/* Map notices: folded low-level pairs, collapsed Internet sources, the rollup rebuild, and how old a long-range map
   is (7/30-day maps are refreshed in the background). Called by netmap.js / worldmap.js after each load. */
function mapNote(sel, d) {
  const box = $(sel);
  if (!box || !d) return;
  const t = [];
  if (d.pending) t.push("This range is being computed in the background: the map fills in on one of the next refreshes.");
  else if (d.as_of && Number(d.hours) > 24) t.push(`As of ${tfmt(d.as_of) || d.as_of}${d.stale ? " (refreshing)" : ""}: long ranges are recomputed in the background every few minutes. The live feed is current.`);
  const cn = Number(d.collapsed);
  if (cn > 0) t.push(`${fmtN(cn)} more Internet sources${Number(d.collapsed_events) > 0 ? ` (${fmtN(d.collapsed_events)} events)` : ""} are collapsed into one node. Choose a higher severity or a shorter range to see them one by one.`);
  const f = Number(d.folded);
  const fe = Number(d.folded_events);
  if (d.folded === true || f > 0) t.push(`Too many low-level sources in this range: ${f > 0 ? fmtN(f) + " " : ""}source/decoy pairs at L1-L2${fe > 0 ? ` (${fmtN(fe)} events)` : ""} are grouped. L3+ and honeytoken sources are always shown.`);
  const rb = d.rebuilding && typeof d.rebuilding === "object" ? d.rebuilding : null;
  if (rb) { const from = tfmt(rb.from_ts || rb.rollups_from); t.push(`Map history is being rebuilt${from ? ` from ${from}` : ""}: older activity appears as the rebuild proceeds.`); }
  box.hidden = !t.length;
  box.textContent = t.join(" ");
}

/* ---------------- paged tables (API v2: cursor + Load more) ---------------- */
/* One pager per table. Page 1 follows the live refresh; once older pages are open the refresh leaves the table
   alone (no jump back) until "Back to newest". Only one request per pager at a time. */
function makePager(o) {
  const p = Object.assign({rows: [], seen: new Set(), next: null, partial: false, scanned: null, pages: 0, busy: false,
    again: false, legacy: false, note: ""}, o);
  const foot = () => $(p.foot);
  // filter change: start again from the newest page (after the request in flight, never in parallel)
  p.reset = () => { if (p.busy) { p.again = true; return Promise.resolve(); } p.pages = 0; return p.load(false); };
  // live refresh: page 1 only, and never while this table is loading or older pages are open
  p.refresh = () => p.pages > 1 || p.busy ? Promise.resolve(p.render(false)) : p.load(false);
  p.more = () => p.next && !p.busy ? p.load(true) : Promise.resolve();
  p.load = async more => {
    if (p.busy) return;
    p.busy = true; p.note = ""; p.render(false);
    try {
      const pg = asPage(await api(p.url(more ? p.next : null)));
      if (!more) { p.rows = []; p.seen = new Set(); p.pages = 0; }
      const fresh = pg.rows.filter(r => { const k = p.key(r); if (p.seen.has(k)) return false; p.seen.add(k); return true; });
      p.rows.push(...fresh);
      p.pages += 1; p.next = pg.next; p.partial = pg.partial; p.scanned = pg.scanned_to_ts; p.legacy = pg.legacy;
      p.render(!more, fresh);
      partBusy(p.name, false);
    } catch (e) {
      if (e && e.status === 429) { p.note = "busy, retrying"; partBusy(p.name, true); }
      else if (e && e.status === 400 && more) { p.note = "that page is no longer available (old data was removed); showing the newest again"; p.pages = 0; p.next = null; }
      else throw e;
    } finally {
      p.busy = false;
      p.render(false);
      if (p.again) { p.again = false; p.pages = 0; p.load(false).catch(e => partErr(p.name, e)); }
    }
  };
  p.render = (full, fresh) => {
    const t = $(p.table);
    if (full) {
      fill(t, el("tr", {}, p.head.map(h => el("th", {text: h}))), p.rows.length ? p.rows.map(p.row) :
        el("tr", {}, el("td", {colspan: p.head.length, class: "empty", text: p.empty})));
    } else if (fresh && fresh.length) {
      if (t.querySelector("td.empty")) t.querySelector("td.empty").parentNode.remove();
      t.append(...fresh.map(p.row));
    }
    const f = foot();
    if (!f) return;
    const parts = [`${fmtN(p.rows.length)} shown`];
    if (p.partial) parts.push(p.scanned ? `searched back to ${tfmt(p.scanned)}` : "search stopped early to keep the manager responsive");
    if (p.pages > 1) parts.push("live updates paused while older pages are open");
    if (p.note) parts.push(p.note);
    if (p.busy) parts.push("loading…");
    $(".pnote", f).textContent = parts.join(" · ");
    const mb = $(".pmore", f);
    mb.hidden = !p.next; mb.disabled = p.busy;
    mb.textContent = p.partial ? "Continue search" : "Load more";
    const tb = $(".ptop", f);
    tb.hidden = p.pages <= 1; tb.disabled = p.busy;
  };
  const f = foot();
  if (f) {
    $(".pmore", f).addEventListener("click", () => p.more().catch(e => partErr(p.name, e)));
    $(".ptop", f).addEventListener("click", () => { p.reset().catch(e => partErr(p.name, e)); $(p.table).closest(".tablewrap").scrollTop = 0; });
  }
  return p;
}

const srcTag = i => i.kind === "sensor" ? `<span class="tag ext">tamper</span>` :
  `<span class="tag ${i.internal ? "int" : "ext"}">${i.internal ? "internal" : "external"}</span>`;
const srcTagEl = i => i.kind === "sensor" ? el("span", {class: "tag ext", text: "tamper"}) :
  el("span", {class: `tag ${i.internal ? "int" : "ext"}`, text: i.internal ? "internal" : "external"});
const stEl = s => el("span", {class: `st ${["open", "ack", "closed", "false_positive"].includes(s) ? s : ""}`, text: s});
const portTxt = e => `${e.proto || ""}${e.dst_port ? ":" + e.dst_port : ""}`;

/* ---------------- incidents feed ---------------- */
async function loadFeed() {
  const pg = asPage(await api(`/api/incidents?hours=${st.hours}&min_level=2&status=open&limit=60`));
  const inc = pg.rows;
  $("#inccount").textContent = `${inc.filter(i => i.level >= 3).length} real · ${inc.length}${pg.next ? "+" : ""} total`;
  fill($("#feed"), inc.length ? inc.slice(0, 60).map(i => el("div", {class: "inc", data: {inc: Number(i.id) || 0}},
    el("div", {}, lvEl(i.level)),
    el("div", {class: "who"}, String(i.host ?? ""), " ", srcTagEl(i)),
    el("div", {class: "what", text: i.title}),
    el("div", {class: "meta", text: `${list(i.sensors).join(" → ")} · ${fmtN(i.count)} events · ${ago(i.last_ts)}`})))
    : el("div", {class: "empty", text: "No open incidents. Quiet is good."}));
}

/* ---------------- graph ---------------- */
/* internal network map lives in netmap.js (loadGraph, legend, netFocus) */

/* ---------------- drawer: host / incident ---------------- */
function closeDrawer() { $("#drawer").classList.remove("on"); st.focus = null; st.dgen = (st.dgen || 0) + 1; history.replaceState(null, "", location.pathname); if (typeof netFocus === "function") netFocus(null); }

function tlItem(e) {
  const d = e.data && typeof e.data === "object" ? e.data : {};
  const extra = d.cmd ? d.cmd : (d.path && e.type !== "http.request" && e.type !== "http.notfound") ? d.path :
    d.ua && e.level >= 3 ? d.ua : Array.isArray(d.urls) ? d.urls.join(" ") : Array.isArray(d.targets) ? d.targets.join(", ") : "";
  return el("div", {class: `it l${lvl(e.level)}`},
    el("div", {class: "when"}, `${tfmt(e.ts)} · `, lvEl(e.level), " ", el("span", {class: "mono", text: e.type}), ` · ${e.sensor || ""} ${portTxt(e)}`),
    el("div", {class: "ttl", text: e.desc}), extra ? el("pre", {text: extra}) : null);
}

function compact(events) {
  // collapse noisy repeats (tcp.connect / notfound) for readability
  const out = [];
  let skipped = 0;
  for (const e of events) {
    if ((e.type === "tcp.connect" || e.type === "http.notfound" || e.type === "ssh.client") && out.length &&
        out[out.length - 1].type === e.type) { skipped++; continue; }
    out.push(e);
  }
  return {list: out, skipped};
}

/* Drawer timeline with paging: first page comes with the drawer, "More events" fetches the next page from
   /api/events (src= or incident= filter, cursor). Stale answers (drawer closed / another one opened) are dropped. */
function drawerTimeline(events, next, moreUrl, keep) {
  const gen = st.dgen = (st.dgen || 0) + 1;
  const seen = new Set(), sum = {n: 0, skipped: 0};
  const tl = el("div", {class: "tl"}), head = el("span", {class: "tlcount"});
  const btn = el("button", {class: "btn", type: "button", text: "More events"});
  const note = el("span", {class: "muted pnote"});
  const add = rows => {
    const fresh = rows.filter(e => { const k = e.id != null ? "i" + e.id : `${e.ts}|${e.type}|${e.src_ip}`; if (seen.has(k)) return false; seen.add(k); return true; });
    const c = compact(fresh.filter(keep));
    sum.n += fresh.length; sum.skipped += c.skipped;
    tl.append(...c.list.map(tlItem));
    head.textContent = `(${fmtN(sum.n)} events${sum.skipped ? `, ${fmtN(sum.skipped)} repeats folded` : ""}${next ? ", more available" : ""})`;
  };
  const sync = () => { btn.hidden = !next; };
  btn.addEventListener("click", async () => {
    if (!next || btn.disabled) return;
    btn.disabled = true; note.textContent = "loading…";
    try {
      const pg = asPage(await api(moreUrl(next)));
      if (gen !== st.dgen) return;
      next = pg.next; add(pg.rows);
      note.textContent = pg.partial && pg.scanned_to_ts ? `searched back to ${tfmt(pg.scanned_to_ts)}` : "";
    } catch (e) {
      if (gen !== st.dgen) return;
      note.textContent = e && e.status === 429 ? "busy, retrying — click again in a moment" : `could not load more (${String(e && e.message || e).slice(0, 80)})`;
    } finally { btn.disabled = false; sync(); }
  });
  add(events); sync();
  return {head, body: [tl, el("div", {class: "pager"}, note, btn)]};
}

const kv = (k, ...v) => [el("div", {text: k}), el("div", {}, ...v)];
const h3 = (t, ...x) => el("h3", {class: "muted dsec"}, t, ...x);

async function openHost(ip) {
  const h = await api(`/api/host/${encodeURIComponent(ip)}`);
  st.focus = ip;
  history.replaceState(null, "", `#host/${encodeURIComponent(ip)}`);
  const n = h.names && typeof h.names === "object" ? h.names : {};
  const hops = (Array.isArray(h.path) ? h.path : []).map((p, i) => [i ? el("span", {class: "arr", text: "→"}) : null,
    el("div", {class: "hop"}, el("b", {text: p.sensor === "CANARY" ? "Bait doc" : p.sensor}), lvEl(p.lvl), " ",
      el("span", {class: "muted", text: p.protos || ""}), el("div", {class: "muted small", text: tfmt(p.first)}))]);
  const evs = Array.isArray(h.events) ? h.events : [];
  const t = drawerTimeline(evs, asPage({rows: [], next: h.next}).next,
    c => `/api/events?src=${encodeURIComponent(h.ip)}&hours=2160&min_level=0&limit=200${cur(c)}`, e => e.level >= 1);
  fill($("#dtitle"), el("h2", {text: h.label}), el("div", {class: "dsub"}, lvEl(h.max_level, true), " ",
    el("span", {class: `tag ${h.internal ? "int" : "ext"}`, text: h.internal ? "internal host" : "external"})));
  fill($("#dbody"),
    el("div", {class: "kv"},
      kv("IP", el("span", {class: "mono", text: h.ip})),
      kv("Workstation", list(n.workstation).join(", ") || "—"),
      kv("Logon user", list(n.logon).join(", ") || "—", " ", el("span", {class: "muted", text: "(accepted logins only)"})),
      kv("Users tried", list(n.tried).join(", ") || "—"),
      kv("Reverse DNS", h.rdns || "—"),
      kv("Clients", el("span", {class: "mono small", text: list(n.client).join(" | ") || "—"})),
      kv("First / last seen", `${tfmt(h.first_ts)} → ${tfmt(h.last_ts)}`),
      kv("Response", el("span", {class: "muted", text: "Block this IP on your firewall "}), eePill("Block an attacker IP from the console"))),
    h3("Attack path"),
    el("div", {class: "path"}, hops.length ? hops : el("span", {class: "muted", text: "—"})),
    h3("Timeline ", t.head), t.body);
  $("#drawer").classList.add("on");
  if (typeof netFocus === "function") netFocus(ip, h.path || []);
}

async function openIncident(id) {
  const i = await api(`/api/incident/${encodeURIComponent(id)}`);
  const iid = Number(i.id) || 0;
  history.replaceState(null, "", `#incident/${iid}`);
  const t = drawerTimeline(Array.isArray(i.events) ? i.events : [], asPage({rows: [], next: i.next}).next,
    c => `/api/events?incident=${iid}&hours=2160&min_level=0&limit=500${cur(c)}`, () => true);
  fill($("#dtitle"), el("h2", {text: `Incident #${iid}`}), el("div", {class: "dsub"}, lvEl(i.level, true), " ", stEl(i.status)));
  const btn = (s, txt) => el("button", {class: "btn", type: "button", text: txt, on: {click: async () => {
    await api(`/api/incident/${iid}/status`, {method: "POST", headers: {"Content-Type": "application/json", "X-Requested-With": "rpot"},
      body: JSON.stringify({status: s})});
    openIncident(iid); refresh();
  }}});
  fill($("#dbody"),
    el("p", {class: "dtitle"}, el("b", {text: i.title})),
    el("div", {class: "kv"},
      kv("Source", i.src_ip ? el("a", {href: "#", text: i.host, on: {click: ev => { ev.preventDefault(); openHost(i.src_ip); }}}) : [String(i.host ?? ""), " ", srcTagEl(i)]),
      kv("Sensors", list(i.sensors).join(" → ")),
      kv("Window", `${tfmt(i.first_ts)} → ${tfmt(i.last_ts)}`),
      kv("Events", fmtN(i.count), " ", t.head),
      i.note ? kv("Notes", el("span", {class: "prewrap", text: i.note})) : null),
    el("div", {class: "toolbar"}, btn("ack", "Acknowledge"), btn("closed", "Close"), btn("false_positive", "False positive"), btn("open", "Re-open")),
    t.body);
  $("#drawer").classList.add("on");
}

/* ---------------- tables ---------------- */
const tried = l => (l || []).length > 6 ? `${l.slice(-6).join(", ")} (+${l.length - 6})` : (l || []).join(", ");

const PG = {
  incidents: makePager({name: "Incidents", table: "#t-inc", foot: "#pg-inc", empty: "No incidents match.",
    head: ["#", "Level", "Source", "What happened", "Sensors", "Events", "Last", "Status"],
    url: c => `/api/incidents?hours=${Math.max(st.hours, 168)}&min_level=${encodeURIComponent($("#imin").value)}&status=${encodeURIComponent($("#istatus").value)}&limit=300${cur(c)}`,
    key: i => "i" + i.id,
    row: i => el("tr", {class: "click", data: {inc: Number(i.id) || 0}},
      el("td", {text: Number(i.id) || 0}), el("td", {}, lvEl(i.level)), el("td", {}, String(i.host ?? ""), el("br"), srcTagEl(i)),
      el("td", {text: i.title}), el("td", {text: list(i.sensors).join(" → ")}), el("td", {text: fmtN(i.count)}), el("td", {text: ago(i.last_ts)}),
      el("td", {}, stEl(i.status)))}),
  hosts: makePager({name: "Hosts", table: "#t-hosts", foot: "#pg-hosts", empty: "No hosts yet.",
    head: ["Level", "Host", "Workstation", "Logon user", "Users tried", "Type", "First seen", "Last seen"],
    url: c => `/api/hosts?hours=${Math.max(st.hours, 168)}${cur(c)}`,
    key: h => "h" + h.ip,
    row: h => { const n = h.names && typeof h.names === "object" ? h.names : {};
      return el("tr", {class: "click", data: {host: h.ip ?? ""}},
        el("td", {}, lvEl(h.max_level)), el("td", {class: "mono"}, String(h.ip ?? ""), h.rdns ? [el("br"), el("span", {class: "muted", text: h.rdns})] : null),
        el("td", {text: list(n.workstation).join(", ")}), el("td", {text: list(n.logon).join(", ")}), el("td", {text: tried(list(n.tried))}),
        el("td", {}, el("span", {class: `tag ${h.internal ? "int" : "ext"}`, text: h.internal ? "internal" : "external"}), h.allowlisted ? [" ", el("span", {class: "tag", text: "allowlisted"})] : null),
        el("td", {text: tfmt(h.first_ts)}), el("td", {text: ago(h.last_ts)})); }}),
  events: makePager({name: "Events", table: "#t-ev", foot: "#pg-ev", empty: "No events.",
    head: ["Time", "Level", "Source", "Sensor", "Type", "Description"],
    url: c => { const src = $("#esrc").value.trim().slice(0, 64);
      return `/api/events?hours=${st.hours}&min_level=${encodeURIComponent($("#emin").value)}&limit=100${src ? "&src=" + encodeURIComponent(src) : ""}${cur(c)}`; },
    key: e => e.id != null ? "e" + e.id : `${e.ts}|${e.type}|${e.src_ip}|${e.sensor}`,
    row: e => el("tr", {class: "click", data: {host: e.src_ip || ""}},
      el("td", {class: "mono", text: tfmt(e.ts)}), el("td", {}, lvEl(e.level)), el("td", {class: "mono", text: e.src_ip || e.source || ""}),
      el("td", {}, String(e.sensor || ""), " ", el("span", {class: "muted", text: portTxt(e)})), el("td", {class: "mono", text: e.type}), el("td", {text: e.desc}))}),
};
const loadIncidents = () => PG.incidents.refresh();
const loadHosts = () => PG.hosts.refresh();
const loadEvents = () => PG.events.refresh();

/* ---------------- Deception ---------------- */
function noiseLine(s) {
  const out = [];
  const nz = s.noise_24h;
  if (nz != null) {
    const rcv = typeof nz === "object" ? (nz.received ?? nz.received_24h) : nz, sto = typeof nz === "object" ? (nz.stored ?? nz.stored_24h) : null;
    out.push(el("div", {class: "noise", title: "Internet scans of this decoy from public addresses at L0-L2: counted, sampled, no incidents"},
      `Internet noise last 24 h: ${fmtN(rcv)} received${sto != null ? `, ${fmtN(sto)} stored` : ""}`));
  }
  if (s.suppressed_24h != null) out.push(el("div", {class: "noise", title: "Events the decoy's flood limit summarised instead of sending one by one (L3+ sources are still reported)"},
    `Flood limit last 24 h: ${fmtN(s.suppressed_24h)} events suppressed`));
  return out;
}

async function loadDeception() {
  // one request at a time (CE 1.0.2 refresh guard): sensors, then baits, then the fleet
  const sensors = await api(`/api/sensors`);
  const tokens = await api(`/api/tokens`);
  const at = (t, name) => (t.planted || "").toUpperCase().replace(/^\\\\/, "").startsWith(name.toUpperCase());
  const works = (t, name) => (t.valid_on || []).some(v => v.toUpperCase().startsWith(name.toUpperCase() + ":"));
  const bait = t => el("div", {class: `bait ${t.count ? "hit" : ""}`}, el("span", {class: "tag", text: t.kind}),
    el("span", {}, String(t.desc ?? ""), t.username ? [" ", el("span", {class: "mono muted", text: t.username})] : null),
    t.count ? el("span", {class: "lv l5", title: `used ${t.count}× · last ${ago(t.last)} · by ${list(t.sources).join(", ")}`, text: `${fmtN(t.count)} hit${t.count > 1 ? "s" : ""}`})
      : el("span", {class: "muted", text: "untouched"}));
  const img = src => { const i = el("img", {alt: ""}); if (src) i.src = src; return i; };
  const cards = sensors.map(s => {
    const planted = tokens.filter(t => at(t, s.name)), valid = tokens.filter(t => works(t, s.name) && !at(t, s.name));
    const down = list(s.services_down), health = s.health && typeof s.health === "object" ? s.health : {};
    return el("div", {class: "card sensor"}, img(typeof ICONS !== "undefined" ? ICONS.sensor(s.role, s.online) : ""),
      el("div", {}, el("h4", {text: s.name}), el("div", {class: "muted", text: `${s.title || ROLE_TITLE[s.role] || s.role || ""} · ${s.os || ""}`}),
        el("div", {class: "srow"}, el("span", {class: `dot ${s.online ? "on" : ""}`}), s.online ? "online" : "offline", " · ", el("span", {class: "mono", text: s.ip || ""}), ` · seen ${ago(s.last_seen)}`),
        el("div", {}, list(s.services).map(x => down.includes(x)
          ? el("span", {class: "tag mono ext", title: `down: ${(health[x] || {}).reason || "listener not serving"} · since ${ago((health[x] || {}).since)}`, text: `${x} down`})
          : el("span", {class: "tag mono", text: x}))),
        noiseLine(s),
        planted.length ? [el("div", {class: "bsec", text: "Baits planted here"}), planted.map(bait)] : null,
        valid.length ? [el("div", {class: "bsec", text: "Stolen credentials that unlock it"}), valid.map(bait)] : null));
  });
  const docs = tokens.filter(t => t.kind === "document");
  if (docs.length) cards.push(el("div", {class: "card sensor"}, img(typeof ICONS !== "undefined" ? ICONS.canary() : ""),
    el("div", {}, el("h4", {text: "Bait documents"}), el("div", {class: "muted", text: "Word files that call home when opened"}),
      el("div", {class: "bsec", text: "Planted"}), docs.map(t => [bait(t), el("div", {class: "mono muted bpath", text: t.planted})]))));
  fill($("#sgrid"), cards);
  const nz = st.summary && st.summary.noise && typeof st.summary.noise === "object" ? st.summary.noise : null;
  const ns = $("#noisesum");
  ns.hidden = !nz;
  ns.textContent = nz ? `Internet noise on internet-facing decoys, last 24 h: ${fmtN(nz.received_24h)} received, ${fmtN(nz.stored_24h)} stored as rows. The rest is counted on the maps and counters, without incidents.` : "";
  await loadFleet();
  const used = tokens.filter(t => t.count).length;
  $("#baitsum").textContent = `${tokens.length} baits · ${used} used`;
  fill($("#t-baits"), el("tr", {}, ["Hits", "Kind", "Bait", "Planted at", "Works on", "Last used", "Used by"].map(h => el("th", {text: h}))),
    tokens.sort((a, b) => b.count - a.count).map(t => el("tr", {},
      el("td", {}, t.count ? el("span", {class: "lv l5", text: fmtN(t.count)}) : el("span", {class: "muted", text: "0"})),
      el("td", {}, el("span", {class: "tag", text: t.kind})),
      el("td", {}, String(t.desc ?? ""), t.username ? [el("br"), el("span", {class: "mono muted", text: t.username})] : null),
      el("td", {class: "mono", text: t.planted}), el("td", {text: list(t.valid_on).join(", ") || "—"}), el("td", {text: t.last ? ago(t.last) : "—"}),
      el("td", {class: "mono", text: list(t.sources).join(", ")}))));
}

/* Read-only retention card: events retention is the one CE knob (3..90 days, install.sh retention
   --events-days N on the manager); alert records 90 days and incidents/hosts 365 days are fixed. Also shows the
   database size and the free disk space of the data volume. Nothing here can be edited in the console. */
const bytes = b => { const n = Number(b); if (!Number.isFinite(n) || n < 0) return "—";
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0, v = n; while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${u[i]}`; };
function renderRetention(s) {
  const box = $("#retention");
  if (!box) return;
  const r = s.retention && typeof s.retention === "object" ? s.retention : {};
  const pg = s.purge && typeof s.purge === "object" ? s.purge : {};
  const db = s.db && typeof s.db === "object" ? s.db : {};
  const dk = s.disk && typeof s.disk === "object" ? s.disk : {};
  const days = v => Number.isFinite(Number(v)) && Number(v) > 0 ? `${fmtN(v)} days` : null;
  const free = dk.free_bytes != null ? `${bytes(dk.free_bytes)} free${dk.total_bytes > 0 ? ` of ${bytes(dk.total_bytes)} (${Math.round(100 * dk.free_bytes / dk.total_bytes)} %)` : ""}` : null;
  const dstate = {low1: " · low: L0-L2 events are counted, not stored", low2: " · almost full: new events are refused", stop: " · critically full: all decoy events are refused"}[String(dk.state || "")] || "";
  fill(box,
    el("div", {class: "kv"},
      kv("Events", days(r.events) || "not reported", " ", el("span", {class: "muted", text: "(3-90 days)"})),
      kv("Alert records", days(r.alerts) || "90 days", " ", el("span", {class: "muted", text: "(fixed)"})),
      kv("Incidents (L3+) and hosts", days(r.incidents) || "365 days", " ", el("span", {class: "muted", text: "(fixed)"})),
      kv("Database size", db.size_bytes != null ? bytes(db.size_bytes) : "not reported"),
      kv("Disk (data volume)", free ? el("span", {class: dstate ? "warntxt" : "", text: free + dstate}) : "not reported"),
      kv("Clean-up", pg.paused ? el("span", {class: "warntxt", text: "paused (clock jump): run sudo ./install.sh retention --resume"})
        : pg.backlog ? "catching up in the background" : "running normally")),
    el("p", {class: "muted"}, "Change the events retention on the manager: ",
      el("span", {class: "mono", text: "sudo ./install.sh retention --events-days N"}),
      ". Low-level incidents (L1-L2) that nobody acknowledged, closed or annotated are removed together with their events. The database file does not shrink: freed space is reused."));
}

/* Fleet + Community Edition decoy slots: used = local + remote + pending; used may exceed max. */
const LOCAL_NOTE = "Revoking a decoy on this server does not free a slot; use install.sh remove-decoy.";
function renderSlots(lim) {
  const el = $("#fslots"), msg = $("#ffull"), add = $("#fadd");
  if (!lim || typeof lim.max !== "number" || typeof lim.used !== "number") {
    el.textContent = ""; msg.hidden = true; add.disabled = false; return;
  }
  const over = lim.used > lim.max, full = !!lim.full || lim.used >= lim.max;
  el.className = "slots" + (over ? " over" : full ? " full" : "");
  const ed = editionName(lim.edition);
  el.textContent = `${lim.used} of ${lim.max} decoys${ed ? ` (${ed})` : ""}${over ? " · over the limit" : ""}`;
  el.title = `on this server ${Number(lim.local) || 0} · remote ${Number(lim.remote) || 0} · waiting to join ${Number(lim.pending) || 0}`;
  add.disabled = full;
  add.title = full ? "Decoy limit reached" : "";
  msg.hidden = !full;
  msg.textContent = full ? String(lim.message || `Decoy limit reached (${lim.used} of ${lim.max}).`) : "";
}

async function fleetPost(name, action) {
  $("#ferr").textContent = "";
  const r = await fetch(`/api/fleet/${encodeURIComponent(name)}/${action}`, {method: "POST", credentials: "same-origin",
    headers: {"X-Requested-With": "rpot"}});
  if (r.status === 401) { location.reload(); return; }
  if (!r.ok) {
    let d = {};
    try { d = (await r.json()) || {}; } catch (e) { /* non-JSON error page */ }
    $("#ferr").textContent = d && d.error ? String(d.error).slice(0, 400) : `${action} failed (HTTP ${r.status})`;
  }
  loadFleet().catch(e => partErr("Deception", e));
}

async function loadFleet() {
  const f = await api(`/api/fleet`);
  renderSlots(f.limit);
  const admin = st.role === "admin";              // the wall role never gets Cancel (the API answers 403 anyway)
  if (!$("#frole").options.length) fill($("#frole"), list(f.roles && f.roles.map(r => r.id)).map((id, i) => el("option", {value: id, text: f.roles[i].title})));
  const btn = (attr, name, title, text, extra) => el("button", Object.assign({class: "btn", type: "button", title, text, data: {[attr]: name}}, extra || {}));
  const rows = f.sensors.map(s => el("tr", {}, el("td", {}, el("b", {text: s.name})), el("td", {text: ROLE_TITLE[s.role] || s.role}), el("td", {class: "mono", text: s.ip || ""}),
      el("td", {}, el("span", {class: "tag", text: s.remote ? "remote" : "this server"})),
      el("td", {}, s.revoked ? el("span", {class: "st", text: "revoked"}) : el("span", {class: "st open", text: "trusted"})),
      el("td", {}, s.revoked ? (s.remote ? btn("delete", s.name, "Remove this revoked sensor from the list (its events stay)", "Delete")
                                         : el("span", {class: "muted", title: LOCAL_NOTE, text: "still uses a slot"}))
           : el("button", {class: "btn", type: "button", text: "Revoke", title: s.remote ? null : LOCAL_NOTE, data: {revoke: s.name, local: s.remote ? "" : "1"}}))))
    .concat(f.pending.map(p => el("tr", {}, el("td", {}, el("b", {text: p.name})), el("td", {text: ROLE_TITLE[p.role] || p.role}), el("td", {class: "mono", text: p.ip || ""}),
      el("td", {}, el("span", {class: "tag", text: "remote"})), el("td", {}, el("span", {class: "st ack", text: "waiting to join"})),
      el("td", {}, el("span", {class: "muted", text: `expires ${new Date(p.expires * 1000).toLocaleString()}`}),
        admin ? [" ", btn("cancel", p.name, "Invalidate this join command and free its decoy slot", "Cancel")] : null))));
  const hasLocal = f.sensors.some(s => !s.remote);
  fill($("#fleet"), el("table", {}, el("tr", {}, ["Sensor", "Role", "IP", "Where", "Trust", ""].map(h => el("th", {text: h}))), rows),
    hasLocal ? el("p", {class: "fnote", text: `${LOCAL_NOTE} Revoking a remote sensor or cancelling a pending join frees its slot.`}) : null);
  $$("#fleet [data-delete]").forEach(b => b.onclick = async () => {
    if (!confirm(`Delete ${b.dataset.delete} from the list? Its past events and incidents are kept.`)) return;
    await fleetPost(b.dataset.delete, "delete");
  });
  $$("#fleet [data-revoke]").forEach(b => b.onclick = async () => {
    const extra = b.dataset.local ? `\n\n${LOCAL_NOTE}` : "\n\nThis frees its decoy slot.";
    if (!confirm(`Revoke ${b.dataset.revoke}? It will no longer be able to report to this manager.${extra}`)) return;
    await fleetPost(b.dataset.revoke, "revoke");
  });
  $$("#fleet [data-cancel]").forEach(b => b.onclick = async () => {
    if (!confirm(`Cancel the pending join for ${b.dataset.cancel}? Its join command stops working and the decoy slot is freed.`)) return;
    await fleetPost(b.dataset.cancel, "cancel");
  });
}

$("#fadd").onclick = async () => {
  $("#ferr").textContent = "";
  const r = await fetch("/api/fleet/enroll", {method: "POST", credentials: "same-origin",
    headers: {"Content-Type": "application/json", "X-Requested-With": "rpot"},
    body: JSON.stringify({name: $("#fname").value.trim(), role: $("#frole").value, ip: $("#fip").value.trim()})});
  if (r.status === 401) { location.reload(); return; }
  let d = {};
  try { d = (await r.json()) || {}; } catch (e) { /* non-JSON error page */ }
  if (!r.ok) { $("#ferr").textContent = d.error ? String(d.error).slice(0, 400) : `failed (HTTP ${r.status})`; loadFleet().catch(() => {}); return; }
  $("#fcmd").textContent = String(d.command || "sudo ./install.sh sensor");
  $("#fjoinstr").textContent = String(d.join || "");            // own box: never part of the command
  if (d.hint) $("#fjoinhint").textContent = String(d.hint);
  $("#fjoin").classList.remove("collapsed");
  loadFleet();
};
function copyFrom(src, btn) {
  $(btn).onclick = () => navigator.clipboard && navigator.clipboard.writeText($(src).textContent).then(() => { $(btn).textContent = "Copied ✓"; setTimeout(() => $(btn).textContent = "Copy", 1500); });
}
copyFrom("#fcmd", "#fcopy");
copyFrom("#fjoinstr", "#fcopyjoin");

/* ---------------- JSON export (incidents + alert records, UTC date range) ---------------- */
const isoDay = d => d.toISOString().slice(0, 10);
function exportDefaults() {
  const now = new Date(srvNow());
  $("#xto").value = isoDay(now);
  $("#xfrom").value = isoDay(new Date(now.getTime() - 6 * 86400e3));     // last 7 UTC days, today included
}
// download name from Content-Disposition, reduced to a safe charset (only ever used as a[download])
function cdFilename(h, fallback) {
  const m = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(h || "");
  let n = "";
  if (m) { try { n = decodeURIComponent(m[1]); } catch (e) { n = m[1]; } }
  n = n.replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "").slice(0, 100);
  return n || fallback;
}
const mb = b => (Number(b) / 1048576).toFixed(1) + " MB";
function exportError(status, d) {
  const msg = d && d.error ? String(d.error).slice(0, 400) : "";
  if (status === 413) {
    const cnt = [d.incidents != null ? `${Number(d.incidents)} incidents` : "", d.alerts != null ? `${Number(d.alerts)} alert records` : "",
      d.bytes != null ? `about ${mb(d.bytes)}` : ""].filter(Boolean).join(", ");
    return `${msg || "Export too large: narrow the date range"}${cnt ? ` (${cnt}${d.max_bytes != null ? `; limit ${mb(d.max_bytes)}` : ""})` : ""}`;
  }
  if (status === 429) return msg || "Another export is running or too many exports were started; try again in a few minutes.";
  if (status === 403) return msg || "Export is not allowed for this session (admin only).";
  return msg || `Export failed (HTTP ${status}).`;
}
async function exportJson() {
  const err = $("#xerr"), btn = $("#xbtn");
  const frm = $("#xfrom").value, to = $("#xto").value;
  err.textContent = "";
  if (!/^\d{4}-\d{2}-\d{2}$/.test(frm) || !/^\d{4}-\d{2}-\d{2}$/.test(to)) { err.textContent = "Pick both a From and a To date."; return; }
  if (frm > to) { err.textContent = "From must be on or before To."; return; }
  btn.disabled = true;
  btn.textContent = "Exporting…";
  try {
    const r = await fetch(`/api/export?from=${encodeURIComponent(frm)}&to=${encodeURIComponent(to)}`,
      {credentials: "same-origin", headers: {"X-Requested-With": "rpot"}, cache: "no-store"});
    if (r.status === 401) { location.reload(); return; }
    if (!r.ok) {
      let d = {};
      try { d = (await r.json()) || {}; } catch (e) { /* non-JSON error page */ }
      err.textContent = exportError(r.status, d || {});
      return;
    }
    const blob = await r.blob();
    const tail = await blob.slice(Math.max(0, blob.size - 64)).text();
    if (!/"complete"\s*:\s*true\s*\}\s*$/.test(tail))
      err.textContent = "Warning: the export ended early (no completion marker), so the file may be cut off. Try again or narrow the date range.";
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = cdFilename(r.headers.get("Content-Disposition"), `redpot-export-${frm}_${to}.json`);
    a.hidden = true;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  } catch (e) {
    err.textContent = `Export failed: ${String(e && e.message || e).slice(0, 200)}`;
  } finally {
    btn.disabled = false;
    btn.textContent = "Export JSON";
  }
}

/* ---------------- wiring ---------------- */
function switchView(v) {
  st.view = v;
  $$("#tabs button").forEach(b => b.classList.toggle("on", b.dataset.v === v));
  $$(".view").forEach(s => s.classList.toggle("on", s.id === "v-" + v));
  refresh();
}

const need = (fn, file) => { if (typeof fn !== "function") throw new Error(`${file} did not load`); return fn; };

/* Refresh guard (CE 1.0.2): one refresh in flight at a time, and every part inside it runs one request after
   the other. The next tick is max(5 s, 2 × the last refresh duration), capped at 60 s, and never sooner than a
   429 Retry-After. A refresh asked for while one runs (tab switch, filter, range) runs once right after it. */
const RF = {busy: false, again: false, timer: null, last: 0, retry: 0, ticks: 0};
const nextDelay = ms => Math.min(60000, Math.max(5000, 2 * ms, RF.retry * 1000));

async function refresh() {
  if (RF.busy) { RF.again = true; return; }
  RF.busy = true; RF.again = false; clearTimeout(RF.timer); RF.retry = 0;
  const t0 = performance.now();
  try { await refreshOnce(); }
  finally {
    RF.last = performance.now() - t0; RF.ticks++;
    RF.busy = false;
    if (RF.again) { RF.again = false; setTimeout(refresh, 0); }
    else RF.timer = setTimeout(refresh, nextDelay(RF.last));
  }
}

async function refreshOnce() {
  if (st.wall) {
    try { await need(typeof wallRefresh !== "undefined" && wallRefresh, "wall.js")(); st.failed = 0; partErr("Wall", null); partBusy("Wall", false); }
    catch (e) { if (e && e.status === 429) { partBusy("Wall", true); return; } st.failed++; partErr("Wall", e); }
    return;
  }
  // independent parts: the KPIs and the incident list render even if the network map (vis-network) or world map fail
  const views = {
    worldmap: ["World map", () => need(typeof loadWorld !== "undefined" && loadWorld, "worldmap.js")()],
    incidents: ["Incidents", loadIncidents], hosts: ["Hosts", loadHosts], events: ["Events", loadEvents], deception: ["Deception", loadDeception],
  };
  let ok = true;
  const ran = new Set();
  const run = async (name, fn) => { ran.add(name); try { await part(name, fn); } catch (e) { ok = false; } if (st.errs[name]) ok = false; };
  await run("Summary", loadSummary);
  if (st.view === "overview") {
    await run("Live incidents", loadFeed);
    const fit = !!st.gfit; st.gfit = false;
    await run("Network map", () => need(typeof loadGraph !== "undefined" && loadGraph, "netmap.js")(fit));
  } else if (views[st.view]) await run(...views[st.view]);
  for (const k of Object.keys(st.busy)) if (!ran.has(k)) partBusy(k, false);   // parts of other views: not retried here
  if (ok) { st.failed = 0; $("#live").classList.remove("off"); }
  else if (++st.failed > 1) $("#live").classList.add("off");
}

document.addEventListener("click", ev => {
  const inc = ev.target.closest("[data-inc]");
  if (inc) return openIncident(inc.dataset.inc);
  const h = ev.target.closest("tr[data-host]");
  if (h && h.dataset.host) return openHost(h.dataset.host);
});
$$("#tabs button").forEach(b => b.onclick = () => switchView(b.dataset.v));
const resetPagers = () => { for (const p of Object.values(PG)) { p.pages = 0; p.next = null; } };
$("#range").onchange = () => { st.hours = +$("#range").value; if (typeof WM !== "undefined") { WM.base = null; WM.seen = {}; WM.data = null; } resetPagers(); refresh(); };
$("#gmin").onchange = () => { st.gfit = true; refresh(); };
$("#gscope").onchange = () => { st.gfit = true; refresh(); };
$("#wmin").onchange = () => refresh();
$("#gfit").onclick = () => { if (typeof nmFit === "function") nmFit(true); };
$("#imin").onchange = $("#istatus").onchange = () => PG.incidents.reset().catch(e => partErr("Incidents", e));
exportDefaults();
$("#xbtn").onclick = exportJson;
$("#emin").onchange = () => PG.events.reset().catch(e => partErr("Events", e));
$("#esrc").onchange = () => PG.events.reset().catch(e => partErr("Events", e));
$("#dclose").onclick = closeDrawer;
let rz; window.addEventListener("resize", () => { clearTimeout(rz); rz = setTimeout(() => { if (typeof nmFit === "function") nmFit(false); }, 250); });
document.addEventListener("keydown", e => { if (e.key === "Escape") closeDrawer(); });

// a script that failed to load (404, proxy, extension) is named in the banner; the page keeps working without it
window.addEventListener("error", e => {
  const t = e.target;
  if (t && t.tagName === "SCRIPT") partErr("Script " + (t.src || "").split("/").pop(), new Error("failed to load"));
}, true);
window.addEventListener("load", () => {
  const want = {"vis-network.min.js": typeof vis, "topojson-client.min.js": typeof topojson, "icons.js": typeof ICONS,
    "netmap.js": typeof loadGraph, "worldmap.js": typeof loadWorld, "wall.js": typeof enterWall};
  for (const [f, t] of Object.entries(want)) if (t === "undefined") partErr("Script " + f, new Error("not loaded"));
});
try { legend(); } catch (e) { partErr("Map legend", e); }
(async () => {
  try { st.role = (await api("/api/whoami")).role; } catch (e) { st.role = null; }
  if (location.pathname === "/wall" || location.hash === "#wall") {
    try { need(typeof enterWall !== "undefined" && enterWall, "wall.js")(false); } catch (e) { partErr("Wall", e); }
  }
  await refresh();                 // schedules itself from here on (no setInterval: no overlapping refreshes)
  const m = location.hash.match(/^#(incident|host)\/(.+)$/);
  if (m && !st.wall) (m[1] === "incident" ? openIncident(m[2]) : openHost(decodeURIComponent(m[2])));
})();
