"""RC-51 (CE 1.0.2 W9): console UI static checks.

Browser behaviour (no overlapping refreshes at 7 s latency, 5 pages via Load more, 429/partial texts, pills on/off
the wall) is checked over CDP against tests/ui_stub_server.py; these tests pin the source properties that make it so,
plus the stub's API v2 shapes (design-1.0.2 §7) so the stub and the real W2 API can be compared."""
import argparse
import contextlib
import io
import os
import re
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_ce_console_ui import read, js_balanced  # noqa: E402

EE_URL = "https://redpot.redside.io/"


def fn_body(js, name):
    i = js.index(name)
    j = js.find("\n}\n", i)
    return js[i:j]


class TestRefreshGuard(unittest.TestCase):
    def setUp(self):
        self.js = read("app.js")

    def test_no_interval_timer_and_single_flight(self):
        self.assertNotIn("setInterval(refresh", self.js)
        body = fn_body(self.js, "async function refresh()")
        self.assertIn("if (RF.busy) { RF.again = true; return; }", body)
        self.assertIn("RF.timer = setTimeout(refresh, nextDelay(RF.last))", body)

    def test_back_off_formula(self):
        self.assertIn("const nextDelay = ms => Math.min(60000, Math.max(5000, 2 * ms, RF.retry * 1000));", self.js)

    def test_parts_run_one_after_the_other(self):
        self.assertNotIn("Promise.all", self.js)          # Deception used to fetch sensors + tokens in parallel

    def test_429_keeps_last_data(self):
        self.assertIn("e.status === 429) { partBusy(name, true)", self.js)
        self.assertIn("Manager busy, retrying:", self.js)
        self.assertIn('p.note = "busy, retrying"', self.js)

    def test_user_actions_go_through_the_guard(self):
        for sel in ('$("#gmin").onchange', '$("#gscope").onchange', '$("#wmin").onchange'):
            line = self.js[self.js.index(sel):].split("\n", 1)[0]
            self.assertIn("refresh()", line, sel)
            self.assertNotIn("loadGraph(", line)


class TestPaging(unittest.TestCase):
    def setUp(self):
        self.js = read("app.js")
        self.html = read("index.html")

    def test_page_sizes_and_cursor(self):
        self.assertIn("&limit=100${src ?", self.js)                     # events
        self.assertIn("&limit=300${cur(c)}", self.js)                   # incidents
        self.assertIn("/api/hosts?hours=${Math.max(st.hours, 168)}${cur(c)}", self.js)   # hosts: server page of 200
        self.assertIn("const cur = c => c ? `&cursor=${encodeURIComponent(c)}` : \"\";", self.js)
        self.assertIn("const CURSOR_RE = /^[A-Za-z0-9_=+\\/.:-]{1,64}$/;", self.js)

    def test_pager_footers(self):
        for pid in ("pg-ev", "pg-inc", "pg-hosts"):
            m = re.search(rf'<div class="pager" id="{pid}">(.*?)</div>', self.html)
            self.assertTrue(m, pid)
            self.assertIn('class="btn pmore"', m.group(1))
            self.assertIn('class="btn ptop"', m.group(1))

    def test_dedupe_and_partial_text(self):
        body = fn_body(self.js, "function makePager")
        self.assertIn("p.seen.has(k)", body)
        self.assertIn("searched back to ${tfmt(p.scanned)}", body)
        self.assertIn('"Continue search" : "Load more"', body)

    def test_drawers_page_through_events_api(self):
        self.assertIn("/api/events?src=${encodeURIComponent(h.ip)}&hours=2160&min_level=0&limit=200${cur(c)}", self.js)
        self.assertIn("/api/events?incident=${iid}&hours=2160&min_level=0&limit=500${cur(c)}", self.js)
        self.assertIn('text: "More events"', self.js)


class TestTextOnly(unittest.TestCase):
    def test_app_js_has_no_html_sinks(self):
        js = read("app.js")
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
            self.assertNotIn(sink, js, sink)

    def test_el_builder_never_sets_html(self):
        body = fn_body(read("app.js"), "function el(")
        self.assertIn('e.textContent = String(v)', body)
        self.assertIn("e.append(c instanceof Node ? c : String(c))", body)

    def test_map_notes_text_only(self):
        body = fn_body(read("app.js"), "function mapNote(")
        self.assertIn("box.textContent = t.join", body)
        self.assertIn('mapNote("#gfold", g)', read("netmap.js"))
        self.assertIn('mapNote("#wfold", d)', read("worldmap.js"))

    def test_js_balanced(self):
        self.assertTrue(js_balanced(read("app.js")))


class TestPillsAndVersion(unittest.TestCase):
    def test_every_pill_is_the_exact_static_link(self):
        html = read("index.html")
        pills = re.findall(r'<a class="eepill"([^>]*)>', html)
        self.assertGreaterEqual(len(pills), 8)
        for attrs in pills:
            self.assertIn(f'href="{EE_URL}"', attrs)
            self.assertIn('target="_blank"', attrs)
            self.assertIn('rel="noopener noreferrer"', attrs)
        js = read("app.js")
        self.assertIn(f'const EE_URL = "{EE_URL}";', js)
        self.assertIn('const eePill = what => el("a", {class: "eepill", href: EE_URL, target: "_blank", rel: "noopener noreferrer",', js)

    def test_no_request_to_the_enterprise_site(self):
        for name in ("index.html", "app.js", "app.css", "wall.js", "netmap.js", "worldmap.js", "login.html"):
            src = read(name)
            for m in re.finditer(r"redpot\.redside\.io", src):
                ctx = src[max(0, m.start() - 120):m.end() + 5]
                self.assertTrue('href="https://redpot.redside.io/"' in ctx or 'EE_URL = "https://redpot.redside.io/"' in ctx,
                                f"{name}: {ctx!r}")
            self.assertNotRegex(src, r'rel="(?:pre(?:fetch|connect|load)|dns-prefetch)"')
        self.assertNotRegex(read("app.js"), r"fetch\(\s*EE_URL|new Image")

    def test_hidden_on_wall(self):
        css = read("app.css")
        rule = [line for line in css.splitlines() if line.startswith("body.wall .eepill")]
        self.assertTrue(rule)
        for sel in (".eepill", ".eefeat", ".eebox", ".eerow", ".version", ".sysnotes", ".mapnote"):
            self.assertIn(f"body.wall {sel}", rule[0])
        self.assertIn("display:none!important", rule[0])

    def test_version_not_on_login_or_wall(self):
        for name in ("login.html", "login.js", "wall.js"):
            self.assertNotIn("version", read(name).lower(), name)
        self.assertIn('<span class="version" id="version" hidden></span>', read("index.html"))

    def test_login_page_and_api_do_not_leak_version(self):
        from rpot import VERSION
        from rpot.console.app import create_app
        from test_unit import mkcfg
        with tempfile.TemporaryDirectory() as tmp:
            with contextlib.redirect_stdout(io.StringIO()):
                app = create_app(mkcfg(tmp), os.path.join(tmp, "c.db"))
            try:
                c = app.test_client()
                login = c.get("/").get_data(as_text=True)
                self.assertNotIn(VERSION, login)
                self.assertEqual(c.get("/api/summary").status_code, 401)
                c.post("/login", data={"token": "at"})
                self.assertEqual(c.get("/api/summary").get_json()["version"], VERSION)
            finally:
                app.engine.db.close()


class TestStubShapes(unittest.TestCase):
    """The stub answers the §7 v2 shapes; the same assertions apply to the real API once W2/W3/W5/W6 land."""

    def setUp(self):
        import ui_stub_server
        a = argparse.Namespace(latency=0, busy_every=0, partial=True)
        self.c = ui_stub_server.make_app(a).test_client()

    def test_five_pages_no_duplicates(self):
        seen, cur = [], None
        for _ in range(5):
            d = self.c.get("/api/events?limit=100" + (f"&cursor={cur}" if cur else "")).get_json()
            self.assertEqual(set(d) - {"scanned_to_ts"}, {"rows", "next", "partial"})
            seen += [r["id"] for r in d["rows"]]
            cur = d["next"]
            self.assertLessEqual(len(cur), 64)
        self.assertEqual(len(seen), 500)
        self.assertEqual(len(set(seen)), 500)

    def test_bad_cursor(self):
        r = self.c.get("/api/events?cursor=" + "A" * 65)
        self.assertEqual(r.status_code, 400)
        self.assertEqual(r.get_json()["error"], "bad_cursor")

    def test_summary_fields(self):
        s = self.c.get("/api/summary").get_json()
        for k in ("version", "edition", "retention", "purge", "rebuilding", "disk", "db", "noise"):
            self.assertIn(k, s)


if __name__ == "__main__":
    unittest.main()
