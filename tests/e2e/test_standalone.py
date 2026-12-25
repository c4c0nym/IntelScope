"""dashboard.html on its own: opened as a file, on a machine without Python. Every source is mocked."""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest
from tabs import reveal, tap

from intelscope.server import serve

pytestmark = pytest.mark.e2e
PAGE = (Path(__file__).resolve().parents[2] / "dashboard.html").as_uri()

ANSWERS = {
    "internetdb.shodan.io": {"ports": [443], "tags": ["c2"], "vulns": []},
    "api.greynoise.io": {"classification": "malicious", "noise": True},
    "api.mnemonic.no": {"count": 1, "data": [{"query": "evil.test", "answer": "45.83.64.1", "rrtype": "A"}]},
    "network-info": {"data": {"asns": ["64500"], "prefix": "45.83.64.0/24"}},
    "as-overview": {"data": {"holder": "EXAMPLE-AS"}},
}


@pytest.fixture
def page(browser):
    context = browser.new_context(accept_downloads=True)
    pg = context.new_page()
    pg.errors, pg.asked, pg.dialogs = [], [], []
    pg.on("pageerror", lambda e: pg.errors.append(str(e)))

    def answer(route):
        url = route.request.url
        if url.startswith(("file:", "http://127.0.0.1")):
            return route.continue_()
        pg.asked.append(url)
        for part, body in ANSWERS.items():
            if part in url:
                return route.fulfill(json=body, headers={"Access-Control-Allow-Origin": "*"})
        return route.abort()

    pg.route("**/*", answer)
    yield pg
    assert pg.errors == []
    context.close()


def triage(pg, text):
    pg.goto(PAGE + "#triage")
    pg.fill("#tr-in", text)
    pg.click("#tr-go")
    pg.wait_for_function("/lookups done/.test(document.querySelector('#tr-prog').textContent)", timeout=60_000)


def download(pg, button):
    reveal(pg, button)
    with pg.expect_download() as d:
        pg.click(button)
    return d.value.path().read_text(encoding="utf-8")


def test_full_flow_from_a_file(page):
    triage(page, "45.83.64[.]1")
    assert page.locator("#tr-table tr.v-suspicious").count() == 1
    report = download(page, "#tr-html")
    assert "TLP:AMBER" in report and "45.83.64.1" in report
    assert "45[.]83[.]64[.]1" in download(page, "#tr-md")

    reveal(page, "#ts-report")
    page.fill("#ts-report", "Case 7")
    kinds = {}
    for o in json.loads(download(page, "#tr-oc"))["objects"]:
        kinds.setdefault(o["type"], []).append(o)
    assert kinds["autonomous-system"][0]["name"] == "EXAMPLE-AS"
    assert kinds["domain-name"][0]["value"] == "evil.test"
    assert kinds["report"][0]["name"] == "Case 7"

    tap(page, "#ts-add")  # the tracker keeps the evidence, also after a restart
    page.goto(PAGE + "#tracker")
    page.reload()
    assert page.locator("#tk-table tbody tr[data-id]").count() == 1
    bundle = json.loads(download(page, "#tk-oc"))
    assert "autonomous-system" in {o["type"] for o in bundle["objects"]}


def test_exported_report_opens_cleanly(page, tmp_path):
    triage(page, '45.83.64.1 http://evil.test/"><img/src=x/onerror=window.PWNED=1>')
    report = tmp_path / "report.html"
    report.write_text(download(page, "#tr-html"), encoding="utf-8")
    page.goto(report.as_uri())
    assert page.locator("tbody tr").count() == 2 and page.locator("img").count() == 0
    assert page.evaluate("window.PWNED") is None


def test_demo_server_asks_nobody(page):
    httpd = serve(port=0, demo=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        page.goto(f"http://127.0.0.1:{httpd.server_address[1]}/#triage")
        assert "demo mode" in page.inner_text("#tr-mode").lower()
        page.fill("#tr-in", "198.51.100.23 real-case.example.org 45.83.64.1")
        page.click("#tr-go")
        assert page.locator("#tr-table tr.v-malicious").count() == 1
        assert page.locator("#tr-table tr.v-unknown").count() == 2
        blocked = page.evaluate("fetch('https://internetdb.shodan.io/45.83.64.1').then(()=>false,()=>true)")
        assert blocked and page.asked == []
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_tracker_defaults_to_amber(page):
    page.goto(PAGE + "#tracker")
    assert page.input_value("#tk-tlp") == "AMBER"


def test_restore_keeps_good_rows_and_drops_markup(page, tmp_path):
    bad = '"><img src=x onerror="window.PWNED=1">'
    row = {"ioc": "evil.test", "type": "domain", "tlp": "GREEN", "context": "c", "source": "s", "date": "2026-12-01",
           "added": "2026-12-01T00:00:00Z", "updated": bad, "verdict": bad, "score": bad, "confidence": "high"}
    stored = {
        "tracker": {"next_id": 9, "entries": [{**row, "id": bad}, {**row, "ioc": "b.test", "id": 7}, {"ioc": bad}]},
        "oc": {"next": 2, "rels": [], "entities": [{"id": bad, "kind": "malware", "name": "M", "tlp": "RED"},
                                                   {"id": 1, "kind": bad, "name": "x", "tlp": "RED"}]},
        "case": [{"ts": "2026-12-01T00:00:00Z", "value": "evil.test"}, {"value": 3}],
        "cfg": {"relay": "https://relay.evil.test", "relayMode": "always", "cacheHours": "x", "other": 1},
        "keys.virustotal": {"api_key": "k"}, "other": 1,
    }
    path = tmp_path / "backup.json"
    path.write_text(json.dumps({"tool": "intelscope-web", "data": {
        "intelscope." + k: json.dumps(v) for k, v in stored.items()}}), encoding="utf-8")

    page.goto(PAGE + "#keys")
    page.once("dialog", lambda d: (page.dialogs.append(d.message), d.dismiss()))
    page.set_input_files("#cf-restore", str(path))
    page.wait_for_timeout(300)
    assert page.evaluate("localStorage.getItem('intelscope.tracker')") is None  # declined
    assert "https://relay.evil.test" in page.dialogs[0] and "VirusTotal" in page.dialogs[0]

    page.once("dialog", lambda d: d.accept())
    page.set_input_files("#cf-restore", str(path))
    page.wait_for_timeout(1500)
    page.goto(PAGE + "#tracker")
    page.wait_for_timeout(300)
    assert page.evaluate("window.PWNED") is None
    get = "k => JSON.parse(localStorage.getItem('intelscope.' + k))"
    entries = page.evaluate(get, "tracker")["entries"]
    assert [(e["ioc"], e["tlp"], e["confidence"], e["verdict"]) for e in entries] == [
        ("evil.test", "GREEN", "high", ""), ("b.test", "GREEN", "high", "")]
    assert entries[1]["id"] == 7 and len({e["id"] for e in entries}) == 2
    assert [e["name"] for e in page.evaluate(get, "oc")["entities"]] == ["M"]
    assert len(page.evaluate(get, "case")) == 1
    assert page.evaluate(get, "cfg") == {"relay": "https://relay.evil.test", "relayMode": "always"}
    assert page.evaluate("localStorage.getItem('intelscope.other')") is None


def test_markup_already_in_storage_does_not_run(page):
    page.goto(PAGE)
    bad = '"><img src=x onerror="window.PWNED=1">'
    page.evaluate("""bad => {
      const row={ioc:'evil.test',type:'domain',tlp:'GREEN',context:'',source:'',date:'2026-12-01',id:bad};
      localStorage.setItem('intelscope.tracker',JSON.stringify({next_id:2,entries:[row]}));
      localStorage.setItem('intelscope.oc',JSON.stringify({next:2,entities:[{id:bad,kind:'malware',name:'a',tlp:'RED'}],
        rels:[{id:bad,type:'uses',s:{kind:'malware',value:'a'},t:{kind:'tool',value:'b'},tlp:'RED'}]}));
    }""", bad)
    page.goto(PAGE + "#tracker")
    page.reload()
    page.wait_for_timeout(300)
    assert page.evaluate("window.PWNED") is None


def test_a_backup_round_trips(page, tmp_path):
    triage(page, "45.83.64.1")
    tap(page, "#ts-add")
    page.goto(PAGE + "#keys")
    read = "['tracker','case'].map(k => localStorage.getItem('intelscope.' + k))"
    before = page.evaluate(read)
    path = tmp_path / "b.json"
    path.write_text(download(page, "[data-cfgact=backup]"), encoding="utf-8")
    page.evaluate("localStorage.clear()")
    page.once("dialog", lambda d: d.accept())
    page.set_input_files("#cf-restore", str(path))
    page.wait_for_timeout(1500)
    after = page.evaluate(read)
    assert json.loads(after[0]) == json.loads(before[0])


def test_phone_menu_folds_away(page):
    page.set_viewport_size({"width": 390, "height": 844})
    page.goto(PAGE + "#triage")
    assert page.locator("#v-triage h2").bounding_box()["y"] < 400
    assert page.inner_text("#railbtn").lower() == "menu: ioc triage"
    page.click("#railbtn")
    page.click("button[data-go=tracker]")
    assert page.locator("#v-tracker").is_visible() and not page.locator("button[data-go=triage]").is_visible()
    assert page.evaluate("document.documentElement.scrollWidth") <= 390


def test_desktop_menu_stays_open(page):
    page.goto(PAGE + "#triage")
    assert page.locator("button[data-go=tracker]").is_visible() and not page.locator("#railbtn").is_visible()
