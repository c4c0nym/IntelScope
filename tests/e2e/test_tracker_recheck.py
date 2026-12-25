"""Status, review dates and the re-check in the tracker, plus MalwareBazaar in the browser. All sources are mocked."""

from __future__ import annotations

import json

import pytest
from test_standalone import PAGE, download, page  # noqa: F401  (page is a fixture)

pytestmark = pytest.mark.e2e

MD5 = "44d88612fea8a8f36de82e1278abb02f"
SHA256 = "094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d"
CORS = {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "*"}
ONLY = "names => SOURCES.forEach(s => stSet('src.' + s.name, {enabled: names.includes(s.name)}))"
ENTRIES = "TK.entries.map(e => [e.ioc, e.verdict, e.score, e.prev ? e.prev.verdict : null])"


def ev(checked, *sources):
    return {"checked": checked, "verdict": "", "score": None, "reasons": [], "sources": list(sources)}


def src(name, score, **more):
    return {"n": name, "ok": True, "found": True, "summary": f"{name} said so", "data": {}, "error": None, "score": score, **more}


def tracker(pg, rows, sources=("shodan",)):
    pg.goto(PAGE + "#tracker")
    pg.evaluate(ONLY, list(sources))
    for ioc, extra in rows:
        opts = {"tlp": "AMBER", "source": extra.pop("source", "s"), "date": "2026-11-02", **extra}
        pg.evaluate("([i, o]) => tkAddMany([{ioc: i, verdict: o.verdict || '', score: o.score, evidence: o.evidence}], o)", [ioc, opts])
    pg.evaluate("tkRender()")


def recheck(pg):
    pg.click("#tk-recheck")
    pg.click("#ck-go")
    pg.wait_for_function("!CK.running && /checked, /.test(document.querySelector('#ck-prog').textContent)", timeout=30_000)


def sent(pg):
    return sorted({u.rsplit("/", 1)[1] for u in pg.asked if "internetdb" in u})


def test_status_review_and_filters(page):  # noqa: F811
    tracker(page, [("a.test", {"review": "2026-01-01"}), ("b.test", {"review": "2999-01-01"}), ("c.test", {})])
    assert page.inner_text("#tk-due").lower() == "1 due for review"
    page.click("#tk-due")
    assert page.locator("#tk-table tr[data-id]").count() == 1 and "review due 2026-01-01" in page.inner_text("#tk-table")
    page.select_option(".tkst", "false-positive")  # closes it: nothing is due any more
    assert not page.is_visible("#tk-due") and page.locator("#tk-table tr[data-id]").count() == 0
    page.select_option("#tk-status", "false-positive")
    page.reload()
    assert page.evaluate("TK.entries.map(e => e.status)") == ["false-positive", "active", "active"]

    page.locator("tr", has_text="c.test").locator("[data-act=edit]").click()
    page.fill(".ed-review", "2999-02-02")
    page.select_option(".ed-status", "revoked")
    page.click("[data-act=save]")
    assert page.evaluate("[TK.entries[2].status, TK.entries[2].review]") == ["revoked", "2999-02-02"]
    text = download(page, "#tk-export")
    assert "| Status | Review by |" in text and "| false-positive | 2026-01-01 |" in text
    page.evaluate("localStorage.removeItem('intelscope.tracker')")
    page.evaluate("t => tkImport(t)", text)
    assert sorted(page.evaluate("TK.entries.map(e => e.ioc + ' ' + e.status + ' ' + e.review)")) == [
        "a.test false-positive 2026-01-01", "b.test active 2999-01-01", "c.test revoked 2999-02-02"]


def test_triage_says_when_a_row_is_a_false_positive(page):  # noqa: F811
    tracker(page, [("45.83.64.1", {"status": "false-positive"})])
    page.evaluate("go('triage')")
    page.fill("#tr-in", "45.83.64.1")
    page.click("#tr-go")
    page.wait_for_selector("#tr-table .seen")
    assert "marked false positive" in page.inner_text("#tr-table .seen").lower()


def test_recheck_shows_what_changed(page):  # noqa: F811
    old = ev("2026-11-02T10:00:00Z", src("shodan", None))
    tracker(page, [
        ("45.83.64.1", {"verdict": "malicious", "score": 90, "evidence": old}),
        ("45.83.64.1", {"verdict": "low", "score": 30, "evidence": old, "source": "other"}),
        ("45.83.64.2", {}),
        ("45.83.64.3", {"tlp": "RED"}),
        ("45.83.64.4", {"status": "revoked"}),
        ("10.0.0.1", {}),
        ("45.83.64.5", {"evidence": ev(page.evaluate("new Date().toISOString()"), src("shodan", None))}),
    ])
    page.click("#tk-recheck")
    note = page.inner_text("#ck-sum")
    assert "2 indicators to look up" in note and "1 left out for their TLP" in note
    assert "1 checked in the last 24 hours" in note and "1 on the allowlist" in note
    assert page.asked == []  # nothing before Start
    recheck(page)
    assert sent(page) == ["45.83.64.1", "45.83.64.2"]
    now = page.evaluate("assess([{provider: 'shodan', ok: true, found: true, score: TK.entries[0].evidence.sources[0].score}], null)[1]")
    entries = page.evaluate(ENTRIES)
    assert entries[0][1] == now != "malicious" and entries[0][3] == "malicious"
    out = page.inner_text("#ck-out").lower()
    assert "verdict changed" in out and "malicious (90) → " + now in out and "first verdict" in out and "45.83.64.2" in out
    page.select_option("#tk-status", "changed")
    assert page.locator("#tk-table tr[data-id]").count() >= 1
    assert "was malicious (90) until" in page.inner_text("#tk-table")
    page.reload()  # the change is kept
    assert page.evaluate(ENTRIES)[0][3] == "malicious"


def test_strict_rows_go_out_only_when_asked(page):  # noqa: F811
    tracker(page, [("45.83.64.3", {"tlp": "RED"}), ("45.83.64.6", {"tlp": "AMBER+STRICT"})])
    page.click("#tk-recheck")
    assert page.is_disabled("#ck-go")
    page.check("#ck-strict")
    page.click("#ck-go")
    page.wait_for_function("/2 indicators checked/.test(document.querySelector('#ck-prog').textContent)")
    assert sent(page) == ["45.83.64.3", "45.83.64.6"]


def test_a_source_that_was_not_asked_does_not_lower_a_verdict(page):  # noqa: F811
    was = "2026-11-02T10:00:00Z"
    legacy = src("virustotal", 95)
    del legacy["score"]  # rows saved before scores were stored per source
    tracker(page, [("45.83.64.1", {"verdict": "malicious", "score": 95, "evidence": ev(was, src("virustotal", 95))}),
                   ("45.83.64.2", {"verdict": "malicious", "score": 95, "evidence": ev(was, legacy)})])
    recheck(page)  # there is no VirusTotal key on this machine
    assert [e[1] for e in page.evaluate(ENTRIES)] == ["malicious", "malicious"]
    assert "0 verdicts changed" in page.inner_text("#ck-prog") and "verdict kept" in page.inner_text("#ck-out").lower()
    page.click("#tk-evall")
    assert "from 2026-11-02, no newer answer" in page.inner_text("#tk-table")
    page.evaluate("document.querySelector('#ck-recent').checked = false")
    recheck(page)  # and it stays that way
    assert [e[1] for e in page.evaluate(ENTRIES)] == ["malicious", "malicious"]


def test_no_answer_leaves_the_row_alone(page):  # noqa: F811
    tracker(page, [("evil.test", {"verdict": "malicious", "score": 90})], ["rdap"])
    before = page.evaluate("TK.entries")
    recheck(page)
    assert "1 could not be checked" in page.inner_text("#ck-prog") and page.evaluate("TK.entries") == before


def bazaar(pg, answer):
    seen = []

    def handle(route):
        if route.request.method == "OPTIONS":
            return route.fulfill(status=204, headers=CORS)
        seen.append((route.request.post_data, route.request.headers.get("auth-key")))
        return route.fulfill(json=answer, headers=CORS)

    pg.route("**/mb-api.abuse.ch/**", handle)
    return seen


def test_bazaar_uses_the_shared_key(page):  # noqa: F811
    seen = bazaar(page, {"query_status": "ok", "data": [{
        "sha256_hash": SHA256, "signature": "AgentTesla", "file_type": "exe", "file_name": "<img src=x onerror=window.PWNED=1>",
        "first_seen": "2026-11-02 10:11:12", "tags": ["exe", "stealer"], "vendor_intel": {"Triage": {}, "CAPE": {}},
        "yara_rules": [{"rule_name": "AgentTesla_v3"}], "code_sign": None}]})
    page.goto(PAGE + "#triage")
    page.evaluate(ONLY, ["bazaar"])
    page.evaluate("stSet('keys.urlhaus', {api_key: 'abuse-key'})")
    page.fill("#tr-in", MD5 + " 45.83.64.1")
    page.click("#tr-go")
    page.wait_for_function("/1 lookups done/.test(document.querySelector('#tr-prog').textContent)")
    assert seen == [(f"query=get_info&hash={MD5}", "abuse-key")]
    row = page.locator("#tr-table tr.v-malicious")
    assert "malware sample: AgentTesla (exe) · first seen 2026-11-02" in row.inner_text()
    page.click("#tr-evall")
    assert "AgentTesla_v3" in row.inner_text() and "CAPE" in row.inner_text()
    assert page.evaluate("window.PWNED") is None
    assert any(o.get("name") == "AgentTesla" for o in json.loads(download(page, "#tr-oc"))["objects"])


def test_an_old_relay_is_named_as_the_problem(page):  # noqa: F811
    page.route("https://relay.test/**", lambda r: r.fulfill(status=204 if r.request.method == "OPTIONS" else 403,
                                                          body="" if r.request.method == "OPTIONS" else "host not allowed", headers=CORS))
    page.goto(PAGE + "#triage")
    page.evaluate(ONLY, ["bazaar"])
    page.evaluate("stSet('keys.bazaar', {api_key: 'k'}); Object.assign(CFG, {relay: 'https://relay.test', relayMode: 'always', relayToken: 't'})")
    page.fill("#tr-in", MD5)
    page.click("#tr-go")
    page.wait_for_function("/1 lookups done/.test(document.querySelector('#tr-prog').textContent)")
    assert "copy the new Worker code" in page.inner_text("#tr-table")


def test_backup_keeps_status_and_history(page):  # noqa: F811
    tracker(page, [("a.test", {"status": "revoked", "review": "2999-01-01"})])
    page.evaluate("() => { const d = tkDoc(); d.entries[0].prev = {verdict: 'low', score: 3, at: '2026-12-01'}; tkSave(d); }")
    kept = page.evaluate("cleanTracker(tkDoc()).entries[0]")
    assert (kept["status"], kept["review"], kept["prev"]) == ("revoked", "2999-01-01", {"verdict": "low", "score": 3, "at": "2026-12-01"})


def test_the_summary_follows_the_rows_shown(page):  # noqa: F811
    tracker(page, [("45.83.64.1", {"review": "2026-01-01"}), ("45.83.64.2", {}), ("45.83.64.3", {})])
    page.click("#tk-recheck")
    assert page.inner_text("#ck-sum").startswith("3 indicators")
    page.click("#tk-due")
    assert page.inner_text("#ck-sum").startswith("1 indicator ")


def test_results_that_could_not_be_saved_are_not_reported(page):  # noqa: F811
    tracker(page, [("45.83.64.1", {"verdict": "malicious", "score": 90})])
    page.evaluate("() => { let s = 'x'.repeat(5242800); while (!stSet('zz', s)) s = s.slice(20); }")
    recheck(page)
    assert "browser storage is full" in page.inner_text("#ck-prog") and page.inner_text("#ck-out") == ""
    assert page.evaluate(ENTRIES)[0][1] == "malicious"


def test_the_graph_does_not_show_a_false_positive_as_malicious(page):  # noqa: F811
    tracker(page, [("fp.test", {"verdict": "malicious", "score": 90, "status": "false-positive"}),
                   ("bad.test", {"verdict": "malicious", "score": 90})])
    page.evaluate("go('graph')")
    page.wait_for_selector("[aria-label^='Entry: bad.test']", state="attached")
    assert page.locator("[aria-label='Entry: fp.test']").count() == 1
    assert page.locator("[aria-label='Entry: bad.test, malicious']").count() == 1
