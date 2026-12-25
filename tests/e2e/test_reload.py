"""The triage view comes back after a reload, and an unfinished run can be continued. Every source is mocked."""

from __future__ import annotations

import json

import pytest
from tabs import tap
from test_report_and_seen import REPORT, names
from test_standalone import PAGE, page, triage  # noqa: F401  (page is a fixture)

pytestmark = pytest.mark.e2e

DONE = "/lookups done/.test(document.querySelector('#tr-prog').textContent)"
IPS = [f"45.83.64.{n}" for n in range(1, 9)]
ONLY = """names => SOURCES.forEach(s => localStorage.setItem('intelscope.src.' + s.name,
  JSON.stringify({enabled: names.includes(s.name)})))"""


def shodan(pg):
    return [u.rsplit("/", 1)[1] for u in pg.asked if "internetdb" in u]


def results(pg):
    return pg.evaluate("TR.results")


def start(pg, sources=("shodan",)):
    pg.goto(PAGE + "#triage")
    pg.evaluate(ONLY, list(sources))
    pg.evaluate("CFG.useCache = false; cfgSave()")  # so an answer can only come from what was kept


def slow_shodan(pg, rate):
    pg.evaluate("n => { LIMITS.get('shodan').n = n; LIMITS.get('shodan').t = []; }", rate)


def test_results_text_and_filter_survive(page):  # noqa: F811
    triage(page, "45.83.64[.]1")
    page.click(".vb.v-suspicious")
    before, asked = results(page), len(page.asked)
    page.reload()
    assert results(page) == before and page.input_value("#tr-in") == "45.83.64[.]1"
    assert page.evaluate("TR.filter") == "suspicious"
    assert page.locator("#tr-table tr.v-suspicious").count() == 1
    assert "kept through the reload" in page.inner_text("#tr-prog")
    assert not page.is_visible("#tr-resume") and len(page.asked) == asked
    page.reload()  # and again
    assert results(page) == before


def test_text_typed_but_not_run_survives(page):  # noqa: F811
    page.goto(PAGE + "#triage")
    page.fill("#tr-in", "45.83.64.1 draft")
    page.reload()
    assert page.input_value("#tr-in") == "45.83.64.1 draft" and page.inner_text("#tr-prog") == ""


def test_ticks_in_the_report_list_survive(page):  # noqa: F811
    page.goto(PAGE + "#triage")
    page.fill("#tr-in", REPORT)
    page.click("#tr-report")
    page.uncheck("[aria-label='Tick 45.83.64.1']")
    page.check("[aria-label='Tick run.sh']")
    ticked = names(page, True)
    page.reload()
    assert page.is_visible("#rp-card") and names(page, True) == ticked
    page.click("#rp-close")
    page.reload()
    assert not page.is_visible("#rp-card") and page.input_value("#tr-in") == REPORT


@pytest.mark.parametrize("how", ["reload", "stop"])
def test_an_unfinished_run_continues_with_what_is_missing(page, how):  # noqa: F811
    start(page)
    slow_shodan(page, 3)
    page.fill("#tr-in", "\n".join(IPS))
    page.click("#tr-go")
    page.wait_for_function("TR.unfinished && TR.unfinished.done === 3")
    if how == "reload":
        page.reload()
        assert "3 of 8 lookups were done" in page.inner_text("#tr-prog")
        assert page.evaluate("LIMITS.get('shodan').t.length") == 3  # the pace is remembered
    else:
        page.click("#tr-go")
        page.wait_for_function("!TR.running")
        assert "Stopped after 3 of 8" in page.inner_text("#tr-prog")
    page.wait_for_timeout(400)
    first = shodan(page)
    assert [r["reasons"] for r in results(page)].count(["not checked yet"]) == 5
    assert len(first) == 3 and page.is_visible("#tr-resume")  # nothing is sent until the button is pressed
    slow_shodan(page, 30)
    page.click("#tr-resume")
    page.wait_for_function(DONE)
    assert sorted(shodan(page)) == IPS  # each one asked exactly once
    assert all(r["sources"]["shodan"]["ok"] for r in results(page))
    assert not page.is_visible("#tr-resume")


def test_continue_asks_a_failed_source_again(page):  # noqa: F811
    start(page)
    page.fill("#tr-in", "45.83.64.1 45.83.64.2")
    page.click("#tr-go")
    page.wait_for_function(DONE)
    page.evaluate("""() => { TR.results[0].sources.shodan = {provider: 'shodan', ok: false, error: 'HTTP 429', data: {}};
      TR.unfinished = {done: 1, total: 2}; trRender(); }""")
    page.reload()
    page.click("#tr-resume")
    page.wait_for_function(DONE)
    assert shodan(page) == ["45.83.64.1", "45.83.64.2", "45.83.64.1"]


def test_clear_and_forget_leave_nothing(page):  # noqa: F811
    triage(page, "45.83.64.1")
    page.click("#tr-clear")
    page.reload()
    assert results(page) == [] and page.input_value("#tr-in") == ""

    triage(page, "45.83.64.1")
    page.evaluate("go('keys')")
    page.once("dialog", lambda d: d.accept())
    with page.expect_navigation():
        tap(page, "[data-cfgact=wipe]")
    assert results(page) == [] and page.input_value("#tr-in") == ""


def test_too_big_drops_details_then_results(page):  # noqa: F811
    page.goto(PAGE + "#triage")
    fill = """([rows, inData]) => { trSet(Array.from({length: rows}, (_, i) => ({ioc: 'h' + i + '.evil.test', type: 'domain',
      original: 'x', verdict: 'low', score: 1, reasons: [], allowlisted: false, sources: {rdap: {provider: 'rdap', ok: true,
      found: true, summary: inData ? 's' : 'y'.repeat(9000), data: {x: inData ? 'y'.repeat(9000) : ''}}}})), 'run');
      document.querySelector('#tr-in').value = 'kept text'; trRender(); }"""
    page.evaluate(fill, [900, True])
    page.reload()
    kept = results(page)
    assert len(kept) == 900 and kept[0]["sources"]["rdap"]["data"] == {}
    assert "evidence details were too big" in page.inner_text("#tr-prog")
    page.evaluate(fill, [900, False])
    page.reload()
    assert results(page) == [] and page.input_value("#tr-in") == "kept text"
    assert "results were too big" in page.inner_text("#tr-prog")


def test_stored_junk_and_demo_answers_are_refused(page):  # noqa: F811
    page.goto(PAGE + "#triage")
    bad = '"><img src=x onerror="window.PWNED=1">'
    row = {"ioc": "evil.test" + bad, "type": "domain", "verdict": "low", "score": bad, "original": bad,
           "reasons": [bad], "sources": {bad: {"ok": True, "summary": bad, "data": {bad: bad}}}}
    put = "k => { TR.forget = true; sessionStorage.setItem('intelscope.triage', k); }"
    base = {"demo": False, "text": "t", "at": 1, "from": bad, "filter": bad, "results": [row]}
    page.evaluate(put, json.dumps(base))
    page.reload()
    page.wait_for_timeout(200)
    assert len(results(page)) == 1 and page.evaluate("window.PWNED") is None
    for change in ({"demo": True}, {"results": [{**row, "verdict": bad}]}, {"results": 3}):
        page.evaluate(put, json.dumps({**base, **change}))
        page.reload()
        assert results(page) == []


def test_a_kept_triage_never_takes_the_room_of_a_key(page):  # noqa: F811
    page.goto(PAGE)
    ok = page.evaluate("""() => { TR.forget = true; let s = 'x'.repeat(5242800);
      while (!stSet('triage', s, 'session')) s = s.slice(20);
      return stSet('keys.virustotal', {api_key: 'k'.repeat(64)}, 'session') && !!keysFor('virustotal').api_key; }""")
    assert ok
