"""Sources that refuse web pages: asked by `intelscope serve`, by the relay, or reported when opened as a file."""

from __future__ import annotations

import json
import threading

import pytest
from test_standalone import PAGE

from intelscope import server
from intelscope.relay import RelayError

pytestmark = pytest.mark.e2e

ANSWER = {"data": {"id": "45.83.64.1", "attributes": {
    "last_analysis_stats": {"malicious": 9, "suspicious": 0, "harmless": 50, "undetected": 30}}}}
ONLY_VT = """() => { SOURCES.forEach(s => stSet('src.' + s.name, {enabled: s.name === 'virustotal'}));
  stSet('keys.virustotal', {api_key: 'vt-key'}); trSourcesRender(); }"""


@pytest.fixture
def pg(browser):
    context = browser.new_context()
    page = context.new_page()
    page.errors, page.direct, page.relayed = [], [], []
    page.on("pageerror", lambda e: page.errors.append(str(e)))

    def answer(route):
        url = route.request.url
        if url.startswith(("file:", "http://127.0.0.1")):
            return route.continue_()
        if url.startswith("https://relay.test/"):
            page.relayed.append(url)
            cors = {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "*"}
            return route.fulfill(json=ANSWER, headers=cors)
        page.direct.append(url)
        return route.abort()  # what a refused cross-origin call looks like to the page

    page.route("**/*", answer)
    yield page
    assert page.errors == []
    context.close()


@pytest.fixture
def served(monkeypatch):
    calls = []

    def forward(doc):
        calls.append(doc)
        if served.fail:
            raise served.fail
        return {"status": 200, "type": "application/json", "body": json.dumps(ANSWER)}

    served = type("Served", (), {"fail": None, "calls": calls})()
    monkeypatch.setattr(server, "forward", forward)
    httpd = server.serve(port=0, use_cache=False)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    served.httpd, served.url = httpd, f"http://127.0.0.1:{httpd.server_address[1]}/"
    yield served
    httpd.shutdown()
    httpd.server_close()


def run(page, url, setup=""):
    page.goto(url + "#triage")
    page.evaluate(ONLY_VT)
    if setup:
        page.evaluate(setup)
    page.fill("#tr-in", "45.83.64[.]1")
    page.click("#tr-go")
    page.wait_for_function("/lookups done/.test(document.querySelector('#tr-prog').textContent)", timeout=30_000)


def chip(page):
    return page.locator("#tr-sources a", has_text="VirusTotal").inner_text().lower()


RELAY = "Object.assign(CFG, {relay: 'https://relay.test', relayToken: 't', relayMode: '%s'}); trSourcesRender()"


def test_the_server_asks_for_the_page(pg, served):
    run(pg, served.url)
    assert pg.locator("#tr-table tr.v-malicious").count() == 1 and "9/89" in pg.inner_text("#tr-table")
    call, = served.calls
    assert call["url"].endswith("/ip_addresses/45.83.64.1") and call["headers"]["x-apikey"] == "vt-key"
    assert "via this computer" in chip(pg) and "refused" not in pg.inner_text("#tr-prog")


def test_a_restarted_server_is_picked_up(pg, served):
    run(pg, served.url)
    served.httpd.intelscope_state.token = "a-new-token"
    pg.evaluate("cacheClear()")
    pg.click("#tr-go")
    pg.wait_for_function("/1 lookups done/.test(document.querySelector('#tr-prog').textContent)")
    assert len(served.calls) == 2 and pg.locator("#tr-table tr.v-malicious").count() == 1


def test_an_unreachable_source_is_reported_not_hidden(pg, served):
    served.fail = RelayError("network error (ConnectTimeout)", 502)
    run(pg, served.url)
    assert "network error (ConnectTimeout)" in pg.inner_text("#tr-table")
    assert pg.locator("#tr-table tr.v-unknown").count() == 1
    assert "could not be reached" in pg.inner_text("#tr-prog") and "not reached" in chip(pg)


def test_a_stopped_server_leaves_the_relay(pg, served):
    pg.route("**/api/**", lambda r: r.abort())
    run(pg, served.url)
    assert "start intelscope serve again" in pg.inner_text("#tr-table")
    pg.evaluate(RELAY % "fallback")
    pg.click("#tr-go")
    pg.wait_for_function("/1 lookups done/.test(document.querySelector('#tr-prog').textContent)")
    assert len(pg.relayed) == 1 and "via relay" in chip(pg)


def test_for_every_call_keeps_using_the_relay(pg, served):
    run(pg, served.url, RELAY % "always")
    assert len(pg.relayed) == 1 and served.calls == [] and pg.direct == []


def test_opened_as_a_file_it_says_what_is_missing_first(pg):
    pg.goto(PAGE + "#triage")
    pg.evaluate(ONLY_VT)
    assert "needs relay" in chip(pg) and "intelscope serve" in pg.inner_text("#tr-mode")
    run(pg, PAGE)
    assert "blocked by browser" in chip(pg) and "refused to answer a web page" in pg.inner_text("#tr-prog")
    assert len(pg.direct) == 1


def test_opened_as_a_file_the_relay_still_works(pg):
    run(pg, PAGE, RELAY % "fallback")
    assert pg.locator("#tr-table tr.v-malicious").count() == 1 and "via relay" in chip(pg)
