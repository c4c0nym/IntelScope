"""Reading a whole report, and showing what the tracker already knows. Every source is mocked."""

from __future__ import annotations

import pytest
from tabs import reveal, tap
from test_standalone import PAGE, download, page  # noqa: F401  (page is a fixture)

pytestmark = pytest.mark.e2e

MD5 = "44d88612fea8a8f36de82e1278abb02f"
REPORT = f"""BluePier phishing wave. Source: https://www.vendor-blog.com/bluepier/ has the background.
On 12 December the actor used evil-login[.]eu, c2.badhost [.] ua and 45.83.64[.]1:8443 to deliver Update.exe
and run.sh (MD5: {MD5}). They exploited CVE-2024-3400 and mailed from billing@pay-portal[.]nl.
See (hxxps[://]evil-login[.]eu/a?id=1). The loader calls System.Diagnostics.Process, agent version 4.2.1.3,
and scans 45.83.65.0/24 using 8.8.8.8. "hxxp://evil-login[.]eu/<img/src=x/onerror=window.PWNED=1>"
"""
TICKED = {"evil-login.eu", "c2.badhost.ua", "45.83.64.1", MD5, "https://evil-login.eu/a?id=1",
          "http://evil-login.eu/<img/src=x/onerror=window.PWNED=1",
          "CVE-2024-3400", "billing@pay-portal.nl"}
UNTICKED = {"https://www.vendor-blog.com/bluepier/", "run.sh", "4.2.1.3", "8.8.8.8", "pay-portal.nl"}
TRACK = "([items, o]) => tkAddMany(items, o)"


def names(pg, on):
    return set(pg.evaluate("on => RP.items.filter(f => f.on === on).map(f => f.ioc.value)", on))


def test_a_report_is_reviewed_before_anything_is_sent(page):  # noqa: F811
    page.goto(PAGE + "#triage")
    page.fill("#tr-in", REPORT)
    page.click("#tr-go")  # running text opens the review instead of a run
    assert page.locator("#rp-card").is_visible() and page.asked == []
    assert names(page, True) == TICKED and names(page, False) == UNTICKED
    other = page.inner_text("#rp-other")
    assert "CVE-2024-3400" in other and "45.83.65.0/24" in other and "system.diagnostics.process" in other
    assert page.evaluate("window.PWNED") is None and page.locator("#rp-card img").count() == 0

    page.click("#rp-all")  # some ticked -> all
    assert names(page, False) == set()
    page.click("#rp-all")
    assert page.is_disabled("#rp-run")
    page.check("[aria-label='Tick 45.83.64.1']")
    page.click("#rp-run")
    page.wait_for_function("/lookups done/.test(document.querySelector('#tr-prog').textContent)", timeout=60_000)
    assert page.evaluate("TR.results.map(r => r.ioc)") == ["45.83.64.1"]
    assert not any("evil-login" in u or "vendor-blog" in u for u in page.asked)
    assert page.input_value("#tr-in") == REPORT and not page.locator("#rp-card").is_visible()


def test_ticked_rows_go_to_the_tracker_form(page):  # noqa: F811
    page.goto(PAGE + "#triage")
    page.fill("#tr-in", REPORT)
    page.click("#tr-report")
    page.click("#rp-track")
    reveal(page, "#tk-source")
    page.fill("#tk-source", "BluePier report")
    tap(page, "#tk-add")
    assert set(page.evaluate("TK.entries.map(e => e.ioc)")) == TICKED
    assert page.asked == []


def test_a_plain_list_still_runs_at_once(page):  # noqa: F811
    page.goto(PAGE + "#triage")
    page.fill("#tr-in", "45.83.64.1 not an indicator")
    page.click("#tr-go")
    page.wait_for_function("/lookups done/.test(document.querySelector('#tr-prog').textContent)", timeout=60_000)
    assert not page.locator("#rp-card").is_visible()


def test_the_extractor_reads_defanged_text(page):  # noqa: F811
    page.goto(PAGE + "#network")
    page.fill("#ioc-in", REPORT)
    page.click("#ioc-go")
    got = page.evaluate("window.__ioc")
    assert {"evil-login.eu", "c2.badhost.ua", "pay-portal.nl"} <= set(got["Domain"])
    assert "run.sh" not in got["Domain"] and got["CVE"] == ["CVE-2024-3400"] and "45.83.64.1" in got["IPv4"]
    page.click("#ioc-triage")
    assert "https://evil-login.eu/a?id=1" in page.input_value("#tr-in").split("\n")


def test_triage_shows_what_the_tracker_knows(page):  # noqa: F811
    page.goto(PAGE + "#triage")
    bad = '<img src=x onerror="window.PWNED=1">'
    page.evaluate(TRACK, [[{"ioc": "45.83.64.1", "verdict": "malicious", "score": 91}, {"ioc": "evil.test"}],
                          {"tlp": "RED", "source": "secret source " + bad, "context": bad, "date": "2026-11-02"}])
    page.evaluate(TRACK, [[{"ioc": "http://45.83.64.1/gate"}], {"tlp": "GREEN", "source": "other"}])
    page.fill("#tr-in", "45.83.64.1 http://evil.test/x 45.83.64.7")
    page.click("#tr-go")
    page.wait_for_function("/lookups done/.test(document.querySelector('#tr-prog').textContent)", timeout=60_000)
    seen = {r: page.locator("#tr-table tbody tr", has_text=r).locator(".seen") for r in ("/x", "45.83.64.7")}
    ip = page.locator("#tr-table tbody tr.v-suspicious", has_text="45.83.64.1").locator(".seen").inner_text()
    assert "TLP:RED" in ip and "2026-11-02" in ip and "secret source" in ip
    assert "was malicious (91), now suspicious" in ip and "1 URL on this host" in ip
    assert "Its host is in your tracker" in seen["/x"].inner_text() and seen["45.83.64.7"].count() == 0
    assert page.inner_text("#tr-seen") == "1 of 3 shown already in your tracker"
    assert page.evaluate("window.PWNED") is None
    for button in ("#tr-html", "#tr-md", "#tr-json", "#tr-csv", "#tr-oc"):  # a RED note must not leak out
        assert "secret source" not in download(page, button)

    page.click("#tab-triage-results")
    page.locator("[data-seen='45.83.64.1']").first.click()
    assert page.locator("#v-tracker").is_visible() and page.input_value("#tk-search") == "45.83.64.1"
    assert page.locator("#tk-table tbody tr[data-id]").count() == 2


def test_a_row_added_from_triage_is_marked_at_once(page):  # noqa: F811
    page.goto(PAGE + "#triage")
    page.click("#tr-demo")
    assert page.locator("#tr-table .seen").count() == 0
    tap(page, "#ts-add")
    # allowlisted rows are left out of the tracker, so they are not marked
    wanted = page.evaluate("TR.results.filter(r => !r.allowlisted).length")
    assert 0 < wanted < page.locator("#tr-table tbody tr").count()
    assert page.locator("#tr-table .seen").count() == wanted


def test_review_fits_a_phone(page):  # noqa: F811
    page.set_viewport_size({"width": 390, "height": 844})
    page.goto(PAGE + "#triage")
    page.fill("#tr-in", REPORT)
    page.click("#tr-report")
    assert page.evaluate("document.documentElement.scrollWidth") <= 390


def scan(pg, text):
    return pg.evaluate("t => { const r = rpScan(t); return [r.items.map(f => f.ioc.value), r.other['IP range'], r.other.Email]; }", text)


def test_paths_ranges_and_mail_are_told_apart(page):  # noqa: F811
    page.goto(PAGE)
    text = "hxxp://45.83.64[.]9/22 45.83.64[.]9/12.exe 45.83.65.0/24. evil[.]com/@user a@corp.local icon@2x.png"
    items, ranges, mail = scan(page, text)
    assert items == ["http://45.83.64.9/22", "http://45.83.64.9/12.exe", "http://evil.com/@user", "corp.local", "a@corp.local"]
    assert ranges == ["45.83.65.0/24"] and mail == ["a@corp.local"]


@pytest.mark.parametrize("js", ["'QUJD'.repeat(25000)", "'a' + ' '.repeat(100000) + 'b'", "'a.'.repeat(50000)",
                                "'http://a.com/' + ')'.repeat(50000)"])
def test_one_long_string_does_not_freeze_the_page(page, js):  # noqa: F811
    page.goto(PAGE)
    assert page.evaluate(f"() => {{ const t = {js}, a = performance.now(); rpScan(t); return performance.now() - a; }}") < 1500


def test_opencti_from_paste_uses_the_ticked_rows(page):  # noqa: F811
    page.goto(PAGE + "#triage")
    page.fill("#tr-in", REPORT)
    page.click("#tr-report")
    page.click("#oc-manual")
    rows = page.inner_text("#oc-rows")
    assert "evil-login.eu" in rows and "vendor-blog" not in rows
