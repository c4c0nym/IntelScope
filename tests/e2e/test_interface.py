"""Menu, tabs, icons and row buttons. No source is called."""

from __future__ import annotations

import csv
import io

import pytest
from tabs import tap
from test_standalone import PAGE, download, page  # noqa: F401  (page is a fixture)

pytestmark = pytest.mark.e2e
VIEWS = "[...document.querySelectorAll('[data-nav] [data-go]')].map(b => b.dataset.go)"


def fill(pg):
    pg.goto(PAGE + "#triage")
    pg.click("#tr-demo")
    tap(pg, "#ts-add")
    pg.click("#tab-triage-results")


def test_every_button_has_a_name_and_every_icon_exists(page):  # noqa: F811
    fill(page)
    page.evaluate("ocStore({next: 3, entities: [{id: 1, kind: 'malware', name: 'M', tlp: 'RED'}], rels: []}); tkRender(); ocRender()")
    unnamed = page.evaluate("""[...document.querySelectorAll('button')].filter(b =>
      !(b.textContent.trim() || b.getAttribute('aria-label') || b.hidden)).map(b => b.outerHTML.slice(0, 120))""")
    assert unnamed == []
    missing = page.evaluate("""[...new Set([...document.querySelectorAll('[data-ic]')].filter(e =>
      !getComputedStyle(e).getPropertyValue('--ic').includes('svg')).map(e => e.dataset.ic))]""")
    assert missing == []


def test_tabs_by_mouse_keyboard_and_after_a_reload(page):  # noqa: F811
    page.goto(PAGE + "#tracker")
    assert page.is_visible("#pan-tracker-list") and not page.is_visible("#pan-tracker-add")
    page.click("#tab-tracker-add")
    assert page.is_visible("#tk-in") and page.get_attribute("#tab-tracker-add", "aria-selected") == "true"
    page.keyboard.press("ArrowRight")
    assert page.is_visible("#pan-tracker-files") and page.evaluate("document.activeElement.id") == "tab-tracker-files"
    page.keyboard.press("End")
    assert page.is_visible("#pan-tracker-objects")
    page.reload()
    assert page.is_visible("#pan-tracker-objects")
    for bar in page.locator("[role=tablist]").all():
        assert bar.locator("[aria-selected=true]").count() == 1 and bar.locator("[tabindex='0']").count() == 1


def test_an_empty_tracker_points_the_way_and_adding_shows_the_row(page):  # noqa: F811
    page.goto(PAGE + "#tracker")
    page.click("#tk-table [data-tabgo='tracker:add']")
    page.fill("#tk-in", "evil[.]test")
    page.click("#tk-add")
    assert page.locator("#tk-table tr[data-id]").count() == 1 and page.is_visible("#tk-table")
    assert page.get_attribute("#tab-tracker-list", "data-n") == "1"


def test_row_buttons_copy_and_ask_before_deleting(page):  # noqa: F811
    fill(page)
    page.evaluate("window.copy = t => { window.COPIED = t; }")
    page.locator("#tr-table tr", has_text="198.51.100.23").locator("[data-cp]").click()
    assert page.evaluate("window.COPIED") == "198[.]51[.]100[.]23"
    page.evaluate("go('tracker')")
    rows = page.locator("#tk-table tr[data-id]").count()
    page.locator("#tk-table [data-act=del]").first.click()
    assert page.locator("#tk-table tr[data-id]").count() == rows and page.inner_text("#tk-table .sure") == "Sure?"
    page.click("#tk-table .sure")
    assert page.locator("#tk-table tr[data-id]").count() == rows - 1


def test_exports_can_follow_the_filter(page):  # noqa: F811
    fill(page)

    def rows():
        return len(list(csv.reader(io.StringIO(download(page, "#tr-csv"))))) - 1

    assert rows() == 8
    page.click(".vb.v-malicious")
    assert rows() == 8  # all results stays the default
    page.select_option("#ex-rows", "shown")
    assert rows() == 3 and "Only malicious (3)" in page.inner_text("#ex-rows")
    page.click(".vb >> nth=0")  # no filter: back to everything
    assert page.input_value("#ex-rows") == "all" and rows() == 8


def test_settings_links_open_the_right_tab(page):  # noqa: F811
    page.goto(PAGE + "#triage")
    page.evaluate("document.querySelector('#tr-prog').innerHTML = '<a href=\"#keys\" data-tabgo=\"keys:relay\">relay</a>'")
    page.click("#tr-prog a")
    assert page.is_visible("#cf-relay") and not page.is_visible("#ks-virustotal-api_key")
    page.click("#tab-keys-sources")
    page.fill("#ks-virustotal-api_key", "half typed")
    page.click("#tab-keys-backup")
    page.click("#tab-keys-sources")
    assert page.input_value("#ks-virustotal-api_key") == "half typed"


def test_api_keys_is_in_view_on_a_laptop(page):  # noqa: F811
    page.set_viewport_size({"width": 1366, "height": 640})
    page.goto(PAGE)
    box = page.locator("[data-go=keys]").bounding_box()
    assert box["y"] + box["height"] <= 640
    page.mouse.click(box["x"] + 40, box["y"] + 10)
    assert page.is_visible("#v-keys") and page.locator(".brand h1").bounding_box()["y"] >= 0  # opening it leaves the menu where it was
    page.focus("[data-go=keys]")
    assert page.evaluate("document.querySelector('.rail').scrollTop") == 0
    page.evaluate("go('opsec')")  # and it never covers the page you are on
    on = page.locator("[data-go=opsec]").bounding_box()
    assert on["y"] + on["height"] <= page.locator(".navgroup.pin").bounding_box()["y"]


@pytest.mark.parametrize("width", [360, 820, 1100])
def test_nothing_runs_off_the_screen(page, width):  # noqa: F811
    page.set_viewport_size({"width": width, "height": 800})
    fill(page)
    for view in page.evaluate(VIEWS):
        page.evaluate("v => go(v)", view)
        assert page.evaluate("document.documentElement.scrollWidth") <= width, view
    if width < 821:
        for view, cell in (("triage", "#tr-table ul.ev"), ("tracker", "#tk-table .acts")):
            page.evaluate("v => go(v)", view)
            box = page.locator(cell).first.bounding_box()
            assert box["x"] >= 0 and box["x"] + box["width"] <= width, view
