"""Browser smoke test for the single-file dashboard (dashboard.html).

Runs only with ``pytest -m e2e`` (excluded from the default ``pytest -q`` run by
``addopts`` in pyproject.toml). Needs the ``e2e`` extra and a Chromium build:

    pip install -e ".[dev,e2e]" && python -m playwright install chromium

The test drives the demo server, so no real network is used: every request that
leaves the local origin is aborted, which keeps sample indicators off third-party
sites and makes the result deterministic. Console messages produced by those
aborted requests (CORS and resource-load failures) are expected and ignored;
anything else logged as an error fails the test.
"""

from __future__ import annotations

import threading
from collections.abc import Iterator

import pytest

from intelscope.server import serve

pytestmark = pytest.mark.e2e

SAMPLE_IOCS = "192.0.2.10 example.invalid"
# Console noise that a blocked third-party request produces in Chromium.
EXPECTED_BLOCKED_NOISE = (
    "Failed to load resource",
    "CORS policy",
    "net::ERR_FAILED",
    "net::ERR_BLOCKED_BY_CLIENT",
)


@pytest.fixture(scope="module")
def dashboard_url() -> Iterator[str]:
    httpd = serve(port=0, demo=True)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}/"
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture(scope="module")
def browser():
    sync_api = pytest.importorskip("playwright.sync_api")
    with sync_api.sync_playwright() as p:
        # No skip on launch failure: a missing browser must fail loudly, not pass silently.
        b = p.chromium.launch()
        yield b
        b.close()


@pytest.fixture()
def page(browser, dashboard_url):
    context = browser.new_context()
    pg = context.new_page()
    state = {"page_errors": [], "console_errors": [], "aborted": []}
    pg.on("pageerror", lambda exc: state["page_errors"].append(str(exc)))

    def on_console(msg):
        if msg.type == "error":
            state["console_errors"].append(msg.text)

    pg.on("console", on_console)

    local_host = "127.0.0.1"

    def route(r):
        if r.request.url.startswith(dashboard_url) or f"//{local_host}" in r.request.url:
            return r.continue_()
        state["aborted"].append(r.request.url)
        return r.abort()

    pg.route("**/*", route)
    pg.state = state  # type: ignore[attr-defined]
    yield pg
    context.close()


def _unexpected_console_errors(state):
    return [t for t in state["console_errors"] if not any(n in t for n in EXPECTED_BLOCKED_NOISE)]


def test_dashboard_loads_without_errors(page, dashboard_url):
    page.goto(dashboard_url)
    page.wait_for_load_state("load")
    page.wait_for_selector("#v-triage", state="attached")
    assert page.title(), "dashboard should set a title"
    assert page.state["page_errors"] == []
    assert _unexpected_console_errors(page.state) == []


def test_triage_runs_and_shows_verdicts(page, dashboard_url):
    page.goto(dashboard_url)
    page.wait_for_load_state("load")
    page.click("button[data-go=triage]")
    page.fill("#tr-in", SAMPLE_IOCS)
    page.click("#tr-go")

    rows = page.locator("#tr-table tbody tr")
    # Wait for the run to finish: the progress line reports "lookups done" (or "Stopped").
    page.wait_for_function(
        "/lookups done|Stopped after/.test(document.querySelector('#tr-prog').textContent)",
        timeout=60_000,
    )
    # The RFC 5737 address is allowlisted (BENIGN); the domain is looked up and
    # comes back UNKNOWN because every external source is blocked by the test.
    assert rows.count() == 2
    texts = rows.all_inner_texts()
    joined = "\n".join(texts)
    assert "192.0.2.10" in joined and "example.invalid" in joined
    assert rows.locator("xpath=self::tr[contains(@class,'v-benign')]").count() == 1
    assert rows.locator("xpath=self::tr[contains(@class,'v-unknown')]").count() == 1

    assert page.state["page_errors"] == []
    assert _unexpected_console_errors(page.state) == []


def test_sidebar_views_switch_without_errors(page, dashboard_url):
    page.goto(dashboard_url)
    page.wait_for_load_state("load")
    buttons = page.locator("[data-nav] button[data-go]")
    count = buttons.count()
    assert count >= 10, "expected the full sidebar navigation"
    for i in range(count):
        target = buttons.nth(i).get_attribute("data-go")
        buttons.nth(i).click()
        active = page.locator(f"#v-{target}")
        assert active.evaluate("el => el.classList.contains('on')"), f"view {target} did not activate"

    assert page.state["page_errors"] == []
    assert _unexpected_console_errors(page.state) == []
