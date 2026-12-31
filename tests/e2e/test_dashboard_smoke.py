"""Browser smoke test for the single-file dashboard (dashboard.html).

Runs only with ``pytest -m e2e`` (excluded from the default ``pytest -q`` run by
``addopts`` in pyproject.toml). Needs the ``e2e`` extra and a Chromium build:

    pip install -e ".[dev,e2e]" && python -m playwright install chromium

No real network is used: every request that
leaves the local origin is aborted, which keeps sample indicators off third-party
sites and makes the result deterministic. Console messages produced by those
aborted requests (CORS and resource-load failures) are expected and ignored;
anything else logged as an error fails the test.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator

import pytest
from tabs import reveal, tap

from intelscope.export import OPENCTI_EXTENSION
from intelscope.relay import RelayError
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
def dashboard_url(tmp_path_factory) -> Iterator[str]:
    # Not the demo: in demo mode the page makes no requests at all (see test_standalone.py).
    def offline(_doc: dict) -> dict:  # the server may not reach a source for the page either
        raise RelayError("network error (offline test)", 502)

    patch = pytest.MonkeyPatch()
    patch.setattr("intelscope.server.forward", offline)
    httpd = serve(port=0, use_cache=False, tracker_path=str(tmp_path_factory.mktemp("t") / "tracker.json"))
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}/"
    httpd.shutdown()
    httpd.server_close()
    patch.undo()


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


def test_opencti_paste_and_triage_download(page, dashboard_url):
    page.goto(dashboard_url)
    page.click("button[data-go=triage]")
    page.fill("#tr-in", "192.0.2[.]10 192.0.2.10 example.test")
    page.click("#oc-manual")
    assert page.locator("#oc-rows tr").count() == 2
    assert page.locator("#oc-load").is_disabled()
    page.locator("#oc-rows input").last.uncheck()
    with page.expect_download() as download:
        page.click("#oc-file")
    identity, ind = json.loads(download.value.path().read_bytes())["objects"]
    assert ind["created_by_ref"] == identity["id"]
    assert ind["pattern"] == "[ipv4-addr:value = '192.0.2.10']"
    assert ind["indicator_types"] == ["malicious-activity"]
    ext = ind["extensions"][OPENCTI_EXTENSION]
    assert ext["main_observable_type"] == "IPv4-Addr" and ext["create_observables"]
    assert "score" not in ext and "confidence" not in ind
    page.click("#oc-close")
    page.click("#tr-demo")
    page.click('#tr-filter [data-v="suspicious"]')
    tap(page, "#oc-triage")
    with page.expect_download() as download:
        page.click("#oc-file")
    _, suspect = json.loads(download.value.path().read_bytes())["objects"]
    assert suspect["indicator_types"] == ["anomalous-activity"]
    assert suspect["extensions"][OPENCTI_EXTENSION]["score"] == 48
    page.click("#oc-close")
    with page.expect_download() as download:
        page.click("#tr-oc")
    objects = json.loads(download.value.path().read_bytes())["objects"]
    linked = next(o for o in objects if o["id"] == suspect["id"])
    assert linked["pattern"] == suspect["pattern"]
    assert linked["extensions"][OPENCTI_EXTENSION] == {
        **suspect["extensions"][OPENCTI_EXTENSION], "create_observables": False,
    }
    assert any(o["type"] == "report" and linked["id"] in o["object_refs"] for o in objects)
    assert any(o.get("relationship_type") == "based-on" and o["source_ref"] == linked["id"] for o in objects)
    assert not page.state["aborted"] and not page.state["page_errors"]


def test_tracker_relationship_survives_investigation_review(page, dashboard_url):
    page.goto(dashboard_url)
    page.click("button[data-go=tracker]")
    reveal(page, "#oc-sv")
    page.fill("#oc-sv", "Demo actor")
    page.select_option("#oc-rt", "uses")
    page.fill("#oc-tv", "Demo malware")
    page.select_option("#oc-rtlp", "AMBER+STRICT")
    tap(page, "#oc-radd")
    assert page.locator("#oc-rtable tbody").get_by_text("Demo actor", exact=False).count() == 1

    page.click("button[data-go=triage]")
    page.fill("#tr-in", "192.0.2.10")
    page.click("#oc-manual")
    page.click("#oc-close")
    page.click("button[data-go=tracker]")
    with page.expect_download() as download:
        tap(page, "#tk-oc")
    objects = {o["id"]: o for o in json.loads(download.value.path().read_bytes())["objects"]}
    rel = next(o for o in objects.values() if o.get("relationship_type") == "uses")
    assert objects[rel["source_ref"]]["name"] == "Demo actor"
    assert objects[rel["target_ref"]]["name"] == "Demo malware"
    assert objects[rel["object_marking_refs"][0]]["name"] == "TLP:AMBER+STRICT"
    assert not page.state["aborted"] and not page.state["page_errors"]


def test_opencti_append_to_investigation(page, dashboard_url):
    writes = []
    graph = {"type": "investigation", "id": "graph", "name": "Incident", "currentUserAccessRight": "edit",
             "investigated_entities_ids": ["existing"]}

    def graphql(route):
        doc = route.request.post_data_json
        query, variables = doc["query"], doc["variables"]
        if "workspaces(" in query:
            nodes = [graph, dict(graph, currentUserAccessRight="view"), dict(graph, type="dashboard")]
            data = {"workspaces": {"edges": [{"node": node} for node in nodes], "pageInfo": {"hasNextPage": False}}}
        elif "workspace(" in query:
            data = {"workspace": graph}
        elif "indicatorAdd(" in query:
            writes.append(variables)
            data = {"indicatorAdd": {"id": "existing" if len(writes) == 1 else "new"}}
        else:
            writes.append(variables)
            data = {"workspaceFieldPatch": {"id": "graph", "investigated_entities_ids": ["existing", "new"]}}
        route.fulfill(json={"data": data})

    page.route(dashboard_url + "graphql", graphql)
    page.goto(dashboard_url)
    page.click("button[data-go=triage]")
    page.fill("#tr-in", "192.0.2.10 192.0.2.11")
    page.click("#oc-manual")
    page.click("#oc-setup")
    page.fill("#ks-opencti-url", dashboard_url)
    page.fill("#ks-opencti-api_key", "fixture")
    page.click('[data-p="opencti"] [data-act="session"]')
    page.click("button[data-go=triage]")
    page.click("#oc-manual")
    page.click("#oc-load")
    page.wait_for_selector("#oc-add:enabled")
    assert page.locator("#oc-workspace option").count() == 2
    page.once("dialog", lambda dialog: dialog.dismiss())
    page.click("#oc-add")
    page.wait_for_selector("#oc-add:enabled")
    assert not writes
    page.once("dialog", lambda dialog: dialog.accept())
    page.click("#oc-add")
    page.wait_for_selector('#oc-status:has-text("1 added, 1 already")', timeout=5000)
    first, second, patch = writes
    assert first["input"]["x_opencti_main_observable_type"] == "IPv4-Addr"
    assert first["input"]["indicator_types"] == ["malicious-activity"]
    assert first["input"]["createObservables"] is True
    assert second["input"]["pattern"] == "[ipv4-addr:value = '192.0.2.11']"
    assert patch == {"id": "graph", "input": [{"key": "investigated_entities_ids", "operation": "add", "value": ["new"]}]}
    page.route(dashboard_url + "graphql", lambda route: route.fulfill(json={"errors": [{"message": "Read denied"}]}))
    page.click("#oc-add")
    page.wait_for_selector('#oc-status:has-text("Read denied")', timeout=5000)
    assert len(writes) == 3
    assert not page.state["page_errors"]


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
