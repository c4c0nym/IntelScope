"""Case tracker: victim incidents, timeline, shared indicators and the Excel export. No source is called."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from xml.dom.minidom import parseString

import pytest
from test_standalone import PAGE, page  # noqa: F401  (page is a fixture)

pytestmark = pytest.mark.e2e


def add(pg, victim, intrusion, iocs, tlp="AMBER", campaign="Edge wave", context=""):
    pg.click("#tab-cases-add")
    for key, value in (("victim", victim), ("campaign", campaign), ("intrusion", intrusion), ("iocs", iocs),
                       ("context", context), ("detected", "2026-12-10"), ("reported", "2026-12-12")):
        pg.fill(f"#ca-{key}", value)
    pg.select_option("#ca-tlp", tlp)
    pg.click("#ca-save")


def workbook(pg):
    with pg.expect_download() as info:
        pg.click("#ca-xlsx")
    z = zipfile.ZipFile(io.BytesIO(Path(info.value.path()).read_bytes()))
    assert z.testzip() is None
    parts = {n: z.read(n).decode() for n in z.namelist()}
    for text in parts.values():
        parseString(text)
    return parts


def test_incidents_timeline_overlap_and_excel(page):  # noqa: F811
    page.goto(PAGE + "#cases")
    add(page, "Late BV", "2026-12-05", "45.83.64[.]1\nevil[.]test", "RED", context='=1+1 <img src=x onerror="window.PWNED=1">')
    add(page, "First NV", "2026-12-01", "45.83.64.1\nCVE-2024-3400")
    timeline = page.text_content("#ca-timeline")
    assert timeline.index("First NV") < timeline.index("Late BV") and "1 · first" in timeline
    shared = page.text_content("#ca-shared tbody")
    assert "45[.]83[.]64[.]1" in shared and "First NV" in shared and "evil" not in shared
    assert page.evaluate("window.PWNED") is None

    parts = workbook(page)
    assert "Incidents" in parts["xl/workbook.xml"] and "Shared indicators" in parts["xl/workbook.xml"]
    assert "TLP:RED" in parts["xl/worksheets/sheet5.xml"]
    rows = parts["xl/worksheets/sheet1.xml"]
    assert "<f>" not in rows and "=1+1" in rows and "45[.]83[.]64[.]1" in rows and ' s="2"><v>46357</v>' in rows

    page.select_option("#ca-max", "AMBER")  # sharing wider: the RED victim must not be anywhere in the file
    assert not any("Late BV" in text or "evil" in text for text in workbook(page).values())
    assert page.asked == []


def test_edit_delete_reload_and_backup(page):  # noqa: F811
    page.goto(PAGE + "#cases")
    add(page, "Acme", "2026-12-01", "Report says they used hxxp://evil[.]test/a from staff@acme.test")
    assert page.evaluate("caDoc().rows[0].indicators.map(i => i.ioc)") == ["http://evil.test/a"]
    page.reload()
    page.click("#tab-cases-list")
    page.click("[data-ca=edit]")
    page.fill("#ca-victim", "Acme Corp")
    page.click("#ca-save")
    assert page.evaluate("caDoc().rows.map(r => r.victim)") == ["Acme Corp"]
    stored = page.evaluate("Object.fromEntries(Object.entries(localStorage))")
    key = next(k for k in stored if k.endswith("cases"))
    restored = page.evaluate("raw => cleanBackup(raw)", {key: stored[key]})
    assert restored["data"]["cases"]["rows"][0]["victim"] == "Acme Corp"
    assert json.loads(stored[key])["rows"][0]["tlp"] == "AMBER"
    page.click("[data-ca=del]")
    page.click("[data-ca=del]")
    assert page.evaluate("caDoc().rows") == []


def test_import_excel_and_csv(page):  # noqa: F811
    page.goto(PAGE + "#cases")
    add(page, "First NV", "2026-12-01", "45.83.64.1\nCVE-2024-3400", context="shell")
    with page.expect_download() as info:
        page.click("#ca-xlsx")
    ours = Path(info.value.path()).read_bytes()
    before = page.evaluate("caDoc().rows[0]")
    page.evaluate("localStorage.clear()")
    page.set_input_files("#ca-file", {"name": "a.xlsx", "mimeType": "application/octet-stream", "buffer": ours})
    page.wait_for_function("document.querySelector('#ca-report').textContent.includes('imported')")
    assert page.evaluate("caDoc().rows[0]") == before

    # as Excel saves it: compressed, shared strings, dates as numbers
    openpyxl = pytest.importorskip("openpyxl")
    book = openpyxl.load_workbook(io.BytesIO(ours))
    book["Incidents"]["A2"] = "Second BV"
    saved = io.BytesIO()
    book.save(saved)
    page.set_input_files("#ca-file", {"name": "b.xlsx", "mimeType": "application/octet-stream", "buffer": saved.getvalue()})
    page.wait_for_function("caDoc().rows.length === 2")
    assert page.evaluate("caDoc().rows[1].intrusion") == "2026-12-01"

    csv = ('Victim;Intrusion date;TLP;Indicators;Context\nThird;2026-12-03;RED;evil[.]test;"a;b"\n'
           "Bad;03/12/2026;RED;x.test;\nWorse;2026-12-03;PURPLE;x.test;\n")
    page.set_input_files("#ca-file", {"name": "c.csv", "mimeType": "text/csv", "buffer": csv.encode()})
    page.wait_for_function("caDoc().rows.length === 3")
    report = page.text_content("#ca-report")
    assert "row 3" in report and "row 4" in report
    assert page.evaluate("caDoc().rows[2].context") == "a;b"


def test_opencti_leaves_victims_out_unless_asked(page):  # noqa: F811
    page.goto(PAGE + "#cases")
    add(page, "Secret Victim", "2026-12-01", "45.83.64.1\nCVE-2024-3400\n8.8.8.8", "RED", context="Secret Victim notes")

    def export():
        with page.expect_download() as info:
            page.click("#ca-oc")
        return Path(info.value.path()).read_text()

    text = export()
    objects = json.loads(text)["objects"]
    ids = {o["id"] for o in objects}
    assert "Secret" not in text and "8.8.8.8" not in text
    assert {"campaign", "incident", "indicator", "vulnerability", "report"} <= {o["type"] for o in objects}
    for o in objects:
        refs = [o.get("source_ref"), o.get("target_ref"), *o.get("object_refs", []), *o.get("object_marking_refs", [])]
        assert all(r in ids for r in refs if r), o
    assert {o["relationship_type"] for o in objects if o["type"] == "relationship"} >= {"indicates", "attributed-to", "targets"}
    page.check("#ca-victims")
    assert "Secret Victim" in export()
    assert page.asked == []
