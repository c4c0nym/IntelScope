"""Status and review date of tracked rows, on the command line and in both OpenCTI exports."""

import json
import shutil
from datetime import date, timedelta

import pytest
from test_dashboard_exports import NOW, run

from intelscope.cli_tools import track_main
from intelscope.opencti_export import findings_from_tracker, to_opencti
from intelscope.tracker import Tracker, normalize_status, to_markdown

PAST = (date.today() - timedelta(days=1)).isoformat()
NEXT = (date.today() + timedelta(days=30)).isoformat()


@pytest.mark.parametrize("raw, want", [("", ""), ("Active", "active"), ("expired", "revoked"), ("FP", "false-positive"),
                                       ("False Positive", "false-positive"), ("false_positive", "false-positive")])
def test_status_names(raw, want):
    assert normalize_status(raw) == want


def test_status_and_review_are_kept_until_changed(tmp_path):
    t = Tracker(tmp_path / "t.json")
    first, _ = t.add("evil.test", source="a", review=PAST)
    assert first.status == "active" and first.due
    t.update(first.id, status="fp")
    again, created = t.add("evil.test", source="a", context="seen again")  # says nothing about status
    assert not created and again.status == "false-positive" and again.review == PAST and not again.due
    assert [e.ioc for e in t.search(status="false-positive")] == ["evil.test"] and t.search(due=True) == []
    assert t.update(first.id, review="").review == ""
    with pytest.raises(ValueError):
        t.update(first.id, status="gone")


def test_rows_from_before_these_fields_are_active(tmp_path):
    path = tmp_path / "t.json"
    Tracker(path).add("evil.test")
    doc = json.loads(path.read_text(encoding="utf-8"))
    for key in ("status", "review"):
        del doc["entries"][0][key]
    path.write_text(json.dumps(doc), encoding="utf-8")
    (row,) = Tracker(path).entries()
    assert row.status == "active" and row.review == "" and "Status" not in to_markdown([row])


def test_markdown_round_trip(tmp_path):
    a, b = Tracker(tmp_path / "a.json"), Tracker(tmp_path / "b.json")
    a.add("evil.test", status="revoked")
    a.add("other.test", review=NEXT)
    text = to_markdown(a.entries())
    assert "| Date | Status | Review by | Context |" in text
    b.import_markdown(text)
    assert {(e.ioc, e.status, e.review) for e in b.entries()} == {("evil.test", "revoked", ""), ("other.test", "active", NEXT)}


def test_command_line(tmp_path, capsys):
    db = ["--db", str(tmp_path / "t.json")]
    assert track_main([*db, "add", "evil.test", "--review", PAST]) == 0
    assert track_main([*db, "list", "--due"]) == 0
    assert "evil.test" in capsys.readouterr().out
    assert track_main([*db, "edit", "1", "--status", "false-positive"]) == 0
    assert track_main([*db, "list", "--due"]) == 0
    assert "evil.test" not in capsys.readouterr().out
    assert track_main([*db, "edit", "1", "--status", "nope"]) == 2


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_closed_rows_are_revoked_in_both_opencti_exports(tmp_path):
    t = Tracker(tmp_path / "t.json")
    for name, status in (("a.test", "active"), ("r.test", "revoked"), ("f.test", "fp")):
        t.add(name, status=status, tlp="GREEN", source="s", when="2026-12-01")
    bazaar = {"signature": "AgentTesla", "tags": ["stealer"], "reference": "https://bazaar.abuse.ch/sample/x/"}
    rows = [{**f, "sources": {"bazaar": {"ok": True, "found": True, "data": bazaar}}} for f in findings_from_tracker(t.entries())]
    tracked = [{**e.to_dict(), "evidence": {"sources": [{"n": "bazaar", "ok": True, "found": True, "data": bazaar}]}}
               for e in t.entries()]
    ours = json.loads(to_opencti(rows, now=NOW, report_name="R"))
    theirs = run(tmp_path, tracked=tracked, opts={"now": "2026-12-15T12:00:00.000Z", "reportName": "R"})["bundle"]

    def view(bundle):
        objs = {o["id"]: o for o in bundle["objects"]}
        ind = {o["name"]: (o.get("revoked", False), o["labels"], o["external_references"]) for o in objs.values() if o["type"] == "indicator"}
        says = {objs[o["source_ref"]]["name"] for o in objs.values() if o.get("relationship_type") == "indicates"}
        return ind, says, set(objs)

    assert view(ours) == view(theirs)
    ind, says, _ = view(ours)
    assert [ind[n][0] for n in ("a.test", "r.test", "f.test")] == [False, True, True]
    assert "intelscope:false-positive" in ind["f.test"][1] and says == {"a.test", "r.test"}


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_an_indicator_another_row_still_follows_is_not_revoked(tmp_path):
    t = Tracker(tmp_path / "t.json")
    t.add("evil.test", status="revoked", source="old feed", when="2026-12-01")
    t.add("evil.test", source="own case", when="2026-12-01")
    ours = json.loads(to_opencti(findings_from_tracker(t.entries()), now=NOW))
    theirs = run(tmp_path, tracked=[e.to_dict() for e in t.entries()], opts={"now": "2026-12-15T12:00:00.000Z"})["bundle"]
    for bundle in (ours, theirs):
        (ind,) = [o for o in bundle["objects"] if o["type"] == "indicator"]
        assert "revoked" not in ind
