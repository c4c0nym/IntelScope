"""The dashboard has to work without Python, so its exports must match the command line's."""

import html
import json
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

from intelscope import __version__
from intelscope.demo import DEMO_IOCS, build_demo_providers
from intelscope.detect import parse_iocs
from intelscope.enrich import Enricher, triage_order
from intelscope.export import to_html, to_markdown
from intelscope.opencti_export import to_opencti
from intelscope.providers import LABELS, REGISTRY

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
NOW = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)
OPTS = {"now": "2026-12-15T12:00:00.000Z", "tlp": "AMBER"}


def run(tmp_path, **data):
    path = tmp_path / "in.json"
    path.write_text(json.dumps({"rows": [], **data}), encoding="utf-8")
    p = subprocess.run(
        ["node", str(ROOT / "tests" / "js" / "export_check.mjs"), str(ROOT / "dashboard.html"), str(path)],
        capture_output=True, text=True, encoding="utf-8",
    )
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout)


@pytest.fixture(scope="module")
def items():
    iocs, _ = parse_iocs([*DEMO_IOCS, 'hxxp://quote[.]test/a"><b>\'x|y'])
    return triage_order(Enricher(build_demo_providers(list(REGISTRY))).enrich(iocs))


def plain(text):
    text = html.unescape(text)
    text = re.sub(r"\d{4}-\d\d-\d\d \d\d:\d\d UTC", "<TIME>", text)
    text = re.sub(r"(?<=, )\d{4}-\d\d-\d\d(?=, IntelScope)", "<DATE>", text)
    return text.replace(f"v{__version__}", "vX").replace(f"IntelScope {__version__}", "IntelScope X")


def test_html_report_and_markdown_match(tmp_path, items):
    out = run(tmp_path, rows=[i.to_dict() for i in items])
    assert out["labels"] == LABELS
    assert plain(out["html"]) == plain(to_html(items))
    assert plain(out["md"]) == plain(to_markdown(items))
    assert "<b>'x" not in out["html"]  # the indicator is escaped, not markup


def test_reports_carry_the_tlp(tmp_path, items):
    out = run(tmp_path, rows=[i.to_dict() for i in items], tlp="AMBER+STRICT")
    assert out["html"].count("TLP:AMBER+STRICT") == 2  # top and bottom
    assert "> **TLP:AMBER+STRICT**" in out["md"]


def finding(**extra):
    return {
        "ioc": "198.51.100.23", "type": "ipv4", "verdict": "malicious", "score": 91, "reasons": ["x"],
        "sources": {
            "asn": {"ok": True, "found": True, "data": {"asn": 64500, "holder": "EXAMPLE-BP"}},
            "abuseipdb": {"ok": True, "found": True, "data": {"country": "NL"}},
            "virustotal": {"ok": True, "found": True, "data": {"asn": 1, "country": "DE"}},
            "threatfox": {"ok": True, "found": True, "data": {
                "malware": ["ExampleStealer", "Unknown family"], "tags": ["C2", "Bad Tag!"],
                "threat_types": ["botnet C2"], "reference": "https://threatfox.abuse.ch/ioc/1/"}},
            "urlhaus": {"ok": True, "found": True, "data": {
                "signature": "Loader", "threat": "malware_download", "reference": "https://urlhaus.abuse.ch/host/1/"}},
            "pdns": {"ok": True, "found": True, "data": {"examples": ["evil.test", "not a name", "b.evil.test"]}},
        }, **extra,
    }


def objects(bundle):
    objs = {o["id"]: o for o in bundle["objects"]}
    for o in objs.values():
        if o["type"] == "identity":
            o.pop("description", None)  # the version
    return objs


def test_opencti_bundle_links_match(tmp_path):
    rows = [finding(), {
        "ioc": "evil.test", "type": "domain", "verdict": "suspicious", "score": 45, "reasons": [],
        "sources": {"pdns": {"ok": True, "found": True, "data": {"examples": ["198.51.100.23", "2001:db8::1", "ns.x.test"]}},
                    "asn": {"ok": False, "error": "x", "data": {"asn": 5}}}}]
    js = run(tmp_path, rows=rows, opts=OPTS)["bundle"]
    py = json.loads(to_opencti(rows, tlp="AMBER", now=NOW))
    kinds = {o.get("relationship_type") for o in py["objects"]} - {None}
    assert kinds == {"based-on", "indicates", "belongs-to", "located-at", "resolves-to"}
    assert objects(js) == objects(py)
    assert js["id"] == py["id"]


def test_opencti_bundle_reads_dashboard_evidence(tmp_path):
    """The page writes the country as "Netherlands (NL)", and evidence re-imported from Markdown holds text."""
    row = finding()
    row["sources"]["abuseipdb"]["data"]["country"] = "Netherlands (NL)"
    row["sources"]["threatfox"]["data"]["malware"] = "ExampleStealer, OtherBot"
    evidence = {"sources": [{"n": n, **s} for n, s in row["sources"].items()]}
    entry = {"ioc": row["ioc"], "type": "ipv4", "tlp": "RED", "source": "", "context": "", "date": "2026-12-01",
             "verdict": "malicious", "score": 91, "confidence": "high", "evidence": evidence}
    objs = run(tmp_path, tracked=[entry], opts=OPTS)["bundle"]["objects"]
    assert {o["country"] for o in objs if o["type"] == "location"} == {"NL"}
    assert {o["name"] for o in objs if o["type"] == "malware"} == {"ExampleStealer", "OtherBot", "Loader"}


def test_hand_made_malware_reuses_the_one_a_source_named(tmp_path):
    extra = {"entities": [{"kind": "malware", "name": "examplestealer", "tlp": "RED", "description": "mine"},
                          {"kind": "country", "name": "Netherlands", "tlp": "GREEN"}], "rels": []}
    objs = run(tmp_path, rows=[finding()], opts={**OPTS, "extra": extra})["bundle"]["objects"]
    red = next(o["id"] for o in objs if o.get("name") == "TLP:RED")
    malware = [o for o in objs if o["type"] == "malware" and o["name"].lower() == "examplestealer"]
    assert len(malware) == 1 and malware[0]["description"] == "mine"
    assert malware[0]["object_marking_refs"] == [red]  # the stricter label wins
    assert len([o for o in objs if o["type"] == "location"]) == 1
