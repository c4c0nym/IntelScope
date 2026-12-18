import json
from datetime import datetime, timezone

from conftest import result

from intelscope.cli import main
from intelscope.cli_tools import track_main
from intelscope.export import render
from intelscope.models import IOC, EnrichedIOC, IOCType, Verdict
from intelscope.opencti_export import findings_from_tracker, marking, to_opencti
from intelscope.tracker import Tracker

NOW = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)


def src(provider, data, found=True, ok=True):
    return {"provider": provider, "ok": ok, "found": found, "data": data}


IP = {
    "ioc": "198.51.100.23",
    "type": "ipv4",
    "verdict": "malicious",
    "score": 91,
    "allowlisted": False,
    "reasons": ["abuseipdb: 100% abuse confidence"],
    "sources": {
        "asn": src("asn", {"asn": 64496, "holder": "EXAMPLE-NET", "country": "ZZ"}, found=False),
        "abuseipdb": src("abuseipdb", {"country": "NL"}),
        "threatfox": src(
            "threatfox",
            {
                "malware": ["Cobalt Strike"],
                "tags": ["C2", "cs beacon"],
                "threat_types": ["botnet cc"],
                "reference": "https://threatfox.abuse.ch/ioc/1/",
            },
        ),
        "pdns": src("pdns", {"examples": ["evil.test", "not a domain", "10.0.0.1"]}),
        "virustotal": src("virustotal", {}),
    },
}
DOMAIN = {
    "ioc": "evil.test",
    "type": "domain",
    "verdict": "suspicious",
    "score": 45,
    "allowlisted": False,
    "reasons": ["young domain"],
    "sources": {"pdns": src("pdns", {"examples": ["203.0.113.9", "2001:db8::1", "junk"]})},
}
BENIGN = {
    "ioc": "8.8.8.8",
    "type": "ipv4",
    "verdict": "benign",
    "score": 0,
    "allowlisted": True,
    "reasons": [],
    "sources": {},
}
UNKNOWN = {
    "ioc": "unknown.test",
    "type": "domain",
    "verdict": "unknown",
    "score": 0,
    "allowlisted": False,
    "reasons": [],
    "sources": {},
}


def build(findings, **kw):
    return json.loads(to_opencti(findings, now=NOW, **kw))


def by_type(bundle, kind):
    return [o for o in bundle["objects"] if o["type"] == kind]


def rels(bundle):
    ids = {o["id"]: o for o in bundle["objects"]}
    return sorted(
        (
            ids[r["source_ref"]].get("value")
            or ids[r["source_ref"]].get("name")
            or ids[r["source_ref"]].get("number"),
            r["relationship_type"],
            ids[r["target_ref"]].get("value")
            or ids[r["target_ref"]].get("name")
            or ids[r["target_ref"]].get("number"),
        )
        for r in by_type(bundle, "relationship")
    )


def test_relationships_and_entities_from_enrichment():
    b = build([IP, DOMAIN, BENIGN, UNKNOWN])
    assert ("198.51.100.23", "belongs-to", "EXAMPLE-NET") in rels(b)
    assert ("198.51.100.23", "located-at", "Netherlands") in rels(b)
    assert ("198.51.100.23", "indicates", "Cobalt Strike") in rels(b)
    assert ("evil.test", "resolves-to", "198.51.100.23") in rels(b)
    assert ("evil.test", "resolves-to", "203.0.113.9") in rels(b)
    assert ("evil.test", "resolves-to", "2001:db8::1") in rels(b)
    kinds = [r[1] for r in rels(b)]
    assert kinds.count("based-on") == 2 and kinds.count("indicates") == 1
    assert {o["name"] for o in by_type(b, "malware")} == {"Cobalt Strike"}
    assert all(o["is_family"] for o in by_type(b, "malware"))
    assert by_type(b, "autonomous-system")[0]["name"] == "EXAMPLE-NET"
    assert by_type(b, "location")[0]["country"] == "NL"


def test_benign_and_allowlisted_are_skipped_and_unknown_is_observable_only():
    b = build([BENIGN, UNKNOWN])
    assert [o["value"] for o in by_type(b, "domain-name")] == ["unknown.test"]
    assert by_type(b, "indicator") == [] and by_type(b, "ipv4-addr") == []


def test_indicator_carries_opencti_fields_and_context():
    b = build([IP], tlp="GREEN")
    ind = by_type(b, "indicator")[0]
    assert ind["pattern"] == "[ipv4-addr:value = '198.51.100.23']"
    assert ind["x_opencti_main_observable_type"] == "IPv4-Addr" and ind["x_opencti_score"] == 91
    assert "c2" in ind["labels"] and "botnet-cc" in ind["labels"] and "intelscope:malicious" in ind["labels"]
    assert {"source_name": "ThreatFox", "url": "https://threatfox.abuse.ch/ioc/1/"} in ind[
        "external_references"
    ]
    assert any(r["source_name"] == "VirusTotal" for r in ind["external_references"])
    assert by_type(b, "ipv4-addr")[0]["x_opencti_labels"] == ind["labels"]


def test_hash_and_url_patterns_and_observables():
    items = [
        {
            "ioc": "a" * 64,
            "type": "sha256",
            "verdict": "malicious",
            "score": 80,
            "reasons": [],
            "sources": {},
        },
        {"ioc": "b" * 32, "type": "md5", "verdict": "malicious", "score": 80, "reasons": [], "sources": {}},
        {
            "ioc": "http://x.test/a'b",
            "type": "url",
            "verdict": "malicious",
            "score": 80,
            "reasons": [],
            "sources": {},
        },
    ]
    b = build(items)
    pats = sorted(o["pattern"] for o in by_type(b, "indicator"))
    assert f"[file:hashes.'SHA-256' = '{'a' * 64}']" in pats and f"[file:hashes.MD5 = '{'b' * 32}']" in pats
    assert "[url:value = 'http://x.test/a\\'b']" in pats
    assert {tuple(o["hashes"]) for o in by_type(b, "file")} == {("SHA-256",), ("MD5",)}
    assert {o["x_opencti_main_observable_type"] for o in by_type(b, "indicator")} == {"StixFile", "Url"}


def test_every_reference_resolves_and_the_report_holds_the_objects():
    b = build([IP, DOMAIN])
    ids = {o["id"] for o in b["objects"]}
    for o in b["objects"]:
        for key in ("source_ref", "target_ref", "created_by_ref"):
            if key in o:
                assert o[key] in ids, (o["type"], key)
        for m in o.get("object_marking_refs", []):
            assert m in ids
    report = by_type(b, "report")[0]
    assert set(report["object_refs"]) <= ids
    for kind in ("indicator", "ipv4-addr", "relationship", "malware", "location", "autonomous-system"):
        assert all(o["id"] in report["object_refs"] for o in by_type(b, kind))
    assert not any(i.startswith(("identity--", "marking-definition--")) for i in report["object_refs"])


def test_ids_are_deterministic_and_unique():
    one, two = to_opencti([IP, DOMAIN], now=NOW), to_opencti([IP, DOMAIN], now=NOW)
    assert one == two
    ids = [o["id"] for o in json.loads(one)["objects"]]
    assert len(ids) == len(set(ids))
    for o in json.loads(one)["objects"]:
        assert o["id"].startswith(o["type"] + "--")


def test_shared_resolution_merges_into_one_observable():
    # evil.test resolves to the same IP that is also a finding: one ipv4-addr object, not two
    findings = [IP, {**DOMAIN, "sources": {"pdns": src("pdns", {"examples": ["198.51.100.23"]})}}]
    b = build(findings)
    assert [o["value"] for o in by_type(b, "ipv4-addr")] == ["198.51.100.23"]


def test_no_related_gives_only_observables_indicators_and_based_on():
    b = build([IP, DOMAIN], related=False)
    assert {r[1] for r in rels(b)} == {"based-on"}
    assert not by_type(b, "malware") and not by_type(b, "location") and not by_type(b, "autonomous-system")


def test_tlp_markings():
    b = build([IP, {**DOMAIN, "tlp": "RED"}], tlp="clear")
    names = {m["name"] for m in by_type(b, "marking-definition")}
    assert names == {"TLP:CLEAR", "TLP:RED"}
    assert marking("AMBER")["id"] == "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"
    strict = marking("AMBER+STRICT")
    assert strict["x_opencti_definition"] == "TLP:AMBER+STRICT" and strict["id"].startswith(
        "marking-definition--"
    )
    report = by_type(b, "report")[0]
    red = next(m["id"] for m in by_type(b, "marking-definition") if m["name"] == "TLP:RED")
    assert report["object_marking_refs"] == [red]  # the report is as restricted as its most restricted object


def test_default_tlp_is_amber_and_bad_tlp_is_refused():
    assert {m["name"] for m in by_type(build([IP]), "marking-definition")} == {"TLP:AMBER"}
    try:
        to_opencti([IP], tlp="PURPLE")
    except ValueError as exc:
        assert "unknown TLP" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_bad_enrichment_values_are_ignored():
    f = {
        **IP,
        "sources": {
            "asn": src("asn", {"asn": "AS?", "holder": "x"}),
            "abuseipdb": src("abuseipdb", {"country": "XX"}),
            "pdns": src("pdns", {"examples": ["<script>", "a b"]}, ok=False),
        },
    }
    b = build([f])
    assert not by_type(b, "autonomous-system") and not by_type(b, "location")
    assert {r[1] for r in rels(b)} == {"based-on"}


def test_meta_and_source_identity():
    b = build([IP], meta={"source": "CERT report 12", "context": "phishing wave", "date": "2026-12-01"})
    ind = by_type(b, "indicator")[0]
    assert ind["description"].startswith("phishing wave | ")
    assert ind["valid_from"] == "2026-12-01T00:00:00.000Z"
    org = next(o for o in by_type(b, "identity") if o["name"] == "CERT report 12")
    assert org["identity_class"] == "organization" and ind["created_by_ref"] == org["id"]


def test_tracker_rows_keep_their_labels(tmp_path):
    tr = Tracker(tmp_path / "t.json")
    tr.add(
        "198.51.100.23",
        tlp="RED",
        context="C2 seen in logs",
        source="feed X",
        when="2026-11-30",
        confidence="high",
    )
    tr.add("evil.test", tlp="GREEN", context="", source="", when="2026-12-02", confidence="low")
    b = build(findings_from_tracker(tr.entries()))
    inds = {o["name"]: o for o in by_type(b, "indicator")}
    assert inds["198.51.100.23"]["confidence"] == 75 and inds["evil.test"]["confidence"] == 25
    assert inds["198.51.100.23"]["description"] == "C2 seen in logs"
    assert {m["name"] for m in by_type(b, "marking-definition")} == {"TLP:RED", "TLP:GREEN"}
    assert any(o["name"] == "feed X" for o in by_type(b, "identity"))


def test_render_and_cli(tmp_path, capsys):
    item = EnrichedIOC(
        IOC("1.2.3.4", IOCType.IPV4, "1.2.3.4"), [result("virustotal", 95)], 95, Verdict.MALICIOUS, ["vt"]
    )
    assert json.loads(render("opencti", [item], tlp="GREEN"))["type"] == "bundle"
    out = tmp_path / "case.opencti.json"
    assert main(["--demo", "-q", "-o", str(out), "--tlp", "GREEN", "--source", "CERT 12"]) == 0
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["type"] == "bundle" and {o["type"] for o in doc["objects"]} >= {
        "indicator",
        "ipv4-addr",
        "report",
        "relationship",
    }
    assert main(["--demo", "-q", "--format", "opencti", "--no-related", "--report-name", "My case"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert [o["name"] for o in doc["objects"] if o["type"] == "report"] == ["My case"]
    assert {o["relationship_type"] for o in doc["objects"] if o["type"] == "relationship"} == {"based-on"}


def test_indicator_only_format_overrides_inferred_full_bundle(tmp_path):
    out = tmp_path / "indicators.opencti.json"
    assert main(["--demo", "-q", "--format", "opencti-indicators", "-o", str(out)]) == 0
    objects = json.loads(out.read_text(encoding="utf-8"))["objects"]
    assert {o["type"] for o in objects} == {"identity", "indicator"}
    assert sum(o["type"] == "indicator" for o in objects) == 4


def test_tracker_export_cli(tmp_path, capsys):
    db = tmp_path / "t.json"
    Tracker(db).add("198.51.100.23", tlp="AMBER", context="c", source="s", when="2026-12-01")
    out = tmp_path / "t.opencti.json"
    assert (
        track_main(["--db", str(db), "export", "--format", "opencti", "-o", str(out), "--report-name", "R"])
        == 0
    )
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert any(o["type"] == "report" and o["name"] == "R" for o in doc["objects"])
