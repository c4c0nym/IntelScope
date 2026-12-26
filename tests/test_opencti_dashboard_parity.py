"""The dashboard builds its OpenCTI bundle in JavaScript. It must match the Python exporter."""

import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

from intelscope.opencti_export import to_opencti

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)
FINDINGS = [
    {"ioc": "198.51.100.23", "type": "ipv4", "verdict": "malicious", "score": 91, "reasons": ["abuse 100%"]},
    {
        "ioc": "evil.test",
        "type": "domain",
        "verdict": "suspicious",
        "score": 45,
        "reasons": ["young"],
        "tlp": "RED",
        "source": "feed X",
        "context": "C2 in logs",
        "date": "2026-11-30",
        "confidence": "high",
    },
    {"ioc": "a" * 64, "type": "sha256", "verdict": "malicious", "score": 80, "reasons": []},
    {"ioc": "b" * 32, "type": "md5", "verdict": "", "score": None, "reasons": [], "tlp": "AMBER+STRICT"},
    {"ioc": "http://x.test/a'b\\c ünï", "type": "url", "verdict": "malicious", "score": 70, "reasons": []},
    {"ioc": "unknown.test", "type": "domain", "verdict": "unknown", "score": 0, "reasons": []},
    {"ioc": "8.8.8.8", "type": "ipv4", "verdict": "benign", "score": 0, "allowlisted": True, "reasons": []},
    {"ioc": "shared.test", "type": "domain", "verdict": "", "score": None, "reasons": [], "tlp": "GREEN", "context": "a"},
    {"ioc": "shared.test", "type": "domain", "verdict": "", "score": None, "reasons": [], "tlp": "RED", "context": "b"},
    {"ioc": "bad@evil.test", "type": "email", "verdict": "malicious", "score": 75, "reasons": ["seen"]},
    {"ioc": "CVE-2021-44228", "type": "cve", "verdict": "malicious", "score": 100, "reasons": ["kev"]},
    {"ioc": "2001:db8::1", "type": "ipv6", "verdict": "suspicious", "score": 30, "reasons": ["x"]},
]


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_dashboard_bundle_matches_python(tmp_path):
    data = tmp_path / "findings.json"
    data.write_text(json.dumps(FINDINGS), encoding="utf-8")
    opts = {
        "tlp": "GREEN",
        "meta": {"source": "CERT 12", "context": "wave"},
        "now": "2026-12-15T12:00:00.000Z",
    }
    run = subprocess.run(
        [
            "node",
            str(ROOT / "tests" / "js" / "oc_check.mjs"),
            str(ROOT / "dashboard.html"),
            str(data),
            json.dumps(opts),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    js = json.loads(run.stdout)
    py = json.loads(
        to_opencti(
            FINDINGS, tlp="GREEN", related=False, meta={"source": "CERT 12", "context": "wave"}, now=NOW
        )
    )

    def norm(bundle):
        objs = {o["id"]: o for o in bundle["objects"]}
        for o in objs.values():
            if o["type"] == "identity" and o["name"] == "IntelScope":
                o.pop("description", None)  # carries the version of each implementation
        return objs

    assert norm(js) == norm(py)
    assert js["id"] == py["id"]


def _bundle(findings, opts, tmp_path):
    data = tmp_path / "f.json"
    data.write_text(json.dumps(findings), encoding="utf-8")
    run = subprocess.run(
        ["node", str(ROOT / "tests" / "js" / "oc_check.mjs"), str(ROOT / "dashboard.html"), str(data), json.dumps(opts)],
        capture_output=True, text=True, encoding="utf-8",
    )
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout)


needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
NOW_JS = "2026-12-15T12:00:00.000Z"
TRACKED = [{"ioc": "198.51.100.23", "type": "ipv4", "verdict": "", "score": None, "reasons": [], "tlp": "AMBER"},
           {"ioc": "evil.test", "type": "domain", "verdict": "", "score": None, "reasons": [], "tlp": "GREEN", "observable_only": True}]


@needs_node
def test_observable_only_rows_get_no_indicator_in_either_exporter(tmp_path):
    js = _bundle(TRACKED, {"now": NOW_JS}, tmp_path)
    py = json.loads(to_opencti(TRACKED, now=NOW))
    for bundle in (js, py):
        assert [o["name"] for o in bundle["objects"] if o["type"] == "indicator"] == ["198.51.100.23"]
        assert {o["value"] for o in bundle["objects"] if o["type"] in ("ipv4-addr", "domain-name")} == {"198.51.100.23", "evil.test"}


@needs_node
def test_hand_made_objects_and_relationships(tmp_path):
    extra = {
        "entities": [
            {"kind": "malware", "name": "Cobalt Strike", "tlp": "RED", "description": "beacon"},
            {"kind": "threat-actor", "name": "APT-X", "tlp": "AMBER+STRICT"},
            {"kind": "ipv4", "name": "203.0.113.5", "tlp": "GREEN"},
        ],
        "rels": [
            {"type": "uses", "s": {"kind": "threat-actor", "value": "APT-X"}, "t": {"kind": "malware", "value": "Cobalt Strike"},
             "tlp": "AMBER+STRICT", "confidence": "high", "start": "2026-11-01", "description": "seen in IR-42"},
            {"type": "targets", "s": {"kind": "threat-actor", "value": "APT-X"}, "t": {"kind": "sector", "value": "Healthcare"}, "tlp": "AMBER"},
            {"type": "targets", "s": {"kind": "threat-actor", "value": "APT-X"}, "t": {"kind": "country", "value": "Netherlands"}, "tlp": "AMBER"},
            {"type": "uses", "s": {"kind": "threat-actor", "value": "APT-X"}, "t": {"kind": "attack-pattern", "value": "t1566.001"}, "tlp": "AMBER"},
            {"type": "targets", "s": {"kind": "malware", "value": "Cobalt Strike"}, "t": {"kind": "vulnerability", "value": "CVE-2024-12345"}, "tlp": "AMBER"},
            {"type": "indicates", "s": {"kind": "indicator", "value": "198.51.100.23"}, "t": {"kind": "malware", "value": "Cobalt Strike"}, "tlp": "AMBER"},
            {"type": "communicates-with", "s": {"kind": "malware", "value": "Cobalt Strike"}, "t": {"kind": "ipv4", "value": "203.0.113.5"}, "tlp": "GREEN"},
            {"type": "belongs-to", "s": {"kind": "ipv4", "value": "203.0.113.5"}, "t": {"kind": "asn", "value": "64496"}, "tlp": "AMBER"},
            {"type": "related-to", "s": {"kind": "hash", "value": "a" * 64}, "t": {"kind": "campaign", "value": "Op Winter"}, "tlp": "AMBER"},
        ],
    }
    b = _bundle(TRACKED, {"now": NOW_JS, "extra": extra}, tmp_path)
    objs = {o["id"]: o for o in b["objects"]}
    kinds = {}
    for o in objs.values():
        kinds.setdefault(o["type"], []).append(o)
    assert {o["name"] for o in kinds["malware"]} == {"Cobalt Strike"} and kinds["malware"][0]["description"] == "beacon"
    assert {o["name"] for o in kinds["attack-pattern"]} == {"T1566.001"}
    assert kinds["vulnerability"][0]["name"] == "CVE-2024-12345"
    assert {o["identity_class"] for o in kinds["identity"] if o["name"] == "Healthcare"} == {"class"}
    assert kinds["location"][0]["x_opencti_location_type"] == "Country"
    assert kinds["autonomous-system"][0]["number"] == 64496
    assert {o["hashes"]["SHA-256"] for o in kinds["file"]} == {"a" * 64}
    names = {m["id"]: m["name"] for m in kinds["marking-definition"]}
    assert set(names.values()) == {"TLP:AMBER", "TLP:GREEN", "TLP:RED", "TLP:AMBER+STRICT"}
    uses = next(r for r in kinds["relationship"] if r["relationship_type"] == "uses" and objs[r["target_ref"]]["type"] == "malware")
    assert names[uses["object_marking_refs"][0]] == "TLP:AMBER+STRICT"
    assert uses["confidence"] == 75 and uses["start_time"] == "2026-11-01T00:00:00.000Z" and uses["description"] == "seen in IR-42"
    ind = next(o for o in kinds["indicator"])
    assert any(r["relationship_type"] == "indicates" and r["source_ref"] == ind["id"] for r in kinds["relationship"])
    # the malware has the entity's own TLP, not the relationship's
    assert names[kinds["malware"][0]["object_marking_refs"][0]] == "TLP:RED"
    # every reference resolves and the report holds the new objects
    for o in objs.values():
        for key in ("source_ref", "target_ref", "created_by_ref"):
            assert o.get(key, o["id"]) in objs
    report = kinds["report"][0]
    assert all(o["id"] in report["object_refs"] for o in kinds["malware"] + kinds["relationship"] + kinds["vulnerability"])
    assert names[report["object_marking_refs"][0]] == "TLP:RED"
    assert _bundle(TRACKED, {"now": NOW_JS, "extra": extra}, tmp_path) == b  # deterministic


@needs_node
@pytest.mark.parametrize(
    "rel, message",
    [
        ({"type": "uses", "s": {"kind": "ipv4", "value": "203.0.113.5"}, "t": {"kind": "malware", "value": "X"}, "tlp": "AMBER"}, "not a valid relationship"),
        ({"type": "indicates", "s": {"kind": "indicator", "value": "9.9.9.9"}, "t": {"kind": "malware", "value": "X"}, "tlp": "AMBER"}, "not in this bundle"),
        ({"type": "related-to", "s": {"kind": "malware", "value": "X"}, "t": {"kind": "campaign", "value": "Y"}, "tlp": "PURPLE"}, "unknown TLP"),
    ],
)
def test_invalid_relationships_are_refused(rel, message, tmp_path):
    data = tmp_path / "f.json"
    data.write_text(json.dumps(TRACKED), encoding="utf-8")
    run = subprocess.run(
        ["node", str(ROOT / "tests" / "js" / "oc_check.mjs"), str(ROOT / "dashboard.html"), str(data), json.dumps({"extra": {"rels": [rel]}})],
        capture_output=True, text=True, encoding="utf-8",
    )
    assert run.returncode != 0 and message in run.stderr


@needs_node
def test_allowed_relationship_types():
    run = subprocess.run(
        ["node", "-e",
         "const fs=require('fs');const h=fs.readFileSync(process.argv[1],'utf8');const i=h.indexOf('const OC_KIND='),j=h.indexOf('const OC_SDO=');"
         "eval(h.slice(i,j).replace(/const /g,'var ')+';console.log(JSON.stringify([ocTypes(\"threat-actor\",\"malware\"),ocTypes(\"threat-actor\",\"sector\"),ocTypes(\"ipv4\",\"asn\"),ocTypes(\"sector\",\"ipv4\")]))')",
         str(ROOT / "dashboard.html")],
        capture_output=True, text=True, encoding="utf-8", check=True,
    )
    actor_malware, actor_sector, ip_asn, sector_ip = json.loads(run.stdout)
    assert actor_malware == ["related-to", "uses"] and actor_sector == ["related-to", "targets"]
    assert ip_asn == ["related-to", "belongs-to"] and sector_ip == ["related-to"]
