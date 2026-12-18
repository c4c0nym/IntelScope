import csv
import io
import json

from conftest import result

from intelscope.export import (
    OPENCTI_EXTENSION,
    infer_format,
    render,
    stix_pattern,
    to_csv,
    to_html,
    to_json,
    to_stix,
)
from intelscope.models import IOC, EnrichedIOC, IOCType, Verdict


def item(value, kind, verdict, score=0, original=None, results=None):
    return EnrichedIOC(IOC(value, kind, original or value), results or [], score, verdict,
                       [f"vt: {verdict.value}"])


ITEMS = [
    item("1.2.3.4", IOCType.IPV4, Verdict.MALICIOUS, 95, results=[result("virustotal", 95)]),
    item("evil.test", IOCType.DOMAIN, Verdict.SUSPICIOUS, 45),
    item("8.8.8.8", IOCType.IPV4, Verdict.BENIGN),
]


def test_stix_patterns():
    assert stix_pattern(ITEMS[0]) == "[ipv4-addr:value = '1.2.3.4']"
    sha = item("a" * 64, IOCType.SHA256, Verdict.MALICIOUS)
    assert stix_pattern(sha) == f"[file:hashes.'SHA-256' = '{'a' * 64}']"
    md5 = item("b" * 32, IOCType.MD5, Verdict.MALICIOUS)
    assert stix_pattern(md5) == f"[file:hashes.MD5 = '{'b' * 32}']"
    tricky = item("http://x.test/a'b\\c", IOCType.URL, Verdict.MALICIOUS)
    assert stix_pattern(tricky) == "[url:value = 'http://x.test/a\\'b\\\\c']"


def test_stix_bundle_only_actionable_and_deterministic_ids():
    bundle = json.loads(to_stix(ITEMS))
    assert bundle["type"] == "bundle"
    indicators = [o for o in bundle["objects"] if o["type"] == "indicator"]
    assert len(indicators) == 2
    assert indicators[0]["indicator_types"] == ["malicious-activity"]
    assert indicators[1]["indicator_types"] == ["anomalous-activity"]
    assert indicators[0]["created"].endswith("Z") and len(indicators[0]["created"]) == 24
    again = json.loads(to_stix(ITEMS))
    assert again["objects"][1]["id"] == bundle["objects"][1]["id"]


def test_opencti_profile():
    cases = [
        ("192.0.2.10", IOCType.IPV4, "IPv4-Addr"),
        ("2001:db8::1", IOCType.IPV6, "IPv6-Addr"),
        ("test.example", IOCType.DOMAIN, "Domain-Name"),
        ("https://test.example/a'b", IOCType.URL, "Url"),
        ("a" * 32, IOCType.MD5, "StixFile"),
        ("b" * 40, IOCType.SHA1, "StixFile"),
        ("c" * 64, IOCType.SHA256, "StixFile"),
    ]
    rows = [item(v, t, Verdict.MALICIOUS, 91) for v, t, _ in cases] + ITEMS[1:]
    plain = json.loads(render("stix", rows))["objects"][1:]
    indicators = json.loads(render("opencti-indicators", rows))["objects"][1:]
    bundle = json.loads(render("opencti", rows))["objects"]
    full = {o["id"]: o for o in bundle if o["type"] == "indicator"}
    assert set(full) == {o["id"] for o in indicators}
    assert infer_format("results.opencti.json") == "opencti"
    assert len(indicators) == len(cases) + 1
    assert indicators[0]["pattern"] == "[ipv4-addr:value = '192.0.2.10']"
    assert indicators[0]["indicator_types"] == ["malicious-activity"]
    assert indicators[-1]["indicator_types"] == ["anomalous-activity"]
    for ind, original, expected in zip(indicators, plain, [c[2] for c in cases] + ["Domain-Name"], strict=True):
        assert ind["id"] == original["id"] and ind["pattern"] == original["pattern"]
        assert "confidence" not in ind and "extensions" not in original
        assert ind["extensions"][OPENCTI_EXTENSION] == {
            "extension_type": "property-extension", "main_observable_type": expected,
            "create_observables": True, "score": original["confidence"],
        }
        linked = full[ind["id"]]
        assert linked["pattern"] == ind["pattern"]
        assert linked["indicator_types"] == ind["indicator_types"]
        assert "confidence" not in linked
        assert linked["extensions"][OPENCTI_EXTENSION] == {
            **ind["extensions"][OPENCTI_EXTENSION], "create_observables": False,
        }
        assert any(o.get("relationship_type") == "based-on" and o["source_ref"] == linked["id"] for o in bundle)


def test_csv_neutralises_formula_injection():
    evil = item("=cmd|' /C calc'!A0", IOCType.DOMAIN, Verdict.UNKNOWN)
    rows = list(csv.reader(io.StringIO(to_csv([evil, *ITEMS]))))
    assert rows[0][:4] == ["indicator", "type", "verdict", "score"]
    assert rows[1][0].startswith("'=")
    assert rows[2][-1] == "x"  # per-provider summary column


def test_json_round_trip():
    doc = json.loads(to_json(ITEMS))
    assert doc["count"] == 3
    assert doc["results"][0]["sources"]["virustotal"]["score"] == 95


def test_html_escapes_attacker_controlled_values():
    evil = item("evil.test", IOCType.DOMAIN, Verdict.MALICIOUS, 90,
                original="<script>alert(1)</script>")
    page = to_html([evil])
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page
    assert "#c5a56e" in page and "#099197" in page and "#b5b1d8" in page


def test_infer_format():
    assert infer_format("out.stix.json") == "stix"
    assert infer_format("OUT.JSON") == "json"
    assert infer_format("r.htm") == "html"
    assert infer_format("r.txt") is None
