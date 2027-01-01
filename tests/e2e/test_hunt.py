"""The Hunt tab: triage results as a query for your own logs. Values come from attackers, so quoting matters."""

from __future__ import annotations

import json
import re

import pytest
from tabs import tap
from test_standalone import PAGE, download, page  # noqa: F401  (page is a fixture)

pytestmark = pytest.mark.e2e

BUILD = """async ([rows, more]) => {
  const o = Object.assign({days: 30, tlp: 'AMBER', hosts: true, index: '', now: new Date('2027-01-01T10:00:00Z')}, more);
  const s = huntSet(rows, o), out = {set: s};
  for (const k in HUNT) out[k] = await HUNT[k].build(s, o);
  return out;
}"""


def row(kind, value, verdict="malicious", **extra):
    return {"ioc": value, "type": kind, "original": value, "verdict": verdict, "score": 90, "allowlisted": False,
            "reasons": ["x"], "sources": {}, **extra}


def build(pg, *rows, **options):
    pg.goto(PAGE)
    return pg.evaluate(BUILD, [list(rows), options])


def spl_regex(query):
    found = re.search(r'max_match=0 "(.*)"\n', query)[1]
    return re.compile(found.replace("(?<indicator>", "(?P<indicator>").replace("[[]", r"\["))  # Python's spelling


def test_from_triage_to_a_copied_query(page):  # noqa: F811
    page.goto(PAGE + "#triage")
    page.click("#tab-triage-hunt")
    assert "Run a triage first" in page.inner_text("#hq-note") and page.is_disabled("#hq-copy")
    page.click("#tr-demo")
    page.evaluate("window.copy = t => { window.COPIED = t; }")
    page.click("#hq-copy")
    copied = page.evaluate("window.COPIED")
    assert copied == page.input_value("#hq-out") and "DeviceNetworkEvents" in copied and '"198.51.100.23"' in copied
    benign = [r["ioc"] for r in page.evaluate("TR.results") if r["verdict"] not in ("malicious",)]
    assert benign and not any(json.dumps(v) in copied for v in benign)

    page.select_option("#hq-rows", "bad")
    assert len(page.input_value("#hq-out")) > len(copied)
    page.select_option("#hq-for", "splunk")
    page.fill("#hq-index", 'proxy, dns | delete "x')
    text = page.input_value("#hq-out")
    assert text.startswith("(index=proxy OR index=dns OR index=delete) earliest=-30d@d")
    page.select_option("#hq-for", "sigma")
    assert page.is_disabled("#hq-days") and not page.is_visible("#hq-index")
    page.wait_for_function("document.querySelector('#hq-out').value.includes('logsource:')")
    assert download(page, "#hq-dl") == page.input_value("#hq-out")
    page.reload()
    assert page.input_value("#hq-for") == "sigma"  # the console you use is remembered


def test_the_tlp_goes_with_the_query(page):  # noqa: F811
    page.goto(PAGE + "#triage")
    page.click("#tr-demo")
    tap(page, "#tab-triage-save")
    page.select_option("#ts-tlp", "AMBER+STRICT")
    page.click("#tab-triage-hunt")
    assert "TLP:AMBER+STRICT" in page.input_value("#hq-out")
    page.select_option("#hq-for", "sigma")
    page.wait_for_function("document.querySelector('#hq-out').value.includes('- tlp.amber-strict')")


def test_links_hosts_and_what_is_left_out(page):  # noqa: F811
    rows = [row("url", "http://Update.evil.test:8080/Pay/inv.exe?id=1#part"), row("url", "http://203.0.113.9/a"),
            row("url", "https://drive.google.com/file/d/abc/view"), row("cve", "CVE-2026-1234")]
    s = build(page, *rows)["set"]
    assert s["urls"] == ["update.evil.test:8080/Pay/inv.exe?id=1", "203.0.113.9/a", "drive.google.com/file/d/abc/view"]
    assert s["domains"] == ["update.evil.test"] and s["ips"] == ["203.0.113.9"]
    assert s["shared"] == ["drive.google.com"] and s["skipped"] == {"cve": 1}  # never all of Google Drive
    s = build(page, *rows, hosts=False)["set"]
    assert s["domains"] == [] and s["ips"] == [] and len(s["urls"]) == 3


def test_an_indicator_cannot_break_out_of_the_query(page):  # noqa: F811
    evil = "https://x.test/a\"b\\c`d'e|f{g}[h](i)^j$k<l>*?q=\"); drop\u00e9\n| delete"
    out = build(page, row("url", evil), row("domain", "y.test"))
    url, = out["set"]["urls"]
    assert not re.search(r'["\\`|<>{}^\s]|[^\x00-\x7f]', url)
    for kind in ("defender", "sentinel"):
        listed = re.search(r"let urls = dynamic\((.*)\);", out[kind])[1]
        assert json.loads(listed) == [url]
    for line in out["splunk"].splitlines():
        assert line.count('"') in (0, 2)
    assert spl_regex(out["splunk"]).search("GET https://" + url + " 200")["indicator"] == url
    quoted = [ln.strip()[2:] for ln in out["sigma"].splitlines() if ln.strip().startswith("- '")]
    assert all(re.fullmatch(r"'(?:[^']|'')*'", v) for v in quoted)
    assert any(r"\*\?q=" in v for v in quoted)  # a wildcard in the link is not one in the rule


def test_splunk_finds_the_indicator_and_not_its_neighbours(page):  # noqa: F811
    spl = build(page, row("ipv4", "198.51.100.23"), row("ipv6", "2001:db8::5"), row("domain", "evil.test"),
                row("sha256", "b" * 64), row("email", "bad@mail.test"))["splunk"]
    find = spl_regex(spl)
    for line, want in {
        "dst=198.51.100.23:443 ok": "198.51.100.23", "::ffff:198.51.100.23": "198.51.100.23", "[2001:db8::5]:443": "2001:db8::5",
        "GET http://a.b.evil.test/x": "a.b.evil.test", "query=evil.test. type=A": "evil.test", "host:evil.test": "evil.test",
        "SHA256=" + "B" * 64 + ",IMPHASH": "B" * 64, "from=<bad@mail.test>": "bad@mail.test",
    }.items():
        assert [m["indicator"] for m in find.finditer(line)] == [want], line
    for line in ("198.51.100.230", "1198.51.100.23", "198.51.100.23.5", "notevil.test", "evil.test.safe.example",
                 "evil.testing", "2001:db8::5:1"):
        assert not find.search(line), line


def test_kql_checks_the_host_itself(page):  # noqa: F811
    kql = build(page, row("domain", "evil.test"))["defender"]
    host = re.compile(re.search(r'extract\(@"(.*?)", 1', kql)[1])
    domain = re.compile(re.search(r'domain_re = @"(.*)"', kql)[1])
    for url, match in {"https://a.evil.test/x": True, "evil.test:443": True, "http://u:p@evil.test/": True,
                       "http://safe.example/?u=evil.test": False, "evil.test.safe.example": False, "notevil.test": False}.items():
        assert bool(domain.search(host.match(url)[1])) is match, url


def test_only_the_logs_that_can_match_are_searched(page):  # noqa: F811
    out = build(page, row("md5", "4" * 32))
    assert "DeviceFileEvents" in out["defender"] and "DeviceNetworkEvents" not in out["defender"]
    assert "EmailAttachmentInfo" not in out["defender"]  # that table has SHA-256 only
    assert out["sigma"].count("title:") == 1 and "MD5=" + "4" * 32 in out["sigma"]
    page.goto(PAGE + "#triage")
    page.evaluate("r => { TR.results = [r]; tab('triage', 'hunt'); }", row("email", "bad@mail.test"))
    page.select_option("#hq-for", "sigma")
    assert "no standard field" in page.inner_text("#hq-note") and page.input_value("#hq-out") == ""
