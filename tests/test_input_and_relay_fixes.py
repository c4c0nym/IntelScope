"""Bad input, user-content hosts, scheme-less URLs, failed sources and the relay Worker."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from intelscope.allowlist import load_allowlist
from intelscope.detect import classify, parse_iocs
from intelscope.models import IOC, IOCType, ProviderResult
from intelscope.scoring import assess

ROOT = Path(__file__).resolve().parent.parent

VALUES = [
    "http://[abc]/", "http://[1.2.3.4", "hxxp://evil[.]com]/x",
    "evil[.]test/path", "evil.test:8080/a?b=1", "198.51.100.23/gate.php",
    "[2001:db8::1]:443", "([2001:db8::1]:443)",
    "аpple[.]com", "http://аpple.com:8080/x?q=é", "münchen.de", "“evil.test”", "«résumé.pdf»", "x→y.com",
    "1.2.3.0/24", "198.51.100.1/198.51.100.2", "and/or", "invoice.exe/x", "2001:db8::/32",
    "(44d88612fea8a8f36de82e1278abb02f).", "198.51.100[.]23.", "`evil[.]test`", "**evil.test**",
    "hxxps://evil[.]test/a/b.", "(hxxps://evil[.]test/a?b=1).", "http://evil.test/a_(b)", "(http://evil.test/a_(b))",
    "hxxps[://]evil[.]test/x", "http://evil.test/x?", "\"http://evil.test/x\",",
]
EXPECTED = [
    None, None, None,
    ["url", "http://evil.test/path"], ["url", "http://evil.test:8080/a?b=1"],
    ["url", "http://198.51.100.23/gate.php"],
    ["ipv6", "2001:db8::1"], ["ipv6", "2001:db8::1"],
    ["domain", "xn--pple-43d.com"], ["url", "http://xn--pple-43d.com:8080/x?q=é"],
    ["domain", "xn--mnchen-3ya.de"], ["domain", "evil.test"], None, None,
    None, None, None, None, None,
    ["md5", "44d88612fea8a8f36de82e1278abb02f"], ["ipv4", "198.51.100.23"], ["domain", "evil.test"],
    ["domain", "evil.test"],
    ["url", "https://evil.test/a/b"], ["url", "https://evil.test/a?b=1"], ["url", "http://evil.test/a_(b)"],
    ["url", "http://evil.test/a_(b)"],
    ["url", "https://evil.test/x"], ["url", "http://evil.test/x?"], ["url", "http://evil.test/x"],
]
USER_HOSTS = [
    "drive.usercontent.google.com", "commondatastorage.googleapis.com", "forms.google.com",
    "forms.office.com", "forms.microsoft.com", "sway.office.com",
]


def _result(provider, ok=True, found=False):
    return ProviderResult(provider=provider, ok=ok, found=found, error=None if ok else "rate limited")


def test_classify_odd_input():
    got = [classify(v) for v in VALUES]
    assert [[i.type.value, i.value] if i else None for i in got] == EXPECTED


def test_one_bad_url_does_not_stop_the_list():
    iocs, rejected = parse_iocs(["http://[abc]/ 198.51.100.23"])
    assert [i.value for i in iocs] == ["198.51.100.23"]
    assert rejected == ["http://[abc]/"]


@pytest.mark.parametrize("host", USER_HOSTS)
def test_user_content_hosts_are_looked_up(host):
    assert load_allowlist().match(IOC(host, IOCType.DOMAIN, host)) is None


def test_failed_source_is_named():
    _, verdict, reasons = assess([_result("vt", ok=False), _result("urlhaus")], {})
    assert verdict.value == "unknown"
    assert reasons == ["no source that answered has a record of this indicator",
                       "not checked: vt (rate limited)"]


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_dashboard_and_relay(tmp_path):
    api = "https://www.virustotal.com/api"
    cases = [
        {"url": api, "token": "", "sent": "", "redirects": {}},
        {"url": api, "token": "t", "sent": "wrong", "redirects": {}},
        {"url": api, "token": "t", "sent": "t", "redirects": {}},
        {"url": api, "token": "t", "sent": "t", "redirects": {api: "https://elsewhere.test/"}},
        {"url": "https://rdap.org/domain/a.test", "token": "t", "sent": "t",
         "redirects": {"https://rdap.org/domain/a.test": "https://registry.test/domain/a.test"}},
    ]
    data = tmp_path / "in.json"
    data.write_text(json.dumps({
        "values": VALUES, "hosts": USER_HOSTS, "relay": cases,
        "results": [[{"provider": "vt", "ok": False, "error": "rate limited"},
                     {"provider": "urlhaus", "ok": True, "found": False}]],
    }), encoding="utf-8")
    run = subprocess.run(
        ["node", str(ROOT / "tests" / "js" / "fixes_check.mjs"), str(ROOT / "dashboard.html"), str(data)],
        capture_output=True, text=True, encoding="utf-8", check=True,
    )
    out = json.loads(run.stdout)
    assert out["classify"] == EXPECTED
    assert out["allow"] == [None] * len(USER_HOSTS)
    assert out["reasons"][0][-1] == "not checked: vt (rate limited)"
    no_token, wrong, fine, away, rdap = out["relay"]
    assert [no_token["status"], wrong["status"], fine["status"], away["status"]] == [403, 403, 200, 403]
    assert no_token["calls"] == [] and away["calls"] == [[api, "secret"]]
    assert rdap["status"] == 200
    assert rdap["calls"][-1] == ["https://registry.test/domain/a.test", None]
