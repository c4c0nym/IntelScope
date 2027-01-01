"""The lookups `intelscope serve` makes for the page it serves (/api/relay). No network: a fake transport."""

from __future__ import annotations

import io
import json
import re
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest
import requests
from requests.adapters import BaseAdapter

from intelscope import relay, server
from intelscope.relay import ALLOWED_HOSTS, RelayError, forward

ROOT = Path(__file__).resolve().parents[1]
VT = "https://www.virustotal.com/api/v3/ip_addresses/45.83.64.1"
RDAP = "https://rdap.org/domain/a.test"


class Upstream(BaseAdapter):
    """Answers instead of the internet, below requests itself, and keeps what was really sent."""

    def __init__(self, answers=None, error=None):
        super().__init__()
        self.answers, self.error, self.sent = answers or {}, error, []

    def send(self, request, **kwargs):
        self.sent.append((request, kwargs))
        if self.error:
            raise self.error
        status, headers, body = self.answers.get(request.url, (200, {}, "{}"))
        r = requests.Response()
        r.status_code, r.url, r.request = status, request.url, request
        r.headers.update(headers)
        r.raw = io.BytesIO(body.encode())
        return r

    def close(self):
        pass


def ask(up, url=VT, **doc):
    session = requests.Session()
    session.mount("https://", up)
    session.mount("http://", up)
    return forward({"url": url, **doc}, session)


def test_the_source_gets_the_call_and_the_page_gets_its_answer():
    up = Upstream({VT: (404, {"Content-Type": "application/json"}, '{"error": "é"}')})
    out = ask(up, headers={"x-apikey": "secret", "Host": "evil.test", "Cookie": "a=b"})
    assert out == {"status": 404, "type": "application/json", "body": '{"error": "é"}'}
    sent = up.sent[0][0].headers
    assert sent["x-apikey"] == "secret" and sent["User-Agent"].startswith("intelscope/")
    assert "Host" not in sent and "Cookie" not in sent


def test_a_post_keeps_its_body():
    up = Upstream()
    ask(up, "https://urlhaus-api.abuse.ch/v1/host/", method="POST", body="host=evil.test",
        headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert up.sent[0][0].method == "POST" and up.sent[0][0].body == b"host=evil.test"


@pytest.mark.parametrize("url", [
    "https://evil.test/", "http://www.virustotal.com/", "https://www.virustotal.com:8443/",
    "https://www.virustotal.com@evil.test/", "https://user:pw@www.virustotal.com/", "https://127.0.0.1/",
    "https://www.virustotal.com.evil.test/", "file:///etc/passwd", "https://[::1", "",
])
def test_other_addresses_are_refused_before_any_call(url):
    up = Upstream()
    with pytest.raises(RelayError):
        ask(up, url)
    assert up.sent == []


@pytest.mark.parametrize("doc", [{"method": "DELETE"}, {"body": {"a": 1}}, {"headers": ["x"]}, {"headers": {"a": 1}},
                                 {"url": None}])
def test_malformed_requests_are_refused(doc):
    up = Upstream()
    with pytest.raises(RelayError):
        forward({"url": VT, **doc}, up)
    assert up.sent == []


def test_a_header_cannot_smuggle_another_one():
    with pytest.raises(RelayError):
        ask(Upstream(), headers={"x-apikey": "a\r\nHost: evil.test"})


def test_a_key_does_not_follow_a_redirect():
    up = Upstream({VT: (302, {"Location": "https://evil.test/"}, "")})
    with pytest.raises(RelayError, match="redirect not allowed"):
        ask(up, headers={"x-apikey": "secret"})
    assert len(up.sent) == 1

    up = Upstream({VT: (302, {"Location": "https://urlscan.io/x"}, "")})
    ask(up, headers={"x-apikey": "secret"})
    assert "x-apikey" not in up.sent[1][0].headers


def test_rdap_may_go_on_to_the_registry_without_the_headers():
    up = Upstream({RDAP: (302, {"Location": "https://registry.test/domain/a.test"}, "")})
    assert ask(up, RDAP, headers={"x-extra": "1"})["status"] == 200
    assert up.sent[1][0].url == "https://registry.test/domain/a.test" and "x-extra" not in up.sent[1][0].headers


@pytest.mark.parametrize("target", ["https://192.168.1.1/", "https://127.0.0.1/", "https://[::1]/", "https://router/",
                                    "https://nas.local/", "http://registry.test/"])
def test_rdap_is_not_a_way_into_this_network(target):
    up = Upstream({RDAP: (302, {"Location": target}, "")})
    with pytest.raises(RelayError):
        ask(up, RDAP)
    assert len(up.sent) == 1


def test_a_redirect_loop_ends():
    up = Upstream({RDAP: (302, {"Location": RDAP}, "")})
    with pytest.raises(RelayError, match="too many redirects"):
        ask(up, RDAP)
    assert len(up.sent) == relay.MAX_HOPS + 1


def test_a_huge_answer_is_cut_off(monkeypatch):
    monkeypatch.setattr(relay, "MAX_ANSWER", 10)
    with pytest.raises(RelayError, match="too large"):
        ask(Upstream({VT: (200, {}, "x" * 11)}))


def test_a_network_error_does_not_name_the_indicator():
    with pytest.raises(RelayError) as exc:
        ask(Upstream(error=requests.ConnectionError("cannot reach 45.83.64.1")))
    assert str(exc.value) == "network error (ConnectionError)" and exc.value.code == 502


def test_the_timeout_has_limits():
    for given, used in ((1, 5.0), (30, 30.0), (9999, 120.0), ("x", 20.0)):
        up = Upstream()
        ask(up, timeout=given)
        assert up.sent[0][1]["timeout"] == used


def test_the_worker_and_the_server_allow_the_same_hosts():
    page = (ROOT / "dashboard.html").read_text(encoding="utf-8")
    listed = re.search(r"const ALLOW = \[(.*?)\]", page, re.S)[1]
    assert set(re.findall(r'"([^"]+)"', listed)) == ALLOWED_HOSTS


def test_every_source_of_the_page_is_on_the_list():
    page = (ROOT / "dashboard.html").read_text(encoding="utf-8")
    assert {h for h in re.findall(r"await http\([^,]+,'https://([^/']+)", page)} <= ALLOWED_HOSTS


# -- over HTTP

@pytest.fixture()
def running(request):
    httpd = server.serve(port=0, demo=getattr(request, "param", False), use_cache=False)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", httpd.intelscope_state.token
    httpd.shutdown()
    httpd.server_close()


def post(base, token, doc):
    req = urllib.request.Request(base + "/api/relay", data=json.dumps(doc).encode(),
                                 headers={"X-Intelscope-Token": token})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def test_the_route_needs_the_token(running, monkeypatch):
    asked = []
    monkeypatch.setattr(server, "forward", lambda doc: asked.append(doc) or {"status": 200, "type": "", "body": "{}"})
    base, token = running
    assert post(base, "wrong", {"url": VT}) == (403, {"error": "bad token"}) and asked == []
    assert post(base, token, {"url": VT})[0] == 200 and asked == [{"url": VT}]


def test_a_refused_host_is_named_as_such(running):
    base, token = running
    assert post(base, token, {"url": "https://evil.test/"}) == (403, {"error": "host not allowed"})


@pytest.mark.parametrize("running", [True], indirect=True)
def test_the_demo_makes_no_calls(running, monkeypatch):
    monkeypatch.setattr(server, "forward", lambda doc: pytest.fail("called"))
    base, token = running
    assert post(base, token, {"url": VT})[0] == 403


def test_only_the_served_page_is_marked(running):
    with urllib.request.urlopen(running[0] + "/", timeout=5) as r:
        assert b'<html lang="en" data-served>' in r.read(500)
    assert b'<html lang="en">' in server.dashboard_html()[:500]
