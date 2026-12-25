"""MalwareBazaar, and the abuse.ch key that three sources share."""

import pytest
from conftest import FakeResponse, FakeSession, ioc

from intelscope.models import IOCType
from intelscope.opencti_export import to_opencti
from intelscope.providers import resolve_names
from intelscope.providers.bazaar import MalwareBazaar
from intelscope.providers.threatfox import ThreatFox
from intelscope.providers.urlhaus import URLhaus

URL = "https://mb-api.abuse.ch/api/v1/"
SHA256 = "094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d"
MD5 = "44d88612fea8a8f36de82e1278abb02f"
SAMPLE = {"sha256_hash": SHA256, "first_seen": "2026-11-02 10:11:12", "last_seen": None, "file_name": "invoice.exe",
          "file_type": "exe", "signature": "AgentTesla", "tags": ["exe", "AgentTesla"], "delivery_method": "email_attachment"}


def look(doc, status=200, kind=IOCType.MD5):
    return MalwareBazaar("key", FakeSession({URL: FakeResponse(status, doc)})).lookup(ioc(MD5, kind))


def test_known_sample():
    r = look({"query_status": "ok", "data": [SAMPLE]})
    assert r.found and r.score == 90
    assert r.summary == "malware sample: AgentTesla (exe) · first seen 2026-11-02"
    assert r.data["reference"] == f"https://bazaar.abuse.ch/sample/{SHA256}/" and "last_seen" not in r.data


def test_sample_without_a_family_or_details():
    r = look({"query_status": "ok", "data": [{"signature": None, "tags": None}]})
    assert r.score == 75 and r.summary == "malware sample: family not named"


@pytest.mark.parametrize("doc", [{"query_status": "hash_not_found"}, {"query_status": "ok", "data": []}])
def test_unknown_hash(doc):
    r = look(doc)
    assert r.ok and not r.found and r.score is None


def test_errors_are_not_a_clean_bill():
    assert "unknown_auth_key" in look({"query_status": "unknown_auth_key"}).error
    assert "authentication failed" in look({}, 403).error


def test_only_hashes_and_aliases():
    assert MalwareBazaar.supports == {IOCType.MD5, IOCType.SHA1, IOCType.SHA256}
    assert resolve_names("mb,malwarebazaar") == ["bazaar"]


@pytest.mark.parametrize("owner", ["urlhaus", "threatfox", "bazaar"])
def test_one_key_serves_all_three(monkeypatch, tmp_path, owner):
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    monkeypatch.setenv("INTELSCOPE_HOME", str(tmp_path))
    for cls in (URLhaus, ThreatFox, MalwareBazaar):
        assert cls.from_env(None, {owner: {"api_key": "k"}}).api_key == "k"


def test_family_reaches_the_opencti_bundle():
    row = {"ioc": MD5, "type": "md5", "verdict": "malicious", "score": 86,
           "sources": {"bazaar": look({"query_status": "ok", "data": [SAMPLE]}).to_dict()}}
    text = to_opencti([row])
    assert '"name": "AgentTesla"' in text and "bazaar.abuse.ch/sample/" in text
