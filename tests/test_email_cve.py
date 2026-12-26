import json

from conftest import FakeResponse, FakeSession, ioc

from intelscope.detect import classify
from intelscope.export import to_stix
from intelscope.models import EnrichedIOC, IOCType, Verdict
from intelscope.opencti_export import to_opencti
from intelscope.providers.epss import EPSS
from intelscope.providers.kev import KEV
from intelscope.providers.rdap import RDAP

CVE = "CVE-2021-44228"


def test_classify_email_and_cve():
    for raw in ("Bad@Evil[.]test", "bad[at]evil.test", "bad(@)evil[.]test", "mailto:bad@evil.test,"):
        got = classify(raw)
        assert (got.type, got.value) == (IOCType.EMAIL, "bad@evil.test"), raw
    assert classify("cve-2021-44228.").value == CVE
    assert classify("user:pass@evil.test") is None and classify("icon@2x.png") is None
    assert classify("http://evil.test/@user").type is IOCType.URL


def test_kev_searches_locally_and_downloads_once():
    doc = {"vulnerabilities": [{"cveID": CVE, "vendorProject": "Apache", "product": "Log4j",
                                "dateAdded": "2021-12-10", "knownRansomwareCampaignUse": "Known"}]}
    session = FakeSession({KEV.URL: FakeResponse(200, doc)})
    kev = KEV(session=session)
    hit = kev.lookup(ioc(CVE, IOCType.CVE))
    assert hit.score == 95 and "used by ransomware" in hit.summary
    assert not kev.lookup(ioc("CVE-2000-0001", IOCType.CVE)).found
    assert len(session.calls) == 1 and CVE not in session.calls[0][1]


def test_epss_score_is_the_probability():
    doc = {"data": [{"cve": CVE, "epss": "0.975", "percentile": "0.999", "date": "2026-12-26"}]}
    result = EPSS(session=FakeSession({EPSS.BASE: FakeResponse(200, doc)})).lookup(ioc(CVE, IOCType.CVE))
    assert result.score == 98 and "97.5%" in result.summary


def test_rdap_never_sends_the_mailbox_name():
    session = FakeSession()
    RDAP(session=session).lookup(ioc("victim.name@evil.test", IOCType.EMAIL))
    assert session.calls and not any("victim" in repr(c) for c in session.calls)


def test_exports_use_the_right_stix_objects():
    items = [EnrichedIOC(ioc(CVE, IOCType.CVE), [], 90, Verdict.MALICIOUS, ["kev"]),
             EnrichedIOC(ioc("bad@evil.test", IOCType.EMAIL), [], 80, Verdict.MALICIOUS, [])]
    objs = json.loads(to_stix(items))["objects"]
    assert [o["type"] for o in objs[1:]] == ["vulnerability", "indicator"]
    assert objs[2]["pattern"] == "[email-addr:value = 'bad@evil.test']"
    bundle = json.loads(to_opencti([i.to_dict() for i in items]))["objects"]
    types = {o["type"] for o in bundle}
    assert {"vulnerability", "email-addr", "indicator", "report"} <= types
    assert not any(o["type"] == "indicator" and CVE in o["name"] for o in bundle)
