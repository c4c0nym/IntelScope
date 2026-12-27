import pytest

from intelscope.allowlist import load_allowlist, outbound
from intelscope.detect import classify
from intelscope.enrich import Enricher


@pytest.mark.parametrize("raw, sent", [
    ("https://login.example.com/a?user=j.doe@victim.nl", "https://login.example.com/a"),
    ("https://login.example.com/a?user=j.doe%40victim.nl", "https://login.example.com/a"),
    ("https://evil.test/u/j.doe@victim.nl/next", "https://evil.test/u/"),
    ("https://evil.test/a?id=1", "https://evil.test/a?id=1"),
])
def test_addresses_are_cut_out_of_urls(raw, sent):
    assert outbound(classify(raw)).value == sent


@pytest.mark.parametrize("raw", ["fileserver.corp.local", "http://10.0.0.5/x", "http://nas.internal/x"])
def test_internal_names_are_never_looked_up(raw):
    assert load_allowlist().match(classify(raw))


def test_providers_get_the_redacted_url():
    seen = []

    class Spy:
        name, cache_name, weight = "spy", "spy", 1.0

        def supports_ioc(self, ioc):
            return True

        def lookup(self, ioc):
            seen.append(ioc.value)
            raise RuntimeError("stop")

    [result] = Enricher([Spy()]).enrich([classify("https://evil.test/?m=a@victim.nl")])
    assert seen == ["https://evil.test/"] and "victim.nl" in result.ioc.value
    assert any("e-mail" in reason for reason in result.reasons)


def test_bracketed_double_colon():
    assert classify("2001[:]db8[:]85a3[::]8a2e").value == "2001:db8:85a3::8a2e"
