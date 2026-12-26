import json

import pytest

from intelscope.opencti_export import to_opencti


@pytest.mark.parametrize("order", [("AMBER", "RED"), ("RED", "AMBER")])
def test_shared_indicator_keeps_the_strictest_label_and_both_contexts(order):
    rows = [{"ioc": "45.83.64.1", "type": "ipv4", "tlp": t, "source": f"src-{t}", "context": f"ctx-{t}"} for t in order]
    objs = json.loads(to_opencti(rows))["objects"]
    names = {o["id"]: o.get("name") for o in objs}
    for obj in objs:
        if obj["type"] in ("indicator", "ipv4-addr", "relationship"):
            assert [names[m] for m in obj["object_marking_refs"]] == ["TLP:RED"], obj["type"]
    description = next(o for o in objs if o["type"] == "indicator")["description"]
    assert "ctx-RED" in description and "ctx-AMBER" in description
