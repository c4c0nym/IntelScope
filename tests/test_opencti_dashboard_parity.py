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
