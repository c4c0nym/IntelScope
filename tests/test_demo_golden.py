"""Golden-output and structural regression tests for the offline demo.

The demo is fully deterministic (canned provider data, no network), so its output in every
format is pinned to a committed file under ``tests/golden/``. Any change to scoring, providers'
canned data, or an exporter shows up as a diff against those files.

Normalisation
-------------
Only fields that depend on the wall clock or on ``uuid.uuid4()`` are volatile. Before comparing,
``normalize()`` replaces exactly these with fixed placeholders:

* JSON ``"generated"`` timestamp          -> ``<TIMESTAMP>``
* STIX ``created`` / ``modified`` / ``valid_from`` -> ``<TIMESTAMP>``
* STIX bundle id ``bundle--<uuid4>``      -> ``bundle--<UUID4>``
* HTML ``generated`` stamp (title + header) -> ``<TIMESTAMP>``
* Markdown report date                    -> ``<DATE>``

Everything else is compared byte for byte. STIX indicator ids are uuid5 of the indicator value
and are already deterministic, so they are not normalised.

Regenerating goldens is a deliberate act::

    UPDATE_GOLDEN=1 pytest tests/test_demo_golden.py

Review the resulting diff in ``tests/golden/`` before committing it.
"""

from __future__ import annotations

import json
import os
import re
import uuid
from collections import Counter
from pathlib import Path

import pytest

from intelscope.cli import main
from intelscope.demo import DEMO_IOCS

GOLDEN_DIR = Path(__file__).parent / "golden"

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_TIMESTAMP = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z"

_NORMALIZERS = [
    (re.compile(r'"generated": "[^"]*"'), '"generated": "<TIMESTAMP>"'),
    (re.compile(r'("(?:created|modified|valid_from)": )"[^"]*"'), r'\1"<TIMESTAMP>"'),
    (re.compile(r"bundle--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
     "bundle--<UUID4>"),
    (re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC"), "<TIMESTAMP>"),
    (re.compile(r"(?<=, )\d{4}-\d{2}-\d{2}(?=, IntelScope)"), "<DATE>"),
]

# (format name, CLI args, golden file). "table" is the CLI default when --format is omitted.
CASES = [
    ("json", ["--format", "json"], "demo.json"),
    ("csv", ["--format", "csv"], "demo.csv"),
    ("stix", ["--format", "stix"], "demo.stix"),
    ("html", ["--format", "html"], "demo.html"),
    ("md", ["--format", "md"], "demo.md"),
    ("table", [], "demo.table.txt"),
]

EXPECTED_VERDICTS = {
    "malicious": 3,
    "suspicious": 1,
    "low": 1,
    "unknown": 1,
    "benign": 2,
}


def normalize(text: str) -> str:
    for pattern, replacement in _NORMALIZERS:
        text = pattern.sub(replacement, text)
    return text


@pytest.fixture
def stable_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin rich's rendering (width, colour) so the table golden does not depend on the host."""
    monkeypatch.setenv("COLUMNS", "120")
    monkeypatch.setenv("NO_COLOR", "1")
    for var in ("FORCE_COLOR", "CLICOLOR_FORCE", "TERM"):
        monkeypatch.delenv(var, raising=False)


def run_demo(capsys, args: list[str]) -> str:
    assert main(["--demo", "-q", *args]) == 0
    return capsys.readouterr().out


@pytest.mark.parametrize(("fmt", "args", "golden"), CASES, ids=[c[0] for c in CASES])
def test_demo_matches_golden(capsys, stable_terminal, fmt, args, golden):
    actual = normalize(run_demo(capsys, args))
    path = GOLDEN_DIR / golden
    if os.environ.get("UPDATE_GOLDEN") == "1":
        GOLDEN_DIR.mkdir(exist_ok=True)
        path.write_text(actual, encoding="utf-8", newline="")
        return
    assert path.exists(), f"missing golden {path}; run with UPDATE_GOLDEN=1 to create it"
    expected = path.read_text(encoding="utf-8")
    assert actual == expected, (
        f"demo output for --format {fmt or 'table'} differs from {golden}. If the change is "
        "intended, regenerate with UPDATE_GOLDEN=1 and review the diff."
    )


def test_normalize_pins_only_volatile_fields():
    raw = (
        '{"generated": "2026-12-04T20:39:29+00:00", "count": 8}\n'
        '      "created": "2026-12-04T20:39:30.032Z",\n'
        '  "id": "bundle--' + str(uuid.uuid4()) + '",\n'
        "<title>IntelScope report · 2026-12-04 20:39 UTC</title>\n"
        "> 8 indicators, 2026-12-04, IntelScope 0.3.0.\n"
        "| 2026-11-22 registered |\n"
    )
    out = normalize(raw)
    assert "2026-12-04T20:39:29" not in out and "<TIMESTAMP>" in out
    assert "20:39:30.032Z" not in out
    assert "bundle--<UUID4>" in out
    assert "2026-12-04 20:39 UTC" not in out
    assert "> 8 indicators, <DATE>, IntelScope" in out
    # Data dates (RDAP, pDNS) are part of the indicator evidence and must survive normalisation.
    assert "2026-11-22 registered" in out


def _verdicts(capsys) -> list[dict]:
    doc = json.loads(run_demo(capsys, ["--format", "json"]))
    assert doc["count"] == len(DEMO_IOCS) == len(doc["results"])
    return doc["results"]


def test_demo_verdict_distribution_is_stable(capsys):
    counts = Counter(r["verdict"] for r in _verdicts(capsys))
    assert dict(counts) == EXPECTED_VERDICTS, (
        "verdict distribution of the offline demo changed; if this is intended, update "
        "EXPECTED_VERDICTS and regenerate the goldens"
    )


def test_demo_stix_is_structurally_valid(capsys):
    bundle = json.loads(run_demo(capsys, ["--format", "stix"]))
    assert bundle["type"] == "bundle"
    assert re.fullmatch(r"bundle--" + _UUID, bundle["id"])
    objects = bundle["objects"]
    assert objects, "bundle has no objects"

    ids = [o["id"] for o in objects]
    assert len(ids) == len(set(ids)), "duplicate object ids in bundle"
    by_id = {o["id"]: o for o in objects}

    for obj in objects:
        assert obj["spec_version"] == "2.1", obj
        assert obj["type"] and isinstance(obj["type"], str), obj
        assert obj["id"].startswith(obj["type"] + "--"), obj
        assert re.fullmatch(re.escape(obj["type"]) + "--" + _UUID, obj["id"]), obj
        if obj["type"] in {"identity", "indicator"}:
            assert re.fullmatch(_TIMESTAMP, obj["created"]), obj
            assert re.fullmatch(_TIMESTAMP, obj["modified"]), obj

    identities = [o for o in objects if o["type"] == "identity"]
    assert len(identities) == 1
    indicators = [o for o in objects if o["type"] == "indicator"]
    for ind in indicators:
        assert ind["created_by_ref"] in by_id, "indicator references a missing identity"
        assert ind["pattern_type"] == "stix"
        assert re.fullmatch(r"\[(ipv4-addr|ipv6-addr|domain-name|url|file):.+\]", ind["pattern"]), ind
        assert re.fullmatch(_TIMESTAMP, ind["valid_from"]), ind
        assert ind["indicator_types"] in (["malicious-activity"], ["anomalous-activity"])
        assert 0 <= ind["confidence"] <= 100

    # Only actionable verdicts become indicators, so the STIX count must agree with the verdicts.
    actionable = EXPECTED_VERDICTS["malicious"] + EXPECTED_VERDICTS["suspicious"]
    assert len(indicators) == actionable

