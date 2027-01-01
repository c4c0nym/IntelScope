"""A STIX 2.1 bundle shaped for OpenCTI: observables, indicators, relationships and context.

Import it in OpenCTI under Data > Import. For every indicator it creates what you would
otherwise add by hand:

* the **observable** (IPv4-Addr, IPv6-Addr, Domain-Name, Url, StixFile) with the standard STIX
  identifier, so it merges with observables that already exist;
* the **indicator** with a STIX pattern, ``x_opencti_score`` and the main observable type, linked
  to the observable with ``based-on``;
* **relationships** from the enrichment: IP ``belongs-to`` AS, IP ``located-at`` Country, domain
  ``resolves-to`` IP, indicator ``indicates`` Malware;
* **context**: labels, TLP marking, author, external references and one Report that holds it all.

Rules: benign and allowlisted results are skipped; every object is deterministic (same input, same
ids), so a second import updates instead of duplicating; an enrichment relationship is only created
from a value a source actually returned. Written against the public STIX 2.1 and OpenCTI import
format and not yet run against a live platform.
"""

from __future__ import annotations

import ipaddress
import json
import re
import uuid
from collections.abc import Iterable, Sequence
from datetime import datetime, timezone
from typing import Any

from intelscope import __version__
from intelscope.countries import country_name
from intelscope.export import (
    OPENCTI_TYPES,
    STIX_NAMESPACE,
    _stix_time,
    indicator_id,
    opencti_extensions,
    pattern_for,
)

SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")  # STIX 2.1 SCO id namespace
ACTIONABLE = ("malicious", "suspicious")
MAX_RELATED = 10
PDNS_SHARED = 10
MAX_LABELS = 10
CONFIDENCE = {"low": 25, "medium": 50, "high": 75}

_MARKING_CREATED = "2017-01-20T00:00:00.000Z"
_STD_TLP = {
    "CLEAR": ("613f2e26-407d-48c7-9eca-b8e91df99dc9", "white"),
    "GREEN": ("34098fce-860f-48ae-8e50-ebd3cc5e41da", "green"),
    "AMBER": ("f88d31f6-486f-44da-b317-01333bde0b82", "amber"),
    "RED": ("5e57c739-391a-4eb3-b6be-7d15ca92d5ed", "red"),
}
_HASH_KEY = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_LABEL = re.compile(r"[^a-z0-9._:+-]+")


def _uuid5(kind: str, key: str) -> str:
    return f"{kind}--{uuid.uuid5(STIX_NAMESPACE, kind + '|' + key)}"


def _sco_id(kind: str, contributing: dict[str, Any]) -> str:
    """Standard STIX 2.1 id for a cyber observable: UUIDv5 of the canonical id-contributing properties."""
    canonical = json.dumps(contributing, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return f"{kind}--{uuid.uuid5(SCO_NAMESPACE, canonical)}"


def marking(tlp: str) -> dict[str, Any]:
    """The marking-definition object for a TLP 2.0 level (CLEAR, GREEN, AMBER, AMBER+STRICT, RED)."""
    name = f"TLP:{tlp}"
    extra = {"x_opencti_definition_type": "TLP", "x_opencti_definition": name}
    if tlp in _STD_TLP:
        ident, colour = _STD_TLP[tlp]
        return {
            "type": "marking-definition",
            "spec_version": "2.1",
            "id": f"marking-definition--{ident}",
            "created": _MARKING_CREATED,
            "definition_type": "tlp",
            "name": name,
            "definition": {"tlp": colour},
            **extra,
        }
    return {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": _uuid5("marking-definition", name),
        "created": _MARKING_CREATED,
        "definition_type": "statement",
        "name": name,
        "definition": {"statement": name},
        **extra,
    }


def _tlp(value: str | None) -> str:
    from intelscope.tracker import normalize_tlp

    return normalize_tlp(value)


def _label(text: Any) -> str | None:
    clean = _LABEL.sub("-", str(text).strip().lower()).strip("-")[:40]
    return clean or None


def _data(finding: dict[str, Any], provider: str) -> dict[str, Any]:
    src = (finding.get("sources") or {}).get(provider) or {}
    return src.get("data") or {} if src.get("ok", True) else {}


def _valid_ip(text: Any) -> str | None:
    try:
        return str(ipaddress.ip_address(str(text).strip()))
    except ValueError:
        return None


class _Bundle:
    def __init__(self, now: datetime, author_id: str) -> None:
        self.ts = _stix_time(now)
        self.author_id = author_id
        self.objects: dict[str, dict[str, Any]] = {}

    def add(self, obj: dict[str, Any]) -> str:
        have = self.objects.get(obj["id"])
        if have is None:
            self.objects[obj["id"]] = obj
        else:  # same object seen twice: keep the first (the strictest label), merge labels and context
            more = obj.get("description", "")
            if obj["type"] == "indicator" and more and more not in have.get("description", ""):
                have["description"] = " | ".join(x for x in (have.get("description"), more) if x)[:2000]
            for key in ("labels", "x_opencti_labels"):
                if key in obj:
                    have[key] = sorted(set(have.get(key, [])) | set(obj[key]))
        return obj["id"]

    def rel(self, kind: str, src: str, dst: str, marks: list[str], note: str = "") -> None:
        obj = {
            "type": "relationship",
            "spec_version": "2.1",
            "id": _uuid5("relationship", f"{kind}|{src}|{dst}"),
            "created_by_ref": self.author_id,
            "created": self.ts,
            "modified": self.ts,
            "relationship_type": kind,
            "source_ref": src,
            "target_ref": dst,
            "object_marking_refs": marks,
        }
        if note:
            obj["description"] = note
        self.add(obj)


def _observable(ioc_type: str, value: str, marks: list[str], ts: str, author: str) -> dict[str, Any]:
    if ioc_type in _HASH_KEY:
        key = _HASH_KEY[ioc_type]
        obj = {"type": "file", "id": _sco_id("file", {"hashes": {key: value}}), "hashes": {key: value}}
    else:
        kind = _SCO_KIND[ioc_type]
        obj = {"type": kind, "id": _sco_id(kind, {"value": value}), "value": value}
    obj["spec_version"] = "2.1"
    obj["object_marking_refs"] = marks
    obj["x_opencti_created_by_ref"] = author
    return obj


_SCO_KIND = {
    "ipv4": "ipv4-addr", "ipv6": "ipv6-addr", "domain": "domain-name", "url": "url", "email": "email-addr",
}
_TLP_ORDER = ["CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED"]


def _enrichment(f: dict[str, Any]) -> dict[str, Any]:
    """Facts the sources returned, in one place: AS, country, malware families, labels, links, DNS."""
    ioc_type, value = f["type"], f["ioc"]
    asn = _data(f, "asn")
    vt, abuse = _data(f, "virustotal"), _data(f, "abuseipdb")
    out: dict[str, Any] = {
        "asn": None,
        "country": None,
        "malware": [],
        "labels": [],
        "refs": [],
        "resolves": [],
    }
    if ioc_type in ("ipv4", "ipv6"):
        number = asn.get("asn") or vt.get("asn")
        holder = asn.get("holder") or vt.get("as_owner") or ""
        if isinstance(number, (int, str)) and str(number).isdigit():
            out["asn"] = (int(number), str(holder)[:120])
        for code in (abuse.get("country"), vt.get("country"), asn.get("country")):
            if country_name(code):
                out["country"] = str(code).upper()
                break
    tf, uh, mb = _data(f, "threatfox"), _data(f, "urlhaus"), _data(f, "bazaar")
    families = [*(tf.get("malware") or []), *(x["signature"] for x in (uh, mb) if x.get("signature"))]
    out["malware"] = [
        m for m in dict.fromkeys(str(x).strip() for x in families) if m and m.lower() != "unknown family"
    ][:5]
    out["labels"] = [
        lab
        for lab in dict.fromkeys(
            _label(x)
            for x in [
                *(tf.get("tags") or []),
                *(tf.get("threat_types") or []),
                *(uh.get("tags") or []),
                *([uh["threat"]] if isinstance(uh.get("threat"), str) else []),
                *(mb.get("tags") or []),
            ]
        )
        if lab
    ][:MAX_LABELS]
    links = (("ThreatFox", tf), ("URLhaus", uh), ("MalwareBazaar", mb))
    for name, url in ((label, found.get("reference")) for label, found in links):
        if isinstance(url, str) and url.startswith("https://"):
            out["refs"].append({"source_name": name, "url": url})
    if (f.get("sources") or {}).get("virustotal", {}).get("found") and ioc_type != "url":
        path = {"ipv4": "ip-address", "ipv6": "ip-address", "domain": "domain"}.get(ioc_type, "file")
        out["refs"].append(
            {"source_name": "VirusTotal", "url": f"https://www.virustotal.com/gui/{path}/{value}"}
        )
    pdns = _data(f, "pdns")
    # an address or name with many records is shared infrastructure: linking it would only add noise
    shared = isinstance(pdns.get("distinct"), int) and pdns["distinct"] > PDNS_SHARED
    for raw in [] if shared else (pdns.get("examples") or [])[:MAX_RELATED]:
        if ioc_type == "domain" and _valid_ip(raw):
            out["resolves"].append(("ip", _valid_ip(raw)))
        elif ioc_type in ("ipv4", "ipv6") and isinstance(raw, str) and _DOMAIN.match(raw.strip().lower()):
            out["resolves"].append(("domain", raw.strip().lower()))
    return out


def to_opencti(
    findings: Sequence[dict[str, Any]],
    *,
    tlp: str | None = None,
    report_name: str | None = None,
    related: bool = True,
    meta: dict[str, str] | None = None,
    now: datetime | None = None,
) -> str:
    """Build the bundle from results in ``EnrichedIOC.to_dict()`` form.

    A finding may also carry ``tlp``, ``confidence`` (low/medium/high), ``context``, ``source`` and
    ``date``: tracker rows do, and those override the defaults for that indicator. ``meta`` gives
    the same keys for every finding that does not have its own.
    """
    now = now or datetime.now(timezone.utc)
    default_tlp = _tlp(tlp)
    author = {
        "type": "identity",
        "spec_version": "2.1",
        "id": _uuid5("identity", "intelscope"),
        "created": _stix_time(now),
        "modified": _stix_time(now),
        "name": "IntelScope",
        "identity_class": "system",
        "description": f"IntelScope {__version__}",
    }
    b = _Bundle(now, author["id"])
    b.add(author)
    markings: dict[str, dict[str, Any]] = {}
    report_refs: list[str] = []

    def mark(level: str) -> list[str]:
        m = markings.setdefault(level, marking(level))
        return [m["id"]]

    # The same indicator from two sources is one object: it is only revoked when no row still follows it.
    live = {(f["type"], f["ioc"]) for f in findings
            if (f.get("status") or "active") == "active" and not f.get("observable_only")}
    # Strictest label first: a shared object is created once, so it must get the highest TLP of its rows.
    rank = {level: n for n, level in enumerate(_TLP_ORDER)}
    for original in sorted(findings, key=lambda f: -rank[_tlp(f["tlp"]) if f.get("tlp") else default_tlp]):
        if (original.get("status") or "active") != "active" and (original["type"], original["ioc"]) in live:
            continue
        f = dict(original)
        for key, val in (meta or {}).items():
            if val and not f.get(key):
                f[key] = val
        verdict, status = f.get("verdict") or "", f.get("status") or "active"
        if verdict == "benign" or f.get("allowlisted") or f["type"] not in (*OPENCTI_TYPES, "cve"):
            continue
        level = _tlp(f["tlp"]) if f.get("tlp") else default_tlp
        marks = mark(level)
        value, ioc_type = f["ioc"], f["type"]
        who = author["id"]
        if f.get("source"):  # a tracker row names its source: that organisation is the author
            org = {
                "type": "identity",
                "spec_version": "2.1",
                "id": _uuid5("identity", "source|" + f["source"]),
                "created": b.ts,
                "modified": b.ts,
                "name": f["source"][:200],
                "identity_class": "organization",
            }
            who = b.add(org)
        info = _enrichment(f)
        labels = list(
            dict.fromkeys([
                f"intelscope:{verdict}" if verdict else "intelscope:tracked",
                *(["intelscope:false-positive"] if status == "false-positive" else []),
                *info["labels"],
            ])
        )
        if ioc_type == "cve":  # a vulnerability object, not an observable or indicator
            text = " | ".join(x for x in (f.get("context"), "; ".join(f.get("reasons") or [])) if x)
            report_refs.append(b.add({
                "type": "vulnerability",
                "spec_version": "2.1",
                "id": _uuid5("vulnerability", "vulnerability|" + value.lower()),
                "created_by_ref": who,
                "created": b.ts,
                "modified": b.ts,
                "name": value,
                "description": text[:2000],
                "labels": labels,
                "object_marking_refs": marks,
                "external_references": [{"source_name": "cve", "external_id": value}],
            }))
            continue
        obs = _observable(ioc_type, value, marks, b.ts, who)
        obs["x_opencti_labels"] = labels
        score = f.get("score")
        if isinstance(score, int):
            obs["x_opencti_score"] = score
        obs_id = b.add(obs)
        refs = [obs_id]

        if (verdict in ACTIONABLE or not verdict) and not f.get("observable_only"):
            reasons = "; ".join(f.get("reasons") or [])
            description = " | ".join(x for x in (f.get("context"), reasons) if x)
            ind: dict[str, Any] = {
                "type": "indicator",
                "spec_version": "2.1",
                "id": indicator_id(ioc_type, value),
                "created_by_ref": who,
                "created": b.ts,
                "modified": b.ts,
                "name": value,
                "description": description[:2000],
                "indicator_types": [
                    "malicious-activity" if verdict != "suspicious" else "anomalous-activity"
                ],
                "pattern": pattern_for(ioc_type, value),
                "pattern_type": "stix",
                "pattern_version": "2.1",
                "valid_from": (f["date"] + "T00:00:00.000Z") if f.get("date") else b.ts,
                "labels": labels,
                "object_marking_refs": marks,
                "x_opencti_main_observable_type": OPENCTI_TYPES[ioc_type],
                "extensions": opencti_extensions(ioc_type, score, create_observables=False),
            }
            if status != "active":  # tells a platform that already has this indicator to stop using it
                ind["revoked"] = True
            if f.get("confidence") in CONFIDENCE:
                ind["confidence"] = CONFIDENCE[f["confidence"]]
            if isinstance(score, int):
                ind["x_opencti_score"] = score
            if info["refs"]:
                ind["external_references"] = info["refs"]
            ind_id = b.add(ind)
            refs.append(ind_id)
            b.rel("based-on", ind_id, obs_id, marks)
            if related and status != "false-positive":
                for name in info["malware"]:
                    mal = {
                        "type": "malware",
                        "spec_version": "2.1",
                        "id": _uuid5("malware", name.lower()),
                        "created_by_ref": who,
                        "created": b.ts,
                        "modified": b.ts,
                        "name": name[:120],
                        "is_family": True,
                        "object_marking_refs": marks,
                    }
                    mal_id = b.add(mal)
                    refs.append(mal_id)
                    b.rel("indicates", ind_id, mal_id, marks)

        if related:
            if info["asn"]:
                number, holder = info["asn"]
                as_obj = {
                    "type": "autonomous-system",
                    "spec_version": "2.1",
                    "id": _sco_id("autonomous-system", {"number": number}),
                    "number": number,
                    "object_marking_refs": marks,
                }
                if holder:
                    as_obj["name"] = holder
                as_id = b.add(as_obj)
                refs.append(as_id)
                b.rel("belongs-to", obs_id, as_id, marks)
            if info["country"]:
                loc = {
                    "type": "location",
                    "spec_version": "2.1",
                    "id": _uuid5("location", "country|" + info["country"]),
                    "created_by_ref": who,
                    "created": b.ts,
                    "modified": b.ts,
                    "name": country_name(info["country"]),
                    "country": info["country"],
                    "x_opencti_location_type": "Country",
                }
                loc_id = b.add(loc)
                refs.append(loc_id)
                b.rel("located-at", obs_id, loc_id, marks)
            if verdict in ACTIONABLE or not verdict:
                for kind, other in info["resolves"]:
                    o = _observable(
                        "ipv4" if kind == "ip" and ":" not in other else "ipv6" if kind == "ip" else "domain",
                        other,
                        marks,
                        b.ts,
                        who,
                    )
                    o_id = b.add(o)
                    refs.append(o_id)
                    dom, ip = (obs_id, o_id) if ioc_type == "domain" else (o_id, obs_id)
                    b.rel("resolves-to", dom, ip, marks, "from passive DNS")
        report_refs += refs

    for m in markings.values():
        b.add(m)
    stamp = now.strftime("%Y-%m-%d")
    name = report_name or f"IntelScope triage {stamp}"
    if report_refs:
        rels = [o["id"] for o in b.objects.values() if o["type"] == "relationship"]
        report = {
            "type": "report",
            "spec_version": "2.1",
            "id": _uuid5("report", name + stamp),
            "created_by_ref": author["id"],
            "created": b.ts,
            "modified": b.ts,
            "name": name,
            "published": b.ts,
            "report_types": ["internal-report"],
            "object_refs": sorted(set(report_refs) | set(rels)),
            "object_marking_refs": [markings[max(markings, key=_TLP_ORDER.index)]["id"]],
        }
        b.add(report)
    ordered = sorted(
        b.objects.values(),
        key=lambda o: (o["type"] not in ("marking-definition", "identity"), o["type"], o["id"]),
    )
    bundle = {"type": "bundle", "id": _uuid5("bundle", "|".join(sorted(b.objects))), "objects": ordered}
    return json.dumps(bundle, indent=2, ensure_ascii=False) + "\n"


def findings_from_items(items: Iterable[Any]) -> list[dict[str, Any]]:
    return [i.to_dict() for i in items]


def findings_from_tracker(rows: Iterable[Any]) -> list[dict[str, Any]]:
    """Tracker rows become findings that keep their TLP, confidence, context, source and date."""
    out = []
    for r in rows:
        out.append(
            {
                "ioc": r.ioc,
                "type": r.type,
                "verdict": r.verdict if r.verdict in ("malicious", "suspicious") else "",
                "score": r.score,
                "reasons": [],
                "sources": {},
                "tlp": r.tlp,
                "confidence": r.confidence,
                "context": r.context,
                "source": r.source,
                "date": r.date,
                "status": r.status,
            }
        )
    return out
