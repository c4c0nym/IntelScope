"""abuse.ch MalwareBazaar: is this file hash a known malware sample, and of which family?

Uses the same free Auth-Key as URLhaus and ThreatFox (https://auth.abuse.ch/). MalwareBazaar only
collects malware samples, so a hit is strong evidence. Samples are shared by the community, so one
that nobody has tied to a family scores a little lower.
"""

from __future__ import annotations

from typing import Any

from intelscope.models import IOC, IOCType, ProviderResult
from intelscope.providers.base import Provider


def _text(value: Any, limit: int = 120) -> str:
    return " ".join(str(value or "").split())[:limit]


class MalwareBazaar(Provider):
    name = "bazaar"
    label = "MalwareBazaar"
    env_key = "ABUSECH_AUTH_KEY"
    shares_key_with = ("urlhaus", "threatfox")
    note = "The same free abuse.ch key as URLhaus and ThreatFox, so entering it once covers all three."
    supports = frozenset({IOCType.MD5, IOCType.SHA1, IOCType.SHA256})
    rate_limit = (30, 60.0)
    weight = 0.95
    URL = "https://mb-api.abuse.ch/api/v1/"

    def _lookup(self, ioc: IOC) -> ProviderResult:
        resp = self.session.post(self.URL, data={"query": "get_info", "hash": ioc.value},
                                 headers={"Auth-Key": self.api_key}, timeout=self.timeout)
        resp.raise_for_status()
        doc = resp.json()
        status = str(doc.get("query_status") or "")
        if status in ("hash_not_found", "no_results"):
            return self._not_found("not in MalwareBazaar")
        if status != "ok":
            return self._error(f"MalwareBazaar: {status or 'no status'}")
        samples = [s for s in doc.get("data") or [] if isinstance(s, dict)]
        if not samples:
            return self._not_found("not in MalwareBazaar")

        s = samples[0]
        family, kind = _text(s.get("signature")), _text(s.get("file_type"))
        tags = [_text(t, 40) for t in s.get("tags") or [] if isinstance(t, str)]
        parts = [f"malware sample: {family or 'family not named'}" + (f" ({kind})" if kind else "")]
        if s.get("first_seen"):
            parts.append(f"first seen {str(s['first_seen'])[:10]}")
        elif tags:
            parts.append(", ".join(tags[:3]))
        sha256 = str(s.get("sha256_hash") or "")
        return self._result(
            score=90 if family else 75,
            summary=" · ".join(parts),
            data={
                "signature": family,
                "file_name": _text(s.get("file_name")),
                "file_type": kind,
                "tags": tags[:12],
                "first_seen": str(s.get("first_seen") or "")[:10],
                "last_seen": str(s.get("last_seen") or "")[:10],
                "delivery_method": _text(s.get("delivery_method")),
                "sha256": sha256,
                "reference": f"https://bazaar.abuse.ch/sample/{sha256}/" if sha256 else None,
            },
        )
