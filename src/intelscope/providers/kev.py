"""CISA Known Exploited Vulnerabilities: is this CVE being used in attacks?

The whole catalogue is downloaded once and searched locally, so the CVE you ask about is not sent
anywhere. CISA's GitHub mirror is used because it also allows the browser dashboard to read it.
"""

from __future__ import annotations

import threading
from typing import Any

from intelscope.models import IOC, IOCType, ProviderResult
from intelscope.providers.base import Provider


class KEV(Provider):
    name = "kev"
    label = "CISA KEV"
    key_required = False
    settable = False
    note = "Known exploited vulnerabilities. No key; the catalogue is searched locally."
    supports = frozenset({IOCType.CVE})
    rate_limit = (600, 60.0)
    weight = 1.0
    URL = ("https://raw.githubusercontent.com/cisagov/kev-data/develop/"
           "known_exploited_vulnerabilities.json")

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._catalog: dict[str, dict[str, Any]] | None = None
        self._lock = threading.Lock()

    def _load(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            if self._catalog is None:
                resp = self.session.get(self.URL, timeout=self.timeout)
                resp.raise_for_status()
                rows = resp.json()["vulnerabilities"]
                if not rows:
                    raise ValueError("empty catalogue")
                self._catalog = {r["cveID"]: r for r in rows}
            return self._catalog

    def _lookup(self, ioc: IOC) -> ProviderResult:
        row = self._load().get(ioc.value)
        if not row:
            return self._not_found("not in the known-exploited catalogue")
        ransomware = row.get("knownRansomwareCampaignUse") == "Known"
        parts = [f"exploited in the wild: {row.get('vendorProject', '')} {row.get('product', '')}".strip(),
                 f"added {row.get('dateAdded', '?')}"]
        if ransomware:
            parts.append("used by ransomware")
        return self._result(
            score=95.0 if ransomware else 90.0,
            summary=" \u00b7 ".join(parts),
            data={"vendor": row.get("vendorProject"), "product": row.get("product"),
                  "name": row.get("vulnerabilityName"), "added": row.get("dateAdded"),
                  "due": row.get("dueDate"), "ransomware": ransomware,
                  "description": str(row.get("shortDescription") or "")[:500]},
        )
