"""FIRST EPSS: the estimated chance that a CVE is exploited in the next 30 days.

No key needed. Privacy: the CVE id you look up is sent to api.first.org.
"""

from __future__ import annotations

from intelscope.models import IOC, IOCType, ProviderResult
from intelscope.providers.base import Provider


class EPSS(Provider):
    name = "epss"
    label = "EPSS"
    key_required = False
    settable = False
    note = "Exploit prediction score from FIRST. No key."
    supports = frozenset({IOCType.CVE})
    rate_limit = (60, 60.0)
    weight = 0.6
    BASE = "https://api.first.org/data/v1/epss"

    def _lookup(self, ioc: IOC) -> ProviderResult:
        resp = self.session.get(self.BASE, params={"cve": ioc.value}, timeout=self.timeout)
        resp.raise_for_status()
        rows = resp.json()["data"]
        if not rows:
            return self._not_found("no EPSS score")
        chance = float(rows[0]["epss"])
        pct = float(rows[0]["percentile"])
        return self._result(
            score=float(round(chance * 100)),
            summary=f"{chance:.1%} chance of exploitation in 30 days (percentile {pct:.0%})",
            data={"epss": chance, "percentile": pct, "date": rows[0].get("date")},
        )
