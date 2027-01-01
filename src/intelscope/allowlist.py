"""Known-benign filtering so analysts (and API quotas) are not spent on noise."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import unquote, urlsplit, urlunsplit

from intelscope.models import IOC, IOCType

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

DEFAULT_IPS = {
    "8.8.8.8", "8.8.4.4",  # Google Public DNS
    "1.1.1.1", "1.0.0.1",  # Cloudflare DNS
    "9.9.9.9", "149.112.112.112",  # Quad9
    "208.67.222.222", "208.67.220.220",  # OpenDNS
}

# Domain-level entries only. URLs are never allowlisted by host, because attackers
# routinely host payloads on legitimate platforms.
DEFAULT_DOMAINS = {
    "google.com", "gstatic.com", "googleapis.com",
    "microsoft.com", "windowsupdate.com", "office.com", "live.com",
    "apple.com", "icloud.com",
    "mozilla.org", "cloudflare.com",
}


# Hosts where anyone can publish content. They sit under allowlisted vendor domains, but a malicious
# file or phishing page on them is not benign, so they are never allowlisted by default.
USER_CONTENT_HOSTS = {
    "storage.googleapis.com", "drive.google.com", "docs.google.com", "sites.google.com",
    "script.google.com", "firebasestorage.googleapis.com", "onedrive.live.com", "1drv.ms",
    "sharepoint.com", "blob.core.windows.net", "web.core.windows.net", "azurewebsites.net",
    "pages.dev", "workers.dev",
    "drive.usercontent.google.com", "commondatastorage.googleapis.com", "forms.google.com",
    "forms.office.com", "forms.microsoft.com", "sway.office.com",
}


# Names that only exist inside an organisation: looking them up tells a third party who was hit.
INTERNAL_SUFFIXES = ("local", "localdomain", "localhost", "internal", "intranet", "lan", "corp", "home.arpa")
_EMAIL_IN_URL = re.compile(r"[a-z0-9._%+=-]+@[a-z0-9.-]+\.[a-z]{2,}", re.I)


def is_internal_host(host: str) -> bool:
    host = host.lower().rstrip(".")
    try:
        return not ipaddress.ip_address(host).is_global
    except ValueError:
        return "." not in host or any(_under(host, suffix) for suffix in INTERNAL_SUFFIXES)


def outbound(ioc: IOC) -> IOC:
    """The form that may be sent to a third party: a URL loses every part that holds an e-mail address."""
    if ioc.type is not IOCType.URL:
        return ioc

    def private(text: str) -> bool:
        return bool(_EMAIL_IN_URL.search(unquote(unquote(text))))

    parts = urlsplit(ioc.value)
    netloc = parts.netloc.rpartition("@")[2] if private(parts.netloc) else parts.netloc
    path = parts.path.split("/")
    cut = next((n for n, segment in enumerate(path) if private(segment)), None)
    if cut is not None:
        path = path[:cut] + [""]
    query = "" if private(parts.query) else parts.query
    fragment = "" if private(parts.fragment) else parts.fragment
    value = urlunsplit((parts.scheme, netloc, "/".join(path), query, fragment))
    return ioc if value == ioc.value else IOC(value, ioc.type, ioc.original)


def _under(domain: str, parent: str) -> bool:
    return domain == parent or domain.endswith("." + parent)


class Allowlist:
    def __init__(
        self,
        ips: Iterable[str] = (),
        networks: Iterable[IPNetwork] = (),
        domains: Iterable[str] = (),
        skip_reserved: bool = True,
    ) -> None:
        self.ips = {str(ipaddress.ip_address(ip)) for ip in ips}
        self.networks = list(networks)
        self.domains = {d.lower().rstrip(".") for d in domains}
        self.skip_reserved = skip_reserved

    @classmethod
    def from_lines(cls, lines: Iterable[str], **kwargs) -> Allowlist:
        ips, networks, domains = [], [], []
        for line in lines:
            entry = line.split("#", 1)[0].strip()
            if not entry:
                continue
            try:
                if "/" in entry:
                    networks.append(ipaddress.ip_network(entry, strict=False))
                else:
                    ips.append(str(ipaddress.ip_address(entry)))
            except ValueError:
                domains.append(entry)
        return cls(ips, networks, domains, **kwargs)

    def merge(self, other: Allowlist) -> Allowlist:
        return Allowlist(
            self.ips | other.ips,
            self.networks + other.networks,
            self.domains | other.domains,
            skip_reserved=self.skip_reserved,
        )

    def match(self, ioc: IOC) -> str | None:
        """Return why the IOC is allowlisted, or None."""
        if ioc.type.is_ip:
            ip = ipaddress.ip_address(ioc.value)
            if self.skip_reserved and not ip.is_global:
                return "non-routable / reserved address"
            if ioc.value in self.ips:
                return "allowlisted IP"
            if any(ip in net for net in self.networks):
                return "allowlisted network"
        elif ioc.type is IOCType.URL:
            if self.skip_reserved and is_internal_host(urlsplit(ioc.value).hostname or ""):
                return "internal address"
        elif ioc.type is IOCType.DOMAIN:
            if self.skip_reserved and is_internal_host(ioc.value):
                return "internal name"
            if any(_under(ioc.value, host) for host in USER_CONTENT_HOSTS):
                return None
            for entry in self.domains:
                if _under(ioc.value, entry):
                    return f"allowlisted domain ({entry})"
        return None


def load_allowlist(
    extra_file: str | Path | None = None,
    include_defaults: bool = True,
    skip_reserved: bool = True,
) -> Allowlist:
    base = Allowlist(
        DEFAULT_IPS if include_defaults else (),
        (),
        DEFAULT_DOMAINS if include_defaults else (),
        skip_reserved=skip_reserved,
    )
    if extra_file:
        text = Path(extra_file).read_text(encoding="utf-8")
        base = base.merge(Allowlist.from_lines(text.splitlines()))
    return base
