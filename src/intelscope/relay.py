"""Make the dashboard's lookups for it, for sources that refuse calls from web pages.

`intelscope serve` offers this to the page it serves, so VirusTotal, AbuseIPDB and Censys work without
the Cloudflare Worker that a dashboard opened as a file needs. It follows the rules of that Worker
(RELAY_CODE in dashboard.html): https only, a fixed list of hosts, and redirects checked one by one.
Nothing is stored or logged; the keys come from the page and go only to the listed host.
"""

from __future__ import annotations

import ipaddress
from typing import Any
from urllib.parse import SplitResult, urljoin, urlsplit

import requests

from intelscope import __version__

# Same list as ALLOW in the Worker; tests/test_relay.py keeps the two equal.
ALLOWED_HOSTS = frozenset({
    "www.virustotal.com", "api.abuseipdb.com", "urlhaus-api.abuse.ch", "threatfox-api.abuse.ch",
    "mb-api.abuse.ch", "api.greynoise.io", "internetdb.shodan.io", "api.platform.censys.io",
    "search.censys.io", "urlscan.io", "rdap.org", "api.mnemonic.no", "stat.ripe.net", "www.spamhaus.org",
    "api.first.org", "raw.githubusercontent.com",
})
MAX_ANSWER = 20 * 1024 * 1024
MAX_HOPS = 5
_REDIRECTS = frozenset({301, 302, 303, 307, 308})
# Set by the connection itself, or able to point the request somewhere else.
_DROP_HEADERS = frozenset({
    "host", "origin", "referer", "cookie", "connection", "content-length", "transfer-encoding",
    "accept-encoding", "te", "upgrade", "expect", "proxy-authorization", "forwarded",
})


class RelayError(Exception):
    def __init__(self, message: str, code: int = 400) -> None:
        super().__init__(message)
        self.code = code


def _split(url: str) -> SplitResult:
    """Parse an address and refuse anything but plain https on the standard port."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise RelayError("bad url") from None
    if parts.scheme != "https" or not parts.hostname or port not in (None, 443) or "@" in parts.netloc:
        raise RelayError("host not allowed", 403)
    return parts


def _is_public_name(host: str) -> bool:
    """A registry is a named host on the internet, never an address or a name on this network."""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return "." in host and not host.endswith((".local", ".localhost", ".internal"))
    return False


def _read(response: Any) -> str:
    body = bytearray()
    for chunk in response.iter_content(64 * 1024):
        body += chunk
        if len(body) > MAX_ANSWER:
            raise RelayError("the answer is too large", 502)
    return body.decode("utf-8", errors="replace")


def _headers(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict) or not all(isinstance(x, str) for pair in raw.items() for x in pair):
        raise RelayError("headers must be text")
    return {k: v for k, v in raw.items() if k.lower() not in _DROP_HEADERS}


def forward(doc: dict[str, Any], session: Any = None) -> dict[str, Any]:
    """Send one lookup and return the source's own answer: {"status", "type", "body"}."""
    url, method, body = doc.get("url"), doc.get("method", "GET"), doc.get("body")
    if not isinstance(url, str) or method not in ("GET", "POST") or not isinstance(body, (str, type(None))):
        raise RelayError('expected {"url": "https://...", "method": "GET" or "POST"}')
    start = _split(url)
    if start.hostname not in ALLOWED_HOSTS:
        raise RelayError("host not allowed", 403)
    headers = _headers(doc.get("headers") or {})
    seconds = doc.get("timeout")
    timeout = min(120.0, max(5.0, float(seconds))) if isinstance(seconds, (int, float)) else 20.0

    own = session is None
    session = session or requests.Session()
    try:
        session.headers["User-Agent"] = f"intelscope/{__version__}"
        data = body.encode() if body is not None and method == "POST" else None
        for _ in range(MAX_HOPS + 1):
            with session.request(method, url, headers=headers, data=data, timeout=timeout,
                                 allow_redirects=False, stream=True) as r:
                if r.status_code not in _REDIRECTS:
                    kind = r.headers.get("Content-Type", "")
                    return {"status": r.status_code, "type": kind, "body": _read(r)}
                url = urljoin(url, r.headers.get("Location", ""))
            # Keys only ever go to the host they were meant for. rdap.org sends you on to the domain's
            # registry, so that one may leave the list, but without any of the page's headers.
            host = _split(url).hostname or ""
            registry = start.hostname == "rdap.org" and _is_public_name(host)
            if method != "GET" or not (host in ALLOWED_HOSTS or registry):
                raise RelayError("redirect not allowed", 403)
            if host != start.hostname:
                headers = {"Accept": "application/rdap+json, application/json"}
        raise RelayError("too many redirects", 502)
    except (requests.RequestException, UnicodeError) as exc:
        # The class only: a full message can hold the address, and so the indicator.
        raise RelayError(f"network error ({exc.__class__.__name__})", 502) from exc
    finally:
        if own:
            session.close()
