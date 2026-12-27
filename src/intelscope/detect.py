"""Refang and classify raw indicator strings."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from collections import Counter
from collections.abc import Iterable
from urllib.parse import urlsplit

import idna

from intelscope.models import IOC, IOCType

_REFANG_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\[\s*\\?\.\s*\]|\(\s*\\?\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)", re.I), "."),
    (re.compile(r"\[\s*:\s*//\s*\]"), "://"),
    (re.compile(r"\[\s*(::?)\s*\]"), r"\1"),
    (re.compile(r"\[/\]"), "/"),
    (re.compile(r"^h(?:xx|\*\*)p(s?)(?=\[?:)", re.I), r"http\1"),
    (re.compile(r"^fxp(?=\[?:)", re.I), "ftp"),
]

_ESCAPED = re.compile(r"\\(?=[\[\](){}])")
_ESCAPED_DOT = re.compile(r"(\d)\\\.(?=\d)")
_DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)"
    r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+"
    r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$"
)
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
# Extensions that look like a TLD to a regex but are not one: "invoice.exe" is a file, not a domain.
# Only unambiguous ones: .zip, .mov, .sh, .py and the like are real TLDs and stay valid.
_NOT_TLDS = frozenset({
    "exe", "dll", "sys", "msi", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "wsf", "jar", "lnk", "scr",
    "docx", "docm", "doc", "xls", "xlsx", "xlsm", "ppt", "pptx", "pdf", "rtf", "txt", "log", "tmp", "dat",
    "bin", "iso", "img", "7z", "rar", "gz", "tgz", "png", "jpg", "jpeg", "gif", "bmp", "svg", "js", "json",
    "xml", "csv", "html", "htm", "php", "asp", "aspx", "jsp", "cfg", "ini", "yml", "yaml", "md", "css",
})
_HASH_TYPES = {32: IOCType.MD5, 40: IOCType.SHA1, 64: IOCType.SHA256}
_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)
_TOKEN_SPLIT = re.compile(r"[\s,;|]+")
# Bullets, list numbering and stray punctuation pasted along with indicators are not indicators.
_JUNK_TOKEN = re.compile(r"^(?:[\W_]+|\d{1,3}[.)])$")
_CURLY = "“”„‘’«»"
_LEADING = "([{<\"'`*" + _CURLY
_TRAILING = ")]}>\"'`*,;.!?…" + _CURLY
_URL_TRAILING = "\"'`*,;.!…" + _CURLY
_CLOSERS = {")": "(", "]": "[", "}": "{", ">": "<"}
_HOST_PART = re.compile(r"^([a-z][a-z0-9+.-]*://(?:[^/?#@]*@)?)?([^/?#:@\[\]]+)(.*)$", re.I | re.S)
_CVE_RE = re.compile(r"^cve-\d{4}-\d{4,7}$", re.I)
_AT_RE = re.compile(r"\[\s*(?:@|at)\s*\]|\(\s*(?:@|at)\s*\)|\{\s*(?:@|at)\s*\}", re.I)
_LOCAL_RE = re.compile(r"^[a-z0-9._%+=-]{1,64}$", re.I)
_INLINE_COMMENT = re.compile(r"\s#")
# "[2001:db8::1]:443", after the leading bracket may already have been trimmed off.
_BRACKET_PORT = re.compile(r"^\[?([0-9a-fA-F.]*:[0-9a-fA-F.]*:[0-9a-fA-F:.]*)\]:(\d{1,5})$")


def refang(value: str) -> str:
    """Undo common defanging, e.g. ``hxxps://evil[.]com`` -> ``https://evil.com``."""
    value = value.strip().strip("\"'<>")
    value = _ESCAPED.sub("", value)  # Markdown-escaped defanging: 127\[.\]0\[.\]0\[.\]1
    value = _ESCAPED_DOT.sub(r"\1.", value)
    for pattern, replacement in _REFANG_RULES:
        value = pattern.sub(replacement, value)
    return value


def _trim(value: str) -> str:
    """Drop quotes, brackets and sentence punctuation after an indicator: 1.2.3.4). or "evil.test",

    A URL loses the full stop of its sentence, and a closing bracket only when that bracket opened
    outside the URL. A trailing colon stays, because an IPv6 address may end with one.
    """
    if not _SCHEME_RE.match(value):
        return value.rstrip(_TRAILING)
    count = Counter(value)
    end = len(value)
    while end:
        last = value[end - 1]
        opener = _CLOSERS.get(last)
        if not (count[last] > count[opener] if opener else last in _URL_TRAILING):
            break
        count[last] -= 1
        end -= 1
    return value[:end]


def _drop_port(value: str) -> str:
    """198.51.100.23:443 and evil.test:8080 name a host; IPv6 (several colons) is left alone."""
    bracketed = _BRACKET_PORT.match(value)
    if bracketed and 0 < int(bracketed[2]) < 65536:
        return bracketed[1]
    if value.count(":") == 1 and not _SCHEME_RE.match(value):
        host, _, port = value.partition(":")
        if port.isdigit() and 0 < int(port) < 65536:
            return host
    return value


def _ascii_host(value: str) -> str:
    """"аpple.com" with a Cyrillic а -> "xn--pple-43d.com", the form every source knows it by.

    Works on a bare host and on a URL. Only letters, digits and marks are converted, so stray
    punctuation never turns into an indicator.
    """
    m = _HOST_PART.match(value)
    if not m or m[2].isascii():
        return value
    host = m[2]
    if not all(c in "._-" or unicodedata.category(c)[0] in "LMN" for c in host):
        return value
    try:
        return (m[1] or "") + idna.encode(host, uts46=True).decode("ascii") + m[3]
    except idna.IDNAError:
        return value


def _is_domain(host: str) -> bool:
    return bool(_DOMAIN_RE.match(host)) and host.rsplit(".", 1)[1] not in _NOT_TLDS


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _schemeless_url(value: str) -> str | None:
    """"evil.test/path" as reports write it -> "http://evil.test/path". CIDR ranges are not URLs."""
    host, slash, path = value.partition("/")
    if not slash:
        return None
    host = _drop_port(host)
    if _is_ip(host):
        if ":" in host or _is_ip(path) or (path.isdigit() and int(path) <= 32):
            return None
    elif not _is_domain(host.lower().rstrip(".")):
        return None
    return "http://" + value


def _url(value: str, original: str) -> IOC | None:
    try:
        parts = urlsplit(value)
        usable = parts.scheme.lower() in ("http", "https") and bool(parts.hostname)
    except ValueError:  # "http://[abc]/": one bad value must not abort the whole list
        return None
    return IOC(value, IOCType.URL, original) if usable else None


def _email(value: str, original: str) -> IOC | None:
    """"bad[at]evil[.]test" or "mailto:bad@evil.test" -> "bad@evil.test"."""
    value = _AT_RE.sub("@", value)
    if value[:7].lower() == "mailto:":
        value = value[7:]
    local, at, host = value.partition("@")
    if not at or not _LOCAL_RE.match(local):
        return None
    host = _ascii_host(host).lower().rstrip(".")
    return IOC(f"{local.lower()}@{host}", IOCType.EMAIL, original) if _is_domain(host) else None


def classify(raw: str) -> IOC | None:
    """Return a normalised IOC, or None if the string is not a supported indicator."""
    original = raw.strip()
    value = _ascii_host(_drop_port(_trim(refang(original.lstrip(_LEADING)).lstrip(_LEADING))))
    if not value:
        return None

    if _SCHEME_RE.match(value):
        return _url(value, original)

    if _CVE_RE.match(value):
        return IOC(value.upper(), IOCType.CVE, original)
    email = _email(value, original)
    if email:
        return email

    try:
        ip = ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        pass
    else:
        kind = IOCType.IPV4 if ip.version == 4 else IOCType.IPV6
        return IOC(str(ip), kind, original)

    if len(value) in _HASH_TYPES and _HEX_RE.match(value):
        return IOC(value.lower(), _HASH_TYPES[len(value)], original)

    host = value.lower().rstrip(".")
    if _is_domain(host):
        return IOC(host, IOCType.DOMAIN, original)
    url = _schemeless_url(value)
    return _url(url, original) if url else None


def parse_iocs(lines: Iterable[str]) -> tuple[list[IOC], list[str]]:
    """Parse free-form lines into unique IOCs (input order kept) plus rejected tokens.

    Blank lines and ``#`` comments are ignored; several indicators may share a line
    when separated by whitespace, commas or semicolons.
    """
    seen: set[tuple[IOCType, str]] = set()
    iocs: list[IOC] = []
    rejected: list[str] = []
    for line in lines:
        line = _INLINE_COMMENT.split(line, maxsplit=1)[0].strip()
        if not line or line.startswith("#"):
            continue
        for token in _TOKEN_SPLIT.split(line):
            if not token:
                continue
            ioc = classify(token)
            if ioc is None:
                if not _JUNK_TOKEN.match(token):
                    rejected.append(token)
                continue
            key = (ioc.type, ioc.value)
            if key not in seen:
                seen.add(key)
                iocs.append(ioc)
    return iocs, rejected
