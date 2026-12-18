# Security policy

## Supported versions

Only the latest released version receives security fixes. At the time of writing that is
**0.3.0** (see `pyproject.toml`). Older versions and forks are not supported.

## Reporting a vulnerability

Please report privately. Do not open a public issue or pull request for a security problem.

1. Go to the repository's **Security** tab.
2. Click **Report a vulnerability** and describe the problem, the version or commit, and steps to
   reproduce.

This uses GitHub private vulnerability reporting. Reports stay visible only to the maintainer
until a fix is ready. Please allow a reasonable time for a fix before public disclosure.

## Threat model

IntelScope handles untrusted input (indicators pasted by people, indicators from reports and
alerts, imported Markdown, file hashes) and talks to third-party threat-intelligence services.
This section describes what the code does, with file references. Items marked *unverified* were
not checked against the code.

### 1. The local server (`intelscope serve`)

Source: `src/intelscope/server.py`.

- **Bind address is fixed to loopback.** `serve()` binds `("127.0.0.1", port)` (server.py:436).
  The `serve` command has no host option (cli.py:128-136). Reaching it from another machine
  requires changing the code.
- **Host header check (DNS rebinding).** Every GET and POST first requires a `Host` header of
  `127.0.0.1:<port>` or `localhost:<port>` (server.py:301-304, enforced at server.py:326 and
  server.py:357). Requests with any other host get HTTP 403.
- **Per-run token.** A random token is generated at start-up with `secrets.token_urlsafe(16)`
  (server.py:84-86). Every `/api/` POST, and the GET routes `/api/settings` and `/api/tracker`,
  must send it in the `X-Intelscope-Token` header, compared in constant time (server.py:306-307,
  362-363, 345, 344-346).
- **The token is readable through `/api/health`.** That route needs no token, only the host check,
  and returns the token (server.py:331-341). Cross-origin pages cannot read the response because
  the server sends no `Access-Control-*` headers (none exist in `server.py`), so the browser's
  same-origin policy blocks them. This protection is browser-based. Any local process that can
  send a request with a `127.0.0.1` Host header can obtain the token.
- **Response headers:** `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`,
  `Content-Security-Policy: frame-ancestors 'none'` (server.py:286-294).
- **Request limits:** body max 256 KiB (server.py:41, 314-315), at most 500 indicators or lines
  per request (server.py:42, 376-377, 383-384, 243-244).
- **API keys:** keys entered in the dashboard via the API are held in server memory only, unless
  the user chooses to save them (server.py:76, 191-198). Demo mode refuses to store keys
  (server.py:173-174). The API returns only the last four characters of a secret, never the
  value (server.py:163-164).
- **Keys are not used by the bundled dashboard.** See section 4. The API endpoints above are the
  Python server's own surface. The bundled `dashboard.html`, which this server serves at `/`,
  does not call them.

### 2. Untrusted input

| Input | Path | Handling |
|---|---|---|
| Pasted indicators (text, or `POST /api/enrich`, `/api/enrich/start`) | server.py:373-385 → `parse_iocs` / `classify` (detect.py:76-104) | Refanged and classified into a known type or rejected. IPs are parsed with `ipaddress`, hashes must be 32/40/64 hex characters, and domains must match a strict regex (detect.py:22-25, 97-102). Only classified values are sent to providers. URLs are accepted when they have an http or https scheme and a host (detect.py:83-87); a URL is sent as a value, not interpreted. |
| File hashes | `classify` (detect.py:97): 32 (MD5), 40 (SHA-1) or 64 (SHA-256) hex characters (detect.py:36) | Only hashed as text. Never opened or executed. |
| Imported Markdown tracker table (`/api/tracker/import`, `intelscope track import`) | server.py:388-395 → `Tracker.import_markdown` (tracker.py:300-322) → `parse_markdown` (tracker.py:348-367) → `add` | Each row's IOC goes through `classify`; bad rows are reported and skipped. Free-text fields are capped at 2000 (context) and 200 (source) characters and stripped of control characters (tracker.py:37-38, 77-81). Export escapes `|`, `<`, `>` and line breaks (tracker.py:372-378). |
| Imported CLI JSON | Handled in the browser by `dashboard.html` (not in server.py). | Not audited in this document (*unverified*). |
| Local files passed with `-f` / `--asn-blocklist` | cli.py:92, cli.py:189, allowlist.py:111-112 | Read as local files. Not network input. |
| Provider responses | providers/*.py via `base.py` | Errors are caught and reported per source (base.py:126-137). Responses are not executed. |

Output escaping: HTML export uses `html.escape` (export.py:285 and related lines). CSV cells that
start with `=`, `+`, `-`, `@`, tab or carriage return are prefixed to stop formula injection
(export.py:81, 84-88). STIX pattern values are escaped (export.py:121-126).

### 3. Outbound requests (Python CLI and server)

The Python code only makes outbound requests to the services below. Each provider is listed with
the file that defines its host.

- **Sources that need a key** run only when the key is set (base.py:111-121; the server enriches
  only with `configured` providers, server.py:96): VirusTotal (virustotal.py:33), AbuseIPDB
  (abuseipdb.py:16), URLhaus (urlhaus.py:22, POST), ThreatFox (threatfox.py:40, POST), Censys
  (censys.py:47-48), OpenCTI (opencti.py:51, POST, to the user-set URL in opencti.py:37-38).
- **Sources that need no key are always active** (`key_required = False`): GreyNoise
  (greynoise.py:13, 23), Shodan InternetDB (shodan.py:16, 20), RDAP at rdap.org (rdap.py:74,
  80), passive DNS at api.mnemonic.no (pdns.py:40, 47), urlscan.io search (urlscan.py:37,
  43, 62; search is a GET, and no code path submits a scan).
- **ASN check:** RIPEstat receives each IP address (asn.py:145, `network-info` with
  `ioc.value`; asn.py:126-127). The Spamhaus ASN-DROP file is downloaded from a fixed URL, with no
  client data (asn.py:26, 99).
- **What each lookup sends:** the indicator itself, and the API key in its header. Anything
  allowlisted (private, reserved, public resolvers, vendor domains) is not sent (enrich.py:34-35).
  Providers that do not support the indicator type are not called (enrich.py:36-38, base.py:126-128).
- **The test button** sends `8.8.8.8` to the chosen provider (server.py:216).
- **Retries:** HTTP 500, 502, 503 and 504 responses are retried up to 3 times, for GET and POST
  (base.py:20-26).
  The same indicator is sent again on each retry.
- **No other network activity.** A grep of `src/` found no `subprocess`, `os.system`, or
  firewall or blocking calls.

### 4. The bundled dashboard does its lookups in the browser

`dashboard.html` is served by `intelscope serve` and also opens as a file. In the current code, it
calls the third-party APIs directly with `fetch` (for example dashboard.html:3186, 3231, 3293,
3383, 3413, 3418), using the API key from the browser's storage. It does not call the Python
server's `/api/` routes at all.

**OpenCTI investigations.** The review and download actions work offline. Loading
investigations reads workspace metadata from the configured OpenCTI server. On confirmation,
the dashboard sends selected indicator patterns, types, names and available scores to that
server, requests linked observables and appends indicator IDs to the selected investigation.
These requests use the configured token directly over HTTPS or loopback HTTP. They do
not use the relay or follow redirects. The lookup toggle controls triage only. The
downloadable STIX file can include evidence that the direct write omits.

- **Where keys are kept:** "Save in this browser" writes to `localStorage` under `keys.<source>`
  (dashboard.html:4327). "This tab only" writes to `sessionStorage` (dashboard.html:4328). The
  page warns that saved keys are plain text in the browser profile (dashboard.html:1458).
- **Where keys go:** only to their own source, or to a relay URL the user configures
  (dashboard.html:3098-3121). The bundled relay code is a Cloudflare Worker that the user deploys
  (dashboard.html:4180-4210). Keys and indicators pass through that Worker, so it must be
  under the user's control.
- **Consequence:** the claims that the keys stay on the server, and that the browser only talks to
  127.0.0.1, do not describe the bundled dashboard. A browser-side lookup is subject to the
  source's CORS policy, and many sources refuse browser calls (dashboard.html:4244).

This is a behaviour the maintainers should review, not a change this document makes. See the
pull request notes.

### 5. What IntelScope does NOT do

- **No automatic blocking.** Nothing in the code adds firewall rules, changes DNS, or calls a
  blocking API. Exports (CSV, STIX, Markdown, HTML) are lists only.
- **No connection to indicators.** IntelScope does not fetch, open or execute URLs or files. It
  only sends lookups to the sources listed in section 3.
- **No data sent beyond the configured sources.** The indicators and keys go only to the
  sources, the user-set OpenCTI host, and the user-configured relay. Nothing is sent to a
  project-operated server. The project runs no server of its own.
- **No telemetry.** No analytics or usage reporting code was found in `src/` (*a search,
  not an exhaustive audit*).

### 6. Data at rest

- **Credentials file:** plain JSON, written atomically with owner-only permissions (`chmod 0600`)
  where the OS supports them (settings.py:61-70; path in settings.py:52-53).
- **Tracker:** plain JSON, using the path in settings.py:56-58 (default `data_dir()/tracker.json`).
  Written with the same owner-only helper (tracker.py:186).
- **Result cache:** `~/.cache/intelscope/cache.json` (cache.py:16-19; `XDG_CACHE_HOME` is
  honoured). It stores provider results for each indicator, 24 hours by default
  (enrich.py:63-64, server.py:81). It is written with the same owner-only helper (cache.py:76).

### 7. Out of scope

- Other users or processes on the same machine. Local access to the credentials file, the
  tracker, the cache or the process memory exposes the same data.
- Compromised or malicious third-party sources, including their responses.
- Operational-security mistakes: submitting victim-specific or internal indicators to third-party
  services. Check the OPSEC guidance in the README before you triage active-incident indicators.
