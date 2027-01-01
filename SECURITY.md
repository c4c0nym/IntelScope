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
This section describes what the code does and names the file it is in. Items marked *unverified* were
not checked against the code.

### 1. The local server (`intelscope serve`)

Source: `src/intelscope/server.py`.

- **Bind address is fixed to loopback.** `serve()` binds `("127.0.0.1", port)` (server.py).
  The `serve` command has no host option (cli.py). Reaching it from another machine
  requires changing the code.
- **Host header check (DNS rebinding).** Every GET and POST first requires a `Host` header of
  `127.0.0.1:<port>` or `localhost:<port>` (server.py, enforced at server.py and
  server.py). Requests with any other host get HTTP 403.
- **Per-run token.** A random token is generated at start-up with `secrets.token_urlsafe(16)`
  (server.py). Every `/api/` POST, and the GET routes `/api/settings` and `/api/tracker`,
  must send it in the `X-Intelscope-Token` header, compared in constant time (server.py).
- **The token is readable through `/api/health`.** That route needs no token, only the host check,
  and returns the token (server.py). Cross-origin pages cannot read the response because
  the server sends no `Access-Control-*` headers (none exist in `server.py`), so the browser's
  same-origin policy blocks them. This protection is browser-based. Any local process that can
  send a request with a `127.0.0.1` Host header can obtain the token.
- **Response headers:** `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`,
  `Content-Security-Policy: frame-ancestors 'none'` (server.py).
- **Request limits:** body max 256 KiB (server.py), at most 500 indicators or lines
  per request (server.py).
- **API keys:** keys entered in the dashboard via the API are held in server memory only, unless
  the user chooses to save them (server.py). Demo mode refuses to store keys
  (server.py). The API returns only the last four characters of a secret, never the
  value (server.py).
- **The API is for scripts, except `/api/relay`.** The bundled `dashboard.html`, which this server serves at `/`,
  does its own lookups and uses only `/api/health` (for the token) and `/api/relay`. See section 4.
- **`/api/relay` is not an open proxy** (relay.py). It needs the per-run token, accepts GET and POST over https on
  port 443 to a fixed list of source hosts, and refuses anything else before a connection is made. Redirects are
  followed one by one, at most five: a key never follows to another host, and only rdap.org may lead outside the
  list, to a public host name (not an IP address or a local name). Answers are capped at 20 MiB. Requests, keys and
  answers are not stored or logged. A registry name that resolves to a private address is not detected.
- **Demo mode makes no lookups.** With `--demo` the page is marked as a demo, answers only from canned
  data, and is served with `connect-src 'none'`, so the browser refuses any request it might still make.
  Links you click still open.

### 2. Untrusted input

| Input | Path | Handling |
|---|---|---|
| Pasted indicators (text, or `POST /api/enrich`, `/api/enrich/start`) | server.py → `parse_iocs` / `classify` (detect.py) | Refanged and classified into a known type or rejected. IPs are parsed with `ipaddress`, hashes must be 32/40/64 hex characters, and domains must match a strict regex (detect.py). Only classified values are sent to providers. URLs are accepted when they have an http or https scheme and a host (detect.py); a URL is sent as a value, not interpreted. |
| File hashes | `classify` (detect.py): 32 (MD5), 40 (SHA-1) or 64 (SHA-256) hex characters (detect.py) | Only hashed as text. Never opened or executed. |
| Imported Markdown tracker table (`/api/tracker/import`, `intelscope track import`) | server.py → `Tracker.import_markdown` (tracker.py) → `parse_markdown` (tracker.py) → `add` | Each row's IOC goes through `classify`; bad rows are reported and skipped. Free-text fields are capped at 2000 (context) and 200 (source) characters and stripped of control characters (tracker.py). Export escapes `|`, `<`, `>` and line breaks (tracker.py). |
| Pasted reports | `rpScan` in `dashboard.html`. | Read as text in the browser. Matches go through the same classifier as pasted indicators and are shown escaped. Nothing is looked up until the user starts it from the review list. |
| Imported CLI JSON and case logs | Handled in the browser by `dashboard.html`. | Entries need a known type and verdict (or a value and time). Everything shown is escaped. |
| Restored backup | `cleanBackup` in `dashboard.html`. | Rebuilt from known fields only; indicators, TLP, dates and row ids are validated and anything else is dropped. Before restoring, the page lists what the file holds, including any relay or platform address that would receive keys. |
| Reported email (`.eml`) | `phParse`, `phRead` in `dashboard.html`. | Parsed, never rendered: HTML goes through an inert `DOMParser` document, so no script, picture or link loads, and every value is escaped. Size, number of parts and nesting are capped. The message is not stored. Recipient addresses are removed from links (plain, percent-encoded, base64 or hex) before triage; a code that only the sender can read is not recognised. |
| Local files passed with `-f` / `--asn-blocklist` | cli.py, cli.py, allowlist.py | Read as local files. Not network input. |
| Provider responses | providers/*.py via `base.py` | Errors are caught and reported per source (base.py). Responses are not executed. |

Output escaping: HTML export uses `html.escape` (export.py and related lines). CSV cells that
start with `=`, `+`, `-`, `@`, tab or carriage return are prefixed to stop formula injection
(export.py). STIX pattern values are escaped (export.py).

### 3. Outbound requests (Python CLI and server)

The Python code only makes outbound requests to the services below. Each provider is listed with
the file that defines its host.

- **Sources that need a key** run only when the key is set (base.py; the server enriches
  only with `configured` providers, server.py): VirusTotal (virustotal.py), AbuseIPDB
  (abuseipdb.py), URLhaus (urlhaus.py, POST), ThreatFox (threatfox.py, POST), MalwareBazaar (bazaar.py, POST), Censys
  (censys.py), OpenCTI (opencti.py, POST, to the user-set URL in opencti.py).
- **Sources that need no key are always active** (`key_required = False`): GreyNoise
  (greynoise.py), Shodan InternetDB (shodan.py), RDAP at rdap.org (rdap.py), passive DNS at api.mnemonic.no (pdns.py), urlscan.io search (urlscan.py; search is a GET, and no code path submits a scan).
- **ASN check:** RIPEstat receives each IP address (asn.py, `network-info` with
  `ioc.value`; asn.py). The Spamhaus ASN-DROP file is downloaded from a fixed URL, with no
  client data (asn.py).
- **What each lookup sends:** the indicator itself, and the API key in its header. Anything
  allowlisted (private, reserved, public resolvers, vendor domains) is not sent (enrich.py).
  Providers that do not support the indicator type are not called (enrich.py, base.py).
- **The test button** sends `8.8.8.8` to the chosen provider (server.py).
- **Retries:** HTTP 500, 502, 503 and 504 responses are retried up to 3 times, for GET and POST
  (base.py).
  The same indicator is sent again on each retry.
- **No other network activity.** A grep of `src/` found no `subprocess`, `os.system`, or
  firewall or blocking calls.

### 4. The bundled dashboard does its lookups in the browser

`dashboard.html` is served by `intelscope serve` and also opens as a file. In the current code, it
calls the third-party APIs directly with `fetch` (the `SOURCES` list), using the API key from the browser's storage. When the browser refuses
such a call and the page was served by `intelscope serve`, it repeats the call through that server's `/api/relay`,
key included. Opened as a file it never calls a local server.

**OpenCTI investigations.** The review and download actions work offline. Loading
investigations reads workspace metadata from the configured OpenCTI server. On confirmation,
the dashboard sends selected indicator patterns, types, names and available scores to that
server, requests linked observables and appends indicator IDs to the selected investigation.
These requests use the configured token directly over HTTPS or loopback HTTP. They do
not use the relay or follow redirects. The lookup toggle controls triage only. The
downloadable STIX file can include evidence that the direct write omits.

- **Where keys are kept:** "Save in this browser" writes to `localStorage` under `keys.<source>`
  (dashboard.html). "This tab only" writes to `sessionStorage` (dashboard.html). The
  page warns that saved keys are plain text in the browser profile (dashboard.html).
- **Triage in progress:** the pasted text and the results are kept in `sessionStorage`, so they survive a reload and
  go when the tab closes. **Clear** and **Forget everything** remove them. They are not part of a backup.
- **Re-check:** sends tracked indicators to the ready sources again, after a summary and a click. Rows marked
  TLP:AMBER+STRICT or TLP:RED are left out unless the user ticks the box to include them.
- **Where keys go:** only to their own source, through the local server when it served the page, or to a relay URL the user configures
  (dashboard.html). The bundled relay code is a Cloudflare Worker that refuses every request without its `TOKEN`; the user deploys it
  (dashboard.html). Keys and indicators pass through that Worker, so it must be
  under the user's control.
- **CORS:** a browser-side lookup is subject to the source's CORS policy, and several sources refuse
  browser calls. Those need `intelscope serve` or the relay.

This is deliberate: the dashboard has to work as a single file on a machine without Python.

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
  where the OS supports them (settings.py; path in settings.py).
- **Tracker:** plain JSON, using the path in settings.py (default `data_dir()/tracker.json`).
  Written with the same owner-only helper (tracker.py).
- **Result cache:** `~/.cache/intelscope/cache.json` (cache.py; `XDG_CACHE_HOME` is
  honoured). It stores provider results for each indicator, 24 hours by default
  (enrich.py, server.py). It is written with the same owner-only helper (cache.py).

### 7. Out of scope

- Other users or processes on the same machine. Local access to the credentials file, the
  tracker, the cache or the process memory exposes the same data.
- Compromised or malicious third-party sources, including their responses.
- Operational-security mistakes: submitting victim-specific or internal indicators to third-party
  services. Check the OPSEC guidance in the README before you triage active-incident indicators.
