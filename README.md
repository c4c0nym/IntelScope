<p align="center">
  <img src="docs/banner.png" alt="IntelScope: an OSINT desk with IOC triage built in" width="100%">
</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%2B-099197?style=flat-square">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-00978d?style=flat-square">
  <img alt="STIX 2.1" src="https://img.shields.io/badge/export-STIX%202.1-c5a56e?style=flat-square">
  <img alt="Sources" src="https://img.shields.io/badge/sources-15-b5b1d8?style=flat-square">
</p>

**IntelScope** is an OSINT desk and an IOC triage engine in one tool. The desk is a
single-file web dashboard for working an artifact: classify it, validate it offline, pivot
to the right lookups, and keep a case log. The triage engine checks indicators of compromise
(IPs, domains, URLs, file hashes) against several threat intelligence sources at once and
turns the results into one score and a verdict with the reasons behind it.

They share one flow: paste an artifact, pivot on it, and, when it is an IP address, domain, URL or
hash, send it to triage. Anything that comes back malicious or suspicious can go straight
into the case file, or out as STIX 2.1, CSV or JSON.

> IntelScope is the former **iocscope** (the triage CLI) combined with the OSINT Dashboard.
> The `iocscope` command is now `intelscope`; the options are unchanged.

<p align="center">
  <img src="docs/screenshots/triage.png" alt="IOC triage view of the IntelScope dashboard" width="100%">
</p>

## The dashboard

### Without Python

The dashboard is one file and needs nothing installed:

1. Open [`dashboard.html`](dashboard.html) on GitHub, choose **Download raw file**, and open the download in
   Chrome, Edge or Firefox. To update, download it again: your data stays in the browser.
2. Open **API keys** and paste the keys you have. Shodan InternetDB, RDAP, passive DNS, urlscan, GreyNoise and
   the ASN check need none.
3. VirusTotal, AbuseIPDB and Censys normally refuse calls from web pages. To use them, set up the small relay
   described under **API keys > Relay**: a free Cloudflare Worker you create in the browser. Without it, the *open* links
   in the evidence take you to the same record on their site. With Python you can skip this: see below.
4. To move to another laptop, use **Download backup** and **Restore backup** under **API keys > Cache and backup**. The file holds
   your keys in plain text.

Lookups, scoring, the tracker and every export (HTML report, Markdown, JSON, CSV, STIX 2.1 and the full OpenCTI
bundle) work this way. Only the command line itself, for pipelines and scripts, needs Python.

### With Python

After cloning the repo, this serves the same page (Python 3.10 or newer). VirusTotal, AbuseIPDB and Censys then work
with only their key, no relay: what the browser may not ask, the server on your computer asks for it.

```bash
git clone https://github.com/c4c0nym/IntelScope.git
cd IntelScope
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1   (cmd: .venv\Scripts\activate.bat)
pip install -e .
intelscope serve --open            # opens http://127.0.0.1:8765 in your browser
```

Without cloning, from PyPI: `uvx intelscope serve --open` with [uv](https://docs.astral.sh/uv/), or
`pip install intelscope` and then `intelscope serve --open`.

1. Try it first with `intelscope serve --demo --open`: the same interface on canned data, no keys, no network.
2. For real lookups, open **API keys** in the sidebar and paste a key for any source (it works with just
   one). The page keeps its own keys; a `.env` file is for the command line (see [API keys](#api-keys)).
3. Paste indicators under **IOC triage**, in any mix of lines, spaces, commas or tabs, and press *Run triage*.
4. Stop the server with `Ctrl+C`. If port 8765 is taken, use `intelscope serve --port 8800`.

The server listens on `127.0.0.1` only. Without `--open`, copy the `http://127.0.0.1:8765/` link it
prints into your browser.

```bash
intelscope serve --open        # the page of dashboard.html on http://127.0.0.1:8765, no relay needed
intelscope serve --demo        # canned answers only: the page makes no lookups at all
```

Served or opened as a file, the dashboard does its own lookups from the browser and keeps its own keys, tracker
and case file there. It does not share them with the command line. The one difference: a source that refuses web
pages is asked through the local server when there is one, and through your relay when there is not. Load the output of
`intelscope --format json` with **Import JSON**, and exchange tracker rows as Markdown.

| View | What it does |
|---|---|
| **Domain map** & **Pivot engine** | Classify any artifact (TOX ID, onion, email, IP, hash, wallet, username, coordinates) and build the lookups that accept that type |
| **IOC triage** | Defang-aware paste box, reads whole reports, shows what your tracker already knows, verdict filter, score, per-source evidence, **Pivot** and **Track** per row, export to HTML / Markdown / JSON / CSV / STIX 2.1 / OpenCTI, log to case |
| **IOC tracker** | Keep indicators with TLP, context, source and date; search, edit, export as Markdown ([details](#ioc-tracker)) |
| **API keys** | Enter, test and save the keys for every source without touching a file ([details](#api-keys)) |
| **Search, Usernames, Email, Images, Geo, Network, Darkweb** | Collection tools and a curated library of resources |
| **Phishing email** | Reads a reported `.eml`: sender checks, real link targets, attachments, then on to triage ([details](#check-a-reported-email)) |
| **Ransom note triage, Artifact lab, Crypto trail** | Local validators and parsers: checksums, EXIF, hashing, timestamps |
| **Case file** | A timestamped, hashed working log you can export and re-import |
| **Playbooks, Library, OPSEC** | Reference |

The artifact bar has a **Triage** button that lights up for IPs, domains, URLs and hashes,
and the indicator extractor in *Network* has **Send to triage**.

### Graph

The first view is a navigable graph of the whole desk. Boxes are tools, coloured by group
(Orient, Collect, Case work, Reference, Setup). Circles are the artifact types you start
from (IP, domain, email, hash, wallet and so on). Your own case file and tracker entries hang
off their type with their triage verdict, and entries that share something are joined by a
dashed link (for example an email and the domain it is on, or a URL and its host).

- Click a node to see where it leads, what feeds it and which artifacts it takes, then open the tool.
- **Focus** shows only the neighbourhood of the selected node, 1 to 3 steps deep. **Back** retraces your path.
- Search with `/`, switch layers on and off, drag nodes, scroll to zoom. Keyboard: Tab and Enter.
- Everything is computed in your browser from the page and your own saved data. Nothing is sent anywhere.

<p align="center">
  <img src="docs/screenshots/graph.png" alt="Graph view: tools, artifact types and case entries as one navigable map" width="100%">
</p>

<p align="center">
  <img src="docs/screenshots/pivot.png" alt="Pivot engine" width="49%">
  <img src="docs/screenshots/map.png" alt="Domain map" width="49%">
</p>

Pivots, validators and parsers run locally. **Run triage** sends indicators from the browser
to enabled, configured sources, directly, through `intelscope serve` or through your configured relay. Keep victim-specific
artifacts out of those lookups. For known indicators you can skip lookups altogether.

### Finding your way

- **Triage** has three tabs below the verdict filter: *Results*, *Hunt*, and *Save and export* with the tracker form and every
  export. Exports hold all results unless you choose *Only what passes the filter*.
- **IOC tracker** has *Indicators*, *Add*, *Import and export* and *OpenCTI objects*. The menu shows how many rows are due
  for review.
- **API keys** has *Sources*, *Relay*, *Allowlist and ASNs*, and *Cache and backup*.
- The small buttons at the end of a row show their name when you point at them. On a touch screen the name is always there.
- Tabs work with the arrow keys, and the page remembers which one was open until you close the browser tab.

### Paste a whole report

Paste the text of a report under **IOC triage** and press **Find in report**. IntelScope lists every IP, domain, URL
and hash it finds, with the sentence around it, and sends nothing until you choose **Run triage on ticked** or
**Add ticked to tracker**. If you press *Run triage* on running text, the same list opens first.

- Defanged forms are read, also `evil [.] com`, `hxxps[://]`, `C2:198.51.100[.]23`, Markdown links and `code`.
- Rows with a remark start unticked: allowlisted, possibly a file name (`run.sh`) or version number, only seen in a
  mail address, or a live link in a report that defangs its other indicators (often a reference).
- Words that only look like a domain, such as `System.Diagnostics`, are left out and named under the list.
- CVEs, mail addresses and IP ranges are listed separately. Triage does not look them up; you can log them to the case.

### Hunt in your own logs

After triage, the **Hunt** tab answers "did we see this here?". It writes one query for the malicious results, ready to copy:

| Query for | Where it looks |
|---|---|
| **Microsoft Defender XDR** (KQL) | Network, file, process, email, link-click and attachment tables |
| **Microsoft Sentinel** (KQL) | The built-in ASIM parsers for DNS, network, web, file and process logs, plus sign-ins and email |
| **Splunk** (SPL) | Any index you name, with a count, first and last time per indicator |
| **Sigma** | One rule each for DNS, firewall, proxy and process logs |

The query is written in the page and nothing is sent. The host of a malicious link is searched too, except on shared hosts such as
Google Drive, where only the full link is. No results only means: not in these logs, in this period.

### Triage survives a reload

The pasted text, the ticks in the report list and the results come back when the page reloads. A run that was stopped
or cut off keeps its answers and shows **Continue run**, which only does the lookups that are missing or failed. This
is kept for the tab only: closing the tab or pressing **Clear** removes it. If a very large run does not fit, the
evidence details are dropped first and the page says so.

### Check a reported email

Drop an `.eml` file under **Phishing email**, or paste the message source. It is read in the page: nothing is uploaded, no picture or
link is loaded, and it is gone after a reload. You see:

- **Who sent it:** the SPF, DKIM and DMARC results your mail server recorded, the server that delivered it, and the route it took.
- **What stands out:** a forged sender, answers that go elsewhere, a link that shows one address and opens another, a lookalike of
  the recipient's own domain, a login form, or a risky, disguised or password-protected attachment. These are facts to weigh, not a verdict.
- **Indicators:** links (also behind Microsoft Safe Links, Proofpoint, Barracuda and Google redirects), hosts, addresses and
  attachment hashes, to triage, track or copy as a defanged summary. An email attached to a report opens on its own.

The recipient is a victim, so their address is left out of triage and the summary. A link loses the parts that hold an email address,
also when encoded. A random code in a link can still identify someone, so look through the list first. Outlook `.msg` files are not
supported, and links inside PDF, Office and archive files are not read.

### Seen before

Triage results and the report list show when an indicator is already in your IOC tracker: TLP, date, source, context
and last verdict, and whether the verdict has changed. A URL also shows a tracked host, and a host its tracked URLs.
These notes stay on screen. They are not part of the triage exports, since a row can have a stricter TLP.

### Add indicators to an OpenCTI investigation

1. In **IOC triage**, paste known malicious indicators and choose **OpenCTI from paste**.
   For example, `192.0.2[.]10` becomes a `malicious-activity` Indicator with main observable
   `IPv4-Addr` and STIX pattern `[ipv4-addr:value = '192.0.2.10']`. This path bypasses
   lookups and allowlisting. Check the selection before continuing.
2. Alternatively, after triage open **Save and export** and choose **OpenCTI investigation**.
   It respects the verdict filter, includes malicious and suspicious results only,
   and keeps suspicious indicators as `anomalous-activity`.
3. Review the patterns and deselect unwanted rows. **Download OpenCTI STIX** saves
   a local file with any triage evidence. Importing the file requests linked observables.
   The file alone does not attach indicators to an investigation.
4. To add them directly, first set the platform URL and token under **API keys → OpenCTI**.
   Choose **Load investigations**, select an editable graph, then **Add to investigation**
   and confirm the destination. This creates or updates indicators, requests linked
   observables and appends missing indicator IDs to the graph. Evidence stays local.
   If a batch fails, some indicators may already be saved. Check the platform before retrying.

Direct add needs knowledge write and investigation edit permissions, HTTPS (HTTP is
allowed on localhost) and an OpenCTI CORS policy permitting the dashboard origin.
It bypasses the relay. The workflow has been tested with simulated GraphQL responses
against the OpenCTI 7.261215.0 schema, without a live deployment.

## The triage engine

IntelScope takes a pile of indicators, checks them against several threat intelligence
sources at once, and tells you which ones to look at first. It is built around a real analyst
workflow: paste in IOCs from a report or an alert (defanged is fine), drop the noise, enrich
what's left without blowing through API quotas, and export the result to wherever it needs to
go next: a SIEM, a TIP, a ticket or a stakeholder.

<p align="center">
  <img src="docs/demo.svg" alt="IntelScope terminal output" width="100%">
</p>

## Features

- **Thirteen sources, one verdict.** VirusTotal, AbuseIPDB, abuse.ch URLhaus, ThreatFox and MalwareBazaar, GreyNoise, Shodan
  InternetDB, Censys, urlscan.io, your own OpenCTI, **RDAP** (domain age and registrar)
  and **passive DNS** are queried concurrently, and every IP's network is checked against an
  **ASN blocklist**. Each source gets the indicator types it supports.
- **An IOC tracker.** Keep what you follow as IOC, TLP, context, source and date, and export it
  as Markdown (see [IOC tracker](#ioc-tracker)).
- **Explainable scoring.** Every verdict comes with the evidence behind it. No black box
  (see [Scoring](#scoring)).
- **Noise reduction.** Private, reserved and documentation addresses, public DNS resolvers
  and major vendor domains are allowlisted before any API call. Places where anyone can
  publish (`storage.googleapis.com`, `drive.google.com`, `sharepoint.com` ...) are never
  allowlisted by default. Bring your own allowlist for corporate ranges.
- **Defang-aware input.** Handles `hxxps://evil[.]com`, `1.2.3[.]4`, `evil(.)com`,
  `[dot]`, inline comments, mixed separators and duplicates. A path without a scheme
  (`evil[.]com/login`) is read as an `http://` URL. Lookalike and other
  international domains (`аpple.com` with a Cyrillic а) become the `xn--` name the sources use. The relay Worker needs its `TOKEN` secret set.
- **Quota-friendly.** Per-source rate limiting tuned to free tiers, and an on-disk cache
  (24 h TTL by default) so re-running a list costs nothing. Failed lookups are never cached.
- **Fault-tolerant.** Auth errors, rate limits, timeouts and malformed responses are
  reported per source and never crash the run.
- **Exports:** a rich terminal table, JSON, CSV, a **STIX 2.1** bundle, an **OpenCTI bundle**
  (observables, indicators and relationships), a self-contained **HTML report** and **Markdown**.
- **A dashboard that stands alone.** One HTML file with its own lookups, tracker and exports. No install needed.
- **Automation-ready.** It reads from stdin and writes to stdout, and `--fail-on malicious`
  sets a non-zero exit code for pipelines and SOAR playbooks: 1 when an indicator reaches the verdict,
  3 when one could not be checked by any source, so an outage never looks like "all clear".
- **Offline demo.** `intelscope --demo` runs end to end on synthetic data with no keys.

## Quick start

```bash
uvx intelscope --demo                # try it without any API keys, nothing to install but uv

pip install intelscope               # or install it (Python 3.10 or newer)
intelscope --demo
```

To run the code from this repo instead:

```bash
git clone https://github.com/c4c0nym/IntelScope.git
cd IntelScope
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e .
```

Then add your keys, any of these ways (a saved or session key wins over the environment):

```bash
intelscope keys set censys           # asked for in the terminal, never typed into a command
intelscope serve --open              # or enter them under "API keys" in the dashboard
cp .env.example .env                 # or fill in a .env file (template in this repo)
intelscope --list-providers          # check what's configured
```

| Source | Env variable | Free tier | Indicator types |
|---|---|---|---|
| [VirusTotal](https://www.virustotal.com/gui/my-apikey) | `VT_API_KEY` | 4 req/min, 500/day | IP, domain, URL, hashes |
| [AbuseIPDB](https://www.abuseipdb.com/account/api) | `ABUSEIPDB_API_KEY` | 1,000/day | IPv4, IPv6 |
| [URLhaus](https://auth.abuse.ch/) | `ABUSECH_AUTH_KEY` | generous | IPv4, domain, URL, MD5, SHA-256 |
| [ThreatFox](https://threatfox.abuse.ch/) (confirmed C2 and payload-delivery IOCs) | `ABUSECH_AUTH_KEY` (same key as URLhaus) | fair use | IPv4, domain, URL, MD5, SHA-256 |
| [MalwareBazaar](https://bazaar.abuse.ch/) (known malware samples: family, file type, first seen) | `ABUSECH_AUTH_KEY` (same key as URLhaus) | fair use | MD5, SHA-1, SHA-256 |
| [GreyNoise Community](https://viz.greynoise.io/signup) | `GREYNOISE_API_KEY` *(optional)* | limited | IPv4 |
| [Shodan InternetDB](https://internetdb.shodan.io/) | none needed | free | IPv4 |
| [Censys](https://platform.censys.io/) | `CENSYS_API_KEY` (token, or `API_ID:API_SECRET`), `CENSYS_ORG_ID` *(optional)* | small monthly quota | IPv4, IPv6 |
| [urlscan.io](https://urlscan.io/user/signup) | `URLSCAN_API_KEY` *(optional)* | works without a key; a key adds the verdict | IPv4, IPv6, domain, URL, SHA-256 |
| [OpenCTI](https://filigran.io/platforms/opencti/) *(untested)* | `OPENCTI_URL`, `OPENCTI_TOKEN` | your own platform | all types |
| RDAP (WHOIS): registration date and registrar, through [rdap.org](https://about.rdap.org/) | none needed | free | domain, email (domain part only) |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog): is the CVE being exploited (searched locally) | none needed | free | CVE |
| [EPSS](https://www.first.org/epss/): chance of exploitation in the next 30 days | none needed | free | CVE |
| [Passive DNS](https://docs.mnemonic.no/service-integration-guides/passivedns/docs/public/01-public_api.html) from mnemonic | `PDNS_API_KEY` *(optional)* | 10/min, 1,000/day, public data only | domain, IPv4, IPv6 |
| ASN blocklist: [RIPEstat](https://stat.ripe.net/) + [Spamhaus ASN-DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) | none needed (optional own list: `INTELSCOPE_ASN_BLOCKLIST`) | free | IPv4, IPv6 |

Sources without a key are skipped with a notice, so you can start with just one.

OpenCTI has not been run against a live platform: use **Test** on the API keys view first. OpenCTI was written from the public
GraphQL schema.
Censys accepts a Platform personal access token, or the older `API_ID:API_SECRET` pair.

### Domain age and passive DNS

**RDAP** tells you when a domain was registered and by which registrar. Phishing and
command-and-control domains are overwhelmingly young, so a domain registered in the last week
scores 70, the last month 55 and the last three months 30. An old domain gets no score, because
age is not proof of innocence. A subdomain is looked up through its registered parent domain.

**Passive DNS** shows where a domain has pointed and which domains an IP has served, with first
and last seen. It is context and never changes the score: an IP carrying 200 unrelated domains is
shared hosting, one carrying a single odd domain is not. The public service returns public data
only and is capped at 1,000 records, which the summary marks as `1,000+`. Both lookups send the
indicator to a third party (rdap.org and the registry, and mnemonic), like every source.

## API keys

<p align="center">
  <img src="docs/screenshots/keys.png" alt="API keys view with one card per source" width="100%">
</p>

In the dashboard, **This tab only** uses session storage. **Save in this browser**
keeps keys in plain text in the browser profile. **Test** makes a sample lookup.
The dashboard uses its own credentials, including for OpenCTI investigations.

The CLI uses `intelscope keys set <source>` or environment variables, including a `.env` file.
Saved keys are plain text in `%APPDATA%\intelscope\credentials.json` on Windows,
`~/.config/intelscope/` elsewhere, or under `$INTELSCOPE_HOME`. Run `intelscope keys list`
to check their source or `intelscope keys remove <source>` to delete a saved copy.

## IOC tracker

<p align="center">
  <img src="docs/screenshots/tracker.png" alt="IOC tracker view with TLP, source, date and context per row" width="100%">
</p>

Keep the indicators you follow. Every row is one indicator seen from one source:

| Field | Meaning |
|---|---|
| **IOC** | The indicator, refanged and normalised. Defanged input is fine |
| **TLP** | `CLEAR`, `GREEN`, `AMBER`, `AMBER+STRICT` or `RED` (TLP 2.0). Unlabelled means `AMBER` |
| **Confidence** | `low`, `medium` or `high`: how sure you are it is malicious. Your own call, separate from the triage score. Unset means `medium` |
| **Context** | Why it matters: campaign, what you saw, ticket |
| **Source** | Where it came from: a report, feed, person or case |
| **Date** | When it was observed (default: today) |
| **Status** | `active` (default), `revoked` (was malicious, no longer valid) or `false-positive` |
| **Review by** | Optional date to look at it again. Active rows show as due from that day |

The same indicator from a second source is a second row, since each source has its own label,
context and date. Adding it again from the same source updates that row. Rows that came from
a triage run also keep the verdict and score.

```bash
intelscope track add 198.51.100[.]23 evil[.]example --tlp AMBER --confidence high --source "CERT report 12" --context "phishing wave"
intelscope -f iocs.txt --track --tlp GREEN --source "feed X"     # enrich, then track everything checked
intelscope track list --tlp AMBER --search phishing
intelscope track edit 3 --tlp RED --confidence low
intelscope track edit 3 --status false-positive                  # or revoked, active
intelscope track list --due                                     # active rows whose review date has come
intelscope track import iocs.md                                # read a Markdown table back in (an export, or your own)
intelscope track export -o iocs.md                               # all rows, defanged
intelscope track export --max-tlp GREEN -o shareable.md          # leave out AMBER and RED
```

In the dashboard, **IOC tracker** adds, searches, edits and exports rows of the same form, and the
triage view saves its results there under **Save and export**. The dashboard keeps its rows in
the browser; the command line keeps its own in `%LOCALAPPDATA%\intelscope\tracker.json` (or
`$INTELSCOPE_TRACKER`). Move rows between them with the Markdown export and import.

The Markdown export is a table (`IOC | Type | TLP | Confidence | Source | Date | Context`, plus `Status` and `Review by` when a row uses them), newest first,
with the highest TLP of its rows stated at the top. Indicators are defanged unless you ask
for `--raw`. Share only what the label allows: `--max-tlp` exists for that.

Paste any list of indicators, separated by spaces, tabs, commas, semicolons, pipes or new lines, in any mix. Defanged forms, ports, quotes, brackets and list bullets are cleaned up. In the dashboard, check them in IOC triage (with progress, since free API tiers are rate limited), then use **Save and export > Add to tracker** to save the results with a TLP, source, context and date. **Import Markdown** reads a table with an IOC column back in; rows already there are updated, not duplicated.

### Re-check

In the dashboard, **Re-check** looks up the active rows shown in the tracker again and lists which verdicts changed.
Search and filter first to re-check a selection.

- It first says how many lookups it will make and how long the slowest source takes. Nothing is sent before **Start**.
- TLP:AMBER+STRICT and TLP:RED rows, allowlisted ones and rows checked in the last 24 hours are left out. You can
  include the strict and recent ones.
- It asks the sources afresh, not the cache. Finished rows are saved as they come in, so you can stop and go on later.
- A changed row keeps its previous verdict and the day it changed. The filter **Verdict changed** finds them.
- A source that gives no answer this time, because its key is not on this laptop or its quota is used up, keeps its
  earlier answer, marked with the date. A row that no source answered for stays as it was.

Rows marked revoked or false positive are not re-checked. In the OpenCTI bundle their indicator is `revoked`, so
importing it tells the platform to stop using it, unless another row still follows it. Triage shows it when an indicator is marked as a false positive.

## Usage

```bash
# A few indicators straight from a report
intelscope 185.220.101.47 "hxxps://login-portal[.]example/verify" 44d88612fea8a8f36de82e1278abb02f

# A file of IOCs -> HTML report for a stakeholder
intelscope -f examples/iocs.txt -o report.html

# STIX 2.1 for a TIP / SIEM (only malicious and suspicious results become Indicators)
intelscope -f iocs.txt --format stix > indicators.stix.json

# Full OpenCTI bundle with observables, indicators, relationships, TLP and a Report
intelscope -f iocs.txt -o case.opencti.json --tlp AMBER --source "CERT report 12" --context "phishing wave"
intelscope track export --format opencti -o tracker.opencti.json   # your IOC tracker, with each row's TLP and source

# Indicators only, with score and main observable type for OpenCTI
intelscope -f iocs.txt --format opencti-indicators -o indicators.opencti.json

# Pipeline use: only VirusTotal + AbuseIPDB, fail the job if anything is malicious
cat alert_iocs.txt | intelscope - -p vt,abuseipdb --format json --fail-on malicious

# Only show what needs attention
intelscope -f iocs.txt --min-verdict suspicious

# Add your own bad ASNs (e.g. bulletproof hosters from past cases) to the ASN check
intelscope -f iocs.txt --asn-blocklist examples/asn-blocklist.txt

# The dashboard
intelscope serve --open
```


<details>
<summary>All options</summary>

```
intelscope [IOC ...] [-f PATH] [-o PATH] [--format {table,json,csv,stix,opencti,opencti-indicators,html,md}]
         [--report-name TEXT] [--no-related]
         [-p LIST] [--list-providers] [--allowlist PATH] [--no-allowlist] [--asn-blocklist PATH]
         [--no-cache] [--cache-ttl HOURS] [--min-verdict VERDICT]
         [--fail-on {malicious,suspicious}] [-w WORKERS] [--demo] [-q]

intelscope serve [--port PORT] [--demo] [--no-cache] [-w WORKERS] [--open]
```

</details>

## Scoring

Each source reports an opinion from 0 to 100, or no opinion at all. IntelScope combines them
using a method simple enough to defend to a stakeholder:

1. **Weight** each source by how directly it measures maliciousness. A URLhaus payload hit
   (1.0) is stronger evidence than GreyNoise seeing an IP mass-scanning (0.7). Shodan
   exposure data is context, not maliciousness, unless Shodan tags the host as `c2` or
   `compromised`.
2. The **strongest weighted signal** sets the base score.
3. **Corroboration:** each additional source that independently scores ≥ 50 adds +10.
4. **Benign assertions** (GreyNoise RIOT, AbuseIPDB whitelist) override weak signals. When
   they contradict strong ones, the score drops by 20 and the conflict is shown so a human
   makes the call.

| Verdict | Score | Meaning |
|---|---|---|
| ⟁ **malicious** | ≥ 70 | Strong or corroborated evidence. Prioritise. |
| ▲▲ **suspicious** | 40–69 | Some evidence. Investigate. |
| ▲ **low** | < 40 | Known to sources, little or no malicious evidence |
| ? **unknown** | n/a | No source has a record. Absence of evidence is not evidence of absence. |
| ✓ **benign** | n/a | Allowlisted, or a source vouches for it |

> Verdicts are decision support, not ground truth. Shared hosting, CDNs and sinkholes all
> produce misleading signals, so verify before blocking.

### ASN blocklist

Some networks exist to host crime: bulletproof hosting, hijacked IP space, spam operations. An IP
in such a network deserves attention even when no other source has seen it yet. For every IP,
IntelScope looks up the origin ASN with RIPEstat and checks it against:

- **[Spamhaus ASN-DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/)**:
  autonomous systems controlled by spammers or cyber criminals. It is downloaded at most once a
  day and cached. If a download fails, the cached copy is used.
- **your own list** (`--asn-blocklist` or `INTELSCOPE_ASN_BLOCKLIST`): one ASN per line, `AS64500`
  or `64500`, with an optional `# reason` that shows up in the evidence.

A listed ASN scores 75 with weight 0.8. On its own that makes an IP **suspicious**, because a
bad ASN describes the neighbourhood, not the host. Together with any other source it becomes
**malicious**. For an IP on a clean network, the ASN, owner and prefix are shown as context
only, so the verdict doesn't change.

## Output formats

| Format | Use it for |
|---|---|
| `table` | Interactive triage in the terminal (default) |
| `json` | Full raw evidence per source, for scripting and archiving |
| `csv` | Spreadsheets and tickets. Cells are protected against formula injection, since IOCs are attacker-controlled. |
| `stix` | STIX 2.1 bundle of `indicator` objects with deterministic IDs |
| `opencti` | Full STIX 2.1 bundle with linked observables, indicators, relationships, TLP and a Report. Inferred from `.opencti.json`. |
| `opencti-indicators` | Only malicious and suspicious indicators, plus the IntelScope identity. Requests linked observables on import. |
| `html` | Self-contained report to hand to a stakeholder. No external assets, all values HTML-escaped. |

## OpenCTI bundle

`--format opencti` (or an output file ending `.opencti.json`) writes what you would otherwise create by
hand in OpenCTI. Import it under **Data > Import**, or in the dashboard use **Save and export > OpenCTI bundle** after a
triage run and **Import and export > Download OpenCTI bundle** in the IOC tracker.

Use **OpenCTI investigation** to review individual indicators, download the smaller
`opencti-indicators` bundle or add them directly to an investigation. Only the direct action
changes an investigation. Both OpenCTI exports use the same indicator IDs and STIX patterns.
The OpenCTI property extension carries the threat score. Source confidence is separate.
The full bundle includes explicit `based-on` relationships, so it disables automatic
observable creation. The indicator-only download has no TLP markings or Report.

| Created | From |
|---|---|
| **Observable** (IPv4-Addr, IPv6-Addr, Domain-Name, Url, StixFile) | every indicator that is not benign or allowlisted, with the standard STIX id so it merges with existing observables |
| **Indicator** with STIX pattern, score and main observable type, `based-on` the observable | malicious and suspicious results (every row, when exporting the tracker) |
| IP `belongs-to` **AS** | the ASN lookup, VirusTotal |
| IP `located-at` **Country** | AbuseIPDB, VirusTotal, ASN-DROP |
| Domain `resolves-to` IP | passive DNS (up to 10, malicious and suspicious only) |
| Indicator `indicates` **Malware** (family) | ThreatFox families, URLhaus and MalwareBazaar signatures. Not for false positives |
| Labels, external references (ThreatFox, URLhaus, MalwareBazaar, VirusTotal) | source tags and threat types |
| **TLP marking**, **author**, **Report** that holds everything | `--tlp` (default AMBER); `--source` becomes the author organisation; `--context` and `--date` go on the indicator. Tracker rows keep their own TLP, confidence, context, source and date |

### Objects and relationships in the dashboard

The IOC tracker has a tab **OpenCTI objects** for objects and relationships, so none of this needs a script.

- **Tracker rows** choose how they are created: *Observable and indicator* (default) or *Observable only*.
- **Objects:** IPv4, IPv6, domain, URL, file hash and AS number observables, and malware, tool, threat actor,
  intrusion set, campaign, attack pattern (a technique id such as `T1566.001` links to ATT&CK), vulnerability
  (CVE), sector, organization and country, each with its own TLP and description.
- **Relationships:** pick both ends (tracked indicators can be either end) and the relationship. Only the types
  OpenCTI accepts between those two kinds are offered, such as `uses`, `targets`, `attributed to`, `indicates`,
  `communicates with`, `resolves to`, `belongs to`, `located at`, plus `related to` between anything. Each
  relationship has its own TLP (including TLP:AMBER+STRICT), confidence, start date and description.
- **Editing:** Edit loads an object or relationship back into the form, both ends included; Delete asks twice.
  Objects named in a relationship are created for you with that relationship's TLP.
- **Export:** *Download OpenCTI bundle* writes the tracker rows, objects and relationships together. The
  *Rows to include* TLP filter applies to all three, and relationships that point at a left-out row are
  skipped and counted in the message. Everything is stored in this browser with the tracker and is part of its
  backup.

The command line has no editor for hand-made objects; it exports the tracker rows and the relationships taken
from enrichment.

Ids are deterministic, so importing the same bundle again updates instead of duplicating. A relationship is
only created from a value a source actually returned; `--no-related` leaves out everything but observables and
indicators. The dashboard and the command line build the same bundle. Written against the public STIX 2.1 and OpenCTI import format,
**not yet run against a live platform**: import a small bundle first and check the TLP and author mapping.

## Email addresses and CVEs

- Email addresses are read defanged too (`bad[at]evil[.]test`). RDAP only receives the domain; OpenCTI, your own platform, receives the full address.
- CVEs are scored from CISA KEV and EPSS. For a CVE, *malicious* means "exploited, act on it". STIX and OpenCTI exports write it as a vulnerability object, not an indicator.

## Case tracker

Dashboard only, under **Case work**. One entry per victim incident: victim, campaign (optional), intrusion, detection and reported dates, indicators, context and TLP.

- **Timeline** orders victims per campaign by intrusion date and counts days to detect and to report.
- **Shared indicators** lists what two or more victims have in common.
- **Export to Excel** writes sheets for incidents, indicators, timeline and shared indicators, with indicators defanged. Limit the rows by TLP before sharing.
- **Import** reads the Excel export (also after editing it in Excel) or a CSV with the columns `Victim, Campaign, Intrusion date, Detection date, Reported date, TLP, Indicators, Context`. Dates are `YYYY-MM-DD`. Duplicates are skipped.
- **Export for OpenCTI** writes campaigns, one incident per row and their indicators. Victim names and context are left out unless you tick the box. Not yet tested against a live platform.
- Entries stay in the browser (and in its backup file). Victim names are never sent to a lookup source.

Before a lookup, parts of a URL that hold an e-mail address are removed, and internal names (`.local`, `.corp`, `.internal`, `.lan` and the like) are not looked up at all. This does not catch encoded addresses such as base64.

## How it works

```
input ─▶ refang + classify ─▶ dedupe ─▶ allowlist ─▶ cache ─▶ concurrent lookups ─▶ score ─▶ export
         (detect.py)                    (allowlist.py) (cache.py)  (providers/, rate-limited)  (scoring.py) (export.py)
```

```
dashboard.html        the single-file dashboard (open it directly, or `intelscope serve`)
src/intelscope/
├── cli.py            argument parsing, progress, exit codes, `serve`
├── server.py         local dashboard + enrichment API (127.0.0.1 only)
├── relay.py          asks sources that refuse web pages, for the served dashboard
├── detect.py         refanging and IOC type detection
├── allowlist.py      known-benign filtering
├── enrich.py         thread pool fan-out, error isolation
├── ratelimit.py      thread-safe per-source rate limiter
├── cache.py          TTL cache with atomic writes
├── scoring.py        weighted, corroborated verdicts
├── export.py         JSON / CSV / STIX 2.1 / HTML
├── render.py         terminal table
├── palette.py        shared colour palette
└── providers/        one module per intel source (asn.py = ASN blocklist)
```

Adding a source means one class: subclass `Provider`, declare the indicator types, rate
limit and weight, implement `_lookup()`, then register it in `providers/__init__.py`. The dashboard has its own
copy of each source in `SOURCES`; a new host also goes on the list in `relay.py` and in `RELAY_CODE`.

## Security notes

- API keys are read from environment variables or a git-ignored `.env`. They are never
  passed as arguments, logged or written to output.
- Every indicator is treated as hostile input: HTML output is escaped, CSV cells are
  neutralised, and STIX patterns are escaped.
- IntelScope never connects to the indicator itself. An explicit OpenCTI investigation action can write to your platform.
- `intelscope serve` listens on `127.0.0.1` only, rejects requests with a foreign `Host`
  header (DNS rebinding) and its API needs a per-run token, so another website in your browser cannot use it.
- The dashboard keeps its keys in the browser, as plain text when you choose **Save in this browser**. Use
  **This tab only** on a shared laptop. Restore only backups you made yourself: a backup can also set the relay.
- Looking up an indicator in a third-party service can tip off an adversary or leak
  sensitive context (for example, an internal hostname). Know your OPSEC requirements before
  submitting indicators from an active incident.

## Development

```bash
pip install -e ".[dev]"
pytest          # all provider calls are mocked, no network needed
ruff check .
```

The dashboard has browser tests, also as a plain file without the server (Playwright + Chromium, no real network calls):

```bash
pip install -e ".[dev,e2e]" && python -m playwright install chromium
pytest -m e2e
```

CI runs lint and tests on Python 3.10–3.12 for every push, and the browser tests in a separate job.

To release: set the same new version in `pyproject.toml` and `src/intelscope/__init__.py`, merge, then publish a
GitHub release with the tag `v<version>`. The *Release* workflow checks the package and puts it on PyPI.

## Roadmap

Roughly in this order:

1. **Prove OpenCTI live.** It is written from the public GraphQL schema and needs a real platform to confirm.
2. **More for CVEs and email.** CVSS and description from NVD.
3. **Share the tracker.** Export as STIX 2.1 with TLP markings, push to MISP and OpenCTI, and import from CSV, STIX and MISP.
4. **Re-check on a schedule.** The dashboard re-checks on request; do it automatically, also on the command line.
5. **Blocklist and SIEM exports.** Filter by verdict and write plain lists, firewall formats and Splunk or Sentinel watchlists.
6. **Reach and polish.** A command line run that resumes after an interruption, configurable source weights, a Windows `.exe` and Docker.

ASN-DROP is published by [The Spamhaus Project](https://www.spamhaus.org/drop/terms/) and IP-to-ASN
data comes from [RIPEstat](https://stat.ripe.net/). Both are free; please respect their terms.

The demo data uses RFC 5737 documentation addresses, RFC 5398 documentation ASNs and reserved
TLDs only. The single real value is the hash of the harmless EICAR antivirus test file.

## License

MIT
