# IntelScope triage

> 8 indicators, <DATE>, IntelScope 0.3.0. Indicators are defanged.

| Verdict | Score | Indicator | Type | Evidence |
|---|---|---|---|---|
| malicious | 100 | `198[.]51[.]100[.]23` | ipv4 | VirusTotal: 7/94 engines malicious, 2 suspicious; AbuseIPDB: 100% abuse confidence, 1,284 reports (90d) · ExampleHost / NL; ThreatFox: 1 ThreatFox indicator · ExampleLoader · botnet C2 · confidence 85%; GreyNoise: classified malicious (mass scanning); Shodan InternetDB: ports 22, 3389 · tags: self-signed; Censys: threat label c2 · ports 22, 3389, 8443 · ssh, rdp, http · AS64500 EXAMPLE-BULLETPROOF; OpenCTI: known observable · score 80 · labels: c2, tlp-amber; Passive DNS: 38 records · 3 distinct domains · 2026-09-14 to 2026-11-20 · e.g. update-check.cdn-delivery.test, secure-login-micros0ft.test; ASN blocklist: AS64500 EXAMPLE-BULLETPROOF is on Spamhaus ASN-DROP |
| malicious | 100 | `hxxp://update-check[.]cdn-delivery[.]test/payload/inv_2291[.]exe` | url | VirusTotal: 18/96 engines malicious · trojan.agenttesla; URLhaus: malware_download URL, online · AgentTesla, exe; ThreatFox: 1 ThreatFox indicator · AgentTesla · payload delivery · confidence 75%; urlscan.io: 4 public scans · latest 2026-11-20 · verdict: malicious |
| malicious | 100 | `44d88612fea8a8f36de82e1278abb02f` | md5 | VirusTotal: 61/72 engines malicious · eicar/test-file |
| suspicious | 48 | `secure-login-micros0ft[.]test` | domain | VirusTotal: 4/94 engines malicious; urlscan.io: 9 public scans · latest 2026-11-22 · impersonates Microsoft; OpenCTI: known observable · labels: phishing; RDAP / WHOIS: registered 2026-11-22 (3 days ago) · Example Registrar Inc.; Passive DNS: 6 records · 1 distinct addresses · 2026-11-22 to 2026-11-24 · e.g. 198.51.100.23 |
| low | 31 | `192[.]0[.]2[.]10` | ipv4 | VirusTotal: 1/94 engines malicious; AbuseIPDB: 34% abuse confidence, 41 reports (90d); GreyNoise: internet background noise; Shodan InternetDB: ports 80, 443, 8080 · 3 CVEs; Censys: ports 80, 443, 8080 · http, https · AS64502 EXAMPLE-HOSTING; urlscan.io: 2 public scans · latest 2026-10-02; Passive DNS: 412 records · 87 distinct domains · 2024-02-01 to 2026-11-25 · e.g. shop-one.example, blog-two.example (+85); ASN blocklist: AS64502 EXAMPLE-HOSTING · 192.0.2.0/24 · not blocklisted |
| unknown | 0 | `intranet-portal[.]example` | domain | no source has a record of this indicator |
| benign | 0 | `203[.]0[.]113[.]77` | ipv4 | VirusTotal: 0/94 engines malicious; AbuseIPDB: 0% abuse confidence, 0 reports (90d); GreyNoise: known business service (RIOT): Example Search Crawler; ASN blocklist: AS64501 EXAMPLE-SEARCH · 203.0.113.0/24 · not blocklisted |
| benign | 0 | `8[.]8[.]8[.]8` | ipv4 | allowlisted: allowlisted IP |
