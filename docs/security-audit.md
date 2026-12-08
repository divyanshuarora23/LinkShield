# LinkShield security audit — 2026-12-08
## Scope and assurance
Initial implementation review, not a pentest of a previously deployed system. Reviewed frontend rendering/networking, URL parser, risk engine, external API transport, storage, API permissions, error handling, CORS, rate limiting, dependency manifests, and deployment configuration. Findings describe issues discovered during construction and residual risks. No live hosted deployment, external penetration test, provider credential, load test, host logs or external labelled dataset available. Passing tests is evidence for specific behaviors, not proof of security. Severity is qualitative, not a CVSS score.

## Severity-ranked findings
| Severity | Finding | Status / treatment |
|---|---|---|
| Critical | Arbitrary URL fetching could enable SSRF, metadata access, DNS rebinding and redirect attacks | Not introduced: engine never resolves or fetches targets. Offline PSL, fixed HTTPS reputation endpoint, redirects disabled, no client-controlled destination; no proxy environment inheritance. Regression tests block network and check provider calls. |
| High | Cross-user history access / IDOR | Mitigated by design: 256-bit browser capability, SHA-256 digest at rest, required on all history/stat/delete routes, parameterized owner + ID lookup. Tests for cross-owner read/delete. Capability theft (browser compromise) remains possible. |
| High | Secret-bearing URL fields in history, logs or external lookup | Mitigated: opt-in storage excludes full URLs, hostname, paths, query values, tokens, credentials and fragments. External consent sends origin only, skips IP/internal/credential-bearing URLs; no target retrieval. Hostnames can themselves be sensitive: consent text warns origin sharing. Hosting logs/APM outside app require review. |
| High | Rate-limit bypass and public availability risk | Partial mitigation: bounded fixed-window peer and global counters; ignore untrusted forwarded headers; one worker, bounded body, concurrency and history caps. Proxy clients may share limits, restarts reset counters, fixed-window burst remains. Require verified edge throttling and load tests before broad public release. |
| Medium | Brand impersonation false negatives | Confirmed during development: brand-bearing subdomain and one-character brand lookalike were missed. Fixed by subdomain token comparison and adjusted conservative similarity threshold. Regression tests added. False positives/negatives remain until calibrated on held-out datasets. |
| Medium | Browser-dependent malformed/ambiguous authority parsing | Fixed: reject shorthand/octal/hex numeric hosts, invalid percent sequences, ambiguous authority characters, malformed brackets, IPv6 zone IDs and bad ports. Strict HTTP/HTTPS, IDNA and offline suffix handling. Parser differences remain a general risk; no navigation occurs. |
| Medium | UI crash with malformed successful API response | Mitigated by envelope checks and surfaced error; regression tests. Deep schema mismatches and unexpected failures still merit fuzzing. |
| Medium | XSS via untrusted URL and report data | Mitigated: React text rendering, no executable HTML injection or destination anchors; same-origin CSP, frame denial, no-referrer. Test attempts to render an HTML payload as hostname. Browser capability storage remains exposed if an XSS is found. |
| Medium | SQL injection | Mitigated: parameterized SQLAlchemy statements, UUID path validation and key format validation; no user-controlled SQL identifiers. Injection-shaped history key rejected. |
| Medium | Overbroad CORS or exposed API credentials | Mitigated: exact HTTPS allowlist in production, no wildcard or credentialed CORS, same-origin design, secret backend env only. Tests disallow malicious origin and wildcard config. Host proxy configuration remains untested. |
| Medium | Storage exhaustion and privacy retention | Partial mitigation: 200 records/key, 10,000 total, purge at startup/hourly/on access, file persistence and key-scoped deletion tests. SQLite pages, filesystem snapshots, backups and deleted rows may retain old data physically; secure erasure not promised. Monitor disk and backups. |
| Low | Dependency vulnerability exposure | npm audit and pip-audit returned no known advisories at scan time. Audit JSON included. Not proof of no supply-chain defects; Docker OS image and optional PostgreSQL dependencies were not scanned. |
| Low | Malformed or unavailable provider response / false clean | Explicit statuses; provider failures and redirects do not become safe. Timeouts, provider credential absence, and no-match logic distinguish not checked/unavailable/no known match. Origin-only scope limits coverage. |
| Low | Error leakage and caching | Generic validation/DB/unexpected errors, parameter-hiding SQLAlchemy config, disabled access logs in deployment, no-store API headers. Review platform ingress logs, error traces after response start and APM before release. |
| Informational | User capability lifecycle | Clearing browser storage loses access to saved records; no user account or key recovery; expired records purged automatically when service is running. Treat key as secret. |
| Informational | Risk score calibration | Heuristic and configurable; confirmed provider hit has explicit override. No claim that score is probability or that zero indicates safety. No live content assessment. |

## External trust boundaries
External origin lookup is optional, fixed endpoint https://urlhaus-api.abuse.ch/v1/url/ (URLhaus community API requires Auth-Key and fair-use/possibly commercial terms). The lookup only checks a normalized origin, not a full path. URLhaus focuses on malware URLs, not comprehensive phishing coverage. Google Safe Browsing v4 is deprecated and non-commercial; not integrated. Consider current Google Web Risk or a privacy-preserving provider after terms review. Do not submit confidential or token-bearing URLs to third parties.
References:
- https://urlhaus.abuse.ch/api/
- https://github.com/abusech/URLhaus/blob/master/lookup_url.py
- https://developers.google.com/safe-browsing/v4/
- https://render.com/docs/disks

## Regression evidence
See backend/tests and frontend/src/App.test.tsx; browser smoke script asserts no off-origin browser requests and exercises real scan, validation, private history, deletion and responsive navigation. Actual local HTTP production rehearsal uses built assets and the real database/API. Dependency audit artifacts are the direct JSON outputs. Remaining exposure: production platform, proxy behavior, dependency/OS auditing, DAST and independently labelled performance evaluation.
