# Verification record — 2026-12-08
## Verified in selected development environment
- Python 3.12, Node 24.
- 48 backend regression tests passed, including URL parser, deterministic scores, passive-only SSRF/DNS test, malformed inputs, provider timeout/redirect, CORS, history capability isolation, SQL injection-shaped input, rate limiting, persistence across app restarts and database error handling.
- 7 frontend regression tests passed, covering loading, real report rendering, backend and network errors, untrusted text, malformed JSON envelope, findings, reset and empty history.
- TypeScript strict build and Vite optimized bundle: passed.
- npm audit: zero known advisories from npm audit service at execution time.
- pip-audit: zero known advisories in resolved backend runtime dependencies; JSON outputs retained. Installed the exact audited requirements lock in a clean Python virtual environment.
- Production-mode local HTTP smoke test: passed against actual Uvicorn with compiled frontend assets; health, OpenAPI, three scans, invalid input, private history, cross-key isolation, stats, deletion and malicious origin CORS.
- Chromium real browser test: passed desktop 1440px and mobile 375px; scanner, invalid input, suspicious result, view/delete private history, empty state, methodology, no horizontal overflow on tested screens, no browser errors, no off-origin requests.
- axe-core automated WCAG 2.0 A/AA and 2.1 AA rules: zero detected violations on desktop scanner, report and empty history. Automated checks do not establish WCAG conformance; manual keyboard, screen reader, zoom and colour perception tests still needed.
- SQLite persistence: verified by lifecycle restart in automated tests; production hosting volume not verified.
- Screenshots captured from actual local production build, not fabricated or mocked.

- A second actual production-mode HTTP smoke run from the clean audited Python virtual environment passed.
- Clean npm ci from the package lock, frontend tests and optimized build also passed.

## Not verified
Docker daemon unavailable; Docker build and mounted volume on target host must be tested. No live hosting URL or credentials. Optional URLhaus requests were mocked, not real provider checks. No load test, external security assessment, production network policy/ingress logging review, commercial provider licensing, or dataset validation. No claim of general security assurance or detection accuracy.
