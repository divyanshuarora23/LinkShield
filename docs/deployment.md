# Production deployment and verification

## Recommended: one Render Docker web service
Single-origin deployment avoids cross-origin browser API traffic and extra hosting complexity. A frontend and backend can be independently hosted later, but the supplied build is intentionally same-origin. No live deployment has been made. No public URL is assumed.

### Local production rehearsal (no Docker)
From the extracted root, with Node 24, Python 3.12:
```bash
cd frontend
npm ci
npm run build
cd ../backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-lock.txt
mkdir -p data
APP_ENV=production DATABASE_URL=sqlite:///./data/linkshield.db CORS_ORIGINS="" \
  uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1 \
  --no-proxy-headers --no-access-log --limit-concurrency 80
```
In another terminal, with the same Python environment activated:
```bash
python scripts/smoke.py http://127.0.0.1:8000
```
The browser UI is at the local address above. Local HTTP is for rehearsal only; public deployment must enforce HTTPS. Swagger UI is development-only; the JSON OpenAPI contract remains available at /openapi.json under production security headers.

### Docker alternative
```bash
docker compose up --build -d
docker compose ps
docker compose logs --tail=30 linkshield
python scripts/smoke.py http://127.0.0.1:8000
docker compose restart linkshield
```
Dockerfile is multi-stage and runs the service as a non-root user. The named volume retains SQLite. Docker was not installed in the execution environment; the image and mounted disk still need validation.

### Render
1. Create a private Git repository with the extracted project, excluding secrets and generated dependencies. Run:
```bash
git init
git add .
git commit -m "Initial LinkShield implementation"
git branch -M main
git remote add origin <YOUR_ACTUAL_REPOSITORY_URL>
git push -u origin main
```
2. Authenticate at Render and create a Blueprint from that repository using the root render.yaml. Review paid starter plan and disk cost before approval. Set health check path /api/v1/health. If Blueprint fails, create Docker Web Service manually with Dockerfile at root, persistent disk mounted at /data. Confirm the disk is writable by container UID 10001. An ephemeral/free filesystem does not meet persistence requirements; do not rely on it for real saved history.
3. Set APP_ENV=production; DATABASE_URL=sqlite:////data/linkshield.db; CORS_ORIGINS empty (same origin). Set RATE_LIMIT_PER_MIN=60 and GLOBAL_RATE_LIMIT_PER_MIN=300 initially. Set URLHAUS_AUTH_KEY in server secret environment only if desired and permitted by URLhaus terms. No key is required. Keep one worker and one instance. Render supplies PORT; the Docker command binds to it.
4. Enable HTTPS, verify public routing, restrict network egress to required provider endpoint if platform supports it, and configure edge throttling. The application does not trust forwarded IP headers; behind a proxy, clients may share the application's peer limit. Configure verified edge rate limiting before broad public traffic. Do not simply enable trust of arbitrary forwarded headers.
5. From your machine, set ORIGIN to your actual HTTPS service URL from the hosting dashboard; run:
```bash
export ORIGIN='<ACTUAL_HTTPS_SERVICE_ORIGIN>'
curl -fsS "$ORIGIN/api/v1/health"
curl -fsS "$ORIGIN/openapi.json" >/dev/null
python scripts/smoke.py "$ORIGIN"
```
6. Verify history persists through a real host restart: save a benign URL in a browser with history enabled, restart the service in the host console, refresh History; verify the report remains, then delete it. Confirm encrypted backups, retention and restore policies. Disk persistence was tested locally, not on Render.
7. If optional provider configured: scan a benign public HTTPS origin with consent. Confirm external status is not NOT_CHECKED/PROVIDER_UNAVAILABLE. Verify known-match behavior using provider-approved safe test cases, not active malicious destinations. Provider API connectivity was mocked in regression tests and not verified live.
8. Review logs for URL and key redaction (application access logging disabled; hosting ingress/APM must also avoid request bodies, query strings and X-History-Key). Set monitoring and incident response for database failures, 429s, high latency and uptime. Run load and accessibility audits before public release.

## Split hosting alternative
The default frontend calls relative /api/v1. If Vercel is required, configure a same-origin reverse proxy rewrite from /api/:path* to the **actual** Render HTTPS origin plus /api/:path*. Configure SPA fallback for known frontend routes, with precedence after API rewrites; preserve X-History-Key and do not cache API responses. Ensure Vercel adds its own equivalent CSP and security headers for HTML. Do not place private credentials in VITE_ variables. A direct cross-origin variant would require explicitly changing the application's allowed connect-src and using the exact HTTPS Vercel origin in backend CORS_ORIGINS; no wildcard. This topology has not been verified; the provided supported configuration is one service. To generate the actual Vercel configuration after deploying the backend:

```bash
python scripts/configure_vercel.py '<ACTUAL_HTTPS_BACKEND_ORIGIN>'
cd frontend
npm ci
npm run build
npx vercel login
npx vercel --prod
```

Use the actual Vercel origin returned by the deployment command. Verify /api/v1/health, scan, save/delete, deep link navigation, non-caching, and header forwarding from the browser. See https://vercel.com/docs/routing/rewrites and https://vercel.com/docs/frameworks/frontend/vite.

## PostgreSQL option
The SQLAlchemy DB layer supports PostgreSQL URI normalization but the driver is optional and this path was not integration-tested. For a managed PostgreSQL host, install psycopg[binary] in the backend and include its pinned audited version in the Docker requirements lock; configure DATABASE_URL with the provider-supplied SSL-enabled DSN. Verify startup, persistence, isolation, expiration, deletion and backups before switching off SQLite. Do not expose connection strings in frontend or logs.

## Remaining manual actions
- Select hosting provider; authorize billing and authenticate Git and hosting accounts.
- Push source and select the Blueprint; verify Docker image build and disk mount permissions.
- Supply optional API key and verify provider terms/connection.
- Run production smoke tests against the real HTTPS origin; verify proxy and CORS behavior, persistence across restart, and external API connectivity.
- Configure TLS, ingress protection, egress restrictions, retention/backup practices and monitoring.
- Complete an external security review, accessibility audit and dataset evaluation; do not claim accuracy or broad security assurance based on test pass counts.
