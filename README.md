# LinkShield
**Don't click. Verify first.** An explainable, passive multi-signal URL risk analyzer. React/TypeScript/Vite + FastAPI + SQLite. No target network access. No fake dashboard data.

## Run locally
Requires Node 24 and Python 3.12.

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-lock.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-access-log --no-proxy-headers
```

In a second terminal:
```bash
cd frontend
npm ci
npm run dev
```
Open the local Vite address printed by the terminal (normally http://localhost:5173). Vite proxies /api to FastAPI. Swagger at http://127.0.0.1:8000/docs in development.

## Test and build
```bash
cd backend
python -m pip install -r requirements-dev.txt
python -m pytest -q
cd ../frontend
npm ci
npm test
npm run build
npm audit
```
Production build can be served by the backend, as one origin. See [deployment](docs/deployment.md).

## Security & research
- [Security model and severity-ranked audit](docs/security-audit.md)
- [Detection and research methodology](docs/methodology.md)
- [Deployment verification and manual actions](docs/deployment.md)
- [Architecture](docs/architecture.md)

External URLhaus origin lookup is optional. Set URLHAUS_AUTH_KEY only in server environment if permitted. Do not put it in VITE_* variables. Without it, scans still work and reputation is Not checked. A negative origin lookup cannot exclude malicious paths.

No raw submitted URL is stored; history is opt-in and contains redacted indicators only. History is scoped to a random browser-held key; clearing storage loses access. Retention 30 days, purged at startup, hourly, and on access, up to 200 reports per key and 10,000 total. No promise of secure erasure from storage backups.

LinkShield is heuristic, not a validated classifier or a sandbox. Absence of findings does not guarantee safety.
