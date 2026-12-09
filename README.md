# LinkShield

### Don't Click. Verify First.

**LinkShield** is an explainable, privacy-preserving URL threat detection
and phishing risk assessment platform that helps users evaluate suspicious
links before interacting with them.

![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?logo=typescript&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?logo=sqlite&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?logo=docker&logoColor=white)

---

## Overview

Phishing attacks, malicious redirects, deceptive domains and fraudulent
websites continue to pose significant cybersecurity risks to internet users.

LinkShield addresses this problem through a multi-signal URL analysis
framework that evaluates lexical, structural, domain-based, brand
impersonation and optional threat intelligence indicators.

Unlike active website scanners, LinkShield performs passive URL analysis
without opening, executing or directly interacting with the submitted
destination, reducing the security and privacy risks associated with
analyzing potentially malicious links.

The platform provides an explainable risk score, detailed security
findings and actionable recommendations through a responsive web
interface.

## Key Features

- **Multi-Signal URL Analysis** — Evaluates multiple security indicators
  instead of relying on a single detection technique.
- **Explainable Risk Scoring** — Provides a risk score between 0 and 100,
  with individual findings and score contributions.
- **Brand Impersonation Detection** — Identifies potentially deceptive
  domains resembling known organizations.
- **Phishing Pattern Detection** — Detects suspicious keywords, unusual
  URL structures, embedded credentials and redirect parameters.
- **Internationalized Domain Analysis** — Identifies Punycode and
  potentially deceptive domain representations.
- **Threat Intelligence Integration** — Supports optional URLhaus
  reputation lookup.
- **Privacy-Preserving Analysis** — Does not directly visit or resolve
  submitted destinations.
- **Private Scan History** — Supports opt-in storage of redacted reports
  with browser-specific access and deletion controls.
- **Interactive Dashboard** — Displays risk distribution, scan history
  and commonly detected security indicators.
- **Responsive Interface** — Supports desktop and mobile devices with
  accessible loading, error and empty states.

## Technology Stack

| Layer | Technologies |
|---|---|
| Frontend | React, TypeScript, Vite |
| Styling | Responsive CSS |
| Backend | Python, FastAPI, Pydantic |
| Database | SQLite, SQLAlchemy |
| URL Analysis | IDNA, Public Suffix List, Rule-Based Detection |
| Threat Intelligence | URLhaus API |
| Backend Testing | Pytest |
| Frontend Testing | Vitest, React Testing Library |
| End-to-End Testing | Playwright |
| Deployment | Docker, Render, Vercel |

## System Architecture

```mermaid
flowchart TD
    A[User] --> B[React Frontend]
    B --> C[FastAPI Backend]
    C --> D[URL Validation and Parsing]
    D --> E[Feature Extraction]
    E --> F[Multi-Signal Detection Engine]
    D --> G[Optional Threat Intelligence]
    F --> H[Risk Scoring Engine]
    G --> H
    H --> I[Explainable Security Report]
    I --> B
    I --> J{History Consent}
    J -->|Enabled| K[(SQLite Database)]
    K --> L[Private Dashboard]
    J -->|Disabled| M[No Persistent Storage]
```

## Risk Scoring Framework

LinkShield combines independently explainable security indicators into
a weighted risk score.

| Detection Category | Maximum Contribution |
|---|---:|
| Domain and hostname anomalies | 25 |
| Suspicious URL structure | 20 |
| Phishing-related patterns | 20 |
| Brand impersonation | 20 |
| External threat intelligence | 15 |
| **Total** | **100** |

Category-level limits reduce excessive scoring caused by overlapping
indicators. A confirmed reputation match applies an explicit adjustment
to raise the risk score to at least 75.

### Risk Classification

| Score | Risk Level |
|---|---|
| 0–24 | Low |
| 25–49 | Moderate |
| 50–74 | High |
| 75–100 | Critical |

The risk score represents a heuristic assessment of detected indicators.
It is not a statistically calibrated probability of malicious activity.

## Project Structure

```text
LinkShield/
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── engine.py
│   │   ├── intelligence.py
│   │   └── db.py
│   ├── tests/
│   ├── .env.example
│   ├── requirements.txt
│   ├── requirements-lock.txt
│   └── requirements-dev.txt
│
├── frontend/
│   ├── src/
│   ├── package.json
│   ├── package-lock.json
│   ├── tsconfig.json
│   └── vite.config.ts
│
├── docs/
│   ├── architecture.md
│   ├── methodology.md
│   ├── security-audit.md
│   ├── deployment.md
│   ├── verification.md
│   └── screenshots/
│
├── scripts/
│   ├── evaluate.py
│   ├── smoke.py
│   ├── browser_smoke.py
│   └── configure_vercel.py
│
├── Dockerfile
├── compose.yaml
├── render.yaml
├── .gitignore
└── README.md
```

## Getting Started

### Prerequisites

Ensure the following are installed:

- Python 3.12
- Node.js 24
- npm
- Git

### 1. Clone the Repository

```bash
git clone <YOUR_REPOSITORY_URL>
cd LinkShield
```

### 2. Backend Setup

Navigate to the backend directory:

```bash
cd backend
```

Create a virtual environment:

```bash
python -m venv .venv
```

Activate the environment.

**Windows (PowerShell):**

```powershell
.\.venv\Scripts\Activate.ps1
```

**Linux / macOS:**

```bash
source .venv/bin/activate
```

Install the dependencies:

```bash
python -m pip install -r requirements-lock.txt
```

Start the FastAPI server:

```bash
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-access-log --no-proxy-headers
```

### 3. Frontend Setup

Open a second terminal from the project root:

```bash
cd frontend
npm ci
npm run dev
```

### 4. Access the Application

| Service | URL |
|---|---|
| Frontend | http://localhost:5173 |
| Backend | http://127.0.0.1:8000 |
| Swagger API Documentation | http://127.0.0.1:8000/docs |
| API Health Check | http://127.0.0.1:8000/api/v1/health |

The local analysis engine works without external API credentials.

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/v1/health` | Check application and database health |
| POST | `/api/v1/scan` | Analyze a submitted URL |
| GET | `/api/v1/history` | Retrieve private scan history |
| GET | `/api/v1/history/{scan_id}` | Retrieve a saved security report |
| DELETE | `/api/v1/history/{scan_id}` | Delete a saved report |
| GET | `/api/v1/stats` | Retrieve scan statistics |

### Example Scan Request

```bash
curl -X POST http://127.0.0.1:8000/api/v1/scan \
  -H "Content-Type: application/json" \
  -d '{"url":"https://example.com","save_history":false,"use_external_intelligence":false}'
```

History-related operations require a valid browser-specific history key.

## Security and Privacy

LinkShield follows a security-by-design approach to minimize risks
associated with processing untrusted URLs.

### Security Controls

- Passive analysis without arbitrary destination fetching.
- Protection against server-side request forgery through architectural
  restrictions.
- No DNS resolution of submitted destinations.
- Strict HTTP and HTTPS URL validation.
- External provider redirect restrictions.
- Content Security Policy and secure response headers.
- Restricted CORS configuration.
- Parameterized database operations.
- Request body limits and rate limiting.
- Generic error responses that avoid exposing sensitive implementation
  details.
- Server-side management of API credentials.
- Browser-specific history access controls.

### Privacy Controls

- Raw submitted URLs are not retained in persistent storage.
- Scan history is disabled by default.
- Saved reports exclude sensitive URL paths, credentials, query values,
  fragments and hostnames.
- History records expire after 30 days.
- Users can delete their saved reports.
- External reputation checks require explicit consent.
- Optional URLhaus lookups transmit only the normalized URL origin.

Deletion does not guarantee physical erasure from database pages,
filesystem snapshots or backups.

For the complete assessment, see the
[Security Audit](docs/security-audit.md).

## Environment Variables

| Variable | Description |
|---|---|
| `APP_ENV` | Application environment |
| `DATABASE_URL` | Database connection URL |
| `CORS_ORIGINS` | Comma-separated allowed frontend origins |
| `URLHAUS_AUTH_KEY` | Optional server-side URLhaus authentication key |

Never commit credentials or actual `.env` files to the repository.

External intelligence is optional. If the provider is not configured,
LinkShield continues to perform local URL analysis.

## Testing and Quality Assurance

### Backend Tests

```bash
cd backend
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

### Frontend Tests

```bash
cd frontend
npm ci
npm test
```

### Production Build

```bash
cd frontend
npm run build
```

### Dependency Auditing

```bash
npm audit
```

For Python dependency auditing:

```bash
cd backend
python -m pip_audit -r requirements-lock.txt
```

### Verification Results

| Verification | Result |
|---|---|
| Backend automated tests | 48/48 passed |
| Frontend automated tests | 7/7 passed |
| TypeScript compilation | Passed |
| Production frontend build | Passed |
| Desktop browser smoke testing | Passed |
| Mobile browser smoke testing | Passed |
| Local end-to-end API connectivity | Passed |
| SQLite persistence across application restarts | Passed |
| Automated accessibility checks on tested screens | Passed |
| npm vulnerability audit | No known vulnerabilities reported at audit time |
| Python vulnerability audit | No known vulnerabilities reported at audit time |

These results represent local verification performed during development.
They do not constitute a guarantee of application security or detection
accuracy.

## Research Contribution

The proposed contribution of LinkShield is an explainable,
privacy-conscious multi-signal framework that integrates lexical,
structural, brand-based and optional reputation indicators into a
transparent URL risk assessment.

The framework addresses:

- Dependence on individual phishing detection indicators.
- Limited explainability of conventional risk classifications.
- Privacy concerns associated with active URL scanning.
- Difficulty interpreting technical security findings.

The project includes a research evaluation script for comparing:

1. Simple rule-based detection.
2. Lexical-only detection.
3. Proposed multi-signal detection.

The evaluation framework supports:

- Accuracy
- Precision
- Recall
- F1-score
- False-positive rate
- Feature-extraction latency

Run it with provenance metadata and save a machine-readable report:

```bash
python scripts/evaluate.py /path/to/held_out_urls.csv --dataset-name "Name" --source "URL or citation" --collected-at YYYY-MM-DD --license "License" --task phishing --output evaluation.json
```

CSV headers are `url,label`; use `1` for malicious and `0` for benign. The report includes class support, confusion counts, duplicate and invalid URL counts, provenance fields and the input CSV SHA-256. Exact duplicate URLs count once; conflicting duplicate labels are rejected. Use licensed, timestamped data and split by registrable domain or time before tuning and evaluation. The script cannot validate label quality, and no dataset is included.

Experimental performance depends on the supplied labelled dataset.
No benchmark accuracy is claimed without empirical validation.

See [Research Methodology](docs/methodology.md) for further details.
For a source-reviewed dataset recommendation and a local, domain-separated
preparation workflow, see [Dataset Workflow](docs/datasets.md).

## Deployment

LinkShield includes a containerized deployment configuration.

### Docker

```bash
docker compose up --build
```

### Supported Hosting Options

- Render — Recommended single-origin deployment.
- Vercel — Optional separate frontend deployment.
- Docker-compatible hosting platforms.

Persistent storage is required to preserve SQLite history across
production restarts and redeployments.

For detailed hosting instructions, environment configuration,
production verification and remaining manual steps, see
[Deployment Guide](docs/deployment.md).

Public deployment has not yet been independently verified.

## Limitations

- LinkShield performs passive analysis rather than active webpage
  inspection.
- Heuristic detection may produce false positives and false negatives.
- External reputation coverage depends on provider availability.
- Origin-only reputation checks cannot evaluate every malicious path.
- Newly created phishing domains may not appear in threat databases.
- The risk score is not a calibrated probability of malicious activity.
- An absence of detected threats does not guarantee that a URL is safe.

## Future Scope

- Machine learning-based detection and model calibration.
- Expanded threat intelligence integrations.
- Browser extension for real-time link assessment.
- QR code-based URL analysis.
- Advanced homograph and typosquatting detection.
- Evaluation using independently labelled phishing datasets.
- Distributed rate limiting and scalable database infrastructure.
- Multilingual security awareness and recommendations.

## Documentation

| Document | Description |
|---|---|
| [System Architecture](docs/architecture.md) | Technical architecture and application components |
| [Security Audit](docs/security-audit.md) | Security findings, mitigations and residual risks |
| [Research Methodology](docs/methodology.md) | Detection framework and evaluation methodology |
| [Deployment Guide](docs/deployment.md) | Hosting and production configuration |
| [Verification Report](docs/verification.md) | Testing results and verification limitations |

## Disclaimer

LinkShield is intended for cybersecurity awareness, educational
research and preliminary URL risk assessment.

It should not be used as the sole source of truth when determining
whether a website is safe.

---

**LinkShield — Don't Click. Verify First.**
