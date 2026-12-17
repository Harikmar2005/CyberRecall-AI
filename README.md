# CyberRecall AI

AI-powered cybersecurity Incident Response Agent and adaptive SOC platform built with **React + Vite + Tailwind CSS** on the frontend and **Python FastAPI + SQLAlchemy + SQLite + Hindsight** on the backend.

## Core Capabilities

1. **AI Investigation Agent (`backend/app/services/investigation_agent.py`, `llm_provider.py`)**
   - Configurable server-side LLM provider and model (`gemini`, `openai`, or `openai_compatible`).
   - Analyzes incident metadata, extracted indicators (IPs, usernames, ports, hosts, timestamps), normalized log events, deterministic detection rules, and historical Hindsight context.
   - Separates confirmed current evidence from AI-generated hypotheses, assigns calibrated confidence with explanation, and enforces analyst approval for any disruptive containment action.
2. **Security Detection & Evidence Correlation Engine (`backend/app/services/detection_engine.py`)**
   - Parses and normalizes Linux SSH auth logs, Firewall logs, Web access logs, and Windows Security Event logs.
   - Neutralizes untrusted prompt-injection patterns in uploaded logs before passing evidence to the LLM.
   - Executes deterministic detection rules (`SSH_BRUTE_FORCE`, `REPEATED_AUTH_FAILURES`, `SUSPICIOUS_LOGIN_PATTERN`, `FAILED_LOGINS_FOLLOWED_BY_SUCCESS`, `UNUSUAL_SOURCE_IP_ACTIVITY`, `TIME_BASED_EVENT_CORRELATION`) with MITRE ATT&CK mapping when directly supported.
3. **Hindsight Persistent Memory Workflow (`backend/app/services/hindsight_memory.py`)**
   - Dedicated SOC bank: `cyberrecall-soc`.
   - Queries historical investigations via `arecall()` and `areflect()` during investigation, compares historical root causes & remediations with current evidence, degrades gracefully with explicit warnings if disabled/unavailable, and retains **only analyst-validated** outcomes with deduplication.
4. **Evidence Reference Validation, Confidence Calibration & Safety (`backend/app/services/evidence_validator.py`)**
   - Server-side validator ensures every `confirmed_evidence` item traces strictly to current incident/log/detection evidence IDs, rejects fabricated IPs or unsupported usernames, demotes ungrounded statements to `ai_hypotheses`, and calibrates confidence scores with uncertainty notes.
   - Disruptive containment actions (`block`, `disable`, `isolate`, `firewall`, `revoke`, `rotate`) always enforce `requires_analyst_approval=true` and never auto-execute.
5. **Adaptive Performance, Accuracy Evaluation & Hackathon Demo (`backend/app/services/evaluation_service.py`, `demo_service.py`)**
   - Persists investigation duration (`duration_ms`), historical matches retrieved, useful match counts, per-memory analyst feedback (`relevant` / `partially_relevant` / `irrelevant`), steps recommended vs reused from history, recommendation acceptance, and remediation outcomes in SQLite.
   - Side-by-side single-incident Baseline vs Memory-assisted comparison (`POST /api/metrics/memory-effectiveness/{incident_id}`) and 8-case false-positive / precision / recall / Brier calibration evaluation (`GET /api/metrics/accuracy-evaluation`).
   - Repeatable two-incident SSH brute-force Hackathon Demo (`HackathonDemoView.tsx`, `/api/demo/*`) with isolated `is_demo` tracking and safe reset.
6. **Investigation Workspace & Hackathon Demo UI (`src/components/`)**
   - `InvestigationWorkspace.tsx`: 10-section workflow with evidence validation coverage, prompt-injection telemetry, retrieval reasons, applicability & independent verification checks, per-memory analyst feedback, and exportable JSON report.
   - `HackathonDemoView.tsx`: Guided 5-step Demo Workspace (First Incident -> Analyst Validation -> Second Incident -> Memory Benefit -> Accuracy & Safety) + Safe Demo Reset.
   - `PerformanceView.tsx`: Real SQLite aggregate metrics, baseline-vs-memory benchmark runner, and Hindsight `reflect` query panel.

## API Endpoints

### Incidents & System Health
- `GET /health` — Root service health, SQLite connectivity, and Hindsight readiness probe.
- `GET /api/health` — API-prefixed service health, SQLite connectivity, and Hindsight readiness probe.
- `GET /api/incidents` — List incidents with optional `severity`, `status`, `search`, `limit`, and `offset`.
- `POST /api/incidents` — Create and persist a new incident in SQLite.
- `GET /api/incidents/{incident_id}` — Fetch incident details and linked investigations.
- `DELETE /api/incidents/{incident_id}` — Delete incident and cascade-delete investigations/logs/detections.

### Security Log Ingestion & Detections
- `POST /api/logs/incidents/{incident_id}/ingest` — Normalize raw logs, sanitize untrusted content, and run deterministic detection rules.
- `GET /api/logs/incidents/{incident_id}` — Retrieve stored normalized log events, detections, and extracted indicators.

### AI Investigation Agent Workflow
- `POST /api/investigations/incidents/{incident_id}/start` — Execute AI investigation workflow (detections + optional Hindsight recall/reflect + configurable LLM analysis).
- `GET /api/investigations/{investigation_id}` — Retrieve full investigation workflow state.
- `GET /api/investigations/{investigation_id}/report` — Retrieve structured investigation report.
- `GET /api/investigations/{investigation_id}/memories` — Retrieve recalled Hindsight comparisons.
- `POST /api/investigations/{investigation_id}/validate` — Record analyst validation (keeping AI hypotheses separate) and optionally retain confirmed outcome in Hindsight.
- `POST /api/investigations/{investigation_id}/remediation` — Update remediation action and outcome.

### Hindsight Memory, Performance Evaluation & Hackathon Demo
- `GET /api/memory/health` — Probe Hindsight connectivity and bank status.
- `POST /api/memory/retain` — Retain analyst-validated experience in `cyberrecall-soc`.
- `POST /api/memory/recall` — Retrieve similar historical investigations.
- `POST /api/memory/reflect` — Synthesize historical SOC summaries.
- `GET /api/metrics/investigations` — Aggregate real SQLite investigation duration, reuse, and outcome metrics.
- `POST /api/metrics/evaluations/run` — Execute repeatable baseline-vs-memory evaluation benchmark.
- `POST /api/metrics/memory-effectiveness/{incident_id}` — Run controlled side-by-side Baseline vs Memory-assisted comparison on the same incident data.
- `GET /api/metrics/accuracy-evaluation` — Execute 8-case false-positive, precision/recall, confusion-matrix, and Brier calibration suite.
- `GET /api/demo/state` — Retrieve repeatable two-incident SSH Hackathon Demo state and scenario specs.
- `POST /api/demo/incidents/{scenario_key}` — Create unique-ID isolated `incident_a` or `incident_b` and ingest SSH logs.
- `POST /api/demo/reset` — Safely delete only `is_demo=True` incidents while preserving operational incidents and Hindsight bank `cyberrecall-soc`.

## Environment Variables

Configure backend environment variables in `backend/.env` (see `backend/.env.example`):

```env
# Server-side LLM provider configuration (never exposed to React)
LLM_PROVIDER=gemini
LLM_MODEL=gemini-4-hydrogen
LLM_API_KEY=""
GEMINI_API_KEY=""
LLM_BASE_URL=""
LLM_TIMEOUT_SECONDS=45.0
LLM_MAX_ATTEMPTS=3

# Hindsight persistent memory configuration
HINDSIGHT_ENABLED=false
HINDSIGHT_API_URL="http://localhost:8888"
HINDSIGHT_API_KEY=""
HINDSIGHT_BANK_ID="cyberrecall-soc"
HINDSIGHT_TIMEOUT_SECONDS=30.0
HINDSIGHT_MAX_ATTEMPTS=3
```

All API keys (`LLM_API_KEY`, `GEMINI_API_KEY`, `HINDSIGHT_API_KEY`) are strictly server-side and are never exposed to the React frontend or returned in API responses.

## Setup & Running Independently

### 1. Backend (FastAPI + SQLite + Hindsight + AI Agent)

```bash
cd backend
cp .env.example .env
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Run the API server on port 8000
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Run automated unit & API tests (mocked LLM HTTP transport & mocked Hindsight client):

```bash
cd backend
.venv/bin/python3 -m pytest -c pytest.ini -v -m "not integration"
```

Run real Hindsight integration tests against a running Hindsight server:

```bash
cd backend
RUN_HINDSIGHT_INTEGRATION_TESTS=true \
HINDSIGHT_ENABLED=true \
HINDSIGHT_API_URL="http://localhost:8888" \
HINDSIGHT_BANK_ID="cyberrecall-soc" \
.venv/bin/python3 -m pytest -c pytest.ini -v -m integration
```

### 2. Frontend (React + Vite + Tailwind CSS)

From the project root:

```bash
npm install
npm run dev
```

The Vite dev server runs on port `3000` and proxies `/api/*` requests to `http://127.0.0.1:8000` (configurable via `VITE_DEV_PROXY_TARGET`).

Type-check and build for production:

```bash
npm run lint
npm run build
```

### 3. Google AI Studio & Separate Cloud Run Backend Deployment

In the Google AI Studio preview runtime, port `8000` is reserved by AI Studio's internal `control-plane-api` (`{"error":"Unauthorized: Missing Authorization header"}`), and the deployed frontend (`ais-dev-...run.app` / `ais-pre-...run.app`) only hosts the frontend. To connect the deployed frontend to a live FastAPI backend:

1. **Deploy the FastAPI backend (`backend/`) as a public Cloud Run service (`--allow-unauthenticated`)**:
   - Set server-side secrets on the backend service only (`GEMINI_API_KEY` or `LLM_API_KEY`, `HINDSIGHT_API_KEY`, `HINDSIGHT_ENABLED`, `HINDSIGHT_API_URL`, `HINDSIGHT_BANK_ID=cyberrecall-soc`).
   - Configure `CORS_ORIGINS` to include your deployed frontend origin(s) (`https://ais-dev-...run.app`, `https://ais-pre-...run.app`) and localhost origins.
2. **Configure the frontend `VITE_API_BASE_URL`**:
   - Set `VITE_API_BASE_URL="https://<your-public-fastapi-service>.run.app"` before building (`npm run build`) or in the AI Studio environment so production browser calls target FastAPI directly instead of relative `/api/*`.
3. **Verify live endpoints**:
   - `GET https://<your-public-fastapi-service>.run.app/health` -> HTTP `200`
   - `GET https://<your-public-fastapi-service>.run.app/api/incidents` -> HTTP `200`
   - `GET https://<your-public-fastapi-service>.run.app/api/memory/health` -> HTTP `200`
