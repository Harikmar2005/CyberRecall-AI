# CyberRecall AI

AI-powered cybersecurity incident response platform built with **React + Vite + Tailwind CSS** on the frontend and **Python FastAPI + SQLAlchemy + SQLite + Hindsight** on the backend.

## Project Structure

```text
.
├── backend/                     # Standalone Python FastAPI backend
│   ├── app/
│   │   ├── api/
│   │   │   ├── router.py        # Modular API router (/api)
│   │   │   └── routes/
│   │   │       ├── health.py    # GET /api/health
│   │   │       ├── incidents.py # Incident CRUD endpoints
│   │   │       └── memory.py    # Hindsight memory health, retain, recall, reflect
│   │   ├── core/
│   │   │   ├── config.py        # Environment variable configuration
│   │   │   ├── exceptions.py    # Custom errors & global JSON handlers
│   │   │   └── logging.py       # Structured logging setup
│   │   ├── db/
│   │   │   ├── base.py          # SQLAlchemy DeclarativeBase
│   │   │   └── session.py       # SQLite engine, FK pragma, schema sync & sessions
│   │   ├── models/
│   │   │   ├── incident.py      # Incident ORM model
│   │   │   └── investigation.py # Investigation ORM model linked to Hindsight
│   │   ├── schemas/             # Pydantic request/response schemas
│   │   ├── services/
│   │   │   ├── hindsight_memory.py # Genuine hindsight-client SDK integration
│   │   │   └── incident_service.py # Incident persistence service
│   │   └── main.py              # FastAPI app factory & lifespan
│   ├── tests/                   # Mocked unit tests & real Hindsight integration tests
│   ├── .env.example
│   ├── pytest.ini
│   └── requirements.txt
├── src/                         # React + Vite + Tailwind CSS frontend
│   ├── api/                     # Typed REST client (no API keys exposed)
│   ├── components/              # Modular UI components
│   ├── types/                   # TypeScript domain contracts
│   ├── utils/                   # Formatting and severity/status helpers
│   ├── App.tsx
│   ├── index.css
│   └── main.tsx
├── .env.example
├── index.html
├── package.json
└── vite.config.ts
```

## API Endpoints

### Core Incidents & Health
- `GET /api/health` — Checks FastAPI service status, SQLite connectivity (`SELECT 1`), and Hindsight memory readiness.
- `GET /api/incidents` — Lists stored incidents with optional `severity`, `status`, `search`, `limit`, and `offset` query parameters.
- `POST /api/incidents` — Validates and persists a new incident in SQLite.
- `GET /api/incidents/{incident_id}` — Returns full incident details and linked `investigations`.
- `DELETE /api/incidents/{incident_id}` — Deletes an incident and cascade-deletes linked investigations.

### Hindsight Persistent Memory (`cyberrecall-soc` bank)
- `GET /api/memory/health` — Probes the configured Hindsight server via `aget_version()` and reports reachability without exposing credentials.
- `POST /api/memory/retain` — Validates `analyst_validated=true` and non-empty `confirmed_findings`, retains the structured investigation experience in Hindsight (`cyberrecall-soc` bank), prevents duplicate ingestion via deterministic `document_id`, and links the Hindsight record to SQLite (`Investigation`). Unvalidated AI hypotheses are stored separately in SQLite and excluded from confirmed memory.
- `POST /api/memory/recall` — Retrieves similar historical investigations from Hindsight using attack category, observed indicators, and investigation context.
- `POST /api/memory/incidents/{incident_id}/recall` — Loads an existing SQLite incident and recalls relevant historical investigations from Hindsight.
- `POST /api/memory/reflect` — Calls Hindsight `areflect()` to synthesize historical investigation summaries and verified remediation guidance.

## Environment Variables

Configure backend environment variables in `backend/.env` (see `backend/.env.example`):

```env
HINDSIGHT_ENABLED=true
HINDSIGHT_API_URL="http://localhost:8888"
HINDSIGHT_API_KEY="your-server-side-hindsight-api-key"
HINDSIGHT_BANK_ID="cyberrecall-soc"
HINDSIGHT_TIMEOUT_SECONDS=30.0
HINDSIGHT_MAX_ATTEMPTS=3
HINDSIGHT_RETRY_BASE_DELAY_SECONDS=0.5
```

`HINDSIGHT_API_KEY` is strictly server-side and is never exposed to the React frontend or returned in API responses.

## Setup & Running Independently

### 1. Backend (FastAPI + SQLite + Hindsight Client)

```bash
cd backend
cp .env.example .env
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Run the API server on port 8000
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Run mocked unit & API tests (no external Hindsight server required):

```bash
cd backend
pytest -v -m "not integration"
```

Run real Hindsight integration tests against a running Hindsight server:

```bash
cd backend
RUN_HINDSIGHT_INTEGRATION_TESTS=true \
HINDSIGHT_ENABLED=true \
HINDSIGHT_API_URL="http://localhost:8888" \
HINDSIGHT_BANK_ID="cyberrecall-soc" \
pytest -v -m integration
```

### 2. Frontend (React + Vite + Tailwind CSS)

From the project root:

```bash
npm install
npm run dev
```

The Vite dev server runs on port `3000` and proxies `/api/*` requests to `http://127.0.0.1:8000` by default.

Build for production:

```bash
npm run build
```
