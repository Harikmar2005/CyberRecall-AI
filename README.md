# CyberRecall AI

Foundation setup for **CyberRecall AI**, a production-style AI-powered cybersecurity incident response platform built with **React + Vite + Tailwind CSS** on the frontend and **Python FastAPI + SQLAlchemy + SQLite** on the backend, with a modular service boundary prepared for **Hindsight** memory integration.

## Project Structure

```text
.
├── backend/                     # Standalone Python FastAPI backend
│   ├── app/
│   │   ├── api/
│   │   │   ├── router.py        # Modular API router (/api)
│   │   │   └── routes/
│   │   │       ├── health.py    # GET /api/health
│   │   │       └── incidents.py # Incident CRUD endpoints
│   │   ├── core/
│   │   │   ├── config.py        # Environment variable configuration
│   │   │   ├── exceptions.py    # Custom errors & global JSON handlers
│   │   │   └── logging.py       # Structured logging setup
│   │   ├── db/
│   │   │   ├── base.py          # SQLAlchemy DeclarativeBase
│   │   │   └── session.py       # SQLite engine, FK pragma & session dependency
│   │   ├── models/
│   │   │   ├── incident.py      # Incident ORM model
│   │   │   └── investigation.py # Investigation ORM model (Hindsight-ready)
│   │   ├── schemas/             # Pydantic request/response schemas
│   │   ├── services/
│   │   │   ├── hindsight_memory.py # Hindsight port & foundation adapter
│   │   │   └── incident_service.py # Incident persistence service
│   │   └── main.py              # FastAPI app factory & lifespan
│   ├── tests/                   # Automated pytest suite
│   ├── .env.example
│   ├── pytest.ini
│   └── requirements.txt
├── src/                         # React + Vite + Tailwind CSS frontend
│   ├── api/                     # Typed REST client for FastAPI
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

## API Endpoints (Foundation Phase)

- `GET /api/health` — Checks FastAPI service status, SQLite connectivity (`SELECT 1`), and reports Hindsight integration readiness (`not_integrated`).
- `GET /api/incidents` — Lists stored incidents with optional `severity`, `status`, `search`, `limit`, and `offset` query parameters.
- `POST /api/incidents` — Validates and persists a new incident in SQLite.
- `GET /api/incidents/{incident_id}` — Returns full incident details and linked `investigations`.
- `DELETE /api/incidents/{incident_id}` — Deletes an incident and cascade-deletes linked investigations.

## Hindsight Memory Status

Hindsight integration is **not active yet** in this foundation phase. The architecture prepares:
- `Investigation.hindsight_memory_id` in SQLite for future memory record linking.
- `backend/app/services/hindsight_memory.py` (`HindsightMemoryPort` & `FoundationHindsightAdapter`) defining the integration boundary without fabricating recall results.
- `HINDSIGHT_ENABLED`, `HINDSIGHT_API_URL`, and `HINDSIGHT_API_KEY` environment settings.

## Setup & Running Independently

### 1. Backend (FastAPI + SQLite)

```bash
cd backend
cp .env.example .env
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Run the API server on port 8000
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Run backend automated tests:

```bash
cd backend
pytest -v
```

### 2. Frontend (React + Vite + Tailwind CSS)

From the project root:

```bash
npm install
npm run dev
```

The Vite dev server runs on port `3000` and proxies `/api/*` requests to `http://127.0.0.1:8000` by default. To point the frontend directly at a different backend origin (via CORS), set `VITE_API_BASE_URL` in `.env`.

Build for production:

```bash
npm run build
```
