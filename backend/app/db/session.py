"""SQLAlchemy engine and session lifecycle management."""

from collections.abc import Generator

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.db.base import Base

settings = get_settings()

connect_args = (
    {"check_same_thread": False}
    if settings.database_url.startswith("sqlite")
    else {}
)

engine = create_engine(
    settings.database_url,
    connect_args=connect_args,
    future=True,
    pool_pre_ping=True,
)


@event.listens_for(Engine, "connect")
def _enable_sqlite_foreign_keys(dbapi_connection, _connection_record) -> None:
    """Ensure SQLite enforces foreign key constraints on every connection."""
    if settings.database_url.startswith("sqlite"):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
    class_=Session,
)


def _sync_sqlite_investigation_columns() -> None:
    """Safely add newly introduced columns when upgrading an existing SQLite file."""
    if not settings.database_url.startswith("sqlite"):
        return

    expected_incident_columns = {
        "is_demo": "BOOLEAN NOT NULL DEFAULT 0",
        "demo_scenario_key": "VARCHAR(64)",
    }

    expected_investigation_columns = {
        "attack_category": "VARCHAR(128)",
        "observed_indicators": "TEXT",
        "investigation_steps": "TEXT",
        "root_cause": "TEXT",
        "confirmed_findings": "TEXT",
        "ai_hypotheses": "TEXT",
        "remediation_performed": "TEXT",
        "remediation_outcome": "VARCHAR(64)",
        "analyst_validated": "BOOLEAN NOT NULL DEFAULT 0",
        "used_historical_memory": "BOOLEAN NOT NULL DEFAULT 0",
        "memory_status": "VARCHAR(32)",
        "memory_warning": "TEXT",
        "confidence_level": "VARCHAR(32)",
        "confidence_score": "FLOAT",
        "confidence_explanation": "TEXT",
        "historical_matches_json": "TEXT",
        "recommendations_json": "TEXT",
        "event_timeline_json": "TEXT",
        "detections_json": "TEXT",
        "report_json": "TEXT",
        "llm_provider": "VARCHAR(64)",
        "llm_model": "VARCHAR(128)",
        "duration_ms": "INTEGER",
        "historical_memories_retrieved": "INTEGER NOT NULL DEFAULT 0",
        "useful_historical_matches": "INTEGER NOT NULL DEFAULT 0",
        "steps_recommended_count": "INTEGER NOT NULL DEFAULT 0",
        "steps_reused_from_history": "INTEGER NOT NULL DEFAULT 0",
        "historical_recommendations_useful": "BOOLEAN",
        "recommendations_accepted_count": "INTEGER",
        "disruptive_actions_approved": "BOOLEAN NOT NULL DEFAULT 0",
        "memory_feedback_json": "TEXT",
        "evidence_validation_json": "TEXT",
        "prompt_injection_attempts_count": "INTEGER NOT NULL DEFAULT 0",
        "hindsight_bank_id": "VARCHAR(128)",
        "hindsight_document_id": "VARCHAR(255)",
        "hindsight_operation_id": "VARCHAR(128)",
        "memory_retained_at": "DATETIME",
    }

    with engine.begin() as conn:
        inspector = inspect(conn)
        tables = set(inspector.get_table_names())
        if "incidents" in tables:
            existing_inc = {col["name"] for col in inspector.get_columns("incidents")}
            for col_name, col_type in expected_incident_columns.items():
                if col_name not in existing_inc:
                    conn.execute(
                        text(f"ALTER TABLE incidents ADD COLUMN {col_name} {col_type}")
                    )
        if "investigations" in tables:
            existing = {col["name"] for col in inspector.get_columns("investigations")}
            for col_name, col_type in expected_investigation_columns.items():
                if col_name not in existing:
                    conn.execute(
                        text(f"ALTER TABLE investigations ADD COLUMN {col_name} {col_type}")
                    )


def init_db() -> None:
    """Create database tables if they do not exist and sync schema additions."""
    import app.models.incident  # noqa: F401
    import app.models.investigation  # noqa: F401
    import app.models.log_event  # noqa: F401

    Base.metadata.create_all(bind=engine)
    _sync_sqlite_investigation_columns()


def get_db() -> Generator[Session, None, None]:
    """Yield a SQLAlchemy session per request and close it safely."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
