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

    expected_columns = {
        "attack_category": "VARCHAR(128)",
        "observed_indicators": "TEXT",
        "investigation_steps": "TEXT",
        "root_cause": "TEXT",
        "confirmed_findings": "TEXT",
        "ai_hypotheses": "TEXT",
        "remediation_performed": "TEXT",
        "remediation_outcome": "VARCHAR(64)",
        "analyst_validated": "BOOLEAN NOT NULL DEFAULT 0",
        "hindsight_bank_id": "VARCHAR(128)",
        "hindsight_document_id": "VARCHAR(255)",
        "hindsight_operation_id": "VARCHAR(128)",
        "memory_retained_at": "DATETIME",
    }

    with engine.begin() as conn:
        inspector = inspect(conn)
        if "investigations" not in inspector.get_table_names():
            return
        existing = {col["name"] for col in inspector.get_columns("investigations")}
        for col_name, col_type in expected_columns.items():
            if col_name not in existing:
                conn.execute(
                    text(f"ALTER TABLE investigations ADD COLUMN {col_name} {col_type}")
                )


def init_db() -> None:
    """Create database tables if they do not exist and sync schema additions."""
    import app.models.incident  # noqa: F401
    import app.models.investigation  # noqa: F401

    Base.metadata.create_all(bind=engine)
    _sync_sqlite_investigation_columns()


def get_db() -> Generator[Session, None, None]:
    """Yield a SQLAlchemy session per request and close it safely."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
