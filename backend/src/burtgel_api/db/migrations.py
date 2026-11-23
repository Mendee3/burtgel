"""Column additions for tables that predate the SQLAlchemy models.

Base.metadata.create_all() only creates missing tables; it never adds columns to existing ones,
and the service does not run app.py's ensure_database(). Run at startup, idempotent.
"""

from sqlalchemy import text
from sqlalchemy.engine import Engine


def _columns(conn, table: str) -> set[str]:
    return {row[1] for row in conn.execute(text(f"PRAGMA table_info({table})"))}


def migrate_incidents(engine: Engine) -> None:
    with engine.begin() as conn:
        cols = _columns(conn, "attachment_incidents")
        if "is_draft" not in cols:
            conn.execute(text("ALTER TABLE attachment_incidents ADD COLUMN is_draft INTEGER NOT NULL DEFAULT 0"))
        if "created_by_user_id" not in cols:
            conn.execute(text(
                "ALTER TABLE attachment_incidents ADD COLUMN created_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL"
            ))
            # Existing records: the creator is whoever has the earliest «create» audit entry.
            conn.execute(text("""
                UPDATE attachment_incidents SET created_by_user_id = (
                    SELECT a.actor_user_id FROM audit_logs a
                    WHERE a.entity_type = 'attachment_incident' AND a.action = 'create'
                      AND a.entity_id = CAST(attachment_incidents.id AS TEXT)
                    ORDER BY a.created_at ASC, a.id ASC LIMIT 1
                ) WHERE created_by_user_id IS NULL
            """))
