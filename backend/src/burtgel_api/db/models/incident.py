from sqlalchemy import ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from burtgel_api.db.base import Base


class Incident(Base):
    __tablename__ = "attachment_incidents"

    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[str] = mapped_column(String, default="")
    detected_date: Mapped[str] = mapped_column(String, default="")
    occurred_date: Mapped[str] = mapped_column(String, default="")
    reported_by: Mapped[str] = mapped_column(String, default="")
    system_location: Mapped[str] = mapped_column(String, default="")
    incident_type: Mapped[str] = mapped_column(String, default="")
    severity: Mapped[str] = mapped_column(String, default="")
    l1_started: Mapped[str] = mapped_column(String, default="")
    l2: Mapped[str] = mapped_column(String, default="")
    l3: Mapped[str] = mapped_column(String, default="")
    closed: Mapped[str] = mapped_column(String, default="")
    resolution_time: Mapped[str] = mapped_column(String, default="")
    sla_violated: Mapped[str] = mapped_column(String, default="")
    root_cause: Mapped[str] = mapped_column(String, default="")
    description: Mapped[str] = mapped_column(String, default="")
    created_at: Mapped[str] = mapped_column(String)
    updated_at: Mapped[str] = mapped_column(String)
    # Draft: saved but not yet registered — no Incident ID, no SLA clock, visible only to its creator.
    is_draft: Mapped[int] = mapped_column(Integer, default=0)
    created_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


class IncidentAttachment(Base):
    __tablename__ = "incident_attachments"

    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("attachment_incidents.id", ondelete="CASCADE"), index=True)
    original_name: Mapped[str] = mapped_column(String)
    stored_name: Mapped[str] = mapped_column(String)
    size: Mapped[int] = mapped_column(Integer, default=0)
    uploaded_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    uploaded_by_name: Mapped[str] = mapped_column(String, default="")
    uploaded_at: Mapped[str] = mapped_column(String)
    # Soft delete: the stored file stays on disk so it can be recovered.
    deleted_at: Mapped[str] = mapped_column(String, default="")
