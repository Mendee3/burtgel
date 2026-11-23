"""Incident attachments: upload (multipart), download, soft delete.

Plain REST next to /graphql because the Apollo client has no multipart upload link. Same session
cookie + x-csrf-token header as GraphQL. Files live in data/incident_files under random names.
"""

import uuid
from pathlib import Path
from urllib.parse import quote

from fastapi import APIRouter, Depends, Request
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy.orm import Session as DbSession
from starlette.datastructures import UploadFile  # request.form() yields these, not fastapi.UploadFile

from burtgel_api.auth.csrf import verify_csrf
from burtgel_api.auth.incident_access import can_edit_incident, can_see_incident
from burtgel_api.auth.sessions import SESSION_COOKIE, get_current_user, now_utc, verify_signed_cookie
from burtgel_api.config import BASE_DIR
from burtgel_api.db.models import Incident, IncidentAttachment
from burtgel_api.db.session import get_db_session
from burtgel_api.services.audit_service import record_audit
from burtgel_api.services.incident_service import (
    ATTACHMENT_MAX_BYTES,
    ATTACHMENT_MAX_PER_UPLOAD,
    ATTACHMENT_SUFFIXES,
)

INCIDENT_FILES_DIR = BASE_DIR / "data" / "incident_files"
_CHUNK = 1024 * 1024

router = APIRouter(prefix="/incidents-api/incidents/{incident_id}/attachments")


def _error(status: int, message: str) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status)


def _session_user(request: Request, db: DbSession):
    raw = request.cookies.get(SESSION_COOKIE)
    session_id = verify_signed_cookie(raw) if raw else None
    return session_id, get_current_user(db, session_id)


def _label(incident: Incident) -> str:
    return "Ноорог" if incident.is_draft else incident.incident_id


@router.post("")
async def upload_attachments(incident_id: int, request: Request, db: DbSession = Depends(get_db_session)):
    session_id, user = _session_user(request, db)
    if not user:
        return _error(401, "Нэвтрэх шаардлагатай.")
    if not verify_csrf(session_id, request.headers.get("x-csrf-token")):
        return _error(403, "Хүсэлт хүчингүй байна. Дахин ачаална уу.")
    incident = db.get(Incident, incident_id)
    if incident is None or not can_see_incident(db, user, incident):
        return _error(404, "Зөрчил олдсонгүй.")
    if not can_edit_incident(db, user, incident):
        return _error(403, "Зөвхөн өөрийн бүртгэсэн зөрчилд файл хавсаргах боломжтой.")

    form = await request.form(max_files=ATTACHMENT_MAX_PER_UPLOAD + 1)
    files = [f for f in form.getlist("files") if isinstance(f, UploadFile) and f.filename]
    if not files:
        return _error(422, "Файл сонгоно уу.")
    if len(files) > ATTACHMENT_MAX_PER_UPLOAD:
        return _error(422, f"Нэг удаад {ATTACHMENT_MAX_PER_UPLOAD}-аас ихгүй файл.")
    names = []
    for f in files:
        name = Path(str(f.filename).replace("\\", "/")).name[:255]
        if Path(name).suffix.lower() not in ATTACHMENT_SUFFIXES:
            return _error(422, f"«{name}» — зөвшөөрөгдөөгүй файлын төрөл.")
        names.append(name)

    INCIDENT_FILES_DIR.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    rows: list[IncidentAttachment] = []
    timestamp = now_utc().isoformat()
    actor = user.display_name or user.email or user.username
    try:
        for f, name in zip(files, names):
            stored = uuid.uuid4().hex + Path(name).suffix.lower()
            target = INCIDENT_FILES_DIR / stored
            size = 0
            with target.open("wb") as out:
                written.append(target)
                while chunk := await f.read(_CHUNK):
                    size += len(chunk)
                    if size > ATTACHMENT_MAX_BYTES:
                        raise ValueError(f"«{name}» — 20 МБ-аас их байна.")
                    out.write(chunk)
            rows.append(IncidentAttachment(
                incident_id=incident.id, original_name=name, stored_name=stored, size=size,
                uploaded_by_user_id=user.id, uploaded_by_name=actor, uploaded_at=timestamp,
            ))
    except ValueError as exc:
        for path in written:
            path.unlink(missing_ok=True)
        return _error(422, str(exc))

    db.add_all(rows)
    incident.updated_at = timestamp
    record_audit(
        db, user.id, "attachment_add", "attachment_incident", entity_id=incident.id,
        details=f"{_label(incident)}: файл хавсаргав — {', '.join(names)}",
    )
    db.commit()
    return {"message": f"{len(rows)} файл хавсаргалаа."}


def _attachment(db: DbSession, incident_id: int, file_id: int) -> IncidentAttachment | None:
    row = db.get(IncidentAttachment, file_id)
    if row is None or row.incident_id != incident_id or row.deleted_at:
        return None
    return row


@router.get("/{file_id}")
def download_attachment(incident_id: int, file_id: int, request: Request, db: DbSession = Depends(get_db_session)):
    _, user = _session_user(request, db)
    if not user:
        return _error(401, "Нэвтрэх шаардлагатай.")
    incident = db.get(Incident, incident_id)
    row = _attachment(db, incident_id, file_id)
    if incident is None or row is None or not can_see_incident(db, user, incident):
        return _error(404, "Файл олдсонгүй.")
    path = INCIDENT_FILES_DIR / row.stored_name
    if not path.is_file():
        return _error(404, "Файл олдсонгүй.")
    # Always a download (never rendered inline on our origin).
    return FileResponse(
        path, media_type="application/octet-stream",
        headers={
            "Content-Disposition": f"attachment; filename*=UTF-8''{quote(row.original_name)}",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, no-store",
        },
    )


@router.delete("/{file_id}")
def delete_attachment(incident_id: int, file_id: int, request: Request, db: DbSession = Depends(get_db_session)):
    session_id, user = _session_user(request, db)
    if not user:
        return _error(401, "Нэвтрэх шаардлагатай.")
    if not verify_csrf(session_id, request.headers.get("x-csrf-token")):
        return _error(403, "Хүсэлт хүчингүй байна. Дахин ачаална уу.")
    incident = db.get(Incident, incident_id)
    row = _attachment(db, incident_id, file_id)
    if incident is None or row is None or not can_see_incident(db, user, incident):
        return _error(404, "Файл олдсонгүй.")
    if not can_edit_incident(db, user, incident):
        return _error(403, "Эрх хүрэлцэхгүй байна.")
    timestamp = now_utc().isoformat()
    row.deleted_at = timestamp
    incident.updated_at = timestamp
    record_audit(
        db, user.id, "attachment_delete", "attachment_incident", entity_id=incident.id,
        details=f"{_label(incident)}: файл устгав — {row.original_name}",
    )
    db.commit()
    return {"message": "Файл устгагдлаа."}
