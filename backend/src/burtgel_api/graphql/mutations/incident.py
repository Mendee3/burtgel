import strawberry
from strawberry.types import Info

from burtgel_api.auth.sessions import now_utc
from burtgel_api.db.models import Incident, IncidentCorrectiveAction, IncidentSeverityChange
from burtgel_api.graphql.converters import to_incident_type
from burtgel_api.graphql.require_login import require_incident_manage
from burtgel_api.graphql.types import MutationResult
from burtgel_api.graphql.types.incident import IncidentInput, IncidentResult
from burtgel_api.graphql.types.asset import ValidationError
from burtgel_api.auth.incident_access import can_edit_incident, can_see_incident
from burtgel_api.services.incident_service import (
    FIELD_LABELS,
    STATUS_CLOSED,
    SEVERITY_OPTIONS,
    compute_incident_status,
    generate_incident_id,
    normalize_text,
    validate_incident_form,
)
from burtgel_api.services.audit_service import record_audit


def _require_csrf(info: Info) -> None:
    if not info.context.csrf_ok():
        raise Exception("Хүсэлт хүчингүй байна. Дахин ачаална уу.")


def _actor_name(user) -> str:
    return user.display_name or user.email or user.username


@strawberry.type
class IncidentMutation:
    @strawberry.mutation
    def create_incident(self, info: Info, input: IncidentInput, as_draft: bool = False) -> IncidentResult:
        user = require_incident_manage(info)
        _require_csrf(info)
        db = info.context.db

        values, error = validate_incident_form(strawberry.asdict(input), draft=as_draft)
        if error:
            return ValidationError(message=error)

        timestamp = now_utc().isoformat()
        incident = Incident(
            incident_id="" if as_draft else generate_incident_id(db),
            created_at=timestamp, updated_at=timestamp,
            is_draft=1 if as_draft else 0, created_by_user_id=user.id, **values,
        )
        db.add(incident)
        db.flush()
        if as_draft:
            record_audit(db, user.id, "draft", "attachment_incident", entity_id=incident.id, details="Зөрчлийн ноорог хадгалагдлаа.")
        else:
            record_audit(
                db, user.id, "create", "attachment_incident", entity_id=incident.id,
                details=f"{incident.incident_id} зөрчил бүртгэгдлээ.",
            )
        db.commit()
        return to_incident_type(incident)

    @strawberry.mutation
    def update_incident(
        self, info: Info, id: strawberry.ID, input: IncidentInput, submit: bool = False
    ) -> IncidentResult:
        """Edit own record. For a draft, `submit` registers it (Incident ID assigned, SLA clock starts now);
        without it the draft stays a draft. Severity of a registered incident only changes via
        changeIncidentSeverity, which records the reason."""
        user = require_incident_manage(info)
        _require_csrf(info)
        db = info.context.db

        incident = db.get(Incident, int(id))
        if incident is None or not can_see_incident(db, user, incident):
            return ValidationError(message="Зөрчил олдсонгүй.")
        if not can_edit_incident(db, user, incident):
            return ValidationError(message="Зөвхөн өөрийн бүртгэсэн зөрчлийг засах боломжтой.")

        was_draft = bool(incident.is_draft)
        stays_draft = was_draft and not submit
        values, error = validate_incident_form(strawberry.asdict(input), draft=stays_draft)
        if error:
            return ValidationError(message=error)
        if not was_draft and values["severity"] != incident.severity:
            return ValidationError(message="Ноцлолын зэргийг «Зэрэг өөрчлөх» товчоор шалтгаантай өөрчилнө үү.")

        changed = [FIELD_LABELS[f] for f, v in values.items() if getattr(incident, f) != v]
        for field, value in values.items():
            setattr(incident, field, value)
        timestamp = now_utc().isoformat()
        incident.updated_at = timestamp

        if was_draft and submit:
            incident.is_draft = 0
            incident.incident_id = generate_incident_id(db)
            incident.created_at = timestamp  # registration time: the SLA deadline counts from here
            record_audit(
                db, user.id, "create", "attachment_incident", entity_id=incident.id,
                details=f"{incident.incident_id} зөрчил ноорогоос бүртгэгдлээ.",
            )
        elif changed:
            label = "Ноорог" if was_draft else incident.incident_id
            record_audit(
                db, user.id, "update", "attachment_incident", entity_id=incident.id,
                details=f"{label} шинэчлэгдлээ: {', '.join(changed)}.",
            )
        db.commit()
        return to_incident_type(incident)

    @strawberry.mutation
    def delete_incident(self, info: Info, id: strawberry.ID) -> MutationResult:
        user = require_incident_manage(info)
        _require_csrf(info)
        db = info.context.db

        incident = db.get(Incident, int(id))
        if incident is None or not can_see_incident(db, user, incident):
            return MutationResult(success=False, message="Зөрчил олдсонгүй.")

        label = "Ноорог" if incident.is_draft else incident.incident_id
        db.delete(incident)
        record_audit(db, user.id, "delete", "attachment_incident", entity_id=id, details=f"{label} зөрчил устгагдлаа.")
        db.commit()
        return MutationResult(success=True, message="Зөрчил устгагдлаа.")

    @strawberry.mutation
    def add_corrective_action(self, info: Info, incident_id: strawberry.ID, description: str) -> IncidentResult:
        user = require_incident_manage(info)
        _require_csrf(info)
        db = info.context.db

        incident = db.get(Incident, int(incident_id))
        if incident is None or incident.is_draft:
            return ValidationError(message="Зөрчил олдсонгүй.")

        description = normalize_text(description)
        if not description:
            return ValidationError(message="Хариу арга хэмжээний тайлбарыг бөглөнө үү.")

        has_action = (
            db.query(IncidentCorrectiveAction).filter_by(incident_id=incident.id).count() > 0
        )
        current_status = compute_incident_status(incident.severity, incident.closed, incident.created_at, has_action)
        if current_status == STATUS_CLOSED:
            return ValidationError(message="Зөрчил хаагдсан тул хариу арга хэмжээ нэмэх боломжгүй.")

        timestamp = now_utc().isoformat()
        db.add(
            IncidentCorrectiveAction(
                incident_id=incident.id, description=description, added_by_user_id=user.id,
                added_by_name=_actor_name(user), created_at=timestamp,
            )
        )
        record_audit(
            db, user.id, "corrective_action", "attachment_incident", entity_id=incident.id,
            details=f"{incident.incident_id}: хариу арга хэмжээ нэмэгдлээ.",
        )
        db.commit()
        return to_incident_type(incident)

    @strawberry.mutation
    def change_incident_severity(
        self, info: Info, incident_id: strawberry.ID, new_severity: str, reason: str
    ) -> IncidentResult:
        user = require_incident_manage(info)
        _require_csrf(info)
        db = info.context.db

        incident = db.get(Incident, int(incident_id))
        if incident is None or incident.is_draft:
            return ValidationError(message="Зөрчил олдсонгүй.")

        new_severity = normalize_text(new_severity)
        reason = normalize_text(reason)
        if new_severity not in SEVERITY_OPTIONS:
            return ValidationError(message="Severity талбарын утга буруу байна.")
        if not reason:
            return ValidationError(message="Ноцлолын зэрэг өөрчлөх шалтгааныг бөглөнө үү.")
        if new_severity == incident.severity:
            return ValidationError(message="Шинэ ноцлолын зэрэг одоогийнхтой ижил байна.")

        timestamp = now_utc().isoformat()
        previous_severity = incident.severity
        db.add(
            IncidentSeverityChange(
                incident_id=incident.id, previous_severity=previous_severity, new_severity=new_severity,
                reason=reason, changed_by_user_id=user.id, changed_by_name=_actor_name(user), created_at=timestamp,
            )
        )
        incident.severity = new_severity
        incident.updated_at = timestamp
        record_audit(
            db, user.id, "severity_change", "attachment_incident", entity_id=incident.id,
            details=f"{incident.incident_id}: ноцлолын зэрэг {previous_severity} -> {new_severity} ({reason})",
        )
        db.commit()
        return to_incident_type(incident)
