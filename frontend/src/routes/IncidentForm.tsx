import { useState, type FormEvent } from "react";
import { useMutation } from "@apollo/client/react";
import { CREATE_INCIDENT, UPDATE_INCIDENT } from "../graphql/operations/incidents";
import { INCIDENT_FIELDS, resolutionTimeForSeverity } from "../lib/incidentFields";
import { deleteAttachment, uploadAttachments, type IncidentAttachment } from "../lib/incidentAttachments";
import { mn } from "../i18n/mn";
import { IncidentAttachmentsField } from "./IncidentAttachmentsField";

type Incident = {
  id: string;
  incidentId: string;
  isDraft?: boolean;
  attachments?: IncidentAttachment[];
  [key: string]: unknown;
};

type IncidentInputVars = Record<string, string>;

type SavedIncident = { __typename: string; message?: string; id?: string; isDraft?: boolean };

type MutationData = {
  createIncident?: SavedIncident;
  updateIncident?: SavedIncident;
};

// draft: save without registering · submit: register (new or draft) · save: edit a registered incident
type SaveMode = "draft" | "submit" | "save";

export function IncidentForm({
  incident,
  onSaved,
  onCancel,
}: {
  incident: Incident | null;
  onSaved: () => void;
  onCancel: () => void;
}) {
  // Becomes set after the first save, so a retry after a failed upload updates instead of creating twice.
  const [recordId, setRecordId] = useState<string | null>(incident?.id ?? null);
  const [isDraft, setIsDraft] = useState<boolean>(incident ? !!incident.isDraft : true);
  const [values, setValues] = useState<IncidentInputVars>(() => {
    const initial: IncidentInputVars = {};
    for (const field of INCIDENT_FIELDS) {
      initial[field.key] = (incident?.[field.key] as string) ?? "";
    }
    return initial;
  });
  const [existingFiles, setExistingFiles] = useState<IncidentAttachment[]>(incident?.attachments ?? []);
  const [pendingFiles, setPendingFiles] = useState<File[]>([]);
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState<SaveMode | null>(null);

  const [createIncident] = useMutation<MutationData>(CREATE_INCIDENT);
  const [updateIncident] = useMutation<MutationData>(UPDATE_INCIDENT);

  // A registered incident's severity only changes through «Зэрэг өөрчлөх» (reason is recorded).
  const severityLocked = !isDraft;

  function setField(key: string, value: string) {
    setValues((prev) => {
      const next = { ...prev, [key]: value };
      if (key === "severity" && isDraft) {
        next.resolutionTime = resolutionTimeForSeverity(value);
      }
      return next;
    });
  }

  async function save(mode: SaveMode) {
    setError("");
    if (mode !== "draft") {
      const missing = INCIDENT_FIELDS.find((f) => f.required && !values[f.key]?.trim());
      if (missing) {
        setError(`${missing.label} ${mn.incidentRequiredMissing}`);
        return;
      }
    }
    setSubmitting(mode);
    try {
      const result = recordId
        ? await updateIncident({ variables: { id: recordId, input: values, submit: mode === "submit" } })
        : await createIncident({ variables: { input: values, asDraft: mode === "draft" } });
      const outcome = recordId ? result.data?.updateIncident : result.data?.createIncident;
      if (!outcome || outcome.__typename === "ValidationError") {
        setError(outcome?.message ?? mn.error);
        return;
      }
      const savedId = outcome.id ?? recordId!;
      setRecordId(savedId);
      setIsDraft(!!outcome.isDraft);

      if (pendingFiles.length > 0) {
        try {
          await uploadAttachments(savedId, pendingFiles);
        } catch (e) {
          setError(`${mn.incidentAttachmentUploadFailed} ${(e as Error).message}`);
          return;
        }
        setPendingFiles([]);
      }
      onSaved();
    } catch (e) {
      setError((e as Error).message || mn.error);
    } finally {
      setSubmitting(null);
    }
  }

  async function handleDeleteExisting(attachment: IncidentAttachment) {
    if (!recordId || !window.confirm(mn.incidentAttachmentDeleteConfirm)) return;
    try {
      await deleteAttachment(recordId, attachment.id);
      setExistingFiles((prev) => prev.filter((a) => a.id !== attachment.id));
    } catch (e) {
      setError((e as Error).message || mn.error);
    }
  }

  function handleSubmit(event: FormEvent) {
    event.preventDefault();
    void save(isDraft ? "submit" : "save");
  }

  const busy = submitting !== null;
  const title = !incident
    ? mn.newIncident
    : incident.isDraft
      ? mn.incidentEditDraft
      : `${mn.editIncident} — ${incident.incidentId}`;

  return (
    <form
      onSubmit={handleSubmit}
      className="rounded-lg border border-border bg-surface p-5 mb-4 grid grid-cols-1 sm:grid-cols-2 gap-4"
    >
      <div className="col-span-full flex items-center gap-2">
        <button
          type="button"
          onClick={onCancel}
          title={mn.back}
          aria-label={mn.back}
          className="flex items-center justify-center rounded p-1.5 text-text-secondary hover:bg-surface-alt hover:text-text"
        >
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M19 12H5" />
            <path d="M12 19l-7-7 7-7" />
          </svg>
        </button>
        <h2 className="text-base font-semibold text-text">{title}</h2>
      </div>

      {isDraft && (
        <p className="col-span-full -mt-2 rounded border border-amber-200 bg-warning-light px-3 py-2 text-xs text-text-secondary">
          {mn.incidentDraftHint}
        </p>
      )}

      {error && (
        <p className="col-span-full rounded bg-danger-light border border-danger-border px-3 py-2 text-sm text-danger">
          {error}
        </p>
      )}

      {INCIDENT_FIELDS.map((field) => {
        const wide = field.kind === "textarea";
        const locked = field.key === "severity" && severityLocked;
        return (
          <div key={field.key} className={wide ? "col-span-full" : ""}>
            <label className="block text-sm font-medium text-text-secondary mb-1">
              {field.label}
              {field.required && <span className="text-danger"> *</span>}
            </label>
            {field.kind === "select" ? (
              <select
                className="w-full rounded border border-border px-3 py-2 text-sm disabled:bg-surface-alt disabled:text-muted"
                value={values[field.key]}
                disabled={locked}
                title={locked ? mn.incidentSeverityLockedHint : undefined}
                onChange={(e) => setField(field.key, e.target.value)}
              >
                <option value="">— сонгох —</option>
                {field.options!.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            ) : field.kind === "textarea" ? (
              <textarea
                className="w-full rounded border border-border px-3 py-2 text-sm"
                rows={3}
                value={values[field.key]}
                onChange={(e) => setField(field.key, e.target.value)}
              />
            ) : field.kind === "date" ? (
              <input
                type="date"
                className="w-full rounded border border-border px-3 py-2 text-sm"
                value={values[field.key]}
                onChange={(e) => setField(field.key, e.target.value)}
              />
            ) : (
              <input
                className="w-full rounded border border-border px-3 py-2 text-sm"
                value={values[field.key]}
                onChange={(e) => setField(field.key, e.target.value)}
              />
            )}
            {locked && <p className="mt-1 text-xs text-muted">{mn.incidentSeverityLockedHint}</p>}
          </div>
        );
      })}

      <IncidentAttachmentsField
        existing={existingFiles}
        pending={pendingFiles}
        onPendingChange={setPendingFiles}
        onDeleteExisting={(a) => void handleDeleteExisting(a)}
        disabled={busy}
      />

      <div className="col-span-full flex flex-wrap gap-2 pt-2">
        <button
          type="submit"
          disabled={busy}
          className="rounded bg-primary text-white px-4 py-2 text-sm font-medium hover:bg-primary-hover disabled:opacity-60"
        >
          {submitting === "submit" || submitting === "save" ? mn.saving : isDraft ? mn.incidentSubmit : mn.incidentSaveChanges}
        </button>
        {isDraft && (
          <button
            type="button"
            disabled={busy}
            onClick={() => void save("draft")}
            className="rounded border border-primary-border bg-surface px-4 py-2 text-sm font-medium text-primary hover:bg-primary-light disabled:opacity-60"
          >
            {submitting === "draft" ? mn.saving : mn.incidentSaveDraft}
          </button>
        )}
        <button
          type="button"
          onClick={onCancel}
          disabled={busy}
          className="rounded border border-border px-4 py-2 text-sm text-text-secondary hover:bg-surface-alt disabled:opacity-60"
        >
          {mn.cancel}
        </button>
      </div>
    </form>
  );
}
