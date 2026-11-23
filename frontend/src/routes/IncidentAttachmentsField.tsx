import { useId, useRef, useState, type DragEvent } from "react";
import { ClearIcon, FileIcon, PaperclipIcon } from "../components/incident/icons";
import { mn } from "../i18n/mn";
import { formatDateTime } from "../lib/formatDateTime";
import {
  ATTACHMENT_MAX_PER_UPLOAD,
  ATTACHMENT_SUFFIXES,
  checkAttachment,
  formatFileSize,
  type IncidentAttachment,
} from "../lib/incidentAttachments";

/**
 * «Хавсралт» panel of the incident form: files already stored on the record (removable when the
 * user may edit it) plus files picked now, which the form uploads once the record is saved.
 */
export function IncidentAttachmentsField({
  existing,
  pending,
  onPendingChange,
  onDeleteExisting,
  disabled = false,
}: {
  existing: IncidentAttachment[];
  pending: File[];
  onPendingChange: (files: File[]) => void;
  onDeleteExisting: (attachment: IncidentAttachment) => void;
  disabled?: boolean;
}) {
  const inputId = useId();
  const inputRef = useRef<HTMLInputElement>(null);
  const [dragOver, setDragOver] = useState(false);
  const [pickError, setPickError] = useState("");

  function addFiles(list: FileList | null) {
    if (!list || list.length === 0) return;
    const incoming = Array.from(list);
    for (const file of incoming) {
      const problem = checkAttachment(file, { badType: mn.incidentAttachmentBadType, tooLarge: mn.incidentAttachmentTooLarge });
      if (problem) {
        setPickError(problem);
        return;
      }
    }
    const next = [...pending];
    for (const file of incoming) {
      if (!next.some((f) => f.name === file.name && f.size === file.size)) next.push(file);
    }
    if (next.length > ATTACHMENT_MAX_PER_UPLOAD) {
      setPickError(mn.incidentAttachmentTooMany);
      return;
    }
    setPickError("");
    onPendingChange(next);
  }

  function handleDrop(event: DragEvent) {
    event.preventDefault();
    setDragOver(false);
    if (!disabled) addFiles(event.dataTransfer.files);
  }

  return (
    <fieldset className="col-span-full rounded-lg border border-border bg-surface-alt/60 p-4">
      <legend className="flex items-center gap-1.5 px-1 text-sm font-semibold text-text">
        <PaperclipIcon size={15} />
        {mn.incidentAttachments}
        {existing.length + pending.length > 0 && (
          <span className="text-xs font-normal text-muted">({existing.length + pending.length})</span>
        )}
      </legend>
      <p className="mb-3 text-xs text-muted">{mn.incidentAttachmentsHint}</p>

      <div
        onDragOver={(e) => {
          e.preventDefault();
          if (!disabled) setDragOver(true);
        }}
        onDragLeave={() => setDragOver(false)}
        onDrop={handleDrop}
        className={`flex flex-wrap items-center justify-center gap-2 rounded-lg border-2 border-dashed px-4 py-5 text-sm transition ${
          dragOver ? "border-primary bg-primary-light" : "border-border-strong bg-surface"
        }`}
      >
        <input
          ref={inputRef}
          id={inputId}
          type="file"
          multiple
          accept={ATTACHMENT_SUFFIXES.join(",")}
          className="sr-only"
          disabled={disabled}
          onChange={(e) => {
            addFiles(e.target.files);
            e.target.value = "";
          }}
        />
        <label
          htmlFor={inputId}
          className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-border bg-surface px-3 py-1.5 font-medium text-primary hover:bg-primary-light focus-within:ring-2 focus-within:ring-primary"
        >
          <PaperclipIcon size={14} />
          {mn.incidentAttachmentsPick}
        </label>
        <span className="text-muted">{mn.incidentAttachmentsDrop}</span>
      </div>

      {pickError && (
        <p role="alert" className="mt-2 text-xs text-danger">
          {pickError}
        </p>
      )}

      {existing.length + pending.length === 0 ? (
        <p className="mt-3 text-xs text-muted">{mn.incidentAttachmentsNone}</p>
      ) : (
        <ul className="mt-3 divide-y divide-border rounded-md border border-border bg-surface">
          {existing.map((a) => (
            <li key={`saved-${a.id}`} className="flex items-center gap-2 px-3 py-2 text-sm">
              <FileIcon size={15} className="text-muted" />
              <a href={a.url} className="min-w-0 flex-1 truncate text-primary hover:underline" title={a.originalName}>
                {a.originalName}
              </a>
              <span className="hidden shrink-0 text-xs text-muted sm:inline">
                {formatFileSize(a.size)} · {a.uploadedByName}, {formatDateTime(a.uploadedAt)}
              </span>
              <button
                type="button"
                disabled={disabled}
                onClick={() => onDeleteExisting(a)}
                title={mn.delete}
                aria-label={`${mn.delete}: ${a.originalName}`}
                className="shrink-0 rounded p-1 text-muted hover:bg-danger-light hover:text-danger disabled:opacity-50"
              >
                <ClearIcon size={14} />
              </button>
            </li>
          ))}
          {pending.map((f, i) => (
            <li key={`new-${f.name}-${f.size}`} className="flex items-center gap-2 px-3 py-2 text-sm">
              <FileIcon size={15} className="text-primary" />
              <span className="min-w-0 flex-1 truncate text-text" title={f.name}>
                {f.name}
              </span>
              <span className="hidden shrink-0 text-xs text-muted sm:inline">
                {formatFileSize(f.size)} · {mn.incidentAttachmentsPending}
              </span>
              <button
                type="button"
                disabled={disabled}
                onClick={() => onPendingChange(pending.filter((_, j) => j !== i))}
                title={mn.incidentAttachmentRemove}
                aria-label={`${mn.incidentAttachmentRemove}: ${f.name}`}
                className="shrink-0 rounded p-1 text-muted hover:bg-surface-alt hover:text-text disabled:opacity-50"
              >
                <ClearIcon size={14} />
              </button>
            </li>
          ))}
        </ul>
      )}
    </fieldset>
  );
}
