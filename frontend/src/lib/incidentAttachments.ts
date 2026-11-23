import { getCsrfToken } from "../apollo/csrf";

// Keep in sync with ATTACHMENT_* in backend services/incident_service.py.
export const ATTACHMENT_SUFFIXES = [
  ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".csv", ".txt", ".log", ".json", ".xml",
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".zip", ".7z", ".eml", ".msg", ".pcap", ".pcapng", ".md",
];
export const ATTACHMENT_MAX_BYTES = 20 * 1024 * 1024;
export const ATTACHMENT_MAX_PER_UPLOAD = 10;

export type IncidentAttachment = {
  id: string;
  originalName: string;
  size: number;
  uploadedByName: string;
  uploadedAt: string;
  url: string;
};

const API_BASE = import.meta.env.VITE_API_BASE ?? "";

function suffixOf(name: string): string {
  const dot = name.lastIndexOf(".");
  return dot >= 0 ? name.slice(dot).toLowerCase() : "";
}

/** Returns an error message for the first file that can't be uploaded, or "" if all are fine. */
export function checkAttachment(file: File, labels: { badType: string; tooLarge: string }): string {
  if (!ATTACHMENT_SUFFIXES.includes(suffixOf(file.name))) return `«${file.name}» — ${labels.badType}`;
  if (file.size > ATTACHMENT_MAX_BYTES) return `«${file.name}» — ${labels.tooLarge}`;
  return "";
}

export function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

async function errorMessage(res: Response): Promise<string> {
  try {
    const body = await res.json();
    if (body?.error) return String(body.error);
  } catch {
    /* not JSON */
  }
  return `HTTP ${res.status}`;
}

export async function uploadAttachments(incidentId: string, files: File[]): Promise<void> {
  const form = new FormData();
  for (const file of files) form.append("files", file, file.name);
  const res = await fetch(`${API_BASE}/incidents-api/incidents/${incidentId}/attachments`, {
    method: "POST",
    body: form,
    credentials: "include",
    headers: { "x-csrf-token": getCsrfToken() },
  });
  if (!res.ok) throw new Error(await errorMessage(res));
}

export async function deleteAttachment(incidentId: string, attachmentId: string): Promise<void> {
  const res = await fetch(`${API_BASE}/incidents-api/incidents/${incidentId}/attachments/${attachmentId}`, {
    method: "DELETE",
    credentials: "include",
    headers: { "x-csrf-token": getCsrfToken() },
  });
  if (!res.ok) throw new Error(await errorMessage(res));
}
