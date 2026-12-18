import { ensureSession, supabase } from "./supabase";
import type { Analysis, AnalysisSummary, Meta, RunEvent } from "./types";

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function authHeaders(): Promise<Record<string, string>> {
  const s = await ensureSession();
  return { Authorization: `Bearer ${s.access_token}` };
}

async function request<T>(path: string, init: RequestInit = {}, auth = true): Promise<T> {
  const headers: Record<string, string> = { ...(init.headers as Record<string, string>) };
  if (auth) Object.assign(headers, await authHeaders());
  if (init.body && typeof init.body === "string") headers["content-type"] = "application/json";
  const r = await fetch(path, { ...init, headers });
  if (!r.ok) {
    let msg = r.statusText;
    try {
      const j = await r.json();
      msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail ?? j);
    } catch {
      /* not json */
    }
    throw new ApiError(r.status, msg || `HTTP ${r.status}`);
  }
  if (r.status === 204) return undefined as T;
  return r.json() as Promise<T>;
}

export interface SubmitOptions {
  emulate: boolean;
  capa: boolean;
  intel: boolean;
  ai: boolean;
  public: boolean;
  archive_password?: string;
}

export const api = {
  meta: () => request<Meta>("/api/meta", {}, false),
  publicFeed: () => request<{ items: (AnalysisSummary & { share_token: string })[] }>("/api/public", {}, false),
  list: (params: Record<string, string | undefined>) => {
    const q = new URLSearchParams(Object.entries(params).filter(([, v]) => v) as [string, string][]);
    return request<{ items: AnalysisSummary[] }>(`/api/analyses?${q}`);
  },
  get: (id: string) => request<Analysis>(`/api/analyses/${id}`),
  shared: (token: string) => request<Analysis>(`/api/share/${token}`, {}, false),
  remove: (id: string) => request<void>(`/api/analyses/${id}`, { method: "DELETE" }),
  share: (id: string, isPublic: boolean) =>
    request<{ public: boolean; share_token: string | null }>(`/api/analyses/${id}/share`, {
      method: "POST",
      body: JSON.stringify({ public: isPublic }),
    }),
  similar: (id: string) => request<{ items: any[] }>(`/api/analyses/${id}/similar`),
  pivot: (value: string) => request<{ items: any[] }>(`/api/pivot?value=${encodeURIComponent(value)}`),
  stats: () => request<any>("/api/stats"),
  tokens: () => request<{ items: any[] }>("/api/tokens"),
  createToken: (name: string) => request<{ token: string; prefix: string }>("/api/tokens", { method: "POST", body: JSON.stringify({ name }) }),
  revokeToken: (id: string) => request<void>(`/api/tokens/${id}`, { method: "DELETE" }),

  async submitFile(file: File, options: SubmitOptions, onUpload?: (pct: number) => void): Promise<Analysis> {
    const s = await ensureSession();
    const safe = file.name.replace(/[^\w.\-() ]+/g, "_").slice(-120) || "sample";
    const path = `${s.user.id}/${crypto.randomUUID()}/${safe}`;
    onUpload?.(5);
    const { error } = await supabase.storage.from("samples").upload(path, file, {
      contentType: "application/octet-stream",
      upsert: false,
    });
    if (error) throw new ApiError(400, `Upload failed: ${error.message}`);
    onUpload?.(100);
    return request<Analysis>("/api/analyses", {
      method: "POST",
      body: JSON.stringify({ kind: "file", storage_path: path, filename: file.name, options }),
    });
  },
  submitUrl: (url: string, options: SubmitOptions) =>
    request<Analysis>("/api/analyses", { method: "POST", body: JSON.stringify({ kind: "url", url, options }) }),
  submitHash: (hash: string, options: SubmitOptions) =>
    request<Analysis>("/api/analyses", { method: "POST", body: JSON.stringify({ kind: "hash", hash, options }) }),

  /** Run one phase (or the next runnable one); yields NDJSON events. */
  async *run(id: string, phase?: string, signal?: AbortSignal): AsyncGenerator<RunEvent> {
    const headers = await authHeaders();
    const r = await fetch(`/api/analyses/${id}/run${phase ? `?phase=${phase}` : ""}`, { method: "POST", headers, signal });
    if (!r.ok) throw new ApiError(r.status, (await r.text()).slice(0, 300));
    if ((r.headers.get("content-type") || "").includes("application/json")) {
      yield (await r.json()) as RunEvent;
      return;
    }
    const reader = r.body!.getReader();
    const dec = new TextDecoder();
    let buf = "";
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let nl;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (line) yield JSON.parse(line) as RunEvent;
      }
    }
  },

  async download(id: string, fmt: string, share?: string) {
    const headers = share ? {} : await authHeaders();
    const r = await fetch(`/api/analyses/${id}/export/${fmt}${share ? `?share=${share}` : ""}`, { headers });
    if (!r.ok) throw new ApiError(r.status, "Export failed");
    const blob = await r.blob();
    const cd = r.headers.get("content-disposition") || "";
    const name = /filename="([^"]+)"/.exec(cd)?.[1] ?? `sandframe.${fmt}`;
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  },
};
