import type { Verdict } from "./types";

export function bytes(n: number | null | undefined): string {
  if (n == null) return "—";
  if (n < 1024) return `${n} B`;
  const u = ["KB", "MB", "GB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${u[i]}`;
}

export function ago(iso: string | null | undefined): string {
  if (!iso) return "—";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  if (s < 86400 * 30) return `${Math.floor(s / 86400)}d ago`;
  return new Date(iso).toLocaleDateString();
}

export function ms(n: number | undefined): string {
  if (n == null) return "—";
  return n < 1000 ? `${n} ms` : `${(n / 1000).toFixed(1)} s`;
}

/** Defang an indicator for safe display/copy (hxxp, [.]). */
export function defang(v: string): string {
  return v.replace(/^http/i, "hxxp").replace(/\./g, "[.]");
}

export function short(h: string | null | undefined, n = 12): string {
  if (!h) return "—";
  return h.length > n * 2 ? `${h.slice(0, n)}…${h.slice(-4)}` : h;
}

export const VERDICT: Record<Verdict, { label: string; color: string; text: string; bg: string; ring: string }> = {
  clean: { label: "Clean", color: "#0aac23", text: "text-good-ink", bg: "bg-good/12", ring: "border-good/40" },
  low: { label: "Low risk", color: "#fbb315", text: "text-warning", bg: "bg-warning/10", ring: "border-warning/40" },
  suspicious: { label: "Suspicious", color: "#f18a59", text: "text-serious", bg: "bg-serious/10", ring: "border-serious/40" },
  malicious: { label: "Malicious", color: "#dc3c3d", text: "text-[#ff6b6b]", bg: "bg-critical/12", ring: "border-critical/50" },
};

export function severityColor(s: number): string {
  if (s >= 70) return "#dc3c3d";
  if (s >= 40) return "#f18a59";
  if (s >= 20) return "#fbb315";
  return "#8a8a8a";
}

export async function copy(text: string) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    /* ignore */
  }
}
