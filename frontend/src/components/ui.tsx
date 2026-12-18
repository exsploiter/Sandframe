import { useState, type ReactNode } from "react";
import clsx from "clsx";
import { AlertTriangle, Check, CheckCircle2, Copy, Info, ShieldAlert, ShieldCheck, ShieldQuestion, XOctagon } from "lucide-react";
import { VERDICT, copy } from "../lib/format";
import type { Verdict } from "../lib/types";

const VERDICT_ICON = { clean: ShieldCheck, low: ShieldQuestion, suspicious: AlertTriangle, malicious: XOctagon };

/** Verdict status: always icon + label + color, never color alone. */
export function VerdictBadge({ verdict, score, size = "sm" }: { verdict: Verdict | null; score?: number | null; size?: "sm" | "lg" }) {
  if (!verdict) return <span className="chip">pending</span>;
  const v = VERDICT[verdict];
  const Icon = VERDICT_ICON[verdict];
  return (
    <span
      className={clsx(
        "inline-flex items-center gap-1.5 rounded-md border font-medium",
        v.bg,
        v.ring,
        v.text,
        size === "lg" ? "px-2.5 py-1 text-sm" : "px-1.5 py-0.5 text-[11.5px]",
      )}
    >
      <Icon size={size === "lg" ? 16 : 13} aria-hidden />
      {v.label}
      {score != null && <span className="tabular-nums opacity-80">· {score}</span>}
    </span>
  );
}

export function CopyButton({ text, className }: { text: string; className?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      title="Copy"
      aria-label="Copy"
      className={clsx("inline-flex shrink-0 items-center rounded p-1 text-ink-3 hover:bg-surface-3 hover:text-ink", className)}
      onClick={(e) => {
        e.stopPropagation();
        copy(text);
        setDone(true);
        setTimeout(() => setDone(false), 1200);
      }}
    >
      {done ? <Check size={13} /> : <Copy size={13} />}
    </button>
  );
}

export function Mono({ children, copyable, className }: { children: string; copyable?: boolean; className?: string }) {
  return (
    <span className={clsx("group inline-flex min-w-0 items-center gap-1", className)}>
      <span className="mono break-all text-ink-2">{children}</span>
      {copyable && <CopyButton text={children} className="opacity-0 group-hover:opacity-100 focus:opacity-100" />}
    </span>
  );
}

export function Section({ title, right, children, className }: { title: ReactNode; right?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={clsx("card", className)}>
      <header className="flex items-center justify-between gap-3 border-b border-line px-5 py-3">
        <h3 className="text-sm font-semibold text-ink">{title}</h3>
        {right}
      </header>
      <div className="p-5">{children}</div>
    </section>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="flex items-center gap-2 py-6 text-sm text-ink-3"><Info size={15} />{children}</div>;
}

export function KV({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(120px,auto)_1fr] gap-x-6 gap-y-2 text-sm">
      {rows
        .filter(([, v]) => v !== undefined && v !== null && v !== "")
        .map(([k, v]) => (
          <div key={k} className="contents">
            <dt className="text-ink-3">{k}</dt>
            <dd className="min-w-0 text-ink-2">{v}</dd>
          </div>
        ))}
    </dl>
  );
}

export function SeverityBar({ value }: { value: number }) {
  const color = value >= 70 ? "bg-critical" : value >= 40 ? "bg-serious" : value >= 20 ? "bg-warning" : "bg-ink-3";
  return (
    <div className="flex items-center gap-2" title={`severity ${value}`}>
      <div className="h-1.5 w-16 overflow-hidden rounded-full bg-surface-3">
        <div className={clsx("h-full rounded-full", color)} style={{ width: `${Math.max(4, value)}%` }} />
      </div>
      <span className="w-6 text-right text-xs tabular-nums text-ink-3">{value}</span>
    </div>
  );
}

export function StatusPill({ status, reason }: { status: string; reason?: string }) {
  const map: Record<string, [string, typeof CheckCircle2]> = {
    ok: ["text-good-ink", CheckCircle2],
    pending: ["text-accent", Info],
    skipped: ["text-ink-3", Info],
    error: ["text-[#ff6b6b]", ShieldAlert],
    timeout: ["text-warning", AlertTriangle],
  };
  const [cls, Icon] = map[status] ?? ["text-ink-3", Info];
  return (
    <span className={clsx("inline-flex items-center gap-1 text-xs", cls)} title={reason}>
      <Icon size={13} aria-hidden /> {status}
    </span>
  );
}

export function Spinner({ size = 16 }: { size?: number }) {
  return (
    <svg className="animate-spin text-accent" width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden>
      <circle cx="12" cy="12" r="9" stroke="currentColor" strokeOpacity="0.25" strokeWidth="3" />
      <path d="M21 12a9 9 0 0 0-9-9" stroke="currentColor" strokeWidth="3" strokeLinecap="round" />
    </svg>
  );
}

export function Toggle({ checked, onChange, label, hint }: { checked: boolean; onChange: (v: boolean) => void; label: string; hint?: string }) {
  return (
    <label className="flex cursor-pointer items-start gap-3 rounded-lg border border-line bg-surface-2 px-3 py-2.5 hover:border-line-strong">
      <span
        role="switch"
        aria-checked={checked}
        tabIndex={0}
        onKeyDown={(e) => (e.key === " " || e.key === "Enter") && (e.preventDefault(), onChange(!checked))}
        onClick={(e) => (e.preventDefault(), onChange(!checked))}
        className={clsx("relative mt-0.5 h-5 w-9 shrink-0 rounded-full transition-colors", checked ? "bg-accent-strong" : "bg-surface-3")}
      >
        <span className={clsx("absolute top-0.5 h-4 w-4 rounded-full bg-white transition-all", checked ? "left-[18px]" : "left-0.5")} />
      </span>
      <span onClick={(e) => (e.preventDefault(), onChange(!checked))}>
        <span className="block text-sm text-ink">{label}</span>
        {hint && <span className="block text-xs text-ink-3">{hint}</span>}
      </span>
    </label>
  );
}

export function ErrorBox({ children }: { children: ReactNode }) {
  return (
    <div className="flex items-start gap-2 rounded-lg border border-critical/40 bg-critical/10 px-3 py-2.5 text-sm text-[#ff9b9b]">
      <ShieldAlert size={16} className="mt-0.5 shrink-0" />
      <div>{children}</div>
    </div>
  );
}
