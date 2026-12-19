import clsx from "clsx";
import { CheckCircle2, CircleDashed, Cpu, FileSearch, Flag, MinusCircle, Workflow, XCircle } from "lucide-react";
import type { PhaseState } from "../lib/driver";
import type { Analysis, TaskRow } from "../lib/types";
import { Spinner } from "../components/ui";

const PHASES = [
  { key: "core", label: "Static, YARA & intel", icon: FileSearch },
  { key: "emulation", label: "Windows emulation", icon: Cpu },
  { key: "capa", label: "capa capabilities", icon: Workflow },
  { key: "finalize", label: "Verdict & AI analyst", icon: Flag },
] as const;

type Shown = "waiting" | "running" | "done" | "error" | "skipped";

function merge(task: TaskRow | undefined, live: PhaseState | undefined): Shown {
  if (live?.status === "error") return "error";
  if (task?.status === "done") return "done";
  if (task?.status === "skipped") return "skipped";
  if (task?.status === "failed") return "error";
  if (live?.status === "done") return "done";
  if (live?.status === "running" || task?.status === "running") return "running";
  return "waiting";
}

const ICON: Record<Shown, React.ReactNode> = {
  waiting: <CircleDashed size={16} className="text-ink-3" aria-hidden />,
  running: <Spinner size={16} />,
  done: <CheckCircle2 size={16} className="text-good-ink" aria-hidden />,
  error: <XCircle size={16} className="text-[#ff6b6b]" aria-hidden />,
  skipped: <MinusCircle size={16} className="text-ink-3" aria-hidden />,
};

/** Live progress of the four analysis phases, with a rolling log of what the engine is doing. */
export function Pipeline({ analysis, phases }: { analysis: Analysis; phases: Record<string, PhaseState> }) {
  const tasks = Object.fromEntries((analysis.tasks ?? []).map((t) => [t.phase, t]));
  const log = Object.entries(phases)
    .flatMap(([p, s]) => s.log.map((l) => ({ ...l, phase: p })))
    .sort((a, b) => a.t - b.t)
    .slice(-12);
  const overall = Math.max(analysis.progress ?? 0, 2);

  return (
    <div className="card overflow-hidden">
      <div className="relative h-1 bg-surface-3">
        <div className="h-full bg-accent transition-all duration-500" style={{ width: `${overall}%` }} />
        {analysis.status !== "complete" && <div className="scanbar absolute inset-0 overflow-hidden" />}
      </div>
      <div className="grid gap-6 p-5 lg:grid-cols-[minmax(0,320px)_1fr]">
        <ol className="space-y-1">
          {PHASES.map(({ key, label, icon: Icon }) => {
            const state = merge(tasks[key], phases[key]);
            const live = phases[key];
            const skippedReason = tasks[key]?.status === "skipped" ? tasks[key]?.error : null;
            return (
              <li key={key} className={clsx("flex items-start gap-3 rounded-lg px-3 py-2.5", state === "running" && "bg-surface-2")}>
                <span className="mt-0.5">{ICON[state]}</span>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2 text-sm">
                    <Icon size={14} className="text-ink-3" aria-hidden />
                    <span className={state === "waiting" ? "text-ink-3" : "text-ink"}>{label}</span>
                    {state === "running" && live?.progress ? <span className="ml-auto text-xs tabular-nums text-ink-3">{live.progress}%</span> : null}
                  </div>
                  <div className="mt-0.5 truncate text-xs text-ink-3">
                    {state === "running" && (live?.message ?? "working…")}
                    {state === "skipped" && (skippedReason ?? "not applicable to this sample")}
                    {state === "error" && (live?.message ?? tasks[key]?.error ?? "failed — the rest of the report is still valid")}
                    {state === "waiting" && (key === "emulation" || key === "capa" ? "runs in parallel after core" : "queued")}
                  </div>
                </div>
              </li>
            );
          })}
        </ol>
        <div className="min-w-0">
          <div className="label mb-2">Engine log</div>
          <div className="mono h-[196px] overflow-hidden rounded-lg border border-line bg-page p-3 leading-relaxed">
            {log.length === 0 ? (
              <div className="text-ink-3">{analysis.message ?? "Waiting for a worker…"}</div>
            ) : (
              log.map((l, i) => (
                <div key={i} className="truncate text-ink-2">
                  <span className="text-ink-3">{(l.t / 1000).toFixed(1).padStart(5, " ")}s</span>{" "}
                  <span className="text-accent">{l.phase}</span> {l.message}
                </div>
              ))
            )}
          </div>
          <p className="mt-2 text-xs text-ink-3">You can leave this page — the analysis finishes on the server and appears in History.</p>
        </div>
      </div>
    </div>
  );
}
