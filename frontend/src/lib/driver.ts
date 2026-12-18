import { useEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { api } from "./api";
import { supabase } from "./supabase";
import type { RunEvent } from "./types";

export interface PhaseState {
  status: "waiting" | "running" | "done" | "error" | "skipped";
  progress: number;
  stage?: string;
  message?: string;
  log: { t: number; stage: string; message: string }[];
}

const driving = new Set<string>();
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * Drives an analysis's phases from the browser (core → emulation ∥ capa → finalize) and streams their
 * progress. Server-side cron finishes the work if this tab is closed.
 */
export function useAnalysisDriver(id: string | undefined, active: boolean) {
  const qc = useQueryClient();
  const [phases, setPhases] = useState<Record<string, PhaseState>>({});
  const [error, setError] = useState<string | null>(null);
  const started = useRef(0);

  // Realtime: refresh when the row changes (another tab, or the cron finishing the work).
  useEffect(() => {
    if (!id) return;
    const ch = supabase
      .channel(`analysis-${id}`)
      .on("postgres_changes", { event: "UPDATE", schema: "public", table: "analyses", filter: `id=eq.${id}` }, () => {
        qc.invalidateQueries({ queryKey: ["analysis", id] });
      })
      .subscribe();
    return () => {
      supabase.removeChannel(ch);
    };
  }, [id, qc]);

  useEffect(() => {
    if (!id || !active || driving.has(id)) return;
    driving.add(id);
    started.current = Date.now();
    const ctrl = new AbortController();

    const apply = (ev: RunEvent) => {
      if (!ev.phase) return;
      setPhases((prev) => {
        const cur: PhaseState = prev[ev.phase!] ?? { status: "waiting", progress: 0, log: [] };
        const next = { ...cur };
        if (ev.type === "start") next.status = "running";
        if (ev.type === "progress") {
          next.status = "running";
          next.progress = ev.progress ?? next.progress;
          next.stage = ev.stage;
          next.message = ev.message;
          if (ev.message) next.log = [...cur.log, { t: Date.now() - started.current, stage: ev.stage ?? "", message: ev.message }].slice(-40);
        }
        if (ev.type === "phase_done") next.status = "done";
        if (ev.type === "error") {
          next.status = "error";
          next.message = ev.message;
        }
        return { ...prev, [ev.phase!]: next };
      });
    };

    const runPhase = async (phase?: string): Promise<RunEvent | null> => {
      let end: RunEvent | null = null;
      for await (const ev of api.run(id, phase, ctrl.signal)) {
        if (ev.type === "end" || ev.type === "idle") end = ev;
        else apply(ev);
        if (ev.type === "phase_done") qc.invalidateQueries({ queryKey: ["analysis", id] });
      }
      return end;
    };

    (async () => {
      try {
        let end = await runPhase();
        for (let guard = 0; guard < 12; guard++) {
          const pending = (end?.pending ?? []).map((p) => p.phase);
          if (!pending.length) break;
          const parallel = pending.filter((p) => p === "emulation" || p === "capa");
          const waitingOnOthers = end?.type === "idle";
          if (waitingOnOthers) await sleep(4000);
          if (parallel.length && !waitingOnOthers) {
            const results = await Promise.all(parallel.map((p) => runPhase(p)));
            end = results[results.length - 1];
            // re-check what is left
            end = (await runPhase()) ?? end;
          } else {
            end = await runPhase();
          }
        }
      } catch (e) {
        if (!ctrl.signal.aborted) setError((e as Error).message);
      } finally {
        driving.delete(id);
        qc.invalidateQueries({ queryKey: ["analysis", id] });
        qc.invalidateQueries({ queryKey: ["analyses"] });
      }
    })();

    return () => {
      // Keep driving across re-renders; only abort when the page is left.
      ctrl.signal.addEventListener("abort", () => driving.delete(id));
    };
  }, [id, active, qc]);

  return { phases, error };
}
