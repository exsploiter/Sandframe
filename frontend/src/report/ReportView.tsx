import { useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import clsx from "clsx";
import { api } from "../lib/api";
import type { Analysis } from "../lib/types";
import { Overview } from "./Overview";
import { Static } from "./Static";
import { Attack, Behavior, Capabilities, Contents, Intel, Iocs, RawJson, Similar } from "./Tabs";

/** The tabbed report. Tab lives in ?tab= so links and reloads keep it. */
export function ReportView({ analysis, readOnly = false }: { analysis: Analysis; readOnly?: boolean }) {
  const [params, setParams] = useSearchParams();
  const report = analysis.report!;
  const similar = useQuery({
    queryKey: ["similar", analysis.id],
    queryFn: () => api.similar(analysis.id),
    enabled: !readOnly && analysis.status === "complete",
    staleTime: 60_000,
  });

  const iocCount = Object.values(report.iocs ?? {}).reduce((n, v) => n + (Array.isArray(v) ? v.length : 0), 0);
  const emu = report.emulation as any;
  const capa = report.capa as any;
  const intelHits = (report.intel?.hash ?? []).filter((r) => r.status === "found").length;

  const tabs: { key: string; label: string; count?: number; show: boolean }[] = [
    { key: "overview", label: "Overview", show: true },
    { key: "static", label: analysis.kind === "url" ? "URL & file" : "Static", show: true },
    { key: "behavior", label: "Behavior", count: emu?.api_trace?.length, show: emu?.status !== "skipped" || !!emu?.api_trace?.length },
    { key: "capabilities", label: "Capabilities", count: capa?.capabilities?.length, show: capa?.status !== "skipped" || !!capa?.capabilities?.length },
    { key: "attck", label: "ATT&CK", count: report.attck?.length, show: true },
    { key: "iocs", label: "IOCs", count: iocCount, show: true },
    { key: "intel", label: "Intel", count: intelHits, show: true },
    { key: "contents", label: "Contents", count: (report.children?.length ?? 0) + (report.payloads?.length ?? 0) || undefined, show: true },
    { key: "similar", label: "Similar", count: similar.data?.items.length, show: !readOnly },
    { key: "raw", label: "JSON", show: true },
  ];
  const visible = tabs.filter((t) => t.show);
  const requested = params.get("tab") ?? "overview";
  const tab = visible.some((t) => t.key === requested) ? requested : "overview";
  const go = (t: string) => {
    const p = new URLSearchParams(params);
    if (t === "overview") p.delete("tab");
    else p.set("tab", t);
    setParams(p, { replace: true });
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  return (
    <div className="space-y-6">
      <nav className="-mx-1 flex gap-1 overflow-x-auto border-b border-line" role="tablist" aria-label="Report sections">
        {visible.map((t) => (
          <button
            key={t.key}
            role="tab"
            aria-selected={tab === t.key}
            onClick={() => go(t.key)}
            className={clsx(
              "flex shrink-0 items-center gap-1.5 border-b-2 px-3 py-2.5 text-sm transition-colors",
              tab === t.key ? "border-accent text-ink" : "border-transparent text-ink-3 hover:text-ink",
            )}
          >
            {t.label}
            {t.count ? <span className="rounded bg-surface-3 px-1.5 text-[11px] tabular-nums text-ink-2">{t.count}</span> : null}
          </button>
        ))}
      </nav>

      {tab === "overview" && <Overview analysis={analysis} report={report} onTab={go} />}
      {tab === "static" && <Static report={report} />}
      {tab === "behavior" && <Behavior report={report} />}
      {tab === "capabilities" && <Capabilities report={report} />}
      {tab === "attck" && <Attack techniques={report.attck ?? []} />}
      {tab === "iocs" && <Iocs report={report} canPivot={!readOnly} />}
      {tab === "intel" && <Intel report={report} />}
      {tab === "contents" && <Contents report={report} />}
      {tab === "similar" && <Similar items={similar.data?.items} />}
      {tab === "raw" && <RawJson value={{ report, ai: analysis.ai }} />}
    </div>
  );
}
