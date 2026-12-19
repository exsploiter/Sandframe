import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { useInfiniteQuery } from "@tanstack/react-query";
import clsx from "clsx";
import { FileText, Globe, GitCompare, Hash, Search } from "lucide-react";
import { api } from "../lib/api";
import type { AnalysisSummary } from "../lib/types";
import { ago, bytes, short } from "../lib/format";
import { Empty, ErrorBox, Spinner, VerdictBadge } from "../components/ui";

const KIND_ICON = { file: FileText, url: Globe, hash: Hash };
const VERDICTS = ["", "malicious", "suspicious", "low", "clean"];
const KINDS = ["", "file", "url", "hash"];
const PAGE = 30;

export default function HistoryPage() {
  const nav = useNavigate();
  const [params, setParams] = useSearchParams();
  const [draft, setDraft] = useState(params.get("q") ?? "");
  const [picked, setPicked] = useState<string[]>([]);
  const filters = { q: params.get("q") ?? undefined, verdict: params.get("verdict") ?? undefined, kind: params.get("kind") ?? undefined };

  const set = (k: string, v: string) => {
    const p = new URLSearchParams(params);
    if (v) p.set(k, v);
    else p.delete(k);
    setParams(p, { replace: true });
  };

  const q = useInfiniteQuery({
    queryKey: ["analyses", filters],
    queryFn: ({ pageParam }) => api.list({ ...filters, limit: String(PAGE), before: pageParam }),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => (last.items.length < PAGE ? undefined : last.items[last.items.length - 1].created_at),
    refetchInterval: (query) =>
      query.state.data?.pages.some((pg) => pg.items.some((i) => i.status === "running" || i.status === "queued")) ? 5000 : false,
  });
  const rows: AnalysisSummary[] = q.data?.pages.flatMap((p) => p.items) ?? [];

  const toggle = (id: string) =>
    setPicked((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p.slice(-1), id]));

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">History</h1>
          <p className="mt-1 text-sm text-ink-3">Your analyses in this session. Search by name, hash, family, tag or any indicator (domain, IP, URL).</p>
        </div>
        <button className="btn-ghost" disabled={picked.length !== 2} onClick={() => nav(`/compare?a=${picked[0]}&b=${picked[1]}`)}>
          <GitCompare size={15} /> Compare {picked.length ? `(${picked.length}/2)` : ""}
        </button>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <form
          className="relative min-w-[240px] flex-1"
          onSubmit={(e) => {
            e.preventDefault();
            set("q", draft.trim());
          }}
        >
          <Search size={15} className="absolute left-3 top-2.5 text-ink-3" />
          <input className="input pl-9" placeholder="sha256, evil.com, 1.2.3.4, AgentTesla…" value={draft} onChange={(e) => setDraft(e.target.value)} />
        </form>
        <select className="input w-auto" value={filters.verdict ?? ""} onChange={(e) => set("verdict", e.target.value)} aria-label="Verdict">
          {VERDICTS.map((v) => <option key={v} value={v}>{v ? v[0].toUpperCase() + v.slice(1) : "Any verdict"}</option>)}
        </select>
        <select className="input w-auto" value={filters.kind ?? ""} onChange={(e) => set("kind", e.target.value)} aria-label="Kind">
          {KINDS.map((v) => <option key={v} value={v}>{v ? v.toUpperCase() : "Any kind"}</option>)}
        </select>
      </div>

      {q.error && <ErrorBox>{(q.error as Error).message}</ErrorBox>}

      <div className="card overflow-x-auto">
        {q.isLoading ? (
          <div className="space-y-2 p-4">{Array.from({ length: 6 }).map((_, i) => <div key={i} className="h-10 rounded shimmer" />)}</div>
        ) : rows.length === 0 ? (
          <div className="px-5">
            <Empty>
              {filters.q || filters.verdict || filters.kind ? "Nothing matches these filters." : <>No analyses yet. <Link to="/" className="text-accent hover:underline">Analyze something</Link>.</>}
            </Empty>
          </div>
        ) : (
          <table className="tbl">
            <thead>
              <tr>
                <th className="w-8"><span className="sr-only">Select</span></th>
                <th>Sample</th>
                <th>Verdict</th>
                <th className="hidden md:table-cell">Family / type</th>
                <th className="hidden lg:table-cell">SHA-256</th>
                <th className="text-right">When</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((a) => {
                const Icon = KIND_ICON[a.kind] ?? FileText;
                const running = a.status === "running" || a.status === "queued";
                return (
                  <tr key={a.id} className={clsx("hover:bg-surface-2", picked.includes(a.id) && "bg-accent/5")}>
                    <td>
                      <input
                        type="checkbox"
                        aria-label="Select for compare"
                        className="mt-1 accent-[#257de0]"
                        checked={picked.includes(a.id)}
                        onChange={() => toggle(a.id)}
                        disabled={a.status !== "complete"}
                      />
                    </td>
                    <td className="max-w-[340px]">
                      <Link to={`/a/${a.id}`} className="flex items-center gap-2 text-ink hover:underline">
                        <Icon size={14} className="shrink-0 text-ink-3" />
                        <span className="truncate">{a.filename ?? a.source_url ?? a.sha256}</span>
                      </Link>
                      <div className="mt-0.5 pl-6 text-xs text-ink-3">{a.size != null ? bytes(a.size) : a.kind}{a.is_public && " · public"}</div>
                    </td>
                    <td>
                      {running ? (
                        <span className="inline-flex items-center gap-1.5 text-xs text-ink-3"><Spinner size={12} /> {a.stage ?? a.status} {a.progress ? `${a.progress}%` : ""}</span>
                      ) : a.status === "failed" ? (
                        <span className="chip text-[#ff8a8a]">failed</span>
                      ) : (
                        <VerdictBadge verdict={a.verdict} score={a.score} />
                      )}
                    </td>
                    <td className="hidden text-ink-2 md:table-cell">{a.family ?? <span className="text-ink-3">{a.file_type ?? "—"}</span>}</td>
                    <td className="mono hidden text-ink-3 lg:table-cell">{short(a.sha256, 10)}</td>
                    <td className="whitespace-nowrap text-right text-ink-3">{ago(a.created_at)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
      {q.hasNextPage && (
        <div className="flex justify-center">
          <button className="btn-ghost" onClick={() => q.fetchNextPage()} disabled={q.isFetchingNextPage}>
            {q.isFetchingNextPage ? <Spinner /> : null} Load more
          </button>
        </div>
      )}
    </div>
  );
}
