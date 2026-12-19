import { useMemo, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import clsx from "clsx";
import { api } from "../lib/api";
import type { Analysis, Report } from "../lib/types";
import { bytes, short } from "../lib/format";
import { Empty, ErrorBox, Section, Spinner, VerdictBadge } from "../components/ui";

/** Flatten a report's IOCs into "type:value" strings for set comparison. */
function iocSet(r: Report | null | undefined): Map<string, string> {
  const out = new Map<string, string>();
  const i = r?.iocs;
  if (!i) return out;
  const add = (type: string, v: string) => out.set(`${type}:${v.toLowerCase()}`, v);
  i.urls?.forEach((v) => add("url", v));
  i.domains?.forEach((v) => add("domain", v));
  i.ips?.forEach((v) => add("ip", v.value));
  i.emails?.forEach((v) => add("email", v));
  i.mutexes?.forEach((v) => add("mutex", v));
  i.registry_keys?.forEach((v) => add("registry", v));
  i.wallets?.forEach((v) => add("wallet", v.address));
  return out;
}

function diff<T>(a: Map<string, T>, b: Map<string, T>) {
  const both: T[] = [], onlyA: T[] = [], onlyB: T[] = [];
  a.forEach((v, k) => (b.has(k) ? both : onlyA).push(v));
  b.forEach((v, k) => !a.has(k) && onlyB.push(v));
  return { both, onlyA, onlyB };
}

function Picker({ value, onPick, exclude }: { value?: string; onPick: (id: string) => void; exclude?: string }) {
  const list = useQuery({ queryKey: ["analyses", { pick: true }], queryFn: () => api.list({ limit: "60" }) });
  return (
    <select className="input" value={value ?? ""} onChange={(e) => onPick(e.target.value)} aria-label="Choose an analysis">
      <option value="">Choose an analysis…</option>
      {list.data?.items.filter((i) => i.status === "complete" && i.id !== exclude).map((i) => (
        <option key={i.id} value={i.id}>{(i.filename ?? i.source_url ?? i.sha256 ?? i.id).slice(0, 60)} — {i.verdict}</option>
      ))}
    </select>
  );
}

function Cols({ a, b, label }: { a: ReactNode; b: ReactNode; label: string }) {
  return (
    <div className="grid grid-cols-[140px_1fr_1fr] gap-4 border-b border-line/60 py-2 text-sm last:border-b-0">
      <div className="text-ink-3">{label}</div>
      <div className="min-w-0 break-all text-ink-2">{a ?? "—"}</div>
      <div className="min-w-0 break-all text-ink-2">{b ?? "—"}</div>
    </div>
  );
}

function SetDiff({ title, d, mono }: { title: string; d: { both: string[]; onlyA: string[]; onlyB: string[] }; mono?: boolean }) {
  const total = d.both.length + d.onlyA.length + d.onlyB.length;
  const list = (xs: string[]) =>
    xs.length ? (
      <ul className={clsx("space-y-0.5 text-[13px] text-ink-2", mono && "mono")}>{xs.slice(0, 40).map((x) => <li key={x} className="break-all">{x}</li>)}{xs.length > 40 && <li className="text-ink-3">+{xs.length - 40} more</li>}</ul>
    ) : <span className="text-xs text-ink-3">none</span>;
  return (
    <Section title={`${title} (${total})`}>
      {total === 0 ? <Empty>Neither sample has any.</Empty> : (
        <div className="grid gap-5 md:grid-cols-3">
          <div><div className="label mb-2">Only in A · {d.onlyA.length}</div>{list(d.onlyA)}</div>
          <div><div className="label mb-2 text-accent">Shared · {d.both.length}</div>{list(d.both)}</div>
          <div><div className="label mb-2">Only in B · {d.onlyB.length}</div>{list(d.onlyB)}</div>
        </div>
      )}
    </Section>
  );
}

export default function ComparePage() {
  const [params, setParams] = useSearchParams();
  const aId = params.get("a") ?? undefined;
  const bId = params.get("b") ?? undefined;
  const qa = useQuery({ queryKey: ["analysis", aId], queryFn: () => api.get(aId!), enabled: !!aId });
  const qb = useQuery({ queryKey: ["analysis", bId], queryFn: () => api.get(bId!), enabled: !!bId });
  const pick = (k: "a" | "b") => (id: string) => {
    const p = new URLSearchParams(params);
    if (id) p.set(k, id);
    else p.delete(k);
    setParams(p, { replace: true });
  };

  const A = qa.data, B = qb.data;
  const cmp = useMemo(() => {
    if (!A?.report || !B?.report) return null;
    const tech = (x: Analysis) => new Map((x.report?.attck ?? []).map((t) => [t.id, `${t.id} ${t.name}`]));
    const yara = (x: Analysis) => new Map((x.report?.yara ?? []).map((y) => [y.rule, y.rule]));
    const imports = (x: Analysis) => {
      const m = new Map<string, string>();
      const imp = (x.report?.static?.pe?.imports ?? {}) as Record<string, unknown>;
      for (const [dll, fns] of Object.entries(imp))
        for (const f of Array.isArray(fns) ? fns : []) m.set(`${dll}!${f}`.toLowerCase(), `${dll}!${f}`);
      return m;
    };
    return {
      tech: diff(tech(A), tech(B)),
      yara: diff(yara(A), yara(B)),
      iocs: diff(iocSet(A.report), iocSet(B.report)),
      imports: diff(imports(A), imports(B)),
    };
  }, [A, B]);

  const same = (k: "sha256" | "imphash" | "ssdeep" | "family") => A?.[k] && B?.[k] && String(A[k]).toLowerCase() === String(B[k]).toLowerCase();
  const err = qa.error || qb.error;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Compare two samples</h1>
        <p className="mt-1 text-sm text-ink-3">Shared techniques, YARA hits, imports and indicators — useful for spotting variants of one campaign.</p>
      </div>
      <div className="grid gap-3 md:grid-cols-2">
        <div><div className="label mb-1">Sample A</div><Picker value={aId} onPick={pick("a")} exclude={bId} /></div>
        <div><div className="label mb-1">Sample B</div><Picker value={bId} onPick={pick("b")} exclude={aId} /></div>
      </div>
      {err && <ErrorBox>{(err as Error).message}</ErrorBox>}
      {(qa.isLoading && aId) || (qb.isLoading && bId) ? <div className="flex justify-center py-10"><Spinner size={20} /></div> : null}

      {A && B && (
        <>
          <Section title="At a glance">
            <Cols label="" a={<Link className="font-medium text-ink hover:underline" to={`/a/${A.id}`}>A · {A.filename ?? A.source_url ?? short(A.sha256)}</Link>} b={<Link className="font-medium text-ink hover:underline" to={`/a/${B.id}`}>B · {B.filename ?? B.source_url ?? short(B.sha256)}</Link>} />
            <Cols label="Verdict" a={<VerdictBadge verdict={A.verdict} score={A.score} />} b={<VerdictBadge verdict={B.verdict} score={B.score} />} />
            <Cols label="Family" a={A.family} b={B.family} />
            <Cols label="Type" a={A.file_type} b={B.file_type} />
            <Cols label="Size" a={bytes(A.size)} b={bytes(B.size)} />
            <Cols label="SHA-256" a={<span className="mono">{short(A.sha256, 16)}</span>} b={<span className="mono">{short(B.sha256, 16)}</span>} />
            <Cols label="Imphash" a={<span className="mono">{A.imphash ?? "—"}</span>} b={<span className="mono">{B.imphash ?? "—"}</span>} />
          </Section>
          <div className="flex flex-wrap gap-2 text-sm">
            {same("sha256") && <span className="chip border-accent/50 text-ink">Identical file</span>}
            {same("imphash") && <span className="chip border-accent/50 text-ink">Same import hash — likely the same builder</span>}
            {same("family") && <span className="chip border-accent/50 text-ink">Same family: {A.family}</span>}
          </div>
          {cmp && (
            <>
              <SetDiff title="ATT&CK techniques" d={cmp.tech} />
              <SetDiff title="YARA rules" d={cmp.yara} mono />
              <SetDiff title="Indicators" d={cmp.iocs} mono />
              {(cmp.imports.both.length + cmp.imports.onlyA.length + cmp.imports.onlyB.length > 0) && <SetDiff title="Imported functions" d={cmp.imports} mono />}
            </>
          )}
        </>
      )}
      {(!aId || !bId) && <div className="card-pad"><Empty>Pick two finished analyses, or tick two rows in History.</Empty></div>}
    </div>
  );
}
