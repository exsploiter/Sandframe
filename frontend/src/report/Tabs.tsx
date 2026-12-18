import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import clsx from "clsx";
import { ExternalLink, Search } from "lucide-react";
import type { IntelResult, Report, Technique } from "../lib/types";
import { bytes, defang, ms } from "../lib/format";
import { CopyButton, Empty, KV, Mono, Section, SeverityBar, StatusPill, VerdictBadge } from "../components/ui";

function PhaseGate({ section, name, children }: { section: any; name: string; children: React.ReactNode }) {
  if (!section || section.status === "pending")
    return (
      <div className="card-pad">
        <div className="flex items-center gap-3 text-sm text-ink-2">
          <span className="relative h-1.5 w-40 overflow-hidden rounded-full bg-surface-3 scanbar" />
          {name} is running…
        </div>
      </div>
    );
  if (section.status !== "ok")
    return (
      <div className="card-pad text-sm text-ink-3">
        <StatusPill status={section.status} /> <span className="ml-2">{section.reason ?? `${name} did not run.`}</span>
      </div>
    );
  return <>{children}</>;
}

/* ── Behavior (emulation) ─────────────────────────────────────────────────── */

export function Behavior({ report }: { report: Report }) {
  const e = report.emulation as any;
  const [q, setQ] = useState("");
  const trace = useMemo(
    () => (e?.api_trace ?? []).filter((c: any) => !q || c.api.toLowerCase().includes(q.toLowerCase()) || c.args?.join(" ").toLowerCase().includes(q.toLowerCase())),
    [e, q],
  );
  return (
    <PhaseGate section={e} name="Emulation">
      <div className="space-y-6">
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {[
            ["API calls", e.api_call_count?.toLocaleString()],
            ["Runtime", `${e.runtime_seconds?.toFixed?.(1) ?? "—"} s`],
            ["Mode", `${e.mode} · ${e.arch}`],
            ["Target", e.target],
          ].map(([k, v]) => (
            <div key={k} className="card-pad">
              <div className="label">{k}</div>
              <div className="mt-1 truncate text-lg font-medium" title={String(v)}>{v}</div>
            </div>
          ))}
        </div>

        <div className="grid gap-6 lg:grid-cols-2">
          <Section title={`Processes (${e.processes?.length ?? 0})`}>
            {e.processes?.length ? (
              <ul className="space-y-2">{e.processes.map((p: any, i: number) => <li key={i}><Mono copyable>{p.command_line || p.path}</Mono></li>)}</ul>
            ) : <Empty>No processes created.</Empty>}
          </Section>
          <Section title={`Network (${e.network?.length ?? 0})`}>
            {e.network?.length ? (
              <table className="tbl"><thead><tr><th>Type</th><th>Server</th><th>Port</th></tr></thead><tbody>
                {e.network.map((n: any, i: number) => (
                  <tr key={i}><td>{n.type}</td><td><Mono copyable>{defang(String(n.server ?? ""))}</Mono></td><td className="tabular-nums">{n.port ?? ""}</td></tr>
                ))}
              </tbody></table>
            ) : <Empty>No network activity observed.</Empty>}
          </Section>
          <Section title={`Registry (${e.registry?.length ?? 0})`}>
            {e.registry?.length ? (
              <div className="max-h-80 overflow-auto"><table className="tbl"><thead><tr><th>Op</th><th>Key / value</th></tr></thead><tbody>
                {e.registry.slice(0, 200).map((r: any, i: number) => (
                  <tr key={i}>
                    <td className={clsx("whitespace-nowrap", r.op?.startsWith("write") || r.op === "create_key" ? "text-serious" : "text-ink-3")}>{r.op}</td>
                    <td><Mono>{`${r.path}${r.value ? ` ▸ ${r.value}` : ""}${r.data ? ` = ${r.data}` : ""}`}</Mono></td>
                  </tr>
                ))}
              </tbody></table></div>
            ) : <Empty>No registry access.</Empty>}
          </Section>
          <Section title={`Files (${e.files?.length ?? 0})`}>
            {e.files?.length ? (
              <div className="max-h-80 overflow-auto"><table className="tbl"><thead><tr><th>Op</th><th>Path</th></tr></thead><tbody>
                {e.files.slice(0, 200).map((f: any, i: number) => (
                  <tr key={i}><td className={clsx(["write", "create", "delete"].includes(f.op) ? "text-serious" : "text-ink-3")}>{f.op}</td><td><Mono>{f.path}</Mono></td></tr>
                ))}
              </tbody></table></div>
            ) : <Empty>No file activity.</Empty>}
          </Section>
        </div>

        {(e.injections?.length > 0 || e.executable_allocations?.length > 0 || e.dynamic_code?.length > 0 || e.dropped_files?.length > 0) && (
          <Section title="Memory, injection & unpacking">
            <KV rows={[
              ["Injections", e.injections?.length ? <Mono>{e.injections.map((x: any) => JSON.stringify(x)).join("\n")}</Mono> : undefined],
              ["RWX allocations", e.executable_allocations?.length ? `${e.executable_allocations.length} region(s)` : undefined],
              ["Unpacked code", e.dynamic_code?.length ? `${e.dynamic_code.length} region(s) executed after being written` : undefined],
              ["Dropped files", e.dropped_files?.length ? <Mono>{e.dropped_files.map((d: any) => `${d.path} (${bytes(d.size)})`).join("\n")}</Mono> : undefined],
            ]} />
          </Section>
        )}

        <Section
          title={`API trace${e.trace_truncated ? " (truncated)" : ""}`}
          right={
            <div className="relative">
              <Search size={13} className="absolute left-2 top-2 text-ink-3" />
              <input className="input h-7 w-56 py-1 pl-7 text-xs" placeholder="Filter APIs or arguments" value={q} onChange={(ev) => setQ(ev.target.value)} />
            </div>
          }
        >
          {e.api_summary?.length > 0 && (
            <div className="mb-4 flex flex-wrap gap-1.5">
              {e.api_summary.slice(0, 24).map((a: any) => (
                <button key={a.api} className="chip hover:text-ink" onClick={() => setQ(a.api.split(".").pop())}>{a.api.split(".").pop()} <span className="text-ink-3">×{a.count}</span></button>
              ))}
            </div>
          )}
          <div className="max-h-[520px] overflow-auto rounded-lg border border-line">
            <table className="tbl">
              <thead className="sticky top-0 bg-surface"><tr><th>#</th><th>API</th><th>Arguments</th><th>Return</th></tr></thead>
              <tbody>
                {trace.slice(0, 600).map((c: any, i: number) => (
                  <tr key={i}>
                    <td className="tabular-nums text-ink-3">{c.seq}</td>
                    <td className="mono whitespace-nowrap text-ink">{c.api}{c.calls > 1 && <span className="text-ink-3"> ×{c.calls}</span>}</td>
                    <td className="mono break-all text-ink-3">{c.args?.join(", ")}</td>
                    <td className="mono text-ink-3">{c.ret ?? ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {trace.length === 0 && <div className="p-4"><Empty>No calls match.</Empty></div>}
          </div>
        </Section>

        {e.decoded_strings?.length > 0 && (
          <Section title="Strings seen in memory">
            <pre className="mono max-h-72 overflow-auto whitespace-pre-wrap break-all text-ink-2">{e.decoded_strings.slice(0, 300).join("\n")}</pre>
          </Section>
        )}
      </div>
    </PhaseGate>
  );
}

/* ── Capabilities: capa + YARA ──────────────────────────────────────────── */

export function Capabilities({ report }: { report: Report }) {
  const capa = report.capa as any;
  const groups = useMemo(() => {
    const m = new Map<string, any[]>();
    for (const c of capa?.capabilities ?? []) {
      const top = c.namespace?.split("/")[0] || "other";
      m.set(top, [...(m.get(top) ?? []), c]);
    }
    return [...m.entries()].sort((a, b) => Math.max(...b[1].map((x) => x.severity)) - Math.max(...a[1].map((x) => x.severity)));
  }, [capa]);

  return (
    <div className="space-y-6">
      <Section title={`YARA matches (${report.yara.length})`}>
        {report.yara.length === 0 ? (
          <Empty>No YARA rule matched the file, its archive members or unpacked payloads.</Empty>
        ) : (
          <table className="tbl">
            <thead><tr><th>Rule</th><th>Description</th><th>Matched in</th><th>Score</th></tr></thead>
            <tbody>
              {report.yara.map((y, i) => (
                <tr key={i}>
                  <td className="mono text-ink">{y.rule}<div className="text-[11px] text-ink-3">{y.namespace}{y.author ? ` · ${y.author}` : ""}</div></td>
                  <td className="text-ink-2">{y.description}{y.family && <span className="chip ml-2">{y.family}</span>}{y.reference && <a className="ml-2 inline-flex text-accent" href={y.reference} target="_blank" rel="noreferrer"><ExternalLink size={12} /></a>}</td>
                  <td className="text-ink-3">{y.target ?? "file"}</td>
                  <td>{y.score != null && <SeverityBar value={Number(y.score)} />}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>

      <PhaseGate section={capa} name="capa">
        <Section title={`capa capabilities (${capa?.capabilities?.length ?? 0})`} right={<span className="text-xs text-ink-3">capa {capa?.version} · {capa?.format} {capa?.arch}</span>}>
          {groups.length === 0 ? <Empty>capa found no capabilities.</Empty> : (
            <div className="space-y-5">
              {groups.map(([ns, items]) => (
                <div key={ns}>
                  <div className="label mb-2">{ns.replace(/-/g, " ")}</div>
                  <ul className="space-y-1">
                    {items.sort((a, b) => b.severity - a.severity).map((c) => (
                      <li key={c.name} className="grid grid-cols-[1fr_auto] gap-4 rounded-md px-2 py-1.5 hover:bg-surface-2">
                        <div className="min-w-0">
                          <div className="text-sm text-ink">{c.name}{c.matches > 1 && <span className="text-ink-3"> ×{c.matches}</span>}</div>
                          <div className="flex flex-wrap gap-1.5 pt-0.5 text-[11px] text-ink-3">
                            <span className="mono">{c.namespace}</span>
                            {c.attack?.map((a: any) => <span key={a.id ?? a} className="chip font-mono">{a.id ?? a}</span>)}
                            {c.mbc?.map((m: any) => <span key={m.id} className="chip" title={`${m.objective} / ${m.behavior}`}>{m.id}</span>)}
                          </div>
                        </div>
                        <SeverityBar value={c.severity} />
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>
          )}
        </Section>
      </PhaseGate>
    </div>
  );
}

/* ── ATT&CK ──────────────────────────────────────────────────────────────── */

export const TACTICS = [
  ["reconnaissance", "Reconnaissance"], ["resource-development", "Resource Dev."], ["initial-access", "Initial Access"], ["execution", "Execution"],
  ["persistence", "Persistence"], ["privilege-escalation", "Privilege Esc."], ["stealth", "Stealth"], ["defense-evasion", "Defense Evasion"], ["defense-impairment", "Defense Impairment"],
  ["credential-access", "Credential Access"], ["discovery", "Discovery"], ["lateral-movement", "Lateral Movement"], ["collection", "Collection"],
  ["command-and-control", "Command & Control"], ["exfiltration", "Exfiltration"], ["impact", "Impact"],
] as const;

const CONF = { high: "border-l-critical", medium: "border-l-serious", low: "border-l-warning" } as const;

export function Attack({ techniques }: { techniques: Technique[] }) {
  const [sel, setSel] = useState<Technique | null>(null);
  if (!techniques.length) return <div className="card-pad"><Empty>No ATT&CK techniques were observed.</Empty></div>;
  const cols = TACTICS.map(([k, label]) => [label, techniques.filter((t) => t.tactics.includes(k))] as const).filter(([, ts]) => ts.length);
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-4 text-xs text-ink-3">
        <span>Left edge = confidence:</span>
        {(["high", "medium", "low"] as const).map((c) => (
          <span key={c} className={clsx("border-l-4 pl-2", CONF[c])}>{c}</span>
        ))}
        <span>· high = seen by emulation/intel or several sources; low = a single weak static hint</span>
      </div>
      <div className="flex gap-3 overflow-x-auto pb-2">
        {cols.map(([label, ts]) => (
          <div key={label} className="w-52 shrink-0">
            <div className="label mb-2">{label} <span className="text-ink-3">· {ts.length}</span></div>
            <div className="space-y-2">
              {ts.map((t) => (
                <button key={t.id} onClick={() => setSel(t)}
                  className={clsx("w-full rounded-md border border-line border-l-4 bg-surface px-2.5 py-2 text-left hover:bg-surface-2", CONF[t.confidence], sel?.id === t.id && "ring-1 ring-accent")}>
                  <div className="mono text-[11px] text-accent">{t.id}</div>
                  <div className="text-[13px] leading-snug text-ink">{t.name}</div>
                  <div className="mt-1 text-[11px] text-ink-3">{t.sources.join(" · ")}</div>
                </button>
              ))}
            </div>
          </div>
        ))}
      </div>
      {sel && (
        <Section title={<span><span className="mono mr-2 text-accent">{sel.id}</span>{sel.name}</span>} right={<a href={sel.url} target="_blank" rel="noreferrer" className="flex items-center gap-1 text-xs text-accent">MITRE <ExternalLink size={12} /></a>}>
          <div className="label mb-2">Evidence ({sel.confidence} confidence, from {sel.sources.join(", ")})</div>
          <ul className="list-disc space-y-1 pl-5 text-sm text-ink-2">{sel.evidence.map((ev, i) => <li key={i}>{ev}</li>)}</ul>
        </Section>
      )}
    </div>
  );
}

/* ── IOCs ───────────────────────────────────────────────────────────────── */

function rep(report: Report, value: string): IntelResult[] {
  return report.intel?.indicators?.[value] ?? report.intel?.indicators?.[value.split(":")[0]] ?? [];
}

function Reputation({ results }: { results: IntelResult[] }) {
  const bad = results.filter((r) => r.verdict === "malicious");
  if (bad.length) return <span className="chip border-critical/50 text-[#ff8a8a]" title={bad.map((b) => `${b.source}: ${b.threat ?? b.family ?? ""}`).join("\n")}>malicious · {bad.map((b) => b.source).join(", ")}</span>;
  const found = results.filter((r) => r.status === "found");
  if (found.length) return <span className="chip" title={found.map((b) => b.source).join(", ")}>known to {found.length} source(s)</span>;
  if (results.length) return <span className="text-[11px] text-ink-3">no reports</span>;
  return null;
}

export function Iocs({ report, canPivot }: { report: Report; canPivot: boolean }) {
  const i = report.iocs;
  const rows: [string, { value: string; extra?: string }[]][] = [
    ["URLs", i.urls.map((value) => ({ value }))],
    ["Domains", i.domains.map((value) => ({ value }))],
    ["IP addresses", i.ips.map((x) => ({ value: x.value, extra: x.scope }))],
    ["Emails", i.emails.map((value) => ({ value }))],
    ["Mutexes", i.mutexes.map((value) => ({ value }))],
    ["Registry keys", i.registry_keys.map((value) => ({ value }))],
    ["File paths", i.file_paths.map((value) => ({ value }))],
    ["PDB paths", i.pdb_paths.map((value) => ({ value }))],
    ["User agents", i.user_agents.map((value) => ({ value }))],
    ["Crypto wallets", i.wallets.map((w) => ({ value: w.address, extra: w.coin }))],
    ["Messaging (Telegram/Discord)", i.messaging.map((value) => ({ value }))],
    ["CVEs", i.cves.map((value) => ({ value }))],
  ];
  const network = new Set(["URLs", "Domains", "IP addresses"]);
  const any = rows.some(([, r]) => r.length) || i.suspicious.length || i.base64.length;
  if (!any) return <div className="card-pad"><Empty>No indicators were extracted.</Empty></div>;
  return (
    <div className="space-y-6">
      {i.suspicious.length > 0 && (
        <Section title={`Suspicious commands & patterns (${i.suspicious.length})`}>
          <ul className="space-y-2">
            {i.suspicious.map((s, k) => (
              <li key={k} className="grid grid-cols-[1fr_auto] gap-4">
                <div className="min-w-0">
                  <div className="text-sm text-ink">{s.title} {s.attck?.map((a) => <span key={a} className="chip ml-1 font-mono">{a}</span>)}</div>
                  <Mono>{s.match}</Mono>
                  {s.found_in && <div className="text-[11px] text-ink-3">found in {s.found_in}</div>}
                </div>
                <SeverityBar value={s.severity} />
              </li>
            ))}
          </ul>
        </Section>
      )}
      <div className="grid gap-6 lg:grid-cols-2">
        {rows.filter(([, r]) => r.length).map(([title, items]) => (
          <Section key={title} title={`${title} (${items.length})`} right={<CopyButton text={items.map((x) => x.value).join("\n")} />}>
            <ul className="max-h-80 space-y-1.5 overflow-auto">
              {items.slice(0, 200).map((x) => (
                <li key={x.value} className="flex flex-wrap items-center gap-2">
                  <Mono copyable>{network.has(title) ? defang(x.value) : x.value}</Mono>
                  {x.extra && <span className="chip">{x.extra}</span>}
                  {network.has(title) && <Reputation results={rep(report, x.value)} />}
                  {canPivot && network.has(title) && (
                    <Link to={`/history?q=${encodeURIComponent(x.value.split(":")[0])}`} className="text-[11px] text-accent hover:underline">pivot</Link>
                  )}
                </li>
              ))}
            </ul>
          </Section>
        ))}
      </div>
      {i.base64.length > 0 && (
        <Section title={`Decoded base64 (${i.base64.length})`}>
          <ul className="space-y-2">{i.base64.map((b, k) => <li key={k}><Mono>{b.decoded}</Mono></li>)}</ul>
        </Section>
      )}
      <p className="text-xs text-ink-3">Network indicators are shown defanged; the copy button copies them defanged too, except in the per-list copy.</p>
    </div>
  );
}

/* ── Intel ──────────────────────────────────────────────────────────────── */

export function Intel({ report }: { report: Report }) {
  const hash = report.intel?.hash ?? [];
  const ind = Object.entries(report.intel?.indicators ?? {});
  return (
    <div className="space-y-6">
      <Section title="File hash reputation">
        {hash.length === 0 ? <Empty>No hash lookups were made.</Empty> : (
          <table className="tbl">
            <thead><tr><th>Source</th><th>Result</th><th>Details</th></tr></thead>
            <tbody>
              {hash.map((r) => (
                <tr key={r.source}>
                  <td className="whitespace-nowrap text-ink">{r.source}</td>
                  <td>
                    {r.status === "found" ? (
                      <span className={clsx("chip", r.verdict === "malicious" ? "border-critical/50 text-[#ff8a8a]" : r.verdict === "benign" ? "border-good/40 text-good-ink" : "")}>{r.verdict ?? "found"}</span>
                    ) : <span className="text-xs text-ink-3">{r.status.replace(/_/g, " ")}</span>}
                  </td>
                  <td className="text-sm text-ink-2">
                    {[r.family, r.threat, r.detections && `detections ${r.detections}`, r.score != null && `score ${r.score}`, r.first_seen && `first seen ${r.first_seen}`].filter(Boolean).join(" · ")}
                    {r.tags?.length ? <span className="ml-2">{r.tags.slice(0, 6).map((t) => <span key={t} className="chip mr-1">{t}</span>)}</span> : null}
                    {r.note && <span className="text-xs text-ink-3">{r.note}</span>}
                    {r.link && <a href={r.link} target="_blank" rel="noreferrer" className="ml-2 inline-flex items-center gap-1 text-xs text-accent">open <ExternalLink size={11} /></a>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>
      <Section title={`Indicator reputation (${ind.length})`}>
        {ind.length === 0 ? <Empty>No network indicators were looked up.</Empty> : (
          <table className="tbl">
            <thead><tr><th>Indicator</th><th>Sources</th></tr></thead>
            <tbody>
              {ind.map(([v, rs]) => (
                <tr key={v}>
                  <td><Mono copyable>{defang(v)}</Mono></td>
                  <td className="space-x-1">
                    {rs.map((r) => (
                      <span key={r.source} className={clsx("chip", r.verdict === "malicious" && "border-critical/50 text-[#ff8a8a]")} title={r.note ?? ""}>
                        {r.source}: {r.status === "found" ? r.verdict ?? r.threat ?? "listed" : r.status.replace(/_/g, " ")}
                      </span>
                    ))}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>
      <Section title="Configured sources">
        <div className="flex flex-wrap gap-2">
          {Object.entries(report.intel?.configured ?? {}).map(([k, on]) => (
            <span key={k} className={clsx("chip", on ? "text-good-ink" : "text-ink-3")}>{on ? "●" : "○"} {k}</span>
          ))}
        </div>
      </Section>
    </div>
  );
}

/* ── Archive members, payloads, strings ─────────────────────────────────── */

export function Contents({ report }: { report: Report }) {
  const [q, setQ] = useState("");
  const strings = report.strings?.interesting ?? [];
  const shown = strings.filter((s) => !q || s.toLowerCase().includes(q.toLowerCase()));
  return (
    <div className="space-y-6">
      {report.children.length > 0 && (
        <Section title={`Archive members (${report.children.length})`}>
          <table className="tbl">
            <thead><tr><th>Name</th><th>Type</th><th>Size</th><th>Verdict</th><th>SHA-256</th></tr></thead>
            <tbody>
              {report.children.map((c) => (
                <tr key={c.sha256 + c.name}>
                  <td className="mono text-ink">{c.name}{report.dynamic_target?.sha256 === c.sha256 && <span className="chip ml-2">emulated</span>}</td>
                  <td className="text-ink-3">{c.file_type?.label}</td>
                  <td className="tabular-nums">{bytes(c.size)}</td>
                  <td><VerdictBadge verdict={c.verdict.label} score={c.verdict.score} /></td>
                  <td><Mono copyable>{c.sha256}</Mono></td>
                </tr>
              ))}
            </tbody>
          </table>
        </Section>
      )}
      {report.payloads.length > 0 && (
        <Section title={`Extracted payloads (${report.payloads.length})`}>
          <table className="tbl">
            <thead><tr><th>Origin</th><th>Size</th><th>YARA</th><th>SHA-256</th></tr></thead>
            <tbody>
              {report.payloads.map((p) => (
                <tr key={p.sha256}>
                  <td className="text-ink-2">{p.label}</td>
                  <td className="tabular-nums">{bytes(p.size)}</td>
                  <td>{p.yara?.map((y) => <span key={y} className="chip mr-1">{y}</span>)}</td>
                  <td><Mono copyable>{p.sha256}</Mono></td>
                </tr>
              ))}
            </tbody>
          </table>
        </Section>
      )}
      <Section
        title={`Interesting strings (${strings.length} of ${report.strings?.count?.toLocaleString() ?? 0})`}
        right={<input className="input h-7 w-56 py-1 text-xs" placeholder="Filter" value={q} onChange={(e) => setQ(e.target.value)} />}
      >
        {shown.length ? <pre className="mono max-h-[560px] overflow-auto whitespace-pre-wrap break-all text-ink-2">{shown.join("\n")}</pre> : <Empty>No strings.</Empty>}
      </Section>
      <div className="text-xs text-ink-3">Timings: {Object.entries(report.timings ?? {}).map(([k, t]) => `${k} ${ms(t)}`).join(" · ")}</div>
    </div>
  );
}

export function RawJson({ value }: { value: unknown }) {
  const text = useMemo(() => JSON.stringify(value, null, 2), [value]);
  return (
    <Section title="Raw report (JSON)" right={<CopyButton text={text} />}>
      <pre className="mono max-h-[70vh] overflow-auto text-ink-2">{text}</pre>
    </Section>
  );
}

export function Similar({ items }: { items: any[] | undefined }) {
  if (!items) return <div className="card-pad"><div className="h-20 rounded shimmer" /></div>;
  if (!items.length) return <div className="card-pad"><Empty>No similar samples among your analyses and public reports (ssdeep ≥ 30%, imphash or family).</Empty></div>;
  return (
    <Section title={`Similar samples (${items.length})`}>
      <table className="tbl">
        <thead><tr><th>Sample</th><th>Why</th><th>Verdict</th></tr></thead>
        <tbody>
          {items.map((s) => (
            <tr key={s.id}>
              <td>{s.mine ? <Link className="text-ink hover:underline" to={`/a/${s.id}`}>{s.filename ?? s.sha256}</Link> : <span className="text-ink-2">{s.filename ?? s.sha256}</span>}</td>
              <td className="text-ink-3">{s.reasons.join(" · ")}</td>
              <td><VerdictBadge verdict={s.verdict} score={s.score} /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </Section>
  );
}
