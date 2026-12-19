import { useMemo, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import clsx from "clsx";
import { AlertTriangle, ShieldCheck, ShieldQuestion, Table2, LayoutGrid, XOctagon, Activity } from "lucide-react";
import { api } from "../lib/api";
import { Empty, ErrorBox, Section } from "../components/ui";
import { TACTICS } from "../report/Tabs";

interface Stats {
  verdicts: Record<string, number>;
  families: { family: string; n: number }[];
  types: { t: string; n: number }[];
  daily: { d: string; n: number; malicious: number }[];
  techniques: { technique_id: string; n: number; high: number; name: string; tactics: string[] }[];
}

/* Sequential blue ramp, dark mode: near-zero sits closest to the dark surface, magnitude gets lighter. */
const RAMP = ["#0e3d7e", "#0f4a96", "#1757ac", "#1b64be", "#2370cd", "#257de0", "#338ced", "#519ced", "#6aabf1", "#84b9f3", "#9dc8f7", "#b6d5f8"];
const rampIndex = (n: number, max: number) => Math.min(RAMP.length - 1, Math.round(((n - 1) / Math.max(1, max - 1)) * (RAMP.length - 1)));

/* ── hover tooltip ─────────────────────────────────────────────────────── */

type Tip = { x: number; y: number; body: ReactNode } | null;

function useTip() {
  const [tip, setTip] = useState<Tip>(null);
  const bind = (body: ReactNode) => ({
    onMouseMove: (e: React.MouseEvent) => setTip({ x: e.clientX, y: e.clientY, body }),
    onMouseLeave: () => setTip(null),
    onFocus: (e: React.FocusEvent) => {
      const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
      setTip({ x: r.left + r.width / 2, y: r.top, body });
    },
    onBlur: () => setTip(null),
  });
  const node = tip && (
    <div
      role="tooltip"
      className="pointer-events-none fixed z-50 rounded-md border border-line-strong bg-surface-2 px-2.5 py-1.5 text-xs text-ink shadow-xl"
      style={{ left: Math.min(tip.x + 12, window.innerWidth - 240), top: tip.y - 44 }}
    >
      {tip.body}
    </div>
  );
  return { bind, node };
}

/* ── pieces ────────────────────────────────────────────────────────────── */

const TILES = [
  { key: "malicious", label: "Malicious", icon: XOctagon, cls: "text-[#ff6b6b]" },
  { key: "suspicious", label: "Suspicious", icon: AlertTriangle, cls: "text-serious" },
  { key: "low", label: "Low risk", icon: ShieldQuestion, cls: "text-warning" },
  { key: "clean", label: "Clean", icon: ShieldCheck, cls: "text-good-ink" },
] as const;

function Tile({ label, value, icon: Icon, cls, sub }: { label: string; value: number; icon: typeof Activity; cls: string; sub?: string }) {
  return (
    <div className="card-pad">
      <div className="flex items-center gap-1.5 text-sm text-ink-3">
        <Icon size={14} className={cls} aria-hidden /> {label}
      </div>
      <div className="mt-2 text-3xl font-semibold tabular-nums tracking-tight">{value.toLocaleString()}</div>
      {sub && <div className="mt-1 text-xs text-ink-3">{sub}</div>}
    </div>
  );
}

function Daily({ rows, tip }: { rows: Stats["daily"]; tip: ReturnType<typeof useTip> }) {
  const days = useMemo(() => {
    const map = new Map(rows.map((r) => [String(r.d).slice(0, 10), r]));
    const out: { d: string; n: number; malicious: number }[] = [];
    for (let i = 29; i >= 0; i--) {
      const dt = new Date(Date.now() - i * 86400_000);
      const k = dt.toISOString().slice(0, 10);
      out.push(map.get(k) ?? { d: k, n: 0, malicious: 0 });
    }
    return out;
  }, [rows]);
  const max = Math.max(1, ...days.map((d) => d.n));
  const W = 600, H = 140, gap = 2, bw = W / days.length - gap;
  const ticks = [0, Math.ceil(max / 2), max].filter((v, i, a) => a.indexOf(v) === i);
  return (
    <div>
      <svg viewBox={`0 0 ${W + 28} ${H + 22}`} className="w-full" role="img" aria-label="Analyses per day, last 30 days">
        {ticks.map((t) => {
          const y = H - (t / max) * H;
          return (
            <g key={t}>
              <line x1={28} x2={W + 28} y1={y} y2={y} stroke="#2a2a2a" strokeWidth={1} />
              <text x={22} y={y + 3} textAnchor="end" className="fill-ink-3" style={{ font: "10px var(--font-sans)" }}>{t}</text>
            </g>
          );
        })}
        {days.map((d, i) => {
          const h = d.n ? Math.max(3, (d.n / max) * H) : 0;
          const x = 28 + i * (bw + gap) + gap / 2;
          return (
            <g key={d.d} {...tip.bind(<><div className="font-medium">{new Date(d.d).toLocaleDateString(undefined, { month: "short", day: "numeric" })}</div><div className="text-ink-2">{d.n} analyses · {d.malicious} malicious</div></>)} tabIndex={d.n ? 0 : -1}>
              <rect x={x - gap / 2} y={0} width={bw + gap} height={H} fill="transparent" />
              {h > 0 && <path d={`M${x},${H} v${-(h - 4)} q0,-4 4,-4 h${bw - 8} q4,0 4,4 v${h - 4} z`} fill="#338ced" className="hover:opacity-80" />}
            </g>
          );
        })}
        {[0, 15, 29].map((i) => (
          <text key={i} x={28 + i * (bw + gap) + bw / 2} y={H + 15} textAnchor="middle" className="fill-ink-3" style={{ font: "10px var(--font-sans)" }}>
            {new Date(days[i].d).toLocaleDateString(undefined, { month: "short", day: "numeric" })}
          </text>
        ))}
      </svg>
    </div>
  );
}

function BarList({ rows, link, tip }: { rows: { label: string; n: number }[]; link?: (l: string) => string; tip: ReturnType<typeof useTip> }) {
  if (!rows.length) return <Empty>Nothing yet.</Empty>;
  const max = Math.max(...rows.map((r) => r.n));
  return (
    <ul className="space-y-2">
      {rows.map((r) => (
        <li key={r.label} className="grid grid-cols-[minmax(0,140px)_1fr_auto] items-center gap-3 text-sm" {...tip.bind(<>{r.label}: {r.n}</>)}>
          {link ? <Link to={link(r.label)} className="truncate text-ink-2 hover:text-ink hover:underline">{r.label}</Link> : <span className="truncate text-ink-2">{r.label}</span>}
          <div className="h-2.5 rounded-r bg-surface-3/40">
            <div className="h-full rounded-r bg-accent" style={{ width: `${Math.max(3, (r.n / max) * 100)}%` }} />
          </div>
          <span className="w-8 text-right tabular-nums text-ink-3">{r.n}</span>
        </li>
      ))}
    </ul>
  );
}

function Heatmap({ techniques, tip }: { techniques: Stats["techniques"]; tip: ReturnType<typeof useTip> }) {
  const [table, setTable] = useState(false);
  const max = Math.max(1, ...techniques.map((t) => t.n));
  const cols = TACTICS.map(([k, label]) => [label, techniques.filter((t) => t.tactics.includes(k)).sort((a, b) => b.n - a.n)] as const).filter(([, ts]) => ts.length);
  return (
    <Section
      title="ATT&CK techniques across your analyses"
      right={
        <div className="flex items-center gap-1">
          <button className={clsx("rounded p-1.5", !table ? "bg-surface-3 text-ink" : "text-ink-3 hover:text-ink")} onClick={() => setTable(false)} aria-label="Heatmap view" title="Heatmap"><LayoutGrid size={14} /></button>
          <button className={clsx("rounded p-1.5", table ? "bg-surface-3 text-ink" : "text-ink-3 hover:text-ink")} onClick={() => setTable(true)} aria-label="Table view" title="Table"><Table2 size={14} /></button>
        </div>
      }
    >
      {!techniques.length ? (
        <Empty>No techniques observed yet.</Empty>
      ) : table ? (
        <table className="tbl">
          <thead><tr><th>Technique</th><th>Tactics</th><th className="text-right">Analyses</th><th className="text-right">High confidence</th></tr></thead>
          <tbody>
            {[...techniques].sort((a, b) => b.n - a.n).map((t) => (
              <tr key={t.technique_id}>
                <td><span className="mono mr-2 text-accent">{t.technique_id}</span>{t.name}</td>
                <td className="text-ink-3">{t.tactics.join(", ")}</td>
                <td className="text-right tabular-nums">{t.n}</td>
                <td className="text-right tabular-nums text-ink-3">{t.high}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <>
          <div className="flex gap-2 overflow-x-auto pb-2">
            {cols.map(([label, ts]) => (
              <div key={label} className="w-44 shrink-0">
                <div className="label mb-2 truncate" title={label}>{label}</div>
                <div className="space-y-[2px]">
                  {ts.map((t) => {
                    const idx = rampIndex(t.n, max);
                    return (
                      <Link
                        key={t.technique_id}
                        to={`/history?q=${encodeURIComponent(t.technique_id)}`}
                        className="block rounded px-2 py-1.5 outline-offset-1"
                        style={{ background: RAMP[idx], color: idx >= 8 ? "#0b0b0b" : "#efefef" }}
                        {...tip.bind(<><div><span className="mono text-accent">{t.technique_id}</span> {t.name}</div><div className="text-ink-2">{t.n} analyses · {t.high} high confidence</div></>)}
                      >
                        <div className="mono text-[10.5px] opacity-80">{t.technique_id}</div>
                        <div className="truncate text-[12px] leading-tight">{t.name}</div>
                      </Link>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>
          <div className="mt-3 flex items-center gap-2 text-xs text-ink-3">
            <span>1</span>
            <div className="h-2 w-40 rounded-sm" style={{ background: `linear-gradient(90deg, ${RAMP[0]}, ${RAMP[RAMP.length - 1]})` }} />
            <span>{max} analyses</span>
          </div>
        </>
      )}
    </Section>
  );
}

export default function Dashboard() {
  const q = useQuery({ queryKey: ["stats"], queryFn: () => api.stats() as Promise<Stats> });
  const tip = useTip();
  if (q.error) return <ErrorBox>{(q.error as Error).message}</ErrorBox>;
  const s = q.data;
  const total = s ? Object.values(s.verdicts).reduce((a, b) => a + b, 0) : 0;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Dashboard</h1>
        <p className="mt-1 text-sm text-ink-3">What your analyses have found so far.</p>
      </div>
      {!s ? (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">{Array.from({ length: 5 }).map((_, i) => <div key={i} className="h-24 rounded-xl shimmer" />)}</div>
      ) : total === 0 ? (
        <div className="card-pad"><Empty>No analyses yet — <Link to="/" className="text-accent hover:underline">analyze a file, URL or hash</Link> and the dashboard fills in.</Empty></div>
      ) : (
        <>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
            <Tile label="Analyses" value={total} icon={Activity} cls="text-accent" sub={s.verdicts.failed ? `${s.verdicts.failed} failed` : undefined} />
            {TILES.map((t) => <Tile key={t.key} label={t.label} value={s.verdicts[t.key] ?? 0} icon={t.icon} cls={t.cls} />)}
          </div>
          <div className="grid gap-6 lg:grid-cols-[1.6fr_1fr]">
            <Section title="Analyses per day · last 30 days"><Daily rows={s.daily} tip={tip} /></Section>
            <Section title="Top malware families">
              <BarList rows={s.families.map((f) => ({ label: f.family, n: f.n }))} link={(l) => `/history?q=${encodeURIComponent(l)}`} tip={tip} />
            </Section>
          </div>
          <Heatmap techniques={s.techniques} tip={tip} />
          <Section title="Sample types">
            <BarList rows={s.types.map((t) => ({ label: t.t, n: t.n }))} tip={tip} />
          </Section>
        </>
      )}
      {tip.node}
    </div>
  );
}
