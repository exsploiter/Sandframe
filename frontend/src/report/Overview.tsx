import { Fragment, type ReactNode } from "react";
import { Brain, ListChecks, ShieldCheck, Sparkles, Target, TriangleAlert } from "lucide-react";
import type { AiSummary, Analysis, Report } from "../lib/types";
import { VERDICT, bytes, ms } from "../lib/format";
import { Empty, KV, Mono, Section, SeverityBar, StatusPill, VerdictBadge } from "../components/ui";

const SOURCE_LABEL: Record<string, string> = {
  static: "Static",
  yara: "YARA",
  capa: "capa",
  emulation: "Emulation",
  intel: "Intel",
  child: "Archive member",
};

/** Minimal, safe markdown: paragraphs, **bold**, `code`, bullet lists. */
function Md({ text }: { text: string }) {
  const inline = (s: string) =>
    s.split(/(\*\*[^*]+\*\*|`[^`]+`)/g).map((part, i) =>
      part.startsWith("**") ? <strong key={i}>{part.slice(2, -2)}</strong> : part.startsWith("`") ? <code key={i}>{part.slice(1, -1)}</code> : <Fragment key={i}>{part}</Fragment>,
    );
  const blocks = text.split(/\n{2,}/);
  return (
    <div className="prose-ai text-sm">
      {blocks.map((b, i) => {
        const lines = b.split("\n").filter(Boolean);
        if (lines.length && lines.every((l) => /^\s*[-*]\s+/.test(l)))
          return <ul key={i}>{lines.map((l, j) => <li key={j}>{inline(l.replace(/^\s*[-*]\s+/, ""))}</li>)}</ul>;
        const heading = /^#{1,4}\s+(.*)$/.exec(b);
        if (heading) return <p key={i}><strong>{heading[1]}</strong></p>;
        return <p key={i}>{inline(b.replace(/\n/g, " "))}</p>;
      })}
    </div>
  );
}

function ScoreDial({ score, label }: { score: number; label: keyof typeof VERDICT }) {
  const r = 52;
  const c = Math.PI * r; // half circle
  const pct = Math.max(0, Math.min(100, score)) / 100;
  return (
    <svg viewBox="0 0 128 76" className="w-44" role="img" aria-label={`Score ${score} of 100, ${VERDICT[label].label}`}>
      <path d="M12 68 A52 52 0 0 1 116 68" fill="none" stroke="#2a2a2a" strokeWidth="9" strokeLinecap="round" />
      <path
        d="M12 68 A52 52 0 0 1 116 68"
        fill="none"
        stroke={VERDICT[label].color}
        strokeWidth="9"
        strokeLinecap="round"
        strokeDasharray={`${c * pct} ${c}`}
      />
      <text x="64" y="58" textAnchor="middle" className="fill-ink" style={{ font: "600 28px var(--font-sans)" }}>
        {score}
      </text>
      <text x="64" y="72" textAnchor="middle" className="fill-ink-3" style={{ font: "500 9px var(--font-sans)" }}>
        / 100
      </text>
    </svg>
  );
}

export function AiPanel({ ai, pending }: { ai: AiSummary | null | undefined; pending: boolean }) {
  if (!ai) {
    return (
      <Section title={<span className="flex items-center gap-2"><Brain size={15} className="text-accent" /> AI analyst</span>}>
        {pending ? (
          <div className="space-y-2">
            <div className="h-4 w-2/3 rounded shimmer" />
            <div className="h-4 w-full rounded shimmer" />
            <div className="h-4 w-5/6 rounded shimmer" />
            <p className="pt-1 text-xs text-ink-3">Written once every analysis stage has finished.</p>
          </div>
        ) : (
          <Empty>No AI summary for this report (disabled or unavailable).</Empty>
        )}
      </Section>
    );
  }
  if (ai.error) {
    return (
      <Section title={<span className="flex items-center gap-2"><Brain size={15} className="text-accent" /> AI analyst</span>}>
        <Empty>AI summary unavailable: {ai.error}</Empty>
      </Section>
    );
  }
  return (
    <Section
      title={<span className="flex items-center gap-2"><Brain size={15} className="text-accent" /> AI analyst</span>}
      right={<span className="text-[11px] text-ink-3">{ai.model} · grounded in this report only</span>}
    >
      <div className="space-y-5">
        {ai.headline && <p className="text-[15px] font-medium text-ink">{ai.headline}</p>}
        {ai.executive_summary && (
          <div>
            <div className="label mb-1.5">For managers</div>
            <p className="text-sm leading-relaxed text-ink-2">{ai.executive_summary}</p>
          </div>
        )}
        {ai.technical_analysis && (
          <div>
            <div className="label mb-1.5">Technical analysis</div>
            <Md text={ai.technical_analysis} />
          </div>
        )}
        {!!ai.kill_chain?.length && (
          <div>
            <div className="label mb-2">Kill chain</div>
            <ol className="relative space-y-3 border-l border-line pl-5">
              {ai.kill_chain.map((k, i) => (
                <li key={i} className="relative">
                  <span className="absolute -left-[25px] top-1 h-2.5 w-2.5 rounded-full border-2 border-accent bg-page" />
                  <div className="text-xs font-medium uppercase tracking-wide text-accent">{k.stage}</div>
                  <div className="text-sm text-ink-2">{k.detail}</div>
                </li>
              ))}
            </ol>
          </div>
        )}
        <div className="grid gap-5 md:grid-cols-2">
          {!!ai.recommended_actions?.length && (
            <div>
              <div className="label mb-1.5 flex items-center gap-1.5"><ListChecks size={13} /> Recommended actions</div>
              <ul className="list-disc space-y-1 pl-5 text-sm text-ink-2">{ai.recommended_actions.map((a, i) => <li key={i}>{a}</li>)}</ul>
            </div>
          )}
          {!!ai.detection_ideas?.length && (
            <div>
              <div className="label mb-1.5 flex items-center gap-1.5"><Target size={13} /> Detection ideas</div>
              <ul className="list-disc space-y-1 pl-5 text-sm text-ink-2">{ai.detection_ideas.map((a, i) => <li key={i}>{a}</li>)}</ul>
            </div>
          )}
        </div>
        {(ai.confidence_note || ai.false_positive_assessment) && (
          <div className="grid gap-3 rounded-lg border border-line bg-surface-2 p-3 text-xs text-ink-3 md:grid-cols-2">
            {ai.confidence_note && <div><span className="font-medium text-ink-2">Confidence: </span>{ai.confidence_note}</div>}
            {ai.false_positive_assessment && <div><span className="font-medium text-ink-2">False-positive check: </span>{ai.false_positive_assessment}</div>}
          </div>
        )}
      </div>
    </Section>
  );
}

export function Overview({ analysis, report, onTab }: { analysis: Analysis; report: Report; onTab: (t: string) => void }) {
  const v = report.verdict;
  const subj = report.subject;
  const running = analysis.status !== "complete" && analysis.status !== "failed";
  const maxContribution = Math.max(1, ...v.factors.map((f) => f.contribution));
  const facts: [string, ReactNode][] = [
    ["Type", subj.file_type?.label],
    ["Size", subj.size != null ? bytes(subj.size) : undefined],
    ["Family", v.family ? <span className="font-medium text-ink">{v.family}</span> : undefined],
    ["SHA-256", subj.hashes?.sha256 ? <Mono copyable>{subj.hashes.sha256}</Mono> : undefined],
    ["MD5", subj.hashes?.md5 ? <Mono copyable>{subj.hashes.md5}</Mono> : undefined],
    ["Imphash", report.static?.pe?.imphash ? <Mono copyable>{report.static.pe.imphash}</Mono> : undefined],
    ["ssdeep", subj.hashes?.ssdeep ? <Mono copyable>{subj.hashes.ssdeep}</Mono> : undefined],
    ["Name warning", subj.double_extension || subj.extension_mismatch ? <span className="text-serious">{subj.double_extension || subj.extension_mismatch}</span> : undefined],
  ];

  return (
    <div className="space-y-6">
      <div className="grid gap-6 lg:grid-cols-[300px_1fr]">
        <div className="card-pad flex flex-col items-center text-center">
          <ScoreDial score={v.score} label={v.label} />
          <div className="mt-2"><VerdictBadge verdict={v.label} size="lg" /></div>
          <div className="mt-2 text-xs text-ink-3">confidence: <span className="text-ink-2">{v.confidence}</span>{running && " · updating"}</div>
          <p className="mt-4 text-sm leading-relaxed text-ink-2">{v.summary}</p>
          <div className="mt-5 w-full space-y-1.5 border-t border-line pt-4 text-left">
            <div className="label mb-1">Analysis coverage</div>
            {Object.entries(report.coverage ?? {}).map(([k, s]) => (
              <div key={k} className="flex items-center justify-between text-sm">
                <span className="capitalize text-ink-2">{k}</span>
                <StatusPill status={s} reason={(report as any)[k]?.reason} />
              </div>
            ))}
          </div>
        </div>

        <Section
          title="Why this verdict"
          right={<span className="hidden text-[11px] text-ink-3 sm:inline" title={v.formula}>noisy-OR of weighted evidence</span>}
        >
          {v.factors.length === 0 ? (
            <Empty>No risk factors were found.</Empty>
          ) : (
            <ul className="space-y-1">
              {v.factors.slice(0, 14).map((f, i) => (
                <li key={i} className="grid grid-cols-[1fr_auto] items-start gap-4 rounded-lg px-2 py-2 hover:bg-surface-2">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm text-ink">{f.title}</span>
                      <span className="chip">{SOURCE_LABEL[f.source] ?? f.source}{f.child_source ? ` · ${f.child_source}` : ""}</span>
                      {f.attck?.slice(0, 3).map((t) => (
                        <button key={t} className="chip font-mono hover:text-ink" onClick={() => onTab("attck")}>{t}</button>
                      ))}
                    </div>
                    {f.detail && <div className="mt-0.5 line-clamp-2 break-all text-xs text-ink-3">{f.detail}</div>}
                  </div>
                  <div className="flex items-center gap-2 pt-0.5" title={`severity ${f.severity}, adds ${f.contribution.toFixed(1)} points`}>
                    <div className="h-1.5 w-20 overflow-hidden rounded-full bg-surface-3">
                      <div className="h-full rounded-full bg-accent" style={{ width: `${(f.contribution / maxContribution) * 100}%` }} />
                    </div>
                    <span className="w-10 text-right text-xs tabular-nums text-ink-2">+{f.contribution.toFixed(1)}</span>
                  </div>
                </li>
              ))}
            </ul>
          )}
          {(v.benign_factors.length > 0 || v.adjustments.length > 0) && (
            <div className="mt-4 grid gap-3 border-t border-line pt-4 md:grid-cols-2">
              {v.benign_factors.length > 0 && (
                <div>
                  <div className="label mb-1.5 flex items-center gap-1.5"><ShieldCheck size={13} className="text-good-ink" /> Trust signals</div>
                  <ul className="space-y-1 text-sm">
                    {v.benign_factors.map((b, i) => (
                      <li key={i} className="text-ink-2">{b.title}{b.detail && <span className="text-ink-3"> — {b.detail}</span>}</li>
                    ))}
                  </ul>
                </div>
              )}
              {v.adjustments.length > 0 && (
                <div>
                  <div className="label mb-1.5 flex items-center gap-1.5"><Sparkles size={13} /> Adjustments</div>
                  <ul className="space-y-1 text-sm">
                    {v.adjustments.map((a: any, i) => (
                      <li key={i} className="text-ink-2">
                        {a.title}
                        {typeof a.effect === "number" && a.effect !== 0 && <span className="tabular-nums text-ink-3"> ({a.effect > 0 ? "+" : ""}{a.effect})</span>}
                        {a.detail && <span className="text-ink-3"> — {a.detail}</span>}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </Section>
      </div>

      <AiPanel ai={analysis.ai} pending={running} />

      <div className="grid gap-6 lg:grid-cols-2">
        <Section title="File facts"><KV rows={facts} /></Section>
        <Section title="Top techniques" right={<button className="text-xs text-accent hover:underline" onClick={() => onTab("attck")}>All ATT&CK</button>}>
          {report.attck.length === 0 ? (
            <Empty>No ATT&CK techniques observed.</Empty>
          ) : (
            <ul className="space-y-2">
              {report.attck.slice(0, 8).map((t) => (
                <li key={t.id} className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <a href={t.url} target="_blank" rel="noreferrer" className="text-sm text-ink hover:underline">
                      <span className="mono mr-2 text-accent">{t.id}</span>{t.name}
                    </a>
                    <div className="truncate text-xs text-ink-3">{t.evidence[0]}</div>
                  </div>
                  <SeverityBar value={t.max_severity} />
                </li>
              ))}
            </ul>
          )}
        </Section>
      </div>

      {(report.errors?.length > 0 || Object.keys(report.skipped ?? {}).length > 0) && (
        <Section title={<span className="flex items-center gap-2"><TriangleAlert size={15} className="text-warning" /> Analysis notes</span>}>
          <ul className="space-y-1 text-sm text-ink-3">
            {Object.entries(report.skipped ?? {}).map(([k, r]) => <li key={k}><span className="text-ink-2">{k}</span> skipped: {r}</li>)}
            {report.errors?.map((e, i) => <li key={i} className="break-all">{e}</li>)}
          </ul>
          <div className="mt-3 text-xs text-ink-3">
            Timings: {Object.entries(report.timings ?? {}).map(([k, t]) => `${k} ${ms(t)}`).join(" · ")}
          </div>
        </Section>
      )}
    </div>
  );
}
