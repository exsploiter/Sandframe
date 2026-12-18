import { useState } from "react";
import clsx from "clsx";
import { BadgeCheck, BadgeX, ChevronDown, ChevronRight, Globe, Lock } from "lucide-react";
import type { Report } from "../lib/types";
import { bytes, defang } from "../lib/format";
import { Empty, KV, Mono, Section } from "../components/ui";

/** Entropy across the file: one series, bars on a fixed 0–8 axis, per-bar hover tooltip. */
function EntropyProfile({ profile, size }: { profile: number[]; size: number | null }) {
  const [hover, setHover] = useState<number | null>(null);
  if (!profile?.length) return null;
  const w = 640;
  const h = 96;
  const bw = w / profile.length;
  const block = size ? size / profile.length : 0;
  return (
    <div className="relative">
      <svg viewBox={`0 0 ${w} ${h + 16}`} className="w-full" role="img" aria-label="Entropy profile across the file, 0 to 8 bits per byte">
        {[2, 4, 6, 8].map((g) => (
          <g key={g}>
            <line x1="0" x2={w} y1={h - (g / 8) * h} y2={h - (g / 8) * h} stroke="#303030" strokeWidth="1" />
            <text x={w - 2} y={h - (g / 8) * h - 3} textAnchor="end" fill="#9c9c9c" fontSize="9">{g}</text>
          </g>
        ))}
        <line x1="0" x2={w} y1={h - (7.2 / 8) * h} y2={h - (7.2 / 8) * h} stroke="#f18a59" strokeDasharray="3 3" strokeWidth="1" />
        {profile.map((e, i) => {
          const bh = Math.max(1, (e / 8) * h);
          return (
            <g key={i} onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)}>
              <rect x={i * bw} y={0} width={bw} height={h} fill="transparent" />
              <rect
                x={i * bw + 1}
                y={h - bh}
                width={Math.max(1, bw - 2)}
                height={bh}
                rx={Math.min(2, bw / 4)}
                fill={hover === i ? "#6aabf1" : "#338ced"}
              />
            </g>
          );
        })}
        <line x1="0" x2={w} y1={h} y2={h} stroke="#474747" />
        <text x="0" y={h + 12} fill="#9c9c9c" fontSize="9">start of file</text>
        <text x={w} y={h + 12} textAnchor="end" fill="#9c9c9c" fontSize="9">end</text>
      </svg>
      {hover != null && (
        <div className="pointer-events-none absolute top-0 rounded-md border border-line bg-surface-3 px-2 py-1 text-xs shadow-lg"
          style={{ left: `${Math.min(80, (hover / profile.length) * 100)}%` }}>
          <div className="text-ink">{profile[hover].toFixed(2)} bits/byte</div>
          {block > 0 && <div className="text-ink-3">offset {bytes(Math.round(hover * block))}</div>}
        </div>
      )}
      <div className="mt-1 text-xs text-ink-3">Dashed line: 7.2 bits/byte — above it data is usually compressed or encrypted.</div>
    </div>
  );
}

function JsonBlock({ value }: { value: unknown }) {
  return <pre className="mono max-h-[480px] overflow-auto rounded-lg border border-line bg-surface-2 p-3 text-ink-2">{JSON.stringify(value, null, 2)}</pre>;
}

function Collapsible({ title, children, defaultOpen = false, count }: { title: string; children: React.ReactNode; defaultOpen?: boolean; count?: number }) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className="rounded-lg border border-line">
      <button className="flex w-full items-center gap-2 px-3 py-2 text-left text-sm text-ink hover:bg-surface-2" onClick={() => setOpen(!open)}>
        {open ? <ChevronDown size={14} /> : <ChevronRight size={14} />} {title}
        {count != null && <span className="chip ml-auto">{count}</span>}
      </button>
      {open && <div className="border-t border-line p-3">{children}</div>}
    </div>
  );
}

function PeView({ pe }: { pe: any }) {
  const h = pe.header ?? {};
  const sig = pe.signature ?? {};
  return (
    <div className="space-y-6">
      <div className="grid gap-6 lg:grid-cols-2">
        <Section title="PE header">
          <KV
            rows={[
              ["Machine", h.machine],
              ["Subsystem", h.subsystem],
              ["Compiled", h.compile_time ? `${h.compile_time}${h.reproducible_build ? " (reproducible build — not a real date)" : ""}` : undefined],
              ["Linker", h.linker],
              ["Entry point", h.entry_point ? <Mono>{`${h.entry_point}${pe.entry_point_section ? ` in ${pe.entry_point_section.name}` : ""}`}</Mono> : undefined],
              ["Image base", h.image_base ? <Mono>{h.image_base}</Mono> : undefined],
              ["Mitigations", ["aslr", "dep", "cfg", "high_entropy_va"].filter((k) => h[k]).map((k) => k.toUpperCase().replace("_", " ")).join(", ") || "none"],
              ["Checksum", h.checksum ? `${h.checksum} ${h.checksum_valid ? "(valid)" : "(mismatch)"}` : undefined],
              ["PDB", pe.pdb_path ? <Mono>{pe.pdb_path}</Mono> : undefined],
              ["Packers", pe.packers?.length ? pe.packers.join(", ") : undefined],
              ["Toolchain", pe.toolchain?.length ? pe.toolchain.join(", ") : undefined],
              ["TLS callbacks", pe.tls_callbacks?.length ? pe.tls_callbacks.join(", ") : undefined],
              ["Overlay", pe.overlay ? `${bytes(pe.overlay.size)} at ${pe.overlay.offset}, entropy ${pe.overlay.entropy}` : undefined],
              ["Rich header", pe.rich_header?.hash ? <Mono copyable>{pe.rich_header.hash}</Mono> : undefined],
            ]}
          />
        </Section>
        <Section title="Signature & version info">
          <div className={clsx("mb-4 flex items-center gap-2 text-sm", sig.valid ? "text-good-ink" : sig.signed ? "text-serious" : "text-ink-3")}>
            {sig.valid ? <BadgeCheck size={16} /> : <BadgeX size={16} />}
            {sig.valid ? "Valid Authenticode signature" : sig.signed ? `Signature present but not valid: ${sig.error ?? sig.status}` : "Not signed (embedded)"}
          </div>
          {sig.signers?.length > 0 && (
            <ul className="mb-4 space-y-1 text-sm">
              {sig.signers.map((s: any, i: number) => (
                <li key={i} className="text-ink-2">{typeof s === "string" ? s : s.subject ?? JSON.stringify(s)}</li>
              ))}
            </ul>
          )}
          {pe.version_info ? <KV rows={Object.entries(pe.version_info).map(([k, v]) => [k, String(v)])} /> : <Empty>No version info.</Empty>}
        </Section>
      </div>

      <Section title="Sections">
        <div className="overflow-x-auto">
          <table className="tbl">
            <thead><tr><th>Name</th><th>Virtual addr</th><th>Virtual size</th><th>Raw size</th><th>Perms</th><th>Entropy</th><th>MD5</th></tr></thead>
            <tbody>
              {pe.sections?.map((s: any, i: number) => (
                <tr key={i}>
                  <td className="mono">{s.name}{s.contains_entry_point && <span className="chip ml-2">EP</span>}{s.nonstandard && <span className="chip ml-1 text-serious">unusual</span>}</td>
                  <td className="mono text-ink-3">{s.virtual_address}</td>
                  <td className="tabular-nums">{bytes(s.virtual_size)}</td>
                  <td className="tabular-nums">{bytes(s.raw_size)}</td>
                  <td className={clsx("mono", s.perms?.includes("w") && s.perms?.includes("x") && "text-critical")}>{s.perms}</td>
                  <td className={clsx("tabular-nums", s.entropy > 7.2 && "text-serious")}>{s.entropy}</td>
                  <td><Mono copyable>{s.md5}</Mono></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Section>

      <Section title={`Imports (${pe.import_count ?? 0})`} right={pe.imphash && <span className="text-xs text-ink-3">imphash <Mono copyable>{pe.imphash}</Mono></span>}>
        {pe.capability_imports && Object.keys(pe.capability_imports).length > 0 && (
          <div className="mb-4 flex flex-wrap gap-2">
            {Object.entries(pe.capability_imports).map(([group, fns]: [string, any]) => (
              <span key={group} className="chip border-serious/40 text-serious" title={fns.join(", ")}>
                {group.replace(/_/g, " ")} · {fns.length}
              </span>
            ))}
          </div>
        )}
        <div className="space-y-2">
          {Object.entries(pe.imports ?? {}).map(([dll, fns]: [string, any]) => (
            <Collapsible key={dll} title={dll} count={fns.length}>
              <div className="mono flex flex-wrap gap-x-4 gap-y-1 text-ink-2">{fns.map((f: string) => <span key={f}>{f}</span>)}</div>
            </Collapsible>
          ))}
          {pe.exports?.length > 0 && (
            <Collapsible title="Exports" count={pe.exports.length}>
              <div className="mono flex flex-wrap gap-x-4 gap-y-1 text-ink-2">{pe.exports.map((f: any, i: number) => <span key={i}>{typeof f === "string" ? f : f.name}</span>)}</div>
            </Collapsible>
          )}
        </div>
      </Section>

      {pe.resources?.length > 0 && (
        <Section title={`Resources (${pe.resources.length})`}>
          <div className="max-h-96 overflow-auto">
            <table className="tbl">
              <thead><tr><th>Name</th><th>Type</th><th>Size</th><th>Entropy</th><th>SHA-256</th></tr></thead>
              <tbody>
                {pe.resources.slice(0, 80).map((r: any, i: number) => (
                  <tr key={i}>
                    <td className="mono">{r.name}{r.embedded_pe && <span className="chip ml-2 text-critical">embedded PE</span>}</td>
                    <td className="text-ink-3">{r.type}</td>
                    <td className="tabular-nums">{bytes(r.size)}</td>
                    <td className={clsx("tabular-nums", r.entropy > 7.2 && "text-serious")}>{r.entropy}</td>
                    <td><Mono copyable>{r.sha256}</Mono></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Section>
      )}

      {pe.dotnet && (
        <Section title=".NET metadata"><JsonBlock value={pe.dotnet} /></Section>
      )}
    </div>
  );
}

function UrlView({ url }: { url: any }) {
  return (
    <div className="space-y-6">
      <Section title={<span className="flex items-center gap-2"><Globe size={15} /> Redirect chain</span>}>
        {url.error && <div className="mb-3 text-sm text-serious">{url.error}</div>}
        {url.chain?.length ? (
          <ol className="space-y-2">
            {url.chain.map((hop: any, i: number) => (
              <li key={i} className="flex flex-wrap items-center gap-2 text-sm">
                <span className="chip tabular-nums">{hop.status}</span>
                <span className="mono break-all text-ink-2">{defang(hop.url)}</span>
                <span className="text-xs text-ink-3">{hop.ip}{hop.server ? ` · ${hop.server}` : ""}{hop.content_type ? ` · ${hop.content_type}` : ""}</span>
              </li>
            ))}
          </ol>
        ) : (
          <Empty>The URL could not be fetched.</Empty>
        )}
      </Section>
      <div className="grid gap-6 lg:grid-cols-2">
        <Section title={<span className="flex items-center gap-2"><Lock size={15} /> TLS certificate</span>}>
          {url.tls ? (
            <KV rows={[
              ["Valid", url.tls.valid === true ? "yes" : url.tls.valid === false ? <span className="text-serious">no — {url.tls.error}</span> : url.tls.error],
              ["Subject", url.tls.subject], ["Issuer", url.tls.issuer], ["Not before", url.tls.not_before], ["Not after", url.tls.not_after],
              ["Age", url.tls.age_days != null ? `${url.tls.age_days} days` : undefined], ["Protocol", url.tls.protocol],
              ["SANs", url.tls.san?.length ? url.tls.san.slice(0, 8).join(", ") : undefined],
            ]} />
          ) : <Empty>Not an HTTPS URL.</Empty>}
        </Section>
        <Section title="Domain registration (RDAP)">
          {url.rdap ? (
            <KV rows={[["Domain", url.rdap.domain], ["Registered", url.rdap.created], ["Age", url.rdap.age_days != null ? `${url.rdap.age_days} days` : undefined], ["Registrar", url.rdap.registrar], ["Expires", url.rdap.expires]]} />
          ) : <Empty>No RDAP data.</Empty>}
        </Section>
      </div>
      {url.html && (
        <Section title="Page content">
          <KV rows={[
            ["Title", url.html.title], ["Scripts", String(url.html.scripts)], ["Password fields", String(url.html.password_fields)],
            ["Forms", url.html.forms?.length ? <Mono>{url.html.forms.join("\n")}</Mono> : undefined],
            ["External scripts", url.html.external_scripts?.length ? <Mono>{url.html.external_scripts.join("\n")}</Mono> : undefined],
            ["Iframes", url.html.iframes?.length ? <Mono>{url.html.iframes.join("\n")}</Mono> : undefined],
            ["Meta refresh", url.html.meta_refresh?.length ? url.html.meta_refresh.join(", ") : undefined],
          ]} />
        </Section>
      )}
      {url.headers && (
        <Collapsible title="Response headers" count={Object.keys(url.headers).length}>
          <KV rows={Object.entries(url.headers).map(([k, v]) => [k, <Mono>{String(v)}</Mono>])} />
        </Collapsible>
      )}
    </div>
  );
}

const FORMAT_TITLES: Record<string, string> = {
  office: "Office document", pdf: "PDF", lnk: "Windows shortcut (LNK)", script: "Script", html: "HTML", elf: "ELF binary",
  macho: "Mach-O binary", archive: "Archive", rtf: "RTF", ole: "OLE container",
};

export function Static({ report }: { report: Report }) {
  const st = report.static ?? {};
  const others = Object.entries(st).filter(([k]) => k !== "pe");
  return (
    <div className="space-y-6">
      {report.url && <UrlView url={report.url} />}
      {report.stats?.entropy_profile && (
        <Section title="Entropy profile" right={<span className="text-xs text-ink-3">overall {report.stats.entropy?.toFixed(2)} bits/byte · {(report.stats.printable_ratio * 100).toFixed(0)}% printable</span>}>
          <EntropyProfile profile={report.stats.entropy_profile} size={report.subject.size} />
        </Section>
      )}
      {st.pe && <PeView pe={st.pe} />}
      {others.map(([k, v]) => (
        <Section key={k} title={FORMAT_TITLES[k] ?? k}>
          {k === "script" && (v as any).deobfuscated ? (
            <div className="space-y-3">
              <KV rows={Object.entries(v as any).filter(([kk, vv]) => kk !== "deobfuscated" && kk !== "layers" && typeof vv !== "object").map(([kk, vv]) => [kk, String(vv)])} />
              {(v as any).layers?.length > 0 && <div className="text-xs text-ink-3">Deobfuscation layers: {(v as any).layers.join(" → ")}</div>}
              <pre className="mono max-h-96 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-line bg-surface-2 p-3 text-ink-2">{(v as any).deobfuscated}</pre>
            </div>
          ) : (
            <JsonBlock value={v} />
          )}
        </Section>
      ))}
      {!st.pe && others.length === 0 && !report.url && <Empty>No format-specific structure was parsed for this file type.</Empty>}
    </div>
  );
}
