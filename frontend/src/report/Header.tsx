import { useEffect, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, Download, FileText, Globe, Hash, Lock, Share2, Trash2 } from "lucide-react";
import { api } from "../lib/api";
import type { Analysis } from "../lib/types";
import { ago, bytes } from "../lib/format";
import { CopyButton, Mono, VerdictBadge } from "../components/ui";

const EXPORTS = [
  ["json", "Full report (JSON)"],
  ["stix", "STIX 2.1 bundle"],
  ["misp", "MISP event"],
  ["csv", "IOCs (CSV)"],
  ["yara", "Generated YARA rule"],
] as const;

const KIND_ICON = { file: FileText, url: Globe, hash: Hash };

export function Header({ analysis, shareToken }: { analysis: Analysis; shareToken?: string }) {
  const qc = useQueryClient();
  const nav = useNavigate();
  const owner = !shareToken;
  const [menu, setMenu] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);
  const Icon = KIND_ICON[analysis.kind] ?? FileText;
  const title = analysis.filename ?? analysis.source_url ?? analysis.sha256 ?? "Analysis";
  const shareUrl = analysis.share_token ? `${location.origin}/s/${analysis.share_token}` : null;

  useEffect(() => {
    if (!menu) return;
    const close = (e: MouseEvent) => !menuRef.current?.contains(e.target as Node) && setMenu(false);
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [menu]);

  const share = useMutation({
    mutationFn: (pub: boolean) => api.share(analysis.id, pub),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["analysis", analysis.id] }),
  });
  const del = useMutation({
    mutationFn: () => api.remove(analysis.id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["analyses"] });
      nav("/history");
    },
  });

  return (
    <div className="flex flex-wrap items-start justify-between gap-4">
      <div className="min-w-0">
        <div className="flex items-center gap-2 text-xs text-ink-3">
          <Icon size={13} aria-hidden />
          <span className="uppercase tracking-wider">{analysis.kind}</span>
          {analysis.file_type && <span>· {analysis.file_type}</span>}
          {analysis.size != null && <span>· {bytes(analysis.size)}</span>}
          <span>· {ago(analysis.created_at)}</span>
        </div>
        <h1 className="mt-1 flex items-center gap-3 text-xl font-semibold tracking-tight sm:text-2xl">
          <span className="truncate" title={title}>{title}</span>
          <VerdictBadge verdict={analysis.verdict} score={analysis.score} size="lg" />
        </h1>
        {analysis.sha256 && <div className="mt-1"><Mono copyable>{analysis.sha256}</Mono></div>}
      </div>

      <div className="flex flex-wrap items-center gap-2">
        {owner && analysis.status === "complete" && (
          analysis.is_public && shareUrl ? (
            <div className="flex items-center gap-1 rounded-lg border border-line bg-surface-2 py-1 pl-3 pr-1 text-sm">
              <Globe size={14} className="text-accent" aria-hidden />
              <span className="mono max-w-[180px] truncate text-ink-2">{shareUrl.replace(/^https?:\/\//, "")}</span>
              <CopyButton text={shareUrl} />
              <button className="rounded px-2 py-0.5 text-xs text-ink-3 hover:bg-surface-3 hover:text-ink" onClick={() => share.mutate(false)} disabled={share.isPending}>
                Make private
              </button>
            </div>
          ) : (
            <button className="btn-ghost" onClick={() => share.mutate(true)} disabled={share.isPending}>
              <Share2 size={15} /> Share
            </button>
          )
        )}
        {owner && !analysis.is_public && analysis.status === "complete" && (
          <span className="hidden items-center gap-1 text-xs text-ink-3 md:flex"><Lock size={12} /> private</span>
        )}

        {analysis.report && (
          <div className="relative" ref={menuRef}>
            <button className="btn-ghost" onClick={() => setMenu((m) => !m)} aria-expanded={menu} aria-haspopup="menu">
              <Download size={15} /> Export <ChevronDown size={14} />
            </button>
            {menu && (
              <div role="menu" className="absolute right-0 z-20 mt-1 w-56 overflow-hidden rounded-lg border border-line bg-surface-2 py-1 shadow-xl">
                {EXPORTS.map(([fmt, label]) => (
                  <button
                    key={fmt}
                    role="menuitem"
                    className="block w-full px-3 py-2 text-left text-sm text-ink-2 hover:bg-surface-3 hover:text-ink"
                    onClick={() => {
                      setMenu(false);
                      api.download(analysis.id, fmt, shareToken).catch(() => {});
                    }}
                  >
                    {label}
                  </button>
                ))}
              </div>
            )}
          </div>
        )}

        {owner && (
          <Link to={`/compare?a=${analysis.id}`} className="btn-ghost">Compare</Link>
        )}

        {owner && (
          confirmDelete ? (
            <span className="flex items-center gap-1">
              <button className="btn border border-critical/50 bg-critical/15 text-[#ff8a8a] hover:bg-critical/25" onClick={() => del.mutate()} disabled={del.isPending}>
                Delete for good
              </button>
              <button className="btn-ghost" onClick={() => setConfirmDelete(false)}>Cancel</button>
            </span>
          ) : (
            <button className="btn-ghost" title="Delete analysis" aria-label="Delete analysis" onClick={() => setConfirmDelete(true)}>
              <Trash2 size={15} />
            </button>
          )
        )}
      </div>
    </div>
  );
}
