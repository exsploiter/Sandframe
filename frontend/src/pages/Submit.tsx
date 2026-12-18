import { useCallback, useRef, useState } from "react";
import { useNavigate, Link } from "react-router-dom";
import { useMutation, useQuery } from "@tanstack/react-query";
import clsx from "clsx";
import { Binary, Brain, Cpu, FileSearch, Fingerprint, Globe, Hash, Link2, Radar, ScanSearch, Upload, Workflow } from "lucide-react";
import { api, type SubmitOptions } from "../lib/api";
import { ErrorBox, Spinner, Toggle, VerdictBadge } from "../components/ui";
import { ago, bytes } from "../lib/format";

type Mode = "file" | "url" | "hash";

const FEATURES = [
  { icon: FileSearch, title: "Deep static analysis", text: "PE/.NET, ELF, Mach-O, Office/VBA, RTF, PDF, LNK, scripts, HTML, archives (incl. encrypted & nested), ISO." },
  { icon: ScanSearch, title: "5,000+ YARA rules", text: "YARA-Forge core set plus Sandframe rules, run on the file, archive members and every unpacked payload." },
  { icon: Cpu, title: "Windows emulation", text: "Speakeasy emulates PE and shellcode: API trace, registry, files, network, injection, unpacked code." },
  { icon: Workflow, title: "capa capabilities", text: "1,000+ capa rules map code to behaviors and MITRE ATT&CK / MBC." },
  { icon: Radar, title: "Threat intelligence", text: "MalwareBazaar, ThreatFox, URLhaus, VirusTotal, Hybrid Analysis, Triage, OTX, CIRCL known-good." },
  { icon: Brain, title: "AI analyst", text: "A grounded write-up: kill chain, response steps and detection ideas — only from the evidence found." },
];

export default function Submit() {
  const nav = useNavigate();
  const [mode, setMode] = useState<Mode>("file");
  const [file, setFile] = useState<File | null>(null);
  const [text, setText] = useState("");
  const [drag, setDrag] = useState(false);
  const [upload, setUpload] = useState(0);
  const [opts, setOpts] = useState<SubmitOptions>({ emulate: true, capa: true, intel: true, ai: true, public: false, archive_password: "" });
  const inputRef = useRef<HTMLInputElement>(null);
  const meta = useQuery({ queryKey: ["meta"], queryFn: api.meta, staleTime: 3600_000 });
  const feed = useQuery({ queryKey: ["public"], queryFn: api.publicFeed, staleTime: 60_000 });
  const maxMb = meta.data?.limits.max_upload_mb ?? 32;

  const submit = useMutation({
    mutationFn: async () => {
      const o = { ...opts, archive_password: opts.archive_password || undefined };
      if (mode === "file") {
        if (!file) throw new Error("Choose a file first");
        if (file.size > maxMb * 1024 * 1024) throw new Error(`Files up to ${maxMb} MB are supported`);
        if (file.size === 0) throw new Error("That file is empty");
        return api.submitFile(file, o, setUpload);
      }
      if (mode === "url") return api.submitUrl(text.trim(), o);
      return api.submitHash(text.trim(), o);
    },
    onSuccess: (a) => nav(`/a/${a.id}`),
  });

  const onDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setDrag(false);
    const f = e.dataTransfer.files?.[0];
    if (f) {
      setMode("file");
      setFile(f);
    }
  }, []);

  const ready = mode === "file" ? !!file : text.trim().length > 3;

  return (
    <div
      className="space-y-10"
      onDragOver={(e) => {
        e.preventDefault();
        setDrag(true);
      }}
      onDragLeave={(e) => e.currentTarget === e.target && setDrag(false)}
      onDrop={onDrop}
    >
      <div className="max-w-3xl">
        <h1 className="text-3xl font-semibold tracking-tight sm:text-4xl">Is this file or link malicious?</h1>
        <p className="mt-3 text-[15px] leading-relaxed text-ink-2">
          Sandframe takes a file, URL or hash through static analysis, YARA, capa, Windows emulation and threat intelligence, then explains
          its verdict evidence by evidence. Free, no account needed — samples are deleted as soon as the analysis finishes.
        </p>
      </div>

      <div className="grid gap-6 lg:grid-cols-[1fr_340px]">
        <div className="card overflow-hidden">
          <div className="flex border-b border-line" role="tablist">
            {([
              ["file", "File", Upload],
              ["url", "URL", Link2],
              ["hash", "Hash", Hash],
            ] as const).map(([m, label, Icon]) => (
              <button
                key={m}
                role="tab"
                aria-selected={mode === m}
                onClick={() => setMode(m)}
                className={clsx(
                  "flex items-center gap-2 border-b-2 px-5 py-3 text-sm transition-colors",
                  mode === m ? "border-accent text-ink" : "border-transparent text-ink-3 hover:text-ink",
                )}
              >
                <Icon size={15} /> {label}
              </button>
            ))}
          </div>
          <div className="p-5">
            {mode === "file" ? (
              <button
                type="button"
                onClick={() => inputRef.current?.click()}
                className={clsx(
                  "flex w-full flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-14 text-center transition-colors",
                  drag ? "border-accent bg-accent/5" : "border-line-strong hover:border-ink-3",
                )}
              >
                <input
                  ref={inputRef}
                  type="file"
                  className="hidden"
                  onChange={(e) => e.target.files?.[0] && setFile(e.target.files[0])}
                />
                {file ? (
                  <>
                    <Binary size={28} className="text-accent" />
                    <div className="mt-3 max-w-full truncate font-medium">{file.name}</div>
                    <div className="mt-1 text-sm text-ink-3">{bytes(file.size)} · click to choose another</div>
                  </>
                ) : (
                  <>
                    <Upload size={28} className="text-ink-3" />
                    <div className="mt-3 font-medium">Drop a file anywhere, or click to choose</div>
                    <div className="mt-1 text-sm text-ink-3">
                      Executables, documents, scripts, archives (password “infected” is tried automatically) · up to {maxMb} MB
                    </div>
                  </>
                )}
              </button>
            ) : (
              <div className="space-y-2">
                <label className="label" htmlFor="target">
                  {mode === "url" ? "URL to fetch and analyze" : "MD5, SHA-1 or SHA-256"}
                </label>
                <div className="relative">
                  {mode === "url" ? <Globe size={16} className="absolute left-3 top-2.5 text-ink-3" /> : <Fingerprint size={16} className="absolute left-3 top-2.5 text-ink-3" />}
                  <input
                    id="target"
                    className="input pl-9 font-mono"
                    placeholder={mode === "url" ? "https://example.com/invoice.zip" : "e.g. 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"}
                    value={text}
                    onChange={(e) => setText(e.target.value)}
                    onKeyDown={(e) => e.key === "Enter" && ready && submit.mutate()}
                  />
                </div>
                <p className="text-xs text-ink-3">
                  {mode === "url"
                    ? "Fetched from our server (private and internal addresses are blocked). Redirects, TLS, domain age, phishing signs and intel are checked; a downloaded file is analyzed in full."
                    : "Looks the hash up across intel sources. If MalwareBazaar has the sample, the real file is pulled and analyzed in full."}
                </p>
              </div>
            )}

            <div className="mt-5 grid gap-2 sm:grid-cols-2">
              <Toggle checked={opts.emulate} onChange={(v) => setOpts({ ...opts, emulate: v })} label="Emulation" hint="Run Windows PE / shellcode in Speakeasy" />
              <Toggle checked={opts.capa} onChange={(v) => setOpts({ ...opts, capa: v })} label="capa capabilities" hint="Slower; executables up to 1.5 MB" />
              <Toggle checked={opts.intel} onChange={(v) => setOpts({ ...opts, intel: v })} label="Threat intel lookups" hint="Sends only hashes and indicators" />
              <Toggle checked={opts.ai} onChange={(v) => setOpts({ ...opts, ai: v })} label="AI analyst summary" hint="Grounded in the report only" />
              <Toggle checked={opts.public} onChange={(v) => setOpts({ ...opts, public: v })} label="Share report publicly" hint="Anyone with the link; listed in recent" />
              {mode === "file" && (
                <input
                  className="input self-center"
                  placeholder="Archive password (optional)"
                  value={opts.archive_password}
                  onChange={(e) => setOpts({ ...opts, archive_password: e.target.value })}
                />
              )}
            </div>

            {submit.error && <div className="mt-4"><ErrorBox>{(submit.error as Error).message}</ErrorBox></div>}

            <div className="mt-5 flex items-center gap-3">
              <button className="btn-primary px-5" disabled={!ready || submit.isPending} onClick={() => submit.mutate()}>
                {submit.isPending ? <Spinner /> : <ScanSearch size={16} />}
                {submit.isPending ? (mode === "file" && upload < 100 ? "Uploading…" : "Starting…") : "Analyze"}
              </button>
              <span className="text-xs text-ink-3">
                Guests: {meta.data?.limits.guest_per_hour ?? 10} analyses/hour · accounts: {meta.data?.limits.user_per_hour ?? 40}/hour
              </span>
            </div>
          </div>
        </div>

        <aside className="card">
          <header className="flex items-center justify-between border-b border-line px-4 py-3">
            <h2 className="text-sm font-semibold">Recent public reports</h2>
          </header>
          <ul className="divide-y divide-line/70">
            {feed.isLoading && Array.from({ length: 5 }).map((_, i) => <li key={i} className="m-3 h-9 rounded shimmer" />)}
            {feed.data?.items.length === 0 && <li className="px-4 py-6 text-sm text-ink-3">Nothing shared yet.</li>}
            {feed.data?.items.map((a) => (
              <li key={a.id}>
                <Link to={`/s/${a.share_token}`} className="flex items-center gap-3 px-4 py-2.5 hover:bg-surface-2">
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-sm text-ink">{a.filename ?? a.sha256}</div>
                    <div className="truncate text-xs text-ink-3">{a.family ?? a.file_type ?? a.kind} · {ago(a.created_at)}</div>
                  </div>
                  <VerdictBadge verdict={a.verdict} score={a.score} />
                </Link>
              </li>
            ))}
          </ul>
        </aside>
      </div>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {FEATURES.map(({ icon: Icon, title, text }) => (
          <div key={title} className="card-pad">
            <Icon size={18} className="text-accent" />
            <div className="mt-3 font-medium">{title}</div>
            <p className="mt-1 text-sm leading-relaxed text-ink-3">{text}</p>
          </div>
        ))}
      </div>
    </div>
  );
}
