import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, CircleSlash, KeyRound, LogOut, Mail, Plus, Trash2 } from "lucide-react";
import { api } from "../lib/api";
import { supabase } from "../lib/supabase";
import { useSession } from "../lib/session";
import { ago } from "../lib/format";
import { CopyButton, Empty, ErrorBox, KV, Section, Spinner } from "../components/ui";

function Account() {
  const { session } = useSession();
  const qc = useQueryClient();
  const anon = session?.user.is_anonymous ?? true;
  const [email, setEmail] = useState("");
  const [mode, setMode] = useState<"upgrade" | "signin">("upgrade");
  const redirect = `${location.origin}/settings`;

  const send = useMutation({
    mutationFn: async () => {
      const e = email.trim();
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e)) throw new Error("Enter a valid email address");
      if (mode === "upgrade") {
        // Links the email to this guest user: history, reports and tokens stay.
        const { error } = await supabase.auth.updateUser({ email: e }, { emailRedirectTo: redirect });
        if (error) throw error;
      } else {
        const { error } = await supabase.auth.signInWithOtp({ email: e, options: { shouldCreateUser: false, emailRedirectTo: redirect } });
        if (error) throw error;
      }
    },
  });
  const signOut = useMutation({
    mutationFn: async () => {
      await supabase.auth.signOut();
      qc.clear();
    },
  });

  if (!anon) {
    return (
      <Section title="Account">
        <KV rows={[["Email", session?.user.email], ["Member since", ago(session?.user.created_at)]]} />
        <button className="btn-ghost mt-5" onClick={() => signOut.mutate()} disabled={signOut.isPending}>
          <LogOut size={15} /> Sign out
        </button>
      </Section>
    );
  }

  return (
    <Section title="Account">
      <p className="text-sm leading-relaxed text-ink-2">
        You're using Sandframe as a <strong className="text-ink">guest</strong>. Your history lives in this browser only — clearing site data loses it.
        Add an email to keep it, use it on other devices, get higher limits and create API tokens.
      </p>
      <div className="mt-4 flex gap-1 text-sm">
        {(["upgrade", "signin"] as const).map((m) => (
          <button key={m} onClick={() => { setMode(m); send.reset(); }}
            className={mode === m ? "rounded-md bg-surface-3 px-2.5 py-1 text-ink" : "rounded-md px-2.5 py-1 text-ink-3 hover:text-ink"}>
            {m === "upgrade" ? "Save this session to an email" : "I already have an account"}
          </button>
        ))}
      </div>
      <form className="mt-3 flex flex-wrap gap-2" onSubmit={(e) => { e.preventDefault(); send.mutate(); }}>
        <div className="relative min-w-[240px] flex-1">
          <Mail size={15} className="absolute left-3 top-2.5 text-ink-3" />
          <input className="input pl-9" type="email" autoComplete="email" placeholder="you@example.com" value={email} onChange={(e) => setEmail(e.target.value)} />
        </div>
        <button className="btn-primary" disabled={send.isPending}>{send.isPending && <Spinner />} Send link</button>
      </form>
      {mode === "signin" && <p className="mt-2 text-xs text-ink-3">Signing in switches to that account; this guest session's analyses stay with the guest.</p>}
      {send.isSuccess && (
        <div className="mt-3 flex items-center gap-2 text-sm text-good-ink"><CheckCircle2 size={15} /> Check your inbox and open the link to finish.</div>
      )}
      {send.error && <div className="mt-3"><ErrorBox>{(send.error as Error).message}</ErrorBox></div>}
    </Section>
  );
}

function Tokens() {
  const { session } = useSession();
  const qc = useQueryClient();
  const anon = session?.user.is_anonymous ?? true;
  const [name, setName] = useState("");
  const [fresh, setFresh] = useState<string | null>(null);
  const list = useQuery({ queryKey: ["tokens"], queryFn: api.tokens, enabled: !anon });
  const create = useMutation({
    mutationFn: () => api.createToken(name.trim() || "token"),
    onSuccess: (r) => {
      setFresh(r.token);
      setName("");
      qc.invalidateQueries({ queryKey: ["tokens"] });
    },
  });
  const revoke = useMutation({ mutationFn: api.revokeToken, onSuccess: () => qc.invalidateQueries({ queryKey: ["tokens"] }) });

  return (
    <Section title={<span className="flex items-center gap-2"><KeyRound size={15} className="text-accent" /> API tokens</span>}>
      {anon ? (
        <Empty>API tokens need an account — add an email above first.</Empty>
      ) : (
        <div className="space-y-4">
          <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); create.mutate(); }}>
            <input className="input" placeholder="Token name, e.g. ci-pipeline" maxLength={60} value={name} onChange={(e) => setName(e.target.value)} />
            <button className="btn-primary shrink-0" disabled={create.isPending}><Plus size={15} /> Create</button>
          </form>
          {create.error && <ErrorBox>{(create.error as Error).message}</ErrorBox>}
          {fresh && (
            <div className="rounded-lg border border-accent/40 bg-accent/5 p-3 text-sm">
              <div className="text-ink">Copy this token now — it is shown only once.</div>
              <div className="mt-2 flex items-center gap-2"><code className="mono break-all text-ink">{fresh}</code><CopyButton text={fresh} /></div>
            </div>
          )}
          {list.data?.items.length ? (
            <table className="tbl">
              <thead><tr><th>Name</th><th>Prefix</th><th>Created</th><th>Last used</th><th /></tr></thead>
              <tbody>
                {list.data.items.map((t) => (
                  <tr key={t.id}>
                    <td className="text-ink">{t.name}</td>
                    <td className="mono text-ink-3">{t.prefix}…</td>
                    <td className="text-ink-3">{ago(t.created_at)}</td>
                    <td className="text-ink-3">{t.last_used_at ? ago(t.last_used_at) : "never"}</td>
                    <td className="text-right">
                      <button className="rounded p-1 text-ink-3 hover:bg-surface-3 hover:text-[#ff8a8a]" aria-label={`Revoke ${t.name}`} title="Revoke" onClick={() => revoke.mutate(t.id)}>
                        <Trash2 size={14} />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : list.isLoading ? <div className="h-10 rounded shimmer" /> : <Empty>No tokens yet.</Empty>}
          <div>
            <div className="label mb-1.5">Usage</div>
            <pre className="mono overflow-x-auto rounded-lg border border-line bg-page p-3 text-ink-2">{`curl -H "Authorization: Bearer sfk_…" \\
  -H "content-type: application/json" \\
  -d '{"kind":"hash","hash":"<sha256>"}' \\
  ${location.origin}/api/analyses`}</pre>
          </div>
        </div>
      )}
    </Section>
  );
}

function Engine() {
  const meta = useQuery({ queryKey: ["meta"], queryFn: api.meta, staleTime: 3600_000 });
  const m = meta.data;
  if (!m) return null;
  return (
    <Section title="Engine & limits">
      <div className="grid gap-6 md:grid-cols-2">
        <KV rows={[
          ["Engine", `v${m.version}`],
          ["YARA rules", m.engines.yara_rules.toLocaleString()],
          ["capa", m.engines.capa ? "available" : "unavailable"],
          ["Emulation", m.engines.emulation],
          ["AI analyst", m.engines.ai ? "on" : "off"],
          ["Max upload", `${m.limits.max_upload_mb} MB`],
          ["Rate limit", `${m.limits.guest_per_hour}/h guest · ${m.limits.user_per_hour}/h account`],
          ["AI summaries", `${m.limits.ai_per_day}/day`],
        ]} />
        <div>
          <div className="label mb-2">Threat intel sources</div>
          <ul className="space-y-1.5 text-sm">
            {Object.entries(m.intel).map(([k, on]) => (
              <li key={k} className="flex items-center gap-2">
                {on ? <CheckCircle2 size={14} className="text-good-ink" aria-hidden /> : <CircleSlash size={14} className="text-ink-3" aria-hidden />}
                <span className={on ? "text-ink-2" : "text-ink-3"}>{k}</span>
                <span className="text-xs text-ink-3">{on ? "enabled" : "not configured"}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </Section>
  );
}

export default function SettingsPage() {
  return (
    <div className="max-w-3xl space-y-6">
      <h1 className="text-2xl font-semibold tracking-tight">Settings</h1>
      <Account />
      <Tokens />
      <Engine />
    </div>
  );
}
