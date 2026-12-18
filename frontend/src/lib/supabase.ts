import { createClient, type Session } from "@supabase/supabase-js";

export const supabase = createClient(
  import.meta.env.VITE_SUPABASE_URL,
  import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY,
  { auth: { persistSession: true, autoRefreshToken: true } },
);

let pending: Promise<Session> | null = null;

/** The current session; signs in as an anonymous guest the first time. */
export async function ensureSession(): Promise<Session> {
  const { data } = await supabase.auth.getSession();
  if (data.session) return data.session;
  if (!pending) {
    pending = supabase.auth.signInAnonymously().then(({ data, error }) => {
      pending = null;
      if (error || !data.session) throw error ?? new Error("Could not start a guest session");
      return data.session;
    });
  }
  return pending;
}
