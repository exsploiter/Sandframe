import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import type { Session } from "@supabase/supabase-js";
import { ensureSession, supabase } from "./supabase";

interface Ctx {
  session: Session | null;
  ready: boolean;
  error: string | null;
}

const SessionContext = createContext<Ctx>({ session: null, ready: false, error: null });

export function SessionProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<Ctx>({ session: null, ready: false, error: null });

  useEffect(() => {
    ensureSession()
      .then((s) => setState({ session: s, ready: true, error: null }))
      .catch((e) => setState({ session: null, ready: true, error: (e as Error).message }));
    const { data } = supabase.auth.onAuthStateChange((_ev, s) => {
      setState((prev) => ({ ...prev, session: s, ready: true }));
      if (!s) ensureSession().then((n) => setState({ session: n, ready: true, error: null })).catch(() => {});
    });
    return () => data.subscription.unsubscribe();
  }, []);

  return <SessionContext.Provider value={state}>{children}</SessionContext.Provider>;
}

export const useSession = () => useContext(SessionContext);
