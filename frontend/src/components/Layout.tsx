import { NavLink, Outlet, Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import clsx from "clsx";
import { BarChart3, History, Plus, Settings, UserRound } from "lucide-react";
import { useSession } from "../lib/session";
import { api } from "../lib/api";

const NAV = [
  { to: "/", label: "Analyze", icon: Plus, end: true },
  { to: "/history", label: "History", icon: History },
  { to: "/dashboard", label: "Dashboard", icon: BarChart3 },
  { to: "/settings", label: "Settings", icon: Settings },
];

export function Logo() {
  return (
    <Link to="/" className="flex items-center gap-2.5">
      <svg width="26" height="26" viewBox="0 0 32 32" aria-hidden>
        <rect width="32" height="32" rx="7" fill="#191919" stroke="#2a2a2a" />
        <path d="M8 9h16v14H8z" fill="none" stroke="#338ced" strokeWidth="2.5" strokeLinejoin="round" />
        <path d="M12 14h8M12 18h5" stroke="#efefef" strokeWidth="2.5" strokeLinecap="round" />
      </svg>
      <span className="text-[15px] font-semibold tracking-tight">Sandframe</span>
    </Link>
  );
}

export default function Layout() {
  const { session } = useSession();
  const meta = useQuery({ queryKey: ["meta"], queryFn: api.meta, staleTime: 3600_000 });
  const anon = session?.user.is_anonymous ?? true;
  return (
    <div className="min-h-screen">
      <header className="sticky top-0 z-30 border-b border-line bg-page/85 backdrop-blur">
        <div className="mx-auto flex h-14 max-w-7xl items-center gap-6 px-4 sm:px-6">
          <Logo />
          <nav className="flex items-center gap-1">
            {NAV.map(({ to, label, icon: Icon, end }) => (
              <NavLink
                key={to}
                to={to}
                end={end}
                className={({ isActive }) =>
                  clsx(
                    "flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-sm transition-colors",
                    isActive ? "bg-surface-3 text-ink" : "text-ink-3 hover:text-ink",
                  )
                }
              >
                <Icon size={15} aria-hidden />
                <span className="hidden sm:inline">{label}</span>
              </NavLink>
            ))}
          </nav>
          <div className="ml-auto flex items-center gap-3 text-xs text-ink-3">
            {meta.data && <span className="hidden md:inline">engine v{meta.data.version} · {meta.data.engines.yara_rules.toLocaleString()} YARA rules</span>}
            <Link to="/settings" className="flex items-center gap-1.5 rounded-md border border-line px-2 py-1 text-ink-2 hover:text-ink">
              <UserRound size={13} />
              {anon ? "Guest" : session?.user.email?.split("@")[0] ?? "Account"}
            </Link>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-7xl px-4 py-8 sm:px-6">
        <Outlet />
      </main>
      <footer className="mx-auto max-w-7xl px-4 pb-10 pt-4 text-xs text-ink-3 sm:px-6">
        Samples are deleted right after analysis; only hashes and reports are kept. Emulation is CPU emulation (Speakeasy), not a full VM —
        verdicts explain exactly which evidence they rest on. Never upload files you are not allowed to share with threat-intel services by hash.
      </footer>
    </div>
  );
}
