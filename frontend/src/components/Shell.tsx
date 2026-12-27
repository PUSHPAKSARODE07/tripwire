import { useQuery } from "@tanstack/react-query";
import {
  Bug,
  ChartNoAxesColumn,
  FileClock,
  FileSearch,
  Hand,
  History,
  Landmark,
  LayoutDashboard,
  ListTree,
  LogOut,
  Menu,
  Moon,
  ScrollText,
  Settings,
  ShieldHalf,
  Sun,
  UserRoundCog,
  X,
} from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { NavLink, useLocation } from "react-router-dom";
import { Toaster } from "sonner";
import { api, type Approval, type Page } from "@/lib/api";
import { cn, words } from "@/lib/format";
import { useLinkState } from "@/lib/realtime";
import { useSession } from "@/lib/session";
import { useTheme } from "@/lib/theme";

const groups = [
  { name: "Watch", items: [["/", "Overview", LayoutDashboard], ["/runs", "Agent runs", ListTree], ["/approvals", "Approvals", Hand]] },
  { name: "Test", items: [["/attack-lab", "Attack laboratory", Bug], ["/finance", "Financial security lab", Landmark], ["/inspector", "Injection inspector", FileSearch]] },
  { name: "Investigate", items: [["/replay", "Replay center", History], ["/analytics", "Security analytics", ChartNoAxesColumn], ["/audit", "Audit logs", FileClock]] },
  { name: "Configure", items: [["/firewall", "Security firewall", ShieldHalf], ["/policies", "Policies", ScrollText], ["/settings", "Settings", Settings]] },
] as const;

export const Logo = () => (
  <span className="flex items-center gap-2.5 text-[17px] font-bold tracking-tight text-white">
    <svg viewBox="0 0 34 20" className="h-5 w-[34px]" aria-hidden>
      <path d="M1 10h11M22 10h11" stroke="#8ea6ff" strokeWidth="2.5" strokeLinecap="round" />
      <path d="M17 1v18" stroke="#ff6b70" strokeWidth="3.5" strokeLinecap="round" />
    </svg>
    Tripwire
  </span>
);

function Connection() {
  const state = useLinkState();
  const text = { live: "Live", connecting: "Connecting", offline: "Offline, retrying" }[state];
  return (
    <span role="status" className="flex items-center gap-2 text-sm text-muted">
      <span className={cn("size-2 rounded-full", state === "live" ? "bg-[#1f9d72]" : state === "connecting" ? "bg-[#d9902a]" : "bg-[#e5394a]")} />
      {text}
    </span>
  );
}

export function Shell({ children }: { children: ReactNode }) {
  const { user, other, switchIdentity, logout } = useSession();
  const [open, setOpen] = useState(false);
  const [theme, toggleTheme] = useTheme();
  const { pathname } = useLocation();
  const pending = useQuery({
    queryKey: ["approvals", "count"],
    queryFn: () => api.get<Page<Approval>>("/approvals?status=PENDING&limit=1"),
    refetchInterval: 60_000,
  });
  useEffect(() => {
    setOpen(false);
    window.scrollTo(0, 0);
  }, [pathname]);

  return (
    <div className="min-h-dvh lg:grid lg:grid-cols-[15.5rem_minmax(0,1fr)]">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded focus:bg-surface focus:px-3 focus:py-2">
        Skip to content
      </a>
      {open && <button type="button" aria-label="Close menu" className="fixed inset-0 z-20 bg-[#0a1122]/60 lg:hidden" onClick={() => setOpen(false)} />}
      <aside
        className={cn(
          "fixed inset-y-0 left-0 z-30 flex w-64 flex-col overflow-y-auto border-r border-rail-line bg-rail text-rail-ink lg:sticky lg:top-0 lg:h-dvh lg:w-auto",
          !open && "max-lg:hidden",
        )}
      >
        <div className="flex h-16 shrink-0 items-center justify-between px-5">
          <Logo />
          <button type="button" aria-label="Close menu" className="p-1 lg:hidden" onClick={() => setOpen(false)}>
            <X className="size-5" />
          </button>
        </div>
        <nav aria-label="Main" className="flex-1 space-y-5 px-3 pb-6">
          {groups.map((group) => (
            <div key={group.name}>
              <p className="px-2 pb-1 text-[13px] text-[#8392b5]">{group.name}</p>
              <ul className="space-y-0.5">
                {group.items.map(([to, label, Icon]) => (
                  <li key={to}>
                    <NavLink
                      to={to}
                      end={to === "/"}
                      className={({ isActive }) =>
                        cn("flex items-center gap-2.5 rounded-md px-2 py-1.5 text-sm hover:bg-[#1b2a4f] hover:text-white", isActive && "bg-[#22345f] font-medium text-white")
                      }
                    >
                      <Icon className="size-4 shrink-0" aria-hidden />
                      {label}
                      {to === "/approvals" && !!pending.data?.total && (
                        <span className="ml-auto rounded-full bg-[#e9ad4c] px-1.5 text-xs font-bold text-[#2b1c00]">
                          {pending.data.total}
                          <span className="sr-only"> waiting</span>
                        </span>
                      )}
                    </NavLink>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>
        <div className="border-t border-rail-line p-4 text-sm">
          <p className="font-medium text-white">{user?.display_name}</p>
          <p className="text-[#8392b5]">{words(user?.role ?? "")}{user?.is_demo && ", private sandbox"}</p>
          {other && (
            <button type="button" onClick={switchIdentity} className="mt-3 flex w-full items-center gap-2 rounded-md border border-rail-line px-2.5 py-1.5 text-left hover:bg-[#1b2a4f] hover:text-white">
              <UserRoundCog className="size-4" aria-hidden /> Switch to {other.display_name}
            </button>
          )}
        </div>
      </aside>

      <div className="flex min-w-0 flex-col">
        <header className="sticky top-0 z-10 flex h-14 items-center gap-3 border-b bg-ground px-4 sm:px-8">
          <button type="button" aria-label="Open menu" className="-ml-1 p-2 lg:hidden" onClick={() => setOpen(true)}>
            <Menu className="size-5" />
          </button>
          <Connection />
          <span className="flex-1" />
          <button type="button" className="rounded-md p-2 text-muted hover:bg-sunken hover:text-ink" onClick={toggleTheme} aria-label={theme === "dark" ? "Use light theme" : "Use dark theme"}>
            {theme === "dark" ? <Sun className="size-5" /> : <Moon className="size-5" />}
          </button>
          <button type="button" className="flex items-center gap-2 rounded-md p-2 text-sm text-muted hover:bg-sunken hover:text-ink" onClick={() => void logout()}>
            <LogOut className="size-4" aria-hidden /> Sign out
          </button>
        </header>
        <main id="main" tabIndex={-1} className="mx-auto w-full max-w-[84rem] flex-1 px-4 py-7 outline-none sm:px-8">
          {children}
        </main>
      </div>
      <Toaster theme={theme} position="top-right" offset={{ top: 64, right: 24 }} duration={3500} richColors closeButton />
    </div>
  );
}

export function PageHeader({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  useEffect(() => {
    document.title = `${title} - Tripwire`;
  }, [title]);
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1>{title}</h1>
        {children && <p className="mt-1 max-w-[68ch] text-muted">{children}</p>}
      </div>
      {action}
    </div>
  );
}
