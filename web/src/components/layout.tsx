// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Bell,
  Boxes,
  CircleArrowUp,
  ChevronDown,
  Gauge,
  Globe,
  HardDrive,
  Hourglass,
  LogOut,
  Monitor,
  Moon,
  Package,
  Settings,
  ShieldAlert,
  Sun,
} from "lucide-react";
import { Navigate, NavLink, Outlet, useLocation, useNavigate } from "react-router";
import { Lockup } from "@/components/brand";
import { Button } from "@/components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuGroup, DropdownMenuLabel, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { Skeleton } from "@/components/ui/skeleton";
import { api, ApiError } from "@/lib/api";
import { type Theme, useTheme } from "@/lib/theme";
import type { Overview, User } from "@/lib/types";
import { cn } from "@/lib/utils";

export function useMe() {
  return useQuery({ queryKey: ["me"], queryFn: () => api.get<User>("/auth/me"), retry: false, staleTime: 60_000 });
}

const nav = [
  { to: "/", label: "Overview", icon: Gauge, end: true },
  { to: "/servers", label: "Servers", icon: HardDrive },
  { to: "/sites", label: "Sites", icon: Globe },
  { to: "/alerts", label: "Alerts", icon: Bell },
  { to: "/vulns", label: "Vulnerabilities", icon: ShieldAlert },
  { to: "/eol", label: "End of life", icon: Hourglass },
  { to: "/packages", label: "Packages", icon: Package },
  { to: "/outdated", label: "Outdated", icon: CircleArrowUp },
];

export function Layout() {
  const me = useMe();
  const location = useLocation();
  const navigate = useNavigate();
  const qc = useQueryClient();
  // Open alert count for the sidebar badge; shares the overview's cache.
  const overview = useQuery({ queryKey: ["overview"], queryFn: () => api.get<Overview>("/overview"), enabled: me.isSuccess, refetchInterval: 30_000 });

  if (me.isPending) {
    return (
      <div className="flex h-screen items-center justify-center">
        <Skeleton className="h-8 w-40" />
      </div>
    );
  }
  if (me.error instanceof ApiError && me.error.status === 401) {
    return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  }
  if (me.isError) {
    return <div className="p-8 text-destructive">Can't reach copan-server: {me.error.message}</div>;
  }

  const logout = async () => {
    await api.post("/auth/logout").catch(() => {});
    qc.clear();
    navigate("/login");
  };
  const openAlerts = overview.data ? overview.data.alerts.critical + overview.data.alerts.warning : 0;

  return (
    <div className="flex min-h-screen flex-col md:flex-row">
      <aside className="relative flex shrink-0 flex-col bg-sidebar text-sidebar-foreground md:sticky md:top-0 md:h-screen md:w-56">
        <div className="px-4 py-3 md:py-5">
          <Lockup className="h-9" />
        </div>
        <nav className="flex gap-0.5 overflow-x-auto px-2 pb-2 md:flex-1 md:flex-col md:overflow-visible md:pb-0">
          {nav.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              className={({ isActive }) =>
                cn(
                  "flex shrink-0 items-center gap-2.5 rounded-lg px-3 py-2 text-sm transition-colors hover:bg-sidebar-accent hover:text-white",
                  isActive && "bg-sidebar-accent text-white",
                )
              }
            >
              {({ isActive }) => (
                <>
                  <Icon className={cn("size-4", isActive && "text-mint")} />
                  <span className="flex-1">{label}</span>
                  {to === "/alerts" && openAlerts > 0 && (
                    <span className="rounded-full bg-mint px-1.5 text-xs font-semibold text-ink tabular-nums">{openAlerts}</span>
                  )}
                </>
              )}
            </NavLink>
          ))}
          {me.data.role === "admin" && (
            <NavLink
              to="/settings"
              className={({ isActive }) =>
                cn("flex shrink-0 items-center gap-2.5 rounded-lg md:mt-auto md:mb-2 px-3 py-2 text-sm hover:bg-sidebar-accent hover:text-white", isActive && "bg-sidebar-accent text-white")
              }
            >
              <Settings className="size-4" /> Settings
            </NavLink>
          )}
        </nav>
        <div className="absolute top-3.5 right-2 border-sidebar-border md:static md:border-t md:px-4 md:py-3">
          <div className="hidden truncate text-sm text-white md:block">{me.data.name || me.data.email}</div>
          <div className="flex items-center justify-between">
            <span className="hidden text-xs capitalize text-sidebar-foreground/70 md:inline">{me.data.role}</span>
            <div className="flex items-center">
              <ThemeMenu />
              <Button variant="ghost" size="icon-sm" className="text-sidebar-foreground hover:bg-sidebar-accent hover:text-white" onClick={logout} title="Log out">
                <LogOut />
              </Button>
            </div>
          </div>
        </div>
      </aside>
      <main className="min-w-0 flex-1 px-4 py-5 md:px-8 md:py-7">
        <Outlet />
      </main>
    </div>
  );
}

const themes: { value: Theme; label: string; icon: typeof Sun }[] = [
  { value: "light", label: "Light", icon: Sun },
  { value: "dark", label: "Dark", icon: Moon },
  { value: "system", label: "System", icon: Monitor },
];

function ThemeMenu() {
  const { theme, resolved, setTheme } = useTheme();
  const Icon = theme === "system" ? Monitor : resolved === "dark" ? Moon : Sun;
  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        render={<Button variant="ghost" size="icon-sm" className="text-sidebar-foreground hover:bg-sidebar-accent hover:text-white" title="Theme" aria-label="Theme" />}
      >
        <Icon />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" side="top" className="w-36">
        <DropdownMenuGroup>
          <DropdownMenuLabel>Theme</DropdownMenuLabel>
          <DropdownMenuRadioGroup value={theme} onValueChange={(v) => setTheme(v as Theme)}>
            {themes.map(({ value, label, icon: I }) => (
              <DropdownMenuRadioItem key={value} value={value}>
                <I /> {label}
              </DropdownMenuRadioItem>
            ))}
          </DropdownMenuRadioGroup>
        </DropdownMenuGroup>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

export function PageHeader({ title, description, actions }: { title: React.ReactNode; description?: React.ReactNode; actions?: React.ReactNode }) {
  return (
    <div className="mb-6 flex items-start justify-between gap-4">
      <div className="min-w-0">
        <h1 className="truncate text-2xl font-semibold tracking-tight">{title}</h1>
        {description && <div className="mt-1 text-sm text-muted-foreground">{description}</div>}
      </div>
      {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
    </div>
  );
}

export function Loading({ rows = 4 }: { rows?: number }) {
  return (
    <div className="space-y-2">
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} className="h-10 w-full" />
      ))}
    </div>
  );
}

export function ErrorBox({ error }: { error: Error }) {
  return <div className="rounded-lg border border-destructive/30 bg-destructive/5 p-4 text-sm text-destructive">{error.message}</div>;
}

export function Empty({ icon: Icon = Boxes, children }: { icon?: React.ComponentType<{ className?: string }>; children: React.ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-2 rounded-xl border border-dashed py-12 text-center text-sm text-muted-foreground">
      <Icon className="size-6 text-muted-foreground/60" />
      {children}
    </div>
  );
}

/** Styled native select: predictable value/label behaviour for small filters. */
export function NativeSelect({
  value,
  onChange,
  options,
  className,
  disabled,
  "aria-label": ariaLabel,
}: {
  value: string;
  onChange: (v: string) => void;
  options: { value: string; label: string }[];
  className?: string;
  disabled?: boolean;
  "aria-label"?: string;
}) {
  return (
    <div className={cn("relative inline-flex", className)}>
      <select
        aria-label={ariaLabel}
        disabled={disabled}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="h-8 w-full appearance-none rounded-lg border border-input bg-card pr-8 pl-2.5 text-sm outline-none focus-visible:ring-3 focus-visible:ring-ring/50 disabled:cursor-not-allowed disabled:opacity-50"
      >
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
      <ChevronDown className="pointer-events-none absolute top-1/2 right-2.5 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
    </div>
  );
}

export function RangePicker({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <div className="inline-flex rounded-lg border bg-card p-0.5">
      {["1h", "6h", "24h", "7d", "30d", "90d", "1y"].map((r) => (
        <button
          key={r}
          onClick={() => onChange(r)}
          className={cn("rounded-md px-2.5 py-1 text-xs font-medium", value === r ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:text-foreground")}
        >
          {r}
        </button>
      ))}
    </div>
  );
}
