// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { Badge } from "@/components/ui/badge";
import { authEventLabel } from "@/lib/format";
import { cn } from "@/lib/utils";
import type { AgentUpdateStatus, AuthEventType, CheckStatus, EOLStatus, Fail2banState, RolloutPhase, ServerStatus, WafMode } from "@/lib/types";

const tone = {
  good: "bg-ok/15 text-[#13744C] border-ok/30 dark:text-ok",
  bad: "bg-destructive/12 text-destructive border-destructive/30",
  warn: "bg-warn/18 text-[#8A5A0E] border-warn/40 dark:text-warn",
  muted: "bg-muted text-muted-foreground border-border",
} as const;

function Pill({ t, children, className, title, plain }: { t: keyof typeof tone; children: React.ReactNode; className?: string; title?: string; plain?: boolean }) {
  return (
    <Badge variant="outline" className={cn("font-medium", !plain && "capitalize", tone[t], className)} title={title}>
      {children}
    </Badge>
  );
}

export function Dot({ t, className }: { t: "good" | "bad" | "warn" | "muted"; className?: string }) {
  const c = { good: "bg-ok", bad: "bg-destructive", warn: "bg-warn", muted: "bg-muted-foreground/40" }[t];
  return <span className={cn("inline-block size-2 shrink-0 rounded-full", c, className)} />;
}

export function ServerStatusBadge({ status }: { status: ServerStatus }) {
  const t = status === "online" ? "good" : status === "silent" ? "bad" : "muted";
  return (
    <Pill t={t}>
      <Dot t={t} className="mr-0.5" />
      {status}
    </Pill>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const t = severity === "critical" ? "bad" : severity === "high" || severity === "warning" ? "warn" : "muted";
  return <Pill t={t}>{severity}</Pill>;
}

export function CheckBadge({ status, label }: { status: CheckStatus | ""; label?: string }) {
  if (!status) return <span className="text-muted-foreground">—</span>;
  const t = status === "ok" ? "good" : status === "fail" ? "bad" : status === "warn" ? "warn" : "muted";
  const text = label ?? ({ ok: "up", fail: "down", warn: "warn", unknown: "unknown", pending: "pending" } as const)[status];
  return <Pill t={t}>{text}</Pill>;
}

export function EOLBadge({ status }: { status: EOLStatus | "" }) {
  if (!status) return <span className="text-muted-foreground">—</span>;
  const t = status === "eol" ? "bad" : status === "soon" ? "warn" : status === "supported" ? "good" : "muted";
  const text = { eol: "end of life", soon: "ends soon", supported: "supported", unknown: "unknown" }[status];
  return <Pill t={t}>{text}</Pill>;
}

/** ModSecurity mode. Off is the norm for most sites, so it stays muted; DetectionOnly blocks nothing. */
export function WafBadge({ mode }: { mode: WafMode | "" }) {
  if (!mode) return <span className="text-muted-foreground">—</span>;
  const t = mode === "on" ? "good" : mode === "detection_only" ? "warn" : "muted";
  const text = { on: "on", detection_only: "detection only", off: "off" }[mode];
  return <Pill t={t}>{text}</Pill>;
}

/** fail2ban state; not installed shows a dash. Installed but stopped is worse than no jails. */
export function Fail2banBadge({ state }: { state: Fail2banState | "" }) {
  if (!state) return <span className="text-muted-foreground">—</span>;
  const t = state === "on" ? "good" : state === "no_jails" ? "warn" : state === "off" ? "bad" : "muted";
  const text = { on: "on", no_jails: "no jails", off: "off", unknown: "unknown" }[state];
  return <Pill t={t}>{text}</Pill>;
}

/** An auth log event: failures red, account changes amber, the rest plain. */
export function AuthEventBadge({ event }: { event: AuthEventType | "" }) {
  if (!event) return <span className="text-muted-foreground">—</span>;
  const t = event.endsWith("_failed") ? "bad" : event.startsWith("user_") || event.startsWith("group_") || event === "password_changed" ? "warn" : "muted";
  return <Pill t={t}>{authEventLabel(event)}</Pill>;
}

/** The agent's self-update, when something is going on or went wrong; nothing when idle or done. */
export function AgentUpdateBadge({ update }: { update: AgentUpdateStatus | null }) {
  if (!update || update.state === "idle" || update.state === "installed") return null;
  const t = update.state === "failed" || update.state === "rolled_back" ? "bad" : update.error ? "warn" : "muted";
  const text = {
    downloading: update.error ? `retrying ${update.version}` : `downloading ${update.version}`,
    staged: `installing ${update.version}`,
    failed: `update ${update.version} failed`,
    rolled_back: `${update.version} rolled back`,
  }[update.state];
  return (
    <Pill t={t} plain title={update.error || undefined}>
      {text}
    </Pill>
  );
}

export function RolloutPhaseBadge({ phase }: { phase: RolloutPhase }) {
  if (!phase) return <span className="text-muted-foreground">—</span>;
  const t = phase === "done" ? "good" : phase === "failed" ? "bad" : phase === "updating" ? "warn" : "muted";
  const text = { done: "done", manual: "manual (install.sh)", no_build: "no build for arch", failed: "failed", updating: "updating", waiting: "waiting" }[phase];
  return <Pill t={t} plain>
      {text}
    </Pill>;
}

/** A thin bar for percentages, red above 85%. */
export function Meter({ value }: { value: number | null }) {
  if (value == null) return <span className="text-muted-foreground">—</span>;
  const v = Math.max(0, Math.min(100, value));
  const c = v > 85 ? "bg-destructive" : v > 70 ? "bg-warn" : "bg-ok";
  return (
    <div className="flex items-center gap-2">
      <div className="h-1.5 w-16 overflow-hidden rounded-full bg-muted">
        <div className={cn("h-full rounded-full", c)} style={{ width: `${v}%` }} />
      </div>
      <span className="tabular-nums text-xs text-muted-foreground">{v.toFixed(0)}%</span>
    </div>
  );
}
