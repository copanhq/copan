// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import type { AuthEventType, WafMode } from "@/lib/types";

export function pct(v: number | null | undefined, digits = 0): string {
  return v == null ? "—" : `${v.toFixed(digits)}%`;
}

export function bytes(v: number | string | null | undefined): string {
  const n = typeof v === "string" ? Number(v) : v;
  if (n == null || !Number.isFinite(n) || n <= 0) return "—";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  let x = n;
  while (x >= 1024 && i < units.length - 1) {
    x /= 1024;
    i++;
  }
  return `${x.toFixed(x >= 10 || i === 0 ? 0 : 1)} ${units[i]}`;
}

export function rate(v: number): string {
  return `${bytes(v) === "—" ? "0 B" : bytes(v)}/s`;
}

export function ago(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return "never";
  const s = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${s}s ago`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h}h ago`;
  return `${Math.round(h / 24)}d ago`;
}

export function dateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  return new Date(iso).toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

export function date(iso: string | null | undefined): string {
  if (!iso) return "—";
  return new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

export function duration(fromIso: string, toIso?: string | null): string {
  const ms = (toIso ? new Date(toIso).getTime() : Date.now()) - new Date(fromIso).getTime();
  return span(ms / 1000);
}

/** A length of time in seconds, as "45m", "5h 12m" or "3d 4h". */
export function span(seconds: number): string {
  const m = Math.round(seconds / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h}h ${m % 60}m`;
  return `${Math.floor(h / 24)}d ${h % 24}h`;
}

export const stackLabel: Record<string, string> = {
  laravel: "Laravel",
  django: "Django",
  nextjs: "Next.js",
  unknown: "Unknown",
};

export function runtimeLabel(rt: Record<string, string> | null | undefined): string {
  if (!rt) return "";
  const names: Record<string, string> = { php: "PHP", python: "Python", node: "Node" };
  return Object.entries(rt)
    .map(([k, v]) => `${names[k] ?? k} ${v}`)
    .join(", ");
}

/** protojson WAF_MODE_* → the API's short form. */
export function wafMode(m?: string): WafMode | "" {
  const v = (m ?? "").replace(/^WAF_MODE_/, "").toLowerCase();
  return v === "on" || v === "off" || v === "detection_only" ? v : "";
}

const authEventLabels: Record<AuthEventType, string> = {
  ssh_login: "SSH login",
  ssh_failed: "SSH failed",
  sudo: "sudo",
  sudo_failed: "sudo refused",
  su: "su",
  su_failed: "su failed",
  user_created: "user created",
  user_deleted: "user deleted",
  user_modified: "user changed",
  password_changed: "password changed",
  group_created: "group created",
  group_deleted: "group deleted",
  group_member_added: "added to group",
  group_member_removed: "removed from group",
};

export function authEventLabel(e: AuthEventType): string {
  return authEventLabels[e] ?? e;
}
