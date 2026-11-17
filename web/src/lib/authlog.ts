// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import type { AuthEvent } from "@/lib/types";

/** The auth log search page of a server, with a query. */
export function authLogsLink(serverId: string | number, q = "", range?: string): string {
  const p = new URLSearchParams();
  if (q) p.set("q", q);
  if (range) p.set("range", range);
  const s = p.toString();
  return `/servers/${serverId}/auth-logs${s ? `?${s}` : ""}`;
}

/** What an event says, in a sentence. */
export function describeAuth(e: AuthEvent): string {
  const who = e.user || "?";
  switch (e.event) {
    case "ssh_login":
      return `${who} logged in from ${e.remote_addr || "?"} with ${e.method || "?"}`;
    case "ssh_failed":
      return `${e.detail === "invalid_user" ? "unknown user" : "failed login as"} ${who} from ${e.remote_addr || "?"}`;
    case "sudo":
      return `${who} ran ${e.command} as ${e.target || "root"}`;
    case "sudo_failed":
      return `${who}: ${e.detail}${e.command ? ` (${e.command})` : ""}`;
    case "su":
      return `${who} became ${e.target}`;
    case "su_failed":
      return `${who} failed to become ${e.target}`;
    case "user_created":
      return `user ${who} created`;
    case "user_deleted":
      return `user ${who} deleted`;
    case "user_modified":
      return e.detail || `user ${who} changed`;
    case "password_changed":
      return `password of ${who} changed`;
    case "group_created":
      return `group ${e.target} created`;
    case "group_deleted":
      return `group ${e.target} deleted`;
    case "group_member_added":
      return `${who} added to group ${e.target}`;
    case "group_member_removed":
      return `${who} removed from group ${e.target}`;
  }
  return "";
}
