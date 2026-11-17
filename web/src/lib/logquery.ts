// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

/** Query helpers shared by the log search pages (nginx, auth). */

/** Splits a query the way the server does (spaces outside quotes). */
export function tokens(q: string): string[] {
  return q.match(/-?(?:"(?:[^"\\]|\\.)*"|\S)+/g) ?? [];
}

export function toggle(q: string, token: string): string {
  const ts = tokens(q);
  const i = ts.indexOf(token);
  if (i >= 0) ts.splice(i, 1);
  else ts.push(token);
  return ts.join(" ");
}

/** The free-text words of a query, for highlighting. */
export function words(q: string): string[] {
  return tokens(q)
    .filter((t) => !t.startsWith("-") && !/^[a-z]+:./i.test(t))
    .map((t) => t.replace(/^"|"$/g, "").replaceAll('\\"', '"'))
    .filter((t) => t.length > 0);
}

export function when(iso: string): string {
  const d = new Date(iso);
  const time = d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  return d.toDateString() === new Date().toDateString() ? time : `${d.toLocaleDateString(undefined, { month: "short", day: "numeric" })} ${time}`;
}

