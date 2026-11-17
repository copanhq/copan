// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { ChevronRight, RefreshCw, Search } from "lucide-react";
import { Fragment, useEffect, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Highlight } from "@/components/highlight";
import { ErrorBox, Loading, PageHeader, RangePicker } from "@/components/layout";
import { AuthEventBadge } from "@/components/status";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import { tooltipStyle } from "@/lib/chart";
import { describeAuth } from "@/lib/authlog";
import { tokens, toggle, when, words } from "@/lib/logquery";
import type { AuthLogLine, AuthLogPage, ServerDetail } from "@/lib/types";
import { cn } from "@/lib/utils";

const chips: { label: string; token: string }[] = [
  { label: "logins", token: "event:login" },
  { label: "failed", token: "event:failed" },
  { label: "sudo", token: "event:sudo" },
  { label: "accounts", token: "event:accounts" },
  { label: "root", token: "user:root" },
  { label: "sshd", token: "program:sshd*" },
];

const priorities = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"];

/**
 * Every auth and authpriv entry of a server's journal (what auth.log
 * holds), searchable. Query and range live in the URL.
 */
export function ServerAuthLogsPage() {
  const { id } = useParams();
  const [params, setParams] = useSearchParams();
  const q = params.get("q") ?? "";
  const range = params.get("range") ?? "24h";
  const [draft, setDraft] = useState(q);
  const [open, setOpen] = useState<string | null>(null);
  const [wrap, setWrap] = useState(false);
  useEffect(() => setDraft(q), [q]);

  const set = (next: { q?: string; range?: string }) => {
    const p = new URLSearchParams(params);
    const nq = next.q ?? q;
    if (nq) p.set("q", nq);
    else p.delete("q");
    p.set("range", next.range ?? range);
    setParams(p);
  };
  const add = (token: string) => set({ q: tokens(q).includes(token) ? q : [q, token].filter(Boolean).join(" ") });

  const server = useQuery({ queryKey: ["server", id], queryFn: () => api.get<ServerDetail>(`/servers/${id}`) });
  const logs = useInfiniteQuery({
    queryKey: ["auth-logs", id, q, range],
    queryFn: ({ pageParam }) =>
      api.get<AuthLogPage>(
        `/servers/${id}/auth/logs?range=${range}&limit=100&q=${encodeURIComponent(q)}${pageParam ? `&before=${encodeURIComponent(pageParam)}` : ""}`,
      ),
    initialPageParam: "",
    getNextPageParam: (last) => last.next ?? undefined,
    refetchOnWindowFocus: false,
    retry: (n, err) => n < 2 && !("status" in err && [400, 403].includes((err as { status: number }).status)),
  });
  const first = logs.data?.pages[0];
  const lines = logs.data?.pages.flatMap((p) => p.lines) ?? [];
  const hl = words(q);
  const hist = (first?.histogram ?? []).map((h) => ({ ...h, other: Math.max(0, h.total - h.failed - h.logins - h.sudo) }));
  const long = ["7d", "30d", "90d", "1y"].includes(range);

  return (
    <>
      <PageHeader
        title={
          <span>
            Auth logs
            {server.data && (
              <span className="font-normal text-muted-foreground">
                {" "}
                · <Link to={`/servers/${id}`} className="hover:underline">{server.data.server.name}</Link>
              </span>
            )}
          </span>
        }
        description="The auth and authpriv entries of the server's systemd journal: SSH, sudo, su, PAM, user and group changes. Kept a year. Cron's routine PAM sessions are not sent."
        actions={<RangePicker value={range} onChange={(r) => set({ range: r })} />}
      />

      <form
        className="flex gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          set({ q: draft.trim() });
        }}
      >
        <div className="relative flex-1">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            placeholder='event:login user:root ip:203.0.113.0/24 program:sudo "COMMAND=/usr/bin/apt" -CRON'
            className="h-9 bg-card pl-8 font-mono text-sm"
            aria-label="Search auth logs"
            autoFocus
          />
        </div>
        <Button type="submit" className="h-9">
          Search
        </Button>
        <Button type="button" variant="outline" className="h-9" onClick={() => logs.refetch()} title="Reload: new entries arrive every 10 seconds">
          <RefreshCw className={cn(logs.isFetching && "animate-spin")} />
        </Button>
      </form>

      <div className="mt-2 flex flex-wrap items-center gap-1.5">
        {chips.map((c) => {
          const on = tokens(q).includes(c.token);
          return (
            <button
              key={c.token}
              type="button"
              onClick={() => set({ q: toggle(q, c.token) })}
              className={cn("rounded-full border px-2.5 py-0.5 text-xs", on ? "border-primary bg-primary text-primary-foreground" : "bg-card text-muted-foreground hover:text-foreground")}
            >
              {c.label}
            </button>
          );
        })}
        <details className="ml-auto text-xs text-muted-foreground">
          <summary className="cursor-pointer select-none hover:text-foreground">Query syntax</summary>
          <div className="mt-2 grid max-w-3xl grid-cols-[auto_1fr] gap-x-4 gap-y-1 rounded-lg border bg-card p-3 font-mono">
            <span>word "a phrase"</span>
            <span className="font-sans">anywhere in "program: message", any case; all must match</span>
            <span>-word</span>
            <span className="font-sans">entries without it</span>
            <span>event:ssh_login event:sudo,su</span>
            <span className="font-sans">
              commas are "or"; also ssh_failed, sudo_failed, su_failed, user_created, user_deleted, user_modified, password_changed, group_created, group_deleted,
              group_member_added, group_member_removed
            </span>
            <span>event:login event:failed event:accounts</span>
            <span className="font-sans">SSH logins and su; every refusal; user and group changes</span>
            <span>user:deploy user:adm*</span>
            <span className="font-sans">who logged in, ran sudo or was changed; for failed SSH, the name tried</span>
            <span>ip:203.0.113.7 ip:10.0.0.0/8</span>
            <span className="font-sans">SSH client address, single or CIDR</span>
            <span>program:sudo program:sshd*</span>
            <span className="font-sans">the syslog identifier; * is a wildcard</span>
          </div>
        </details>
      </div>

      {logs.isError ? (
        <div className="mt-4">
          <ErrorBox error={logs.error} />
        </div>
      ) : logs.isPending ? (
        <div className="mt-4">
          <Loading rows={8} />
        </div>
      ) : (
        <>
          <Card className="mt-4">
            <CardContent>
              <div className="mb-2 flex items-baseline justify-between text-sm">
                <span>
                  <span className="font-medium tabular-nums">{(first?.total ?? 0).toLocaleString()}</span> <span className="text-muted-foreground">matching entries</span>
                </span>
                <span className="flex items-center gap-3 text-xs text-muted-foreground">
                  <span className="inline-flex items-center gap-1">
                    <i className="size-2 rounded-sm bg-destructive" /> failed
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <i className="size-2 rounded-sm bg-chart-1" /> logins
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <i className="size-2 rounded-sm bg-chart-2" /> sudo
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <i className="size-2 rounded-sm bg-muted-foreground/40" /> other
                  </span>
                </span>
              </div>
              <ResponsiveContainer width="100%" height={90}>
                <BarChart data={hist} margin={{ top: 0, right: 0, left: 0, bottom: 0 }} barCategoryGap={1}>
                  <CartesianGrid stroke="var(--border)" vertical={false} />
                  <XAxis
                    dataKey="t"
                    tickFormatter={(t) => new Date(t).toLocaleString(undefined, long ? { month: "short", day: "numeric" } : { hour: "2-digit", minute: "2-digit" })}
                    minTickGap={50}
                    tick={{ fontSize: 11, fill: "var(--muted-foreground)" }}
                    stroke="var(--border)"
                  />
                  <YAxis width={44} allowDecimals={false} tick={{ fontSize: 11, fill: "var(--muted-foreground)" }} stroke="var(--border)" />
                  <Tooltip
                    labelFormatter={(t) => new Date(String(t)).toLocaleString()}
                    contentStyle={tooltipStyle.contentStyle}
                    cursor={{ fill: "var(--muted)" }}
                  />
                  <Bar dataKey="failed" name="failed" stackId="a" fill="var(--destructive)" isAnimationActive={false} />
                  <Bar dataKey="logins" name="logins" stackId="a" fill="var(--chart-1)" isAnimationActive={false} />
                  <Bar dataKey="sudo" name="sudo" stackId="a" fill="var(--chart-2)" isAnimationActive={false} />
                  <Bar dataKey="other" name="other" stackId="a" fill="var(--muted-foreground)" fillOpacity={0.4} isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            </CardContent>
          </Card>

          <Card className="mt-4 py-0">
            <div className="flex items-center justify-between border-b px-4 py-2 text-xs text-muted-foreground">
              <span>Newest first · click an entry for its fields</span>
              <label className="inline-flex cursor-pointer items-center gap-1.5">
                <input type="checkbox" checked={wrap} onChange={(e) => setWrap(e.target.checked)} /> wrap lines
              </label>
            </div>
            {lines.length === 0 ? (
              <p className="p-6 text-center text-sm text-muted-foreground">No entry matches in this range.</p>
            ) : (
              <div className="divide-y font-mono text-xs">
                {lines.map((l) => {
                  const key = `${l.time}/${l.id}`;
                  const isOpen = open === key;
                  return (
                    <div key={key} className={cn(isOpen && "bg-muted/50")}>
                      <button type="button" onClick={() => setOpen(isOpen ? null : key)} className="flex w-full items-start gap-3 px-4 py-1.5 text-left hover:bg-muted/40">
                        <ChevronRight className={cn("mt-0.5 size-3.5 shrink-0 text-muted-foreground transition-transform", isOpen && "rotate-90")} />
                        <span className="w-32 shrink-0 whitespace-nowrap text-muted-foreground tabular-nums">{when(l.time)}</span>
                        <span className="w-32 shrink-0 font-sans">
                          <AuthEventBadge event={l.event} />
                        </span>
                        <span className="w-28 shrink-0 truncate text-muted-foreground" title={l.identifier}>
                          {l.identifier}
                        </span>
                        <span className={cn("min-w-0 flex-1", wrap || isOpen ? "break-all whitespace-pre-wrap" : "truncate")}>
                          <Highlight text={l.message} words={hl} />
                        </span>
                      </button>
                      {isOpen && <LineDetail l={l} add={add} />}
                    </div>
                  );
                })}
              </div>
            )}
            {logs.hasNextPage && (
              <div className="border-t p-3 text-center">
                <Button variant="outline" size="sm" onClick={() => logs.fetchNextPage()} disabled={logs.isFetchingNextPage}>
                  {logs.isFetchingNextPage ? "Loading…" : "Older entries"}
                </Button>
              </div>
            )}
          </Card>
        </>
      )}
    </>
  );
}

/** The fields of an entry; each value filters by it. */
function LineDetail({ l, add }: { l: AuthLogLine; add: (token: string) => void }) {
  const fields: [string, string, string | null][] = [
    ["time", new Date(l.time).toISOString(), null],
    ["program", l.identifier + (l.pid != null ? `[${l.pid}]` : ""), l.identifier ? `program:${l.identifier}` : null],
  ];
  if (l.priority != null) fields.push(["priority", priorities[l.priority] ?? String(l.priority), null]);
  if (l.event) {
    fields.push(["event", describeAuth(l), `event:${l.event}`]);
    if (l.user) fields.push(["user", l.user, `user:${l.user}`]);
    if (l.remote_addr) fields.push(["client", l.remote_addr, `ip:${l.remote_addr}`]);
    if (l.method) fields.push(["method", l.method, null]);
    if (l.target) fields.push([l.event.startsWith("group") ? "group" : "as user", l.target, null]);
    if (l.command) fields.push(["command", l.command, null]);
    if (l.detail) fields.push(["detail", l.detail, null]);
  }
  return (
    <div className="grid grid-cols-[8rem_1fr] gap-x-4 gap-y-1 px-4 pt-1 pb-3 pl-11 font-sans">
      {fields.map(([k, v, token]) => (
        <Fragment key={k}>
          <span className="text-muted-foreground">{k}</span>
          <span className="font-mono break-all">
            {v}
            {token && (
              <button type="button" onClick={() => add(token)} className="ml-2 font-sans text-muted-foreground hover:text-foreground hover:underline">
                filter
              </button>
            )}
          </span>
        </Fragment>
      ))}
    </div>
  );
}
