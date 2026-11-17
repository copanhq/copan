// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { ChevronRight, RefreshCw, Search } from "lucide-react";
import { Fragment, useEffect, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { ErrorBox, Loading, PageHeader, RangePicker } from "@/components/layout";
import { ms, vhostLabel } from "@/components/nginx";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import { bytes } from "@/lib/format";
import type { NginxLogLine, NginxLogPage, ServerDetail } from "@/lib/types";
import { cn } from "@/lib/utils";

/** Filters a click adds to the query or takes out of it again. */
const chips: { label: string; token: string }[] = [
  { label: "5xx", token: "status:5xx" },
  { label: "4xx", token: "status:4xx" },
  { label: "error log", token: "kind:error" },
  { label: "access log", token: "kind:access" },
  { label: "slow > 1s", token: "rt:>1s" },
  { label: "POST", token: "method:POST" },
];

/** Splits a query the way the server does (spaces outside quotes). */
function tokens(q: string): string[] {
  return q.match(/-?(?:"(?:[^"\\]|\\.)*"|\S)+/g) ?? [];
}

function toggle(q: string, token: string): string {
  const ts = tokens(q);
  const i = ts.indexOf(token);
  if (i >= 0) ts.splice(i, 1);
  else ts.push(token);
  return ts.join(" ");
}

/** The free-text words of a query, for highlighting. */
function words(q: string): string[] {
  return tokens(q)
    .filter((t) => !t.startsWith("-") && !/^[a-z]+:./i.test(t))
    .map((t) => t.replace(/^"|"$/g, "").replaceAll('\\"', '"'))
    .filter((t) => t.length > 0);
}

function Highlight({ text, words }: { text: string; words: string[] }) {
  if (words.length === 0) return <>{text}</>;
  const re = new RegExp(`(${words.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")})`, "gi");
  return (
    <>
      {text.split(re).map((part, i) =>
        i % 2 === 1 ? (
          <mark key={i} className="rounded-sm bg-accent/40 text-foreground">
            {part}
          </mark>
        ) : (
          <Fragment key={i}>{part}</Fragment>
        ),
      )}
    </>
  );
}

function when(iso: string): string {
  const d = new Date(iso);
  const time = d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  return d.toDateString() === new Date().toDateString() ? time : `${d.toLocaleDateString(undefined, { month: "short", day: "numeric" })} ${time}`;
}

function StatusBadge({ l }: { l: NginxLogLine }) {
  if (l.kind === "error") {
    const bad = ["error", "crit", "alert", "emerg"].includes(l.level);
    return <Badge variant={bad ? "destructive" : "secondary"}>{l.level || "error log"}</Badge>;
  }
  if (l.status == null) return <Badge variant="outline">?</Badge>;
  const cls = l.status >= 500 ? "bg-destructive text-white" : l.status >= 400 ? "bg-chart-3 text-ink" : l.status >= 300 ? "bg-muted text-foreground" : "bg-chart-1/20 text-foreground";
  return <Badge className={cn("tabular-nums", cls)}>{l.status}</Badge>;
}

/**
 * Every line of a server's nginx logs, searchable. The query and range live
 * in the URL, so a search can be linked and the back button works.
 */
export function ServerLogsPage() {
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
    queryKey: ["nginx-logs", id, q, range],
    queryFn: ({ pageParam }) =>
      api.get<NginxLogPage>(
        `/servers/${id}/nginx/logs?range=${range}&limit=100&q=${encodeURIComponent(q)}${pageParam ? `&before=${encodeURIComponent(pageParam)}` : ""}`,
      ),
    initialPageParam: "",
    getNextPageParam: (last) => last.next ?? undefined,
    refetchOnWindowFocus: false,
    retry: (n, err) => n < 2 && !("status" in err && (err as { status: number }).status === 400),
  });
  const first = logs.data?.pages[0];
  const lines = logs.data?.pages.flatMap((p) => p.lines) ?? [];
  const hl = words(q);
  const hist = (first?.histogram ?? []).map((h) => ({ ...h, other: h.total - h.status_4xx - h.status_5xx - h.errors }));
  const long = ["7d", "30d", "90d", "1y"].includes(range);

  return (
    <>
      <PageHeader
        title={
          <span>
            Nginx logs
            {server.data && (
              <span className="font-normal text-muted-foreground">
                {" "}
                · <Link to={`/servers/${id}`} className="hover:underline">{server.data.server.name}</Link>
              </span>
            )}
          </span>
        }
        description="Every line of every access and error log on the server. Lines are kept 30 days; traffic charts on the server page go back a year."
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
            placeholder='status:5xx host:shop.example.com path:/api "upstream timed out" -bot'
            className="h-9 bg-card pl-8 font-mono text-sm"
            aria-label="Search logs"
            autoFocus
          />
        </div>
        <Button type="submit" className="h-9">
          Search
        </Button>
        <Button type="button" variant="outline" className="h-9" onClick={() => logs.refetch()} title="Reload: new lines arrive every 10 seconds">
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
              className={cn("rounded-full border px-2.5 py-0.5 text-xs", on ? "border-ink bg-ink text-paper" : "bg-card text-muted-foreground hover:text-foreground")}
            >
              {c.label}
            </button>
          );
        })}
        <details className="ml-auto text-xs text-muted-foreground">
          <summary className="cursor-pointer select-none hover:text-foreground">Query syntax</summary>
          <div className="mt-2 grid max-w-3xl grid-cols-[auto_1fr] gap-x-4 gap-y-1 rounded-lg border bg-card p-3 font-mono">
            <span>word "a phrase"</span>
            <span className="font-sans">anywhere in the line, any case; all must match</span>
            <span>-word</span>
            <span className="font-sans">lines without it</span>
            <span>status:404 status:5xx status:400-499</span>
            <span className="font-sans">commas are "or": status:404,5xx</span>
            <span>host:shop.example.com host:*.example.com</span>
            <span className="font-sans">the server block (its first server_name); host:_ is the default server</span>
            <span>method:POST ip:203.0.113.7 ip:10.0.0.0/8</span>
            <span className="font-sans">client address, single or CIDR</span>
            <span>path:/api path:*checkout*</span>
            <span className="font-sans">request URI prefix (query string included); * is a wildcard</span>
            <span>rt:&gt;500 rt:&gt;=1s rt:&lt;100ms rt:200..800</span>
            <span className="font-sans">$request_time, ms unless s or m</span>
            <span>level:warn kind:error kind:access</span>
            <span className="font-sans">error log lines at warn or worse; one log type</span>
            <span>file:shop.access.log</span>
            <span className="font-sans">end of the log file path</span>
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
                  <span className="font-medium tabular-nums">{(first?.total ?? 0).toLocaleString()}</span> <span className="text-muted-foreground">matching lines</span>
                </span>
                <span className="flex items-center gap-3 text-xs text-muted-foreground">
                  <span className="inline-flex items-center gap-1">
                    <i className="size-2 rounded-sm bg-chart-1" /> 1xx–3xx
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <i className="size-2 rounded-sm bg-chart-3" /> 4xx
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <i className="size-2 rounded-sm bg-destructive" /> 5xx
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <i className="size-2 rounded-sm bg-chart-2" /> error log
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
                    contentStyle={{ borderRadius: 8, border: "1px solid var(--border)", fontSize: 12 }}
                    cursor={{ fill: "var(--muted)" }}
                  />
                  <Bar dataKey="other" name="1xx–3xx" stackId="a" fill="var(--chart-1)" isAnimationActive={false} />
                  <Bar dataKey="status_4xx" name="4xx" stackId="a" fill="var(--chart-3)" isAnimationActive={false} />
                  <Bar dataKey="status_5xx" name="5xx" stackId="a" fill="var(--destructive)" isAnimationActive={false} />
                  <Bar dataKey="errors" name="error log" stackId="a" fill="var(--chart-2)" isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            </CardContent>
          </Card>

          <Card className="mt-4 py-0">
            <div className="flex items-center justify-between border-b px-4 py-2 text-xs text-muted-foreground">
              <span>Newest first · click a line for its fields</span>
              <label className="inline-flex cursor-pointer items-center gap-1.5">
                <input type="checkbox" checked={wrap} onChange={(e) => setWrap(e.target.checked)} /> wrap lines
              </label>
            </div>
            {lines.length === 0 ? (
              <p className="p-6 text-center text-sm text-muted-foreground">No line matches in this range.</p>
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
                        <span className="w-16 shrink-0">
                          <StatusBadge l={l} />
                        </span>
                        <span className="w-40 shrink-0 truncate text-muted-foreground" title={l.vhost}>
                          {vhostLabel(l.vhost)}
                        </span>
                        <span className={cn("min-w-0 flex-1", wrap || isOpen ? "break-all whitespace-pre-wrap" : "truncate")}>
                          <Highlight text={l.line} words={hl} />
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
                  {logs.isFetchingNextPage ? "Loading…" : "Older lines"}
                </Button>
              </div>
            )}
          </Card>
        </>
      )}
    </>
  );
}

/** The parsed fields of a line; each value filters by it. */
function LineDetail({ l, add }: { l: NginxLogLine; add: (token: string) => void }) {
  const fields: [string, string, string | null][] = [
    ["time", new Date(l.time).toISOString(), null],
    ["file", l.file, `file:${l.file}`],
    ["host", vhostLabel(l.vhost), l.vhost ? `host:${l.vhost}` : null],
  ];
  if (l.kind === "access") {
    if (l.remote_addr) fields.push(["client", l.remote_addr, `ip:${l.remote_addr}`]);
    if (l.method) fields.push(["method", l.method, `method:${l.method}`]);
    if (l.uri) fields.push(["uri", l.uri, `path:${l.uri.split("?")[0].replace(/[\s,"]/g, "*")}`]);
    if (l.status != null) fields.push(["status", String(l.status), `status:${l.status}`]);
    if (l.bytes != null) fields.push(["sent", bytes(l.bytes), null]);
    if (l.request_ms != null) fields.push(["request time", ms(l.request_ms), null]);
    if (l.upstream_ms != null) fields.push(["upstream time", ms(l.upstream_ms), null]);
  } else {
    if (l.level) fields.push(["level", l.level, `level:${l.level}`]);
    if (l.message) fields.push(["message", l.message, null]);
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
