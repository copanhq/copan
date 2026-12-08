// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { TimeChart, type Series } from "@/components/charts";
import { Badge } from "@/components/ui/badge";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import { ago, bytes, dateTime } from "@/lib/format";
import type { NginxTopIPs, Point, ServerNginx } from "@/lib/types";
import { cn } from "@/lib/utils";

type Row = ServerNginx["points"][number];

/** One numeric column of the points as a chart series; null values are gaps. */
function series(points: Row[], key: string, pick: (p: Row) => number | null, color?: string): Series {
  const pts: Point[] = [];
  for (const p of points) {
    const v = pick(p);
    if (v != null) pts.push({ t: p.t, v });
  }
  return { key, points: pts, color };
}

const statusColors = { "2xx": "var(--chart-1)", "3xx": "var(--chart-2)", "4xx": "var(--chart-3)", "5xx": "var(--destructive)" };

export const ms = (v: number) => (v >= 1000 ? `${(v / 1000).toFixed(v >= 10_000 ? 0 : 1)}s` : `${Math.round(v)}ms`);

/** How the dashboard names a vhost. */
export function vhostLabel(v: string): string {
  if (v === "") return "unattributed";
  if (v === "_") return "default server";
  return v;
}

/** The logs page of a server, with a query. */
export function logsLink(serverId: string | number, q = "", range?: string): string {
  const p = new URLSearchParams();
  if (q) p.set("q", q);
  if (range) p.set("range", range);
  const s = p.toString();
  return `/servers/${serverId}/logs${s ? `?${s}` : ""}`;
}

/** The search filter for a vhost; "" (unattributed) has none. */
const hostFilter = (v: string) => (v === "" ? "" : `host:${v}`);

/**
 * Traffic from every nginx log on the server, as the agent aggregates them
 * per minute and virtual host: requests by status class, latency
 * percentiles, the busiest vhosts and the error_log messages.
 */
export function NginxCard({ serverId, range }: { serverId: string; range: string }) {
  const [vhost, setVhost] = useState("");
  const q = useQuery({
    queryKey: ["server-nginx", serverId, range, vhost],
    queryFn: () => api.get<ServerNginx>(`/servers/${serverId}/nginx?range=${range}${vhost ? `&vhost=${encodeURIComponent(vhost)}` : ""}`),
    refetchInterval: 60_000,
  });
  const d = q.data;
  const pts = d?.points ?? [];
  const nothing = d && pts.length === 0 && d.errors.length === 0 && d.vhosts.length === 0;

  const statuses = (["2xx", "3xx", "4xx", "5xx"] as const)
    .map((c) => series(pts, c, (p) => p[`s${c}`], statusColors[c]))
    .filter((s) => s.points.some((p) => p.v > 0));
  const upstream = pts.some((p) => p.urt_p50 != null);
  const latency = [
    series(pts, "p50", (p) => p.rt_p50),
    series(pts, "p95", (p) => p.rt_p95),
    series(pts, "p99", (p) => p.rt_p99, "var(--destructive)"),
    ...(upstream ? [series(pts, "upstream p95", (p) => p.urt_p95, "var(--chart-4)")] : []),
  ].filter((s) => s.points.length > 0);
  const share = d && d.requests > 0 ? (d.status_5xx / d.requests) * 100 : 0;

  return (
    <Card className="mt-4">
      <CardHeader>
        <CardTitle>
          Nginx traffic{vhost && <span className="font-normal text-muted-foreground"> · {vhostLabel(vhost)}</span>}
          {d && d.requests > 0 && (
            <span className="ml-2 text-sm font-normal text-muted-foreground">
              {d.requests.toLocaleString()} requests · <span className={share >= 5 ? "font-medium text-destructive" : undefined}>{share.toFixed(2)}% 5xx</span> · {bytes(d.bytes)}
            </span>
          )}
        </CardTitle>
        <div className="col-start-2 row-span-2 row-start-1 flex items-center gap-2 self-start justify-self-end">
          {vhost && (
            <Button variant="ghost" size="sm" onClick={() => setVhost("")}>
              All vhosts
            </Button>
          )}
          <Link to={logsLink(serverId, vhost ? hostFilter(vhost) : "", range)} className={buttonVariants({ variant: "outline", size: "sm" })}>
            <Search /> Search logs
          </Link>
        </div>
      </CardHeader>
      <CardContent>
        {nothing ? (
          <p className="text-sm text-muted-foreground">
            No nginx log data in this range. The agent tails every access and error log in the nginx configuration; if it can't read them, the inventory warnings below say why.
          </p>
        ) : (
          <>
            <div className="grid gap-6 lg:grid-cols-2">
              <div>
                <h3 className="mb-2 text-xs font-medium text-muted-foreground">Requests per minute</h3>
                <TimeChart range={range} series={statuses} format={(v) => (v >= 100 ? v.toFixed(0) : String(Number(v.toFixed(2))))} />
              </div>
              <div>
                <h3 className="mb-2 text-xs font-medium text-muted-foreground">Response time ($request_time)</h3>
                <TimeChart range={range} series={latency} format={ms} />
              </div>
            </div>

            {d && d.vhosts.length > 0 && (
              <>
                <h3 className="mt-6 mb-2 text-sm font-medium">Virtual hosts</h3>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Host</TableHead>
                      <TableHead className="text-right">Requests</TableHead>
                      <TableHead className="text-right">4xx</TableHead>
                      <TableHead className="text-right">5xx</TableHead>
                      <TableHead className="text-right">p95</TableHead>
                      <TableHead className="text-right">Sent</TableHead>
                      <TableHead className="text-right">Last request</TableHead>
                      <TableHead />
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {d.vhosts.map((h) => {
                      const s5 = h.requests > 0 ? (h.s5xx / h.requests) * 100 : 0;
                      return (
                        <TableRow key={h.vhost} className={cn(vhost === h.vhost && "bg-muted/60")}>
                          <TableCell>
                            <button className={cn("font-medium hover:underline", h.vhost.length < 2 && "text-muted-foreground italic")} onClick={() => setVhost(vhost === h.vhost ? "" : h.vhost)}>
                              {vhostLabel(h.vhost)}
                            </button>
                          </TableCell>
                          <TableCell className="text-right tabular-nums">{h.requests.toLocaleString()}</TableCell>
                          <TableCell className="text-right tabular-nums text-muted-foreground">{h.s4xx.toLocaleString()}</TableCell>
                          <TableCell className={cn("text-right tabular-nums", s5 >= 5 && "font-medium text-destructive")}>
                            {h.s5xx.toLocaleString()}
                            {h.s5xx > 0 && <span className="ml-1 text-xs text-muted-foreground">({s5.toFixed(1)}%)</span>}
                          </TableCell>
                          <TableCell className="text-right tabular-nums">{h.rt_p95 != null ? ms(h.rt_p95) : "—"}</TableCell>
                          <TableCell className="text-right tabular-nums text-muted-foreground">{bytes(h.bytes)}</TableCell>
                          <TableCell className="text-right text-muted-foreground" title={dateTime(h.last_minute)}>
                            {ago(h.last_minute)}
                          </TableCell>
                          <TableCell className="text-right">
                            {h.vhost !== "" && (
                              <Link className="text-xs text-muted-foreground hover:text-foreground hover:underline" to={logsLink(serverId, hostFilter(h.vhost), range)}>
                                logs
                              </Link>
                            )}
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </>
            )}

            <TopIPs serverId={serverId} range={range} vhost={vhost} />

            {d && d.errors.length > 0 && (
              <>
                <h3 className="mt-6 mb-2 text-sm font-medium">Error log (error and above)</h3>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Level</TableHead>
                      <TableHead>Host</TableHead>
                      <TableHead>Message</TableHead>
                      <TableHead className="text-right">Count</TableHead>
                      <TableHead className="text-right">Last</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {d.errors.map((e) => (
                      <TableRow key={e.vhost + e.level + e.message}>
                        <TableCell>
                          <Badge variant={e.level === "error" ? "secondary" : "destructive"}>{e.level}</Badge>
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-muted-foreground">{vhostLabel(e.vhost)}</TableCell>
                        <TableCell className="max-w-xl truncate font-mono text-xs" title={e.message}>
                          <Link className="hover:underline" to={logsLink(serverId, `kind:error ${quote(e.message)}`, range)}>
                            {e.message}
                          </Link>
                        </TableCell>
                        <TableCell className="text-right tabular-nums">{e.count.toLocaleString()}</TableCell>
                        <TableCell className="text-right text-muted-foreground" title={dateTime(e.last_at)}>
                          {ago(e.last_at)}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}

/** Chip colour of a status code by class. */
function statusTone(code: number): string {
  if (code >= 500) return "border-destructive/40 text-destructive";
  if (code >= 400) return "border-[color:var(--chart-3)]/50 text-[color:var(--chart-3)]";
  return "text-muted-foreground";
}

/**
 * The busiest client addresses in the server's access logs: overall, and
 * for each response status the clients that got it most. Every address
 * links to its lines in the log search.
 */
function TopIPs({ serverId, range, vhost }: { serverId: string; range: string; vhost: string }) {
  const [status, setStatus] = useState<number | null>(null);
  const q = useQuery({
    queryKey: ["server-nginx-ips", serverId, range, vhost],
    queryFn: () => api.get<NginxTopIPs>(`/servers/${serverId}/nginx/ips?range=${range}${vhost ? `&vhost=${encodeURIComponent(vhost)}` : ""}`),
    refetchInterval: 60_000,
  });
  const d = q.data;
  if (q.error) return <p className="mt-6 text-sm text-destructive">Top IPs: {(q.error as Error).message}</p>;
  if (!d || d.ips.length === 0) return null;

  const picked = status == null ? null : d.statuses.find((s) => s.status === status);
  const scope = [vhost ? hostFilter(vhost) : ""];
  const link = (ip: string, code?: number) => logsLink(serverId, [...scope, `ip:${ip}`, code ? `status:${code}` : ""].filter(Boolean).join(" "), range);
  const chip = (active: boolean) =>
    cn("rounded-md border px-2 py-0.5 text-xs tabular-nums transition-colors hover:bg-muted", active && "bg-muted font-medium text-foreground ring-1 ring-ring/40");
  const logs = (to: string) => (
    <Link className="text-xs text-muted-foreground hover:text-foreground hover:underline" to={to}>
      logs
    </Link>
  );
  const ipCell = (ip: string, to: string) => (
    <TableCell className="font-mono text-xs">
      <Link className="hover:underline" to={to}>
        {ip}
      </Link>
    </TableCell>
  );
  const longRange = range === "90d" || range === "1y";

  return (
    <>
      <h3 className="mt-6 mb-2 text-sm font-medium">
        Top client IPs
        {longRange && <span className="ml-2 text-xs font-normal text-muted-foreground">last 30 days (raw log lines are kept 30 days)</span>}
      </h3>
      <div className="mb-3 flex flex-wrap gap-1.5">
        <button className={chip(picked == null)} onClick={() => setStatus(null)}>
          All
        </button>
        {d.statuses.map((s) => (
          <button key={s.status} className={cn(chip(picked?.status === s.status), statusTone(s.status))} onClick={() => setStatus(s.status)} title={`${s.requests.toLocaleString()} requests from ${s.clients.toLocaleString()} clients`}>
            {s.status} <span className="text-muted-foreground">· {s.requests.toLocaleString()}</span>
          </button>
        ))}
      </div>

      {picked ? (
        <>
          <p className="mb-2 text-xs text-muted-foreground">
            {picked.requests.toLocaleString()} requests answered {picked.status}, from {picked.clients.toLocaleString()} {picked.clients === 1 ? "client" : "clients"}
            {picked.clients > picked.ips.length && ` · top ${picked.ips.length}`}
          </p>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>IP</TableHead>
                <TableHead className="text-right">Requests</TableHead>
                <TableHead className="text-right">Share of {picked.status}</TableHead>
                <TableHead className="text-right">Last</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {picked.ips.map((c) => (
                <TableRow key={c.ip}>
                  {ipCell(c.ip, link(c.ip, picked.status))}
                  <TableCell className="text-right tabular-nums">{c.requests.toLocaleString()}</TableCell>
                  <TableCell className="text-right tabular-nums text-muted-foreground">{((c.requests / picked.requests) * 100).toFixed(1)}%</TableCell>
                  <TableCell className="text-right text-muted-foreground" title={dateTime(c.last_at)}>
                    {ago(c.last_at)}
                  </TableCell>
                  <TableCell className="text-right">{logs(link(c.ip, picked.status))}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>IP</TableHead>
              <TableHead className="text-right">Requests</TableHead>
              <TableHead className="text-right">4xx</TableHead>
              <TableHead className="text-right">5xx</TableHead>
              <TableHead className="text-right">Sent</TableHead>
              {!vhost && <TableHead className="text-right">Hosts</TableHead>}
              <TableHead className="text-right">Last</TableHead>
              <TableHead />
            </TableRow>
          </TableHeader>
          <TableBody>
            {d.ips.map((c) => {
              const err = c.requests > 0 ? ((c.status_4xx + c.status_5xx) / c.requests) * 100 : 0;
              return (
                <TableRow key={c.ip}>
                  {ipCell(c.ip, link(c.ip))}
                  <TableCell className="text-right tabular-nums">{c.requests.toLocaleString()}</TableCell>
                  <TableCell className={cn("text-right tabular-nums text-muted-foreground", err >= 50 && c.status_4xx > c.status_5xx && "font-medium text-[color:var(--chart-3)]")}>
                    {c.status_4xx.toLocaleString()}
                  </TableCell>
                  <TableCell className={cn("text-right tabular-nums", c.status_5xx > 0 ? (err >= 50 ? "font-medium text-destructive" : undefined) : "text-muted-foreground")}>
                    {c.status_5xx.toLocaleString()}
                  </TableCell>
                  <TableCell className="text-right tabular-nums text-muted-foreground">{bytes(c.bytes)}</TableCell>
                  {!vhost && <TableCell className="text-right tabular-nums text-muted-foreground">{c.vhosts}</TableCell>}
                  <TableCell className="text-right text-muted-foreground" title={`first ${dateTime(c.first_at)}, last ${dateTime(c.last_at)}`}>
                    {ago(c.last_at)}
                  </TableCell>
                  <TableCell className="text-right">{logs(link(c.ip))}</TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      )}
    </>
  );
}

/** A phrase for the query language. */
export function quote(s: string): string {
  return `"${s.slice(0, 200).replaceAll('"', '\\"')}"`;
}
