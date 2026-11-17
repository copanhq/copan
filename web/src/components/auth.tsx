// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";
import { Link } from "react-router";
import { TimeChart, type Series } from "@/components/charts";
import { AuthEventBadge } from "@/components/status";
import { buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, ApiError } from "@/lib/api";
import { authLogsLink, describeAuth } from "@/lib/authlog";
import { ago, dateTime } from "@/lib/format";
import type { AuthEvent, AuthHistogramPoint, ServerAuth } from "@/lib/types";

/** Worth a second look: root or password SSH logins, admin groups, refused sudo. */
function notable(e: AuthEvent): boolean {
  if (e.event === "ssh_login") return e.user === "root" || e.method.startsWith("password") || e.method.startsWith("keyboard");
  if (e.event === "group_member_added") return ["sudo", "wheel", "admin", "root", "docker"].includes(e.target);
  return e.event === "sudo_failed" || e.event === "su_failed" || e.event === "user_created";
}

function series(h: AuthHistogramPoint[], key: string, pick: (p: AuthHistogramPoint) => number, color?: string): Series {
  return { key, points: h.map((p) => ({ t: p.t, v: pick(p) })), color };
}

/**
 * Who got into the server: SSH logins, sudo and su, account changes, and the
 * addresses behind failed SSH attempts, from the auth entries of the
 * journal. Hidden from users limited to some sites (the API answers 403).
 */
export function AuthCard({ serverId, range }: { serverId: string; range: string }) {
  const q = useQuery({
    queryKey: ["server-auth", serverId, range],
    queryFn: () => api.get<ServerAuth>(`/servers/${serverId}/auth?range=${range}`),
    refetchInterval: 60_000,
    retry: (n, err) => n < 2 && !(err instanceof ApiError && err.status === 403),
  });
  if (q.error instanceof ApiError && q.error.status === 403) return null;
  const d = q.data;
  const c = d?.counts ?? {};
  const failed = (c.ssh_failed ?? 0) + (c.sudo_failed ?? 0) + (c.su_failed ?? 0);
  const accounts = (["user_created", "user_deleted", "user_modified", "password_changed", "group_created", "group_deleted", "group_member_added", "group_member_removed"] as const).reduce(
    (n, k) => n + (c[k] ?? 0),
    0,
  );
  const h = d?.histogram ?? [];
  const nothing = d && h.length === 0;

  return (
    <Card className="mt-4">
      <CardHeader>
        <CardTitle>
          Auth
          {d && !nothing && (
            <span className="ml-2 text-sm font-normal text-muted-foreground">
              {(c.ssh_login ?? 0).toLocaleString()} SSH logins · {(c.sudo ?? 0).toLocaleString()} sudo ·{" "}
              <span className={failed > 0 ? "text-destructive" : undefined}>{failed.toLocaleString()} failed</span>
              {accounts > 0 && <> · {accounts} account changes</>}
            </span>
          )}
        </CardTitle>
        <div className="col-start-2 row-span-2 row-start-1 self-start justify-self-end">
          <Link to={authLogsLink(serverId, "", range)} className={buttonVariants({ variant: "outline", size: "sm" })}>
            <Search /> Search auth logs
          </Link>
        </div>
      </CardHeader>
      <CardContent>
        {q.isError ? (
          <p className="text-sm text-destructive">{q.error.message}</p>
        ) : !d ? (
          <p className="text-sm text-muted-foreground">Loading…</p>
        ) : nothing ? (
          <p className="text-sm text-muted-foreground">
            No auth log entries in this range. The agent reads the auth and authpriv entries of the systemd journal; it needs the systemd-journal group (install.sh adds it), and
            agents before this version don't send them.
          </p>
        ) : (
          <>
            <div className="grid gap-6 lg:grid-cols-2">
              <div>
                <h3 className="mb-2 text-xs font-medium text-muted-foreground">Events per bucket</h3>
                <TimeChart
                  range={range}
                  series={[
                    series(h, "failed", (p) => p.failed, "var(--destructive)"),
                    series(h, "logins", (p) => p.logins, "var(--chart-1)"),
                    series(h, "sudo", (p) => p.sudo, "var(--chart-2)"),
                  ].filter((s) => s.points.some((p) => p.v > 0))}
                  format={(v) => String(Math.round(v))}
                />
              </div>
              <div>
                <h3 className="mb-2 text-xs font-medium text-muted-foreground">Failed SSH attempts by address</h3>
                {d.failed_sources.length === 0 ? (
                  <p className="text-sm text-muted-foreground">None in this range.</p>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Address</TableHead>
                        <TableHead className="text-right">Attempts</TableHead>
                        <TableHead>Users tried</TableHead>
                        <TableHead className="text-right">Last</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {d.failed_sources.map((s) => (
                        <TableRow key={s.remote_addr}>
                          <TableCell className="font-mono text-xs">
                            <Link to={authLogsLink(serverId, `ip:${s.remote_addr}`, range)} className="hover:underline">
                              {s.remote_addr}
                            </Link>
                          </TableCell>
                          <TableCell className="text-right tabular-nums">{s.attempts.toLocaleString()}</TableCell>
                          <TableCell className="max-w-48 truncate text-xs text-muted-foreground" title={s.users.join(", ")}>
                            {s.users.join(", ")}
                          </TableCell>
                          <TableCell className="text-right text-xs text-muted-foreground">{ago(s.last_at)}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </div>
            </div>

            <h3 className="mt-6 mb-2 text-xs font-medium text-muted-foreground">Recent logins, sudo and account changes</h3>
            {d.events.length === 0 ? (
              <p className="text-sm text-muted-foreground">None in this range.</p>
            ) : (
              <Table>
                <TableBody>
                  {d.events.slice(0, 20).map((e) => (
                    <TableRow key={`${e.time}/${e.id}`} className={notable(e) ? "bg-chart-3/10" : undefined}>
                      <TableCell className="w-40 text-xs whitespace-nowrap text-muted-foreground tabular-nums" title={dateTime(e.time)}>
                        {ago(e.time)}
                      </TableCell>
                      <TableCell className="w-36">
                        <AuthEventBadge event={e.event} />
                      </TableCell>
                      <TableCell className="max-w-xl truncate font-mono text-xs" title={describeAuth(e)}>
                        {describeAuth(e)}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}
