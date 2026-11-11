// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { useQuery } from "@tanstack/react-query";
import { Bell, Globe, HardDrive, Hourglass, ShieldAlert } from "lucide-react";
import { Link } from "react-router";
import { Empty, ErrorBox, Loading, PageHeader } from "@/components/layout";
import { Meter, ServerStatusBadge, SeverityBadge } from "@/components/status";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import { ago, span } from "@/lib/format";
import type { Overview } from "@/lib/types";
import { cn } from "@/lib/utils";

function Stat({
  to,
  icon: Icon,
  label,
  value,
  note,
  danger,
}: {
  to: string;
  icon: React.ComponentType<{ className?: string }>;
  label: string;
  value: React.ReactNode;
  note: React.ReactNode;
  danger?: boolean;
}) {
  return (
    <Link to={to} className="group">
      <Card className="h-full transition-shadow group-hover:shadow-md">
        <CardContent>
          <div className="flex items-center gap-2 text-sm text-muted-foreground">
            <Icon className="size-4" /> {label}
          </div>
          <div className={cn("mt-2 text-3xl font-semibold tabular-nums", danger && "text-destructive")}>{value}</div>
          <div className="mt-1 text-xs text-muted-foreground">{note}</div>
        </CardContent>
      </Card>
    </Link>
  );
}

export function OverviewPage() {
  const q = useQuery({ queryKey: ["overview"], queryFn: () => api.get<Overview>("/overview"), refetchInterval: 30_000 });
  if (q.isPending) return <Loading rows={8} />;
  if (q.isError) return <ErrorBox error={q.error} />;
  const o = q.data;
  const alerts = o.alerts.critical + o.alerts.warning;

  return (
    <>
      <PageHeader title="Overview" description="What's down, what's broken, and what's out of date, across the fleet." />
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <Stat
          to="/servers"
          icon={HardDrive}
          label="Servers"
          value={`${o.servers.online}/${o.servers.total}`}
          note={o.servers.silent > 0 ? `${o.servers.silent} silent` : o.servers.pending > 0 ? `${o.servers.pending} waiting to enroll` : "all reporting"}
          danger={o.servers.silent > 0}
        />
        <Stat
          to="/sites"
          icon={Globe}
          label="Sites"
          value={o.sites}
          note={o.uptime.total === 0 ? "no uptime checks yet" : o.uptime.down > 0 ? `${o.uptime.down} of ${o.uptime.total} down` : `${o.uptime.up} up`}
          danger={o.uptime.down > 0}
        />
        <Stat to="/alerts" icon={Bell} label="Open alerts" value={alerts} note={`${o.alerts.critical} critical, ${o.alerts.warning} warning`} danger={o.alerts.critical > 0} />
        <Stat
          to="/vulns"
          icon={ShieldAlert}
          label="Vulnerabilities"
          value={o.vulns.critical + o.vulns.high}
          note={
            <>
              <div>{`${o.vulns.critical} critical, in ${o.vulns.packages} package ${o.vulns.packages === 1 ? "version" : "versions"}`}</div>
              <div>
                {o.vulns.fixed_30d} fixed in 30 days
                {o.vulns.median_fix_seconds != null && ` · median ${span(o.vulns.median_fix_seconds)}`}
              </div>
            </>
          }
          danger={o.vulns.critical > 0}
        />
        <Stat to="/eol" icon={Hourglass} label="End of life" value={o.eol.ended} note={`${o.eol.soon} ending soon`} danger={o.eol.ended > 0} />
      </div>

      <div className="mt-6 grid gap-4 xl:grid-cols-5">
        <Card className="xl:col-span-3">
          <CardHeader>
            <CardTitle>Servers</CardTitle>
          </CardHeader>
          <CardContent>
            {o.server_list.length === 0 ? (
              <Empty icon={HardDrive}>
                <p>No servers yet.</p>
                <Link to="/settings" className="text-foreground underline">
                  Add your first server
                </Link>
              </Empty>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Name</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>CPU</TableHead>
                    <TableHead>Memory</TableHead>
                    <TableHead>Disk</TableHead>
                    <TableHead className="text-right">Sites</TableHead>
                    <TableHead className="text-right">Last report</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {o.server_list.map((s) => (
                    <TableRow key={s.id}>
                      <TableCell>
                        <Link to={`/servers/${s.id}`} className="font-medium hover:underline">
                          {s.name}
                        </Link>
                      </TableCell>
                      <TableCell>
                        <ServerStatusBadge status={s.status} />
                      </TableCell>
                      <TableCell>
                        <Meter value={s.cpu_pct} />
                      </TableCell>
                      <TableCell>
                        <Meter value={s.mem_pct} />
                      </TableCell>
                      <TableCell>
                        <Meter value={s.disk_pct} />
                      </TableCell>
                      <TableCell className="text-right tabular-nums">{s.sites}</TableCell>
                      <TableCell className="text-right text-muted-foreground">{ago(s.last_seen_at)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>

        <Card className="xl:col-span-2">
          <CardHeader>
            <CardTitle>Open alerts</CardTitle>
          </CardHeader>
          <CardContent>
            {o.open_alerts.length === 0 ? (
              <Empty icon={Bell}>Nothing is wrong right now.</Empty>
            ) : (
              <ul className="divide-y">
                {o.open_alerts.map((a) => (
                  <li key={a.id} className="flex items-start gap-3 py-2.5 first:pt-0 last:pb-0">
                    <SeverityBadge severity={a.severity} />
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-sm font-medium">{a.title}</div>
                      <div className="text-xs text-muted-foreground">{ago(a.opened_at)}</div>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      </div>
    </>
  );
}
