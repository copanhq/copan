// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { CheckBadge } from "@/components/status";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableRow } from "@/components/ui/table";
import { ago } from "@/lib/format";
import type { AppHealth } from "@/lib/types";
import { cn } from "@/lib/utils";

/** The app's own health, from its framework library: a badge and what it reported. */
export function AppHealthCard({ health, healthUrl }: { health: AppHealth | null; healthUrl?: string }) {
  if (!health && !healthUrl) return null;
  return (
    <Card className="mt-4">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          App health
          {health && <HealthBadge h={health} />}
        </CardTitle>
      </CardHeader>
      <CardContent>
        {!health ? (
          <p className="text-sm text-muted-foreground">
            Waiting for the first answer from <span className="font-mono text-xs">{healthUrl}</span>. The agent polls it every minute.
          </p>
        ) : (
          <>
            {health.error && <p className="mb-3 text-sm text-destructive">{health.error}</p>}
            <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-sm sm:grid-cols-4">
              <Fact label="Checked">
                {ago(health.checked_at)}
                {health.latency_ms != null && <span className="text-muted-foreground"> · {health.latency_ms} ms</span>}
              </Fact>
              {health.environment && <Fact label="Environment">{health.environment}</Fact>}
              {health.failed_jobs != null && <Fact label="Failed jobs">{health.failed_jobs}</Fact>}
              {health.queue_size != null && <Fact label="Queued jobs">{health.queue_size}</Fact>}
              {health.scheduler_last_run_at && <Fact label="Scheduler ran">{ago(health.scheduler_last_run_at)}</Fact>}
              {health.pending_migrations != null && <Fact label="Pending migrations">{health.pending_migrations}</Fact>}
              <Fact label="Debug mode">
                <span className={cn(health.debug && "font-medium text-destructive")}>{health.debug ? "on" : "off"}</span>
              </Fact>
            </dl>
            {health.checks.length > 0 && (
              <Table className="mt-3">
                <TableBody>
                  {health.checks.map((c) => (
                    <TableRow key={c.name}>
                      <TableCell className="font-medium">{c.name}</TableCell>
                      <TableCell>
                        <CheckBadge status={c.status} label={c.status} />
                      </TableCell>
                      <TableCell className="max-w-96 truncate text-muted-foreground" title={c.message}>
                        {c.message}
                      </TableCell>
                      <TableCell className="text-right text-muted-foreground tabular-nums">{c.duration_ms != null && `${c.duration_ms} ms`}</TableCell>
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

function HealthBadge({ h }: { h: AppHealth }) {
  if (h.stale) return <CheckBadge status="unknown" label={`stale since ${ago(h.checked_at)}`} />;
  if (h.status === "unreachable") return <CheckBadge status="fail" label="unreachable" />;
  return <CheckBadge status={h.status} label={h.status === "ok" ? "healthy" : h.status === "warn" ? "degraded" : "failing"} />;
}

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}
