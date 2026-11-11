// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { useQuery } from "@tanstack/react-query";
import { ExternalLink } from "lucide-react";
import { ErrorBox, Loading } from "@/components/layout";
import { SeverityBadge } from "@/components/status";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import { date, duration } from "@/lib/format";
import type { Exposure, VulnHistory } from "@/lib/types";

const reasonLabel: Record<NonNullable<Exposure["close_reason"]>, string> = {
  upgraded: "upgraded",
  removed: "package removed",
  withdrawn: "advisory withdrawn",
  site_gone: "site removed",
};

/** Vulnerabilities this site stopped being exposed to in the last 90 days, and how. */
export function VulnHistoryCard({ siteId }: { siteId: string }) {
  const q = useQuery({ queryKey: ["site-vuln-history", siteId], queryFn: () => api.get<VulnHistory>(`/sites/${siteId}/vulns/history`), refetchInterval: 60_000 });
  const closed = q.data?.exposures.filter((x) => x.closed_at) ?? [];

  return (
    <Card className="mt-4">
      <CardHeader>
        <CardTitle>Resolved in the last 90 days{q.data && ` (${closed.length})`}</CardTitle>
      </CardHeader>
      <CardContent>
        {q.isPending ? (
          <Loading rows={2} />
        ) : q.isError ? (
          <ErrorBox error={q.error} />
        ) : closed.length === 0 ? (
          <p className="text-sm text-muted-foreground">Nothing resolved in the last 90 days.</p>
        ) : (
          <div className="max-h-96 overflow-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Severity</TableHead>
                  <TableHead>Vulnerability</TableHead>
                  <TableHead>Package</TableHead>
                  <TableHead>Exposed</TableHead>
                  <TableHead>Resolved</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {closed.map((x) => (
                  <TableRow key={x.id}>
                    <TableCell>
                      <SeverityBadge severity={x.severity} />
                    </TableCell>
                    <TableCell>
                      <a href={x.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 font-medium hover:underline" title={x.summary}>
                        {x.vuln} <ExternalLink className="size-3" />
                      </a>
                    </TableCell>
                    <TableCell>
                      {x.package} <span className="text-muted-foreground">{x.version}</span>
                      {!x.direct && (
                        <Badge variant="outline" className="ml-1.5">
                          transitive
                        </Badge>
                      )}
                      {x.dev && (
                        <Badge variant="outline" className="ml-1.5">
                          dev
                        </Badge>
                      )}
                    </TableCell>
                    <TableCell
                      className="whitespace-nowrap text-muted-foreground tabular-nums"
                      title={x.backfilled ? `Already exposed on ${date(x.opened_at)}, when history recording began; the real start is unknown.` : `From ${date(x.opened_at)}`}
                    >
                      {x.backfilled && "≥ "}
                      {duration(x.opened_at, x.closed_at)}
                    </TableCell>
                    <TableCell className="whitespace-nowrap">
                      <div>{date(x.closed_at)}</div>
                      <div className="text-xs text-muted-foreground">{reasonLabel[x.close_reason!] ?? x.close_reason}</div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
