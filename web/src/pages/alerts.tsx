// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { useQuery } from "@tanstack/react-query";
import { Bell } from "lucide-react";
import { useState } from "react";
import { Empty, ErrorBox, Loading, NativeSelect, PageHeader } from "@/components/layout";
import { SeverityBadge } from "@/components/status";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { api } from "@/lib/api";
import { ago, dateTime, duration } from "@/lib/format";
import type { Alert } from "@/lib/types";

export function AlertsPage() {
  const [state, setState] = useState("open");
  const q = useQuery({ queryKey: ["alerts", state], queryFn: () => api.get<Alert[]>(`/alerts?state=${state}`), refetchInterval: 30_000 });
  return (
    <>
      <PageHeader
        title="Alerts"
        description="One alert per problem; it resolves when the problem is gone."
        actions={
          <NativeSelect
            aria-label="Alert state"
            value={state}
            onChange={setState}
            options={[
              { value: "open", label: "Open" },
              { value: "resolved", label: "Resolved" },
              { value: "all", label: "All" },
            ]}
          />
        }
      />
      {q.isPending ? (
        <Loading rows={6} />
      ) : q.isError ? (
        <ErrorBox error={q.error} />
      ) : q.data.length === 0 ? (
        <Empty icon={Bell}>{state === "open" ? "Nothing is wrong right now." : "No alerts here."}</Empty>
      ) : (
        <div className="space-y-2">
          {q.data.map((a) => (
            <Card key={a.id} size="sm">
              <CardContent>
                <div className="flex items-start gap-3">
                  {a.state === "open" ? <SeverityBadge severity={a.severity} /> : <Badge variant="outline">resolved</Badge>}
                  <div className="min-w-0 flex-1">
                    <div className="font-medium">{a.title}</div>
                    {a.detail && <pre className="mt-1 font-sans text-sm whitespace-pre-wrap text-muted-foreground">{a.detail}</pre>}
                    <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
                      <span title={dateTime(a.opened_at)}>opened {ago(a.opened_at)}</span>
                      {a.resolved_at && <span>resolved after {duration(a.opened_at, a.resolved_at)}</span>}
                      {a.deliveries.map((d, i) => (
                        <span key={i} title={d.error} className={d.status === "failed" ? "text-destructive" : ""}>
                          {d.channel}: {d.event} {d.status}
                        </span>
                      ))}
                    </div>
                  </div>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}
    </>
  );
}
