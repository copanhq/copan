// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { useInfiniteQuery } from "@tanstack/react-query";
import { ArrowRight, Minus, Plus } from "lucide-react";
import { useState } from "react";
import { ErrorBox, Loading } from "@/components/layout";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import { ago, dateTime } from "@/lib/format";
import type { Deploy, DeployPage, PackageChange } from "@/lib/types";

/** Deploys of a site, newest first: which packages each one bumped, added and removed. */
export function DeploysCard({ siteId }: { siteId: string }) {
  const q = useInfiniteQuery({
    queryKey: ["site-deploys", siteId],
    queryFn: ({ pageParam }) => api.get<DeployPage>(`/sites/${siteId}/deploys${pageParam ? `?before=${pageParam}` : ""}`),
    initialPageParam: 0,
    getNextPageParam: (last) => last.next_before ?? undefined,
    refetchInterval: 60_000,
  });
  const deploys = q.data?.pages.flatMap((p) => p.deploys) ?? [];

  return (
    <Card className="mt-4">
      <CardHeader>
        <CardTitle>Deploys</CardTitle>
      </CardHeader>
      <CardContent>
        {q.isPending ? (
          <Loading rows={2} />
        ) : q.isError ? (
          <ErrorBox error={q.error} />
        ) : deploys.length === 0 ? (
          <p className="text-sm text-muted-foreground">No deploys detected yet. A deploy is a lock file change between two inventories.</p>
        ) : (
          <div className="divide-y">
            {deploys.map((d) => (
              <DeployEntry key={d.id} d={d} />
            ))}
          </div>
        )}
        {q.hasNextPage && (
          <Button variant="outline" size="sm" className="mt-3" disabled={q.isFetchingNextPage} onClick={() => q.fetchNextPage()}>
            {q.isFetchingNextPage ? "Loading…" : "Older deploys"}
          </Button>
        )}
      </CardContent>
    </Card>
  );
}

type Row = { kind: "bumped" | "added" | "removed"; c: PackageChange };

function DeployEntry({ d }: { d: Deploy }) {
  const [showTransitive, setShowTransitive] = useState(false);
  const rows: Row[] = [
    ...d.bumped.map((c) => ({ kind: "bumped" as const, c })),
    ...d.added.map((c) => ({ kind: "added" as const, c })),
    ...d.removed.map((c) => ({ kind: "removed" as const, c })),
  ];
  const direct = rows.filter((r) => r.c.direct);
  const transitive = rows.filter((r) => !r.c.direct);
  const summary = [
    d.bumped.length > 0 && `${d.bumped.length} upgraded`,
    d.added.length > 0 && `${d.added.length} added`,
    d.removed.length > 0 && `${d.removed.length} removed`,
  ].filter(Boolean);

  return (
    <div className="py-3 first:pt-0 last:pb-0">
      <div className="flex items-baseline justify-between gap-2 text-sm">
        <span className="font-medium" title={`${d.old_hash} → ${d.new_hash}`}>
          {dateTime(d.detected_at)}
        </span>
        <span className="text-muted-foreground">
          {summary.length > 0 ? summary.join(" · ") : "no package changes recorded"} · {ago(d.detected_at)}
        </span>
      </div>
      {direct.length > 0 && <ChangeList rows={direct} />}
      {transitive.length > 0 &&
        (showTransitive ? (
          <ChangeList rows={transitive} />
        ) : (
          <Button variant="link" size="xs" className="mt-1 px-0" onClick={() => setShowTransitive(true)}>
            {transitive.length} transitive {transitive.length === 1 ? "change" : "changes"}
          </Button>
        ))}
    </div>
  );
}

function ChangeList({ rows }: { rows: Row[] }) {
  return (
    <ul className="mt-1.5 space-y-0.5 text-sm">
      {rows.map(({ kind, c }) => (
        <li key={`${kind}:${c.ecosystem}:${c.name}:${c.from ?? ""}:${c.to ?? ""}`} className="flex items-center gap-1.5">
          {kind === "added" ? <Plus className="size-3.5 text-muted-foreground" /> : kind === "removed" ? <Minus className="size-3.5 text-muted-foreground" /> : <ArrowRight className="size-3.5 text-muted-foreground" />}
          <span className={kind === "removed" ? "text-muted-foreground line-through" : undefined}>{c.name}</span>
          <span className="tabular-nums text-muted-foreground">{kind === "bumped" ? `${c.from} → ${c.to}` : (c.to ?? c.from)}</span>
          <span className="text-xs text-muted-foreground">{c.ecosystem}</span>
          {c.dev && <Badge variant="outline">dev</Badge>}
        </li>
      ))}
    </ul>
  );
}
