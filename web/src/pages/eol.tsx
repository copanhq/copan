// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { useQuery } from "@tanstack/react-query";
import { Hourglass } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { Empty, ErrorBox, Loading, PageHeader } from "@/components/layout";
import { EOLBadge } from "@/components/status";
import { Card, CardContent } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import { date } from "@/lib/format";
import type { EOLRow, EOLStatus } from "@/lib/types";

const rank: Record<EOLStatus, number> = { eol: 0, soon: 1, unknown: 2, supported: 3 };

export function EOLPage() {
  const [all, setAll] = useState(false);
  const q = useQuery({ queryKey: ["eol"], queryFn: () => api.get<EOLRow[]>("/eol") });
  const rows = (q.data ?? [])
    .flatMap((r) => r.components.map((c) => ({ ...r, c })))
    .filter((r) => all || r.c.status !== "supported")
    .sort((a, b) => rank[a.c.status] - rank[b.c.status] || (a.c.eol_from ?? "").localeCompare(b.c.eol_from ?? ""));

  return (
    <>
      <PageHeader
        title="End of life"
        description="Runtimes, frameworks and operating systems against endoflife.date."
        actions={
          <div className="flex items-center gap-2">
            <Switch id="all-eol" checked={all} onCheckedChange={setAll} />
            <Label htmlFor="all-eol">Show supported</Label>
          </div>
        }
      />
      {q.isPending ? (
        <Loading rows={8} />
      ) : q.isError ? (
        <ErrorBox error={q.error} />
      ) : rows.length === 0 ? (
        <Empty icon={Hourglass}>Nothing is end-of-life or ending soon.</Empty>
      ) : (
        <Card>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Status</TableHead>
                  <TableHead>Component</TableHead>
                  <TableHead>Where</TableHead>
                  <TableHead>Server</TableHead>
                  <TableHead>End of life</TableHead>
                  <TableHead>Latest</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((r, i) => (
                  <TableRow key={i}>
                    <TableCell>
                      <EOLBadge status={r.c.status} />
                    </TableCell>
                    <TableCell className="font-medium">
                      {r.c.product} {r.c.version}
                      {r.c.package && (
                        <div className="text-xs font-normal text-muted-foreground" title="Distro package: security fixes are backported; no alert while the OS is supported">
                          {r.c.package}
                        </div>
                      )}
                    </TableCell>
                    <TableCell>
                      {r.site_id ? (
                        <Link to={`/sites/${r.site_id}`} className="hover:underline">
                          {r.site}
                        </Link>
                      ) : (
                        <span className="text-muted-foreground">{r.c.product.startsWith("OpenSSL") ? "TLS library" : "operating system"}</span>
                      )}
                    </TableCell>
                    <TableCell>
                      <Link to={`/servers/${r.server_id}`} className="text-muted-foreground hover:underline">
                        {r.server_name}
                      </Link>
                    </TableCell>
                    <TableCell className="text-muted-foreground">{date(r.c.eol_from)}</TableCell>
                    <TableCell className="text-muted-foreground tabular-nums">{r.c.latest || "—"}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
    </>
  );
}
