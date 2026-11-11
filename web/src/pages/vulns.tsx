// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { useQuery } from "@tanstack/react-query";
import { ExternalLink, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { Empty, ErrorBox, Loading, NativeSelect, PageHeader } from "@/components/layout";
import { SeverityBadge } from "@/components/status";
import { Card, CardContent } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { VulnGroup } from "@/lib/types";

export function VulnsPage() {
  const [severity, setSeverity] = useState("high");
  const [all, setAll] = useState(false);
  const q = useQuery({ queryKey: ["vulns", severity, all], queryFn: () => api.get<VulnGroup[]>(`/vulns?severity=${severity}${all ? "&all=1" : ""}`) });

  return (
    <>
      <PageHeader
        title="Vulnerabilities"
        description={q.data ? `${q.data.length} across the fleet, from OSV.dev` : "Across the fleet, from OSV.dev"}
        actions={
          <>
            <div className="flex items-center gap-2">
              <Switch id="all-deps" checked={all} onCheckedChange={setAll} />
              <Label htmlFor="all-deps">Include transitive and dev</Label>
            </div>
            <NativeSelect
              aria-label="Lowest severity"
              value={severity}
              onChange={setSeverity}
              options={[
                { value: "critical", label: "Critical only" },
                { value: "high", label: "High and above" },
                { value: "medium", label: "Medium and above" },
                { value: "unknown", label: "All severities" },
              ]}
            />
          </>
        }
      />
      {q.isPending ? (
        <Loading rows={8} />
      ) : q.isError ? (
        <ErrorBox error={q.error} />
      ) : q.data.length === 0 ? (
        <Empty icon={ShieldCheck}>No vulnerabilities at this level. Packages are checked against OSV.dev hourly.</Empty>
      ) : (
        <Card>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Severity</TableHead>
                  <TableHead className="text-right">Score</TableHead>
                  <TableHead>Vulnerability</TableHead>
                  <TableHead>Package</TableHead>
                  <TableHead>Fixed in</TableHead>
                  <TableHead>Sites</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {q.data.map((v) => {
                  const pkgs = [...new Set(v.sites.map((s) => `${s.package} ${s.version}`))];
                  const fixed = [...new Set(v.sites.flatMap((s) => s.fixed_in ?? []))];
                  const sites = [...new Map(v.sites.map((s) => [s.site_id, s])).values()];
                  return (
                    <TableRow key={v.id} className="align-top">
                      <TableCell>
                        <SeverityBadge severity={v.severity} />
                      </TableCell>
                      <TableCell className="text-right tabular-nums">{v.has_score ? v.score.toFixed(1) : "—"}</TableCell>
                      <TableCell className="max-w-md whitespace-normal">
                        <a href={v.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 font-medium hover:underline">
                          {v.display} <ExternalLink className="size-3" />
                        </a>
                        <div className="text-xs text-muted-foreground">{v.summary}</div>
                      </TableCell>
                      <TableCell className="whitespace-normal">
                        {pkgs.map((p) => (
                          <div key={p}>{p}</div>
                        ))}
                      </TableCell>
                      <TableCell className="max-w-40 whitespace-normal text-xs text-muted-foreground">{fixed.join(", ") || "—"}</TableCell>
                      <TableCell className="whitespace-normal">
                        {sites.slice(0, 6).map((s) => (
                          <div key={s.site_id}>
                            <Link to={`/sites/${s.site_id}`} className="hover:underline">
                              {s.site}
                            </Link>
                          </div>
                        ))}
                        {sites.length > 6 && <div className="text-xs text-muted-foreground">and {sites.length - 6} more</div>}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
    </>
  );
}
