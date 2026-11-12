// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { useQuery } from "@tanstack/react-query";
import { CircleCheck } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { Empty, ErrorBox, Loading, PageHeader } from "@/components/layout";
import { UpdateBadge, Upgrade } from "@/components/update";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { OutdatedPackage } from "@/lib/types";

/** Direct dependencies behind their latest release, across the fleet. */
export function OutdatedPage() {
  const [dev, setDev] = useState(false);
  const q = useQuery({ queryKey: ["outdated", dev], queryFn: () => api.get<OutdatedPackage[]>(`/outdated${dev ? "?dev=1" : ""}`) });

  return (
    <>
      <PageHeader
        title="Outdated packages"
        description="Direct dependencies behind their latest release on Packagist, npm or PyPI, looked up daily."
        actions={
          <div className="flex items-center gap-2">
            <Switch id="dev-deps" checked={dev} onCheckedChange={setDev} />
            <Label htmlFor="dev-deps">Include dev dependencies</Label>
          </div>
        }
      />
      {q.isPending ? (
        <Loading rows={8} />
      ) : q.isError ? (
        <ErrorBox error={q.error} />
      ) : q.data.length === 0 ? (
        <Empty icon={CircleCheck}>Every direct dependency is on its latest release, or hasn't been looked up yet.</Empty>
      ) : (
        <Card>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Package</TableHead>
                  <TableHead>Latest</TableHead>
                  <TableHead>Behind</TableHead>
                  <TableHead>Sites</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {q.data.map((p) => (
                  <TableRow key={p.ecosystem + p.name} className="align-top">
                    <TableCell>
                      <div className="font-medium">{p.name}</div>
                      <div className="text-xs text-muted-foreground">{p.ecosystem}</div>
                    </TableCell>
                    <TableCell className="tabular-nums">{p.latest}</TableCell>
                    <TableCell className="whitespace-nowrap">
                      <div>
                        {p.sites.length} of {p.using} {p.using === 1 ? "site" : "sites"}
                      </div>
                      <div className="mt-1 flex gap-1">
                        {p.major > 0 && <Badge variant="outline" className="border-destructive/40 text-destructive">{p.major} major</Badge>}
                        {p.minor > 0 && <Badge variant="outline" className="border-warn/50 text-warn">{p.minor} minor</Badge>}
                        {p.patch > 0 && <Badge variant="outline">{p.patch} patch</Badge>}
                      </div>
                    </TableCell>
                    <TableCell className="whitespace-normal">
                      {p.sites.slice(0, 8).map((s) => (
                        <div key={s.site_id} className="flex flex-wrap items-center gap-1.5 text-sm">
                          <Link to={`/sites/${s.site_id}`} className="hover:underline">
                            {s.site}
                          </Link>
                          <span className="tabular-nums text-muted-foreground">{s.version}</span>
                          <Upgrade version={s.version} sameMajor={s.latest_same_major} latest={s.latest} />
                          <UpdateBadge kind={s.update} />
                          {s.dev && <Badge variant="outline">dev</Badge>}
                        </div>
                      ))}
                      {p.sites.length > 8 && <div className="text-xs text-muted-foreground">and {p.sites.length - 8} more</div>}
                    </TableCell>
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
