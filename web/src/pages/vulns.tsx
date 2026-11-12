// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { useMutation, useQuery } from "@tanstack/react-query";
import { BellOff, ExternalLink, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { toast } from "sonner";
import { Empty, ErrorBox, Loading, NativeSelect, PageHeader, useMe } from "@/components/layout";
import { MuteDialog } from "@/components/mutes";
import { SeverityBadge } from "@/components/status";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import { muteLabel, useInvalidateVulns } from "@/lib/mutes";
import type { VulnGroup } from "@/lib/types";
import { cn } from "@/lib/utils";

export function VulnsPage() {
  const [severity, setSeverity] = useState("high");
  const [all, setAll] = useState(false);
  const [showMuted, setShowMuted] = useState(false);
  const q = useQuery({
    queryKey: ["vulns", severity, all, showMuted],
    queryFn: () => api.get<VulnGroup[]>(`/vulns?severity=${severity}${all ? "&all=1" : ""}${showMuted ? "&muted=include" : ""}`),
  });
  const isAdmin = useMe().data?.role === "admin";
  const [muting, setMuting] = useState<VulnGroup | null>(null);
  const invalidate = useInvalidateVulns();
  const unmute = useMutation({
    mutationFn: (id: number) => api.del(`/mutes/${id}`),
    onSuccess: () => {
      toast.success("Unmuted");
      invalidate();
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const active = q.data?.filter((v) => v.sites.some((s) => !s.muted)).length;

  return (
    <>
      <PageHeader
        title="Vulnerabilities"
        description={q.data ? `${active} across the fleet, from OSV.dev${showMuted && q.data.length > (active ?? 0) ? `, plus ${q.data.length - (active ?? 0)} muted` : ""}` : "Across the fleet, from OSV.dev"}
        actions={
          <>
            <div className="flex items-center gap-2">
              <Switch id="all-deps" checked={all} onCheckedChange={setAll} />
              <Label htmlFor="all-deps">Include transitive and dev</Label>
            </div>
            <div className="flex items-center gap-2">
              <Switch id="show-muted" checked={showMuted} onCheckedChange={setShowMuted} />
              <Label htmlFor="show-muted">Show muted</Label>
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
                  {isAdmin && <TableHead />}
                </TableRow>
              </TableHeader>
              <TableBody>
                {q.data.map((v) => {
                  const pkgs = [...new Set(v.sites.map((s) => `${s.package} ${s.version}`))];
                  const fixed = [...new Set(v.sites.flatMap((s) => s.fixed_in ?? []))];
                  const sites = [...new Map(v.sites.map((s) => [s.site_id, s])).values()];
                  const unmuted = sites.filter((s) => !s.muted);
                  const fleetMute = sites.find((s) => s.muted?.fleet)?.muted;
                  return (
                    <TableRow key={v.id} className={cn("align-top", unmuted.length === 0 && "opacity-60")}>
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
                        {fleetMute && (
                          <div className="mb-1 flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
                            <Badge variant="outline">muted</Badge> {muteLabel(fleetMute)}
                            {isAdmin && <UnmuteButton onClick={() => unmute.mutate(fleetMute.id)} disabled={unmute.isPending} />}
                          </div>
                        )}
                        {sites.slice(0, 6).map((s) => (
                          <div key={s.site_id} className={cn(s.muted && "text-muted-foreground")}>
                            <Link to={`/sites/${s.site_id}`} className="hover:underline">
                              {s.site}
                            </Link>
                            {s.muted && !s.muted.fleet && (
                              <span className="ml-1.5 text-xs" title={muteLabel(s.muted)}>
                                muted
                                {isAdmin && <UnmuteButton onClick={() => unmute.mutate(s.muted!.id)} disabled={unmute.isPending} />}
                              </span>
                            )}
                          </div>
                        ))}
                        {sites.length > 6 && <div className="text-xs text-muted-foreground">and {sites.length - 6} more</div>}
                      </TableCell>
                      {isAdmin && (
                        <TableCell className="text-right">
                          {unmuted.length > 0 && (
                            <Button variant="ghost" size="sm" onClick={() => setMuting(v)} title={`Mute ${v.display}`}>
                              <BellOff /> Mute
                            </Button>
                          )}
                        </TableCell>
                      )}
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
      {muting && (
        <MuteDialog
          vuln={muting.display}
          sites={[...new Map(muting.sites.filter((s) => !s.muted).map((s) => [s.site_id, { site_id: s.site_id, site: s.site }])).values()]}
          open
          onOpenChange={(o) => !o && setMuting(null)}
        />
      )}
    </>
  );
}

function UnmuteButton({ onClick, disabled }: { onClick: () => void; disabled: boolean }) {
  return (
    <Button variant="link" size="xs" className="ml-1 h-auto px-0" onClick={onClick} disabled={disabled}>
      unmute
    </Button>
  );
}
