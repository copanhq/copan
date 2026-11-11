// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Check, Server } from "lucide-react";
import { toast } from "sonner";
import { useMe } from "@/components/layout";
import { CheckBadge } from "@/components/status";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import { ago, dateTime } from "@/lib/format";
import type { DNSView } from "@/lib/types";
import { cn } from "@/lib/utils";

const setOrder = ["NS", "CNAME", "A", "AAAA", "MX", "SPF", "DMARC", "CAA"];
const dnsLabel = { ok: "ok", fail: "broken", warn: "warn" } as const;

/** DNS records per checked name, what changed since they were approved, and the controls to accept it. */
export function DNSCard({ views, siteId }: { views: DNSView[]; siteId: string }) {
  if (views.length === 0) return null;
  const changed = views.filter((v) => v.changes.length > 0).length;
  return (
    <Card className="mt-4">
      <CardHeader>
        <CardTitle>
          DNS{" "}
          {changed > 0 && (
            <span className="ml-1 text-sm font-normal text-warn">
              {changed} changed since approved
            </span>
          )}
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-5">
        {views.map((v) => (
          <DNSEntry key={v.check_id} v={v} siteId={siteId} />
        ))}
      </CardContent>
    </Card>
  );
}

function DNSEntry({ v, siteId }: { v: DNSView; siteId: string }) {
  const me = useMe();
  const admin = me.data?.role === "admin";
  const qc = useQueryClient();
  const refresh = () => qc.invalidateQueries({ queryKey: ["site", siteId] });
  const accept = useMutation({
    mutationFn: () => api.post<DNSView>(`/checks/${v.check_id}/dns/accept`),
    onSuccess: () => {
      toast.success(`DNS for ${v.target} approved`);
      refresh();
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const ignore = useMutation({
    mutationFn: (on: boolean) => api.patch<DNSView>(`/checks/${v.check_id}/dns`, { ignore_addresses: on }),
    onSuccess: refresh,
    onError: (e: Error) => toast.error(e.message),
  });

  const current = v.records ?? {};
  const approved = v.approved ?? {};
  const sets = setOrder.filter((s) => (current[s]?.length ?? 0) > 0 || (approved[s]?.length ?? 0) > 0);
  const changedSets = new Set(v.changes.map((c) => c.set));

  return (
    <div className="rounded-lg border p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">{v.target}</span>
        <span className="text-xs text-muted-foreground">{v.type === "dns_zone" ? "zone" : "hostname"}</span>
        <CheckBadge status={v.status} label={dnsLabel[v.status as keyof typeof dnsLabel]} />
        <span className="ml-auto text-xs text-muted-foreground" title={dateTime(v.checked_at)}>
          checked {ago(v.checked_at)}
        </span>
      </div>
      {v.status !== "ok" && v.message && <p className="mt-1 text-sm text-muted-foreground">{v.message}</p>}

      {sets.length > 0 && (
        <dl className="mt-2 grid grid-cols-[4.5rem_1fr] gap-x-3 gap-y-1 text-sm">
          {sets.map((set) => {
            const now = current[set] ?? [];
            const was = approved[set] ?? [];
            const removed = was.filter((x) => !now.includes(x));
            const ignored = v.ignore_addresses && (set === "A" || set === "AAAA");
            return (
              <div key={set} className="contents">
                <dt className={cn("font-mono text-xs leading-5 text-muted-foreground", changedSets.has(set) && "font-semibold text-warn")}>{set}</dt>
                <dd className="min-w-0 space-y-0.5 font-mono text-xs leading-5">
                  {now.map((x) => (
                    <div key={x} className={cn("flex items-center gap-1.5 break-all", !was.includes(x) && !ignored && "text-ok")}>
                      {!was.includes(x) && !ignored && <span title="not in the approved records">+</span>}
                      {x}
                      {v.hosting_addrs.includes(x) && (
                        <span className="inline-flex items-center gap-0.5 font-sans text-[11px] text-muted-foreground" title="an address of the server hosting this site">
                          <Server className="size-3" /> this server
                        </span>
                      )}
                    </div>
                  ))}
                  {!ignored &&
                    removed.map((x) => (
                      <div key={x} className="flex items-center gap-1.5 break-all text-destructive" title="approved, but gone now">
                        <span className="line-through">− {x}</span>
                        {v.hosting_addrs.includes(x) && (
                          <span className="inline-flex items-center gap-0.5 font-sans text-[11px] text-muted-foreground" title="an address of the server hosting this site">
                            <Server className="size-3" /> this server
                          </span>
                        )}
                      </div>
                    ))}
                  {ignored && <span className="font-sans text-[11px] text-muted-foreground">changes ignored</span>}
                </dd>
              </div>
            );
          })}
        </dl>
      )}

      <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2 text-xs text-muted-foreground">
        {v.approved_at ? (
          <span title={dateTime(v.approved_at)}>
            approved {ago(v.approved_at)} by {v.approved_by || "the first check"}
          </span>
        ) : (
          <span>not approved yet: the first complete check is approved automatically</span>
        )}
        {admin && v.type === "dns" && v.approved_at && (
          <span className="flex items-center gap-1.5">
            <Switch id={`ign-${v.check_id}`} size="sm" checked={v.ignore_addresses} disabled={ignore.isPending} onCheckedChange={(on) => ignore.mutate(on)} />
            <Label htmlFor={`ign-${v.check_id}`} className="text-xs font-normal">
              Ignore address changes (load balancer, CDN)
            </Label>
          </span>
        )}
        {admin && v.changes.length > 0 && (
          <Button size="sm" className="ml-auto" disabled={accept.isPending} onClick={() => accept.mutate()}>
            <Check /> Accept change
          </Button>
        )}
      </div>
    </div>
  );
}
