// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { useQuery } from "@tanstack/react-query";
import { ExternalLink, FileDown, Globe, ScrollText } from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useParams } from "react-router";
import { TimeChart } from "@/components/charts";
import { AppHealthCard } from "@/components/apphealth";
import { DeploysCard } from "@/components/deploys";
import { DNSCard } from "@/components/dns";
import { logsLink } from "@/components/nginx";
import { UpdateBadge, Upgrade } from "@/components/update";
import { VulnHistoryCard } from "@/components/vulnhistory";
import { Empty, ErrorBox, Loading, PageHeader, RangePicker } from "@/components/layout";
import { CheckBadge, EOLBadge, SeverityBadge, WafBadge } from "@/components/status";
import { Badge } from "@/components/ui/badge";
import { buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import { ago, date, dateTime, runtimeLabel, stackLabel, wafMode } from "@/lib/format";
import type { Check, CheckRuns, SiteDetail, SiteRow } from "@/lib/types";

export function SitesPage() {
  const q = useQuery({ queryKey: ["sites"], queryFn: () => api.get<SiteRow[]>("/sites"), refetchInterval: 60_000 });
  const [filter, setFilter] = useState("");
  const rows = useMemo(() => {
    const f = filter.trim().toLowerCase();
    if (!f || !q.data) return q.data ?? [];
    return q.data.filter((s) => [s.name, s.server_name, s.stack, s.path, ...s.domains].some((v) => v.toLowerCase().includes(f)));
  }, [q.data, filter]);

  if (q.isPending) return <Loading rows={8} />;
  if (q.isError) return <ErrorBox error={q.error} />;
  return (
    <>
      <PageHeader
        title="Sites"
        description={`${q.data.length} live sites`}
        actions={<Input placeholder="Filter by domain, server, stack…" value={filter} onChange={(e) => setFilter(e.target.value)} className="w-64 bg-card" aria-label="Filter sites" />}
      />
      {rows.length === 0 ? (
        <Empty icon={Globe}>{q.data.length === 0 ? "No sites yet. They appear once agents report." : "No site matches that filter."}</Empty>
      ) : (
        <Card>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Site</TableHead>
                  <TableHead>Server</TableHead>
                  <TableHead>Stack</TableHead>
                  <TableHead>Runtime</TableHead>
                  <TableHead>Uptime</TableHead>
                  <TableHead>SSL</TableHead>
                  <TableHead>Vulnerabilities</TableHead>
                  <TableHead>Support</TableHead>
                  <TableHead>WAF</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((s) => (
                  <TableRow key={s.id}>
                    <TableCell>
                      <Link to={`/sites/${s.id}`} className="font-medium hover:underline">
                        {s.name}
                      </Link>
                    </TableCell>
                    <TableCell>
                      <Link to={`/servers/${s.server_id}`} className="text-muted-foreground hover:underline">
                        {s.server_name}
                      </Link>
                    </TableCell>
                    <TableCell>
                      {stackLabel[s.stack] ?? s.stack} <span className="text-muted-foreground">{s.framework_version}</span>
                    </TableCell>
                    <TableCell className="text-muted-foreground">{runtimeLabel(s.runtime) || "—"}</TableCell>
                    <TableCell>
                      <CheckBadge status={s.uptime} />
                    </TableCell>
                    <TableCell>
                      <CheckBadge status={s.ssl} label={s.ssl === "ok" ? "valid" : s.ssl === "fail" ? "invalid" : undefined} />
                    </TableCell>
                    <TableCell className="tabular-nums">
                      <VulnCounts critical={s.critical} high={s.high} total={s.vulns} />
                    </TableCell>
                    <TableCell>
                      <EOLBadge status={s.eol} />
                    </TableCell>
                    <TableCell>
                      <WafBadge mode={s.waf} />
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

// Critical and high count direct production dependencies, the ones that alert;
// "other" is the rest of what the site page lists.
function VulnCounts({ critical, high, total }: { critical: number; high: number; total: number }) {
  const other = total - critical - high;
  if (total === 0) return <span className="text-muted-foreground">0</span>;
  return (
    <span>
      {critical > 0 && <span className="font-semibold text-destructive">{critical} critical</span>}
      {critical > 0 && high > 0 && ", "}
      {high > 0 && <span>{high} high</span>}
      {other > 0 && (
        <span className="text-muted-foreground" title="Medium, low or unscored, or in transitive or dev dependencies">
          {critical + high > 0 ? " + " : ""}
          {other} other
        </span>
      )}
    </span>
  );
}

function UptimeChart({ check }: { check: Check }) {
  const [range, setRange] = useState("24h");
  const q = useQuery({ queryKey: ["check-runs", check.id, range], queryFn: () => api.get<CheckRuns>(`/checks/${check.id}/runs?range=${range}`), refetchInterval: 60_000 });
  const points = (q.data?.points ?? []).flatMap((p) => (p.latency_ms == null ? [] : [{ t: p.t, v: p.latency_ms }]));
  const runs = q.data?.points.reduce((n, p) => n + p.runs, 0) ?? 0;
  const fails = q.data?.points.reduce((n, p) => n + p.fails, 0) ?? 0;
  return (
    <Card className="mt-4">
      <CardHeader>
        <CardTitle>
          Response time: {check.target}
          {runs > 0 && <span className="ml-2 text-sm font-normal text-muted-foreground">{(((runs - fails) / runs) * 100).toFixed(2)}% up</span>}
        </CardTitle>
        <div className="col-start-2 row-span-2 row-start-1 self-start justify-self-end">
          <RangePicker value={range} onChange={setRange} />
        </div>
      </CardHeader>
      <CardContent>
        <TimeChart range={range} unit={" ms"} series={points.length ? [{ key: "response", points }] : []} />
      </CardContent>
    </Card>
  );
}

const checkName = { uptime: "Uptime", ssl: "SSL certificate", domain: "Domain", dns: "DNS", dns_zone: "DNS zone" } as const;

export function SitePage() {
  const { id } = useParams();
  const q = useQuery({ queryKey: ["site", id], queryFn: () => api.get<SiteDetail>(`/sites/${id}`), refetchInterval: 60_000 });
  const [pkgFilter, setPkgFilter] = useState("");
  const [outdatedOnly, setOutdatedOnly] = useState(false);
  const [showDev, setShowDev] = useState(false);
  if (q.isPending) return <Loading rows={8} />;
  if (q.isError) return <ErrorBox error={q.error} />;
  const { site: s, checks, dns, packages, vulns, eol, detail, gone_at, app_health } = q.data;
  const uptime = checks.find((c) => c.type === "uptime");
  const f = pkgFilter.trim().toLowerCase();
  const updateRank = { major: 3, minor: 2, patch: 1, "": 0 };
  const outdatedCount = packages.filter((p) => p.update).length;
  const devVulnCount = vulns.filter((v) => v.dev).length;
  const shownVulns = showDev ? vulns : vulns.filter((v) => !v.dev);
  const shownPkgs = packages
    .filter((p) => (!f || p.name.toLowerCase().includes(f)) && (!outdatedOnly || p.update))
    .sort((a, b) => b.vulns - a.vulns || updateRank[b.update ?? ""] - updateRank[a.update ?? ""] || Number(b.direct) - Number(a.direct) || a.name.localeCompare(b.name));

  return (
    <>
      <PageHeader
        title={s.name}
        description={
          <span>
            {stackLabel[s.stack] ?? s.stack} {s.framework_version} on{" "}
            <Link to={`/servers/${s.server_id}`} className="underline">
              {s.server_name}
            </Link>
            {s.path && <span className="ml-2 font-mono text-xs">{s.path}</span>}
            {gone_at && <span className="ml-2 text-destructive">removed {date(gone_at)}</span>}
          </span>
        }
        actions={
          <>
            {s.domains.length > 0 && (
              <Link
                to={logsLink(s.server_id, `host:${s.domains.join(",")}`)}
                className={buttonVariants({ variant: "outline", size: "sm" })}
                title="This site's lines in the server's nginx logs; traffic charts are on the server page"
              >
                <ScrollText /> Nginx logs
              </Link>
            )}
            {packages.length > 0 && (
              <a href={`/api/sites/${s.id}/sbom`} download className={buttonVariants({ variant: "outline", size: "sm" })} title="The site's packages as a CycloneDX 1.6 SBOM, e.g. for Dependency-Track">
                <FileDown /> SBOM
              </a>
            )}
          </>
        }
      />

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>External checks</CardTitle>
          </CardHeader>
          <CardContent>
            {checks.length === 0 ? (
              <p className="text-sm text-muted-foreground">No public domains to check.</p>
            ) : (
              <Table>
                <TableBody>
                  {checks.map((c) => (
                    <TableRow key={c.id}>
                      <TableCell className="font-medium">{checkName[c.type]}</TableCell>
                      <TableCell className="text-muted-foreground">{c.target}</TableCell>
                      <TableCell>
                        <CheckBadge status={c.status} label={c.status === "ok" ? "ok" : (c.type === "dns" || c.type === "dns_zone") && c.status === "fail" ? "broken" : undefined} />
                      </TableCell>
                      <TableCell className="max-w-72 truncate text-muted-foreground" title={c.message}>
                        {c.message}
                      </TableCell>
                      <TableCell className="text-right text-muted-foreground">{ago(c.checked_at)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Support status</CardTitle>
          </CardHeader>
          <CardContent>
            {eol.length === 0 ? (
              <p className="text-sm text-muted-foreground">No versioned runtime or framework known.</p>
            ) : (
              <ul className="space-y-3">
                {eol.map((e) => (
                  <li key={e.component} className="flex items-center justify-between gap-2">
                    <div>
                      <div className="text-sm font-medium">{e.component}</div>
                      <div className="text-xs text-muted-foreground">
                        {e.eol_from ? `ends ${date(e.eol_from)}` : "no end date"}
                        {e.latest && ` · latest ${e.latest}`}
                      </div>
                    </div>
                    <EOLBadge status={e.status} />
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      </div>

      <AppHealthCard health={app_health} healthUrl={detail.healthUrl} />

      {uptime && <UptimeChart check={uptime} />}

      <DNSCard views={dns} siteId={id!} />

      <Card className="mt-4">
        <CardHeader>
          <CardTitle>Vulnerabilities ({shownVulns.length})</CardTitle>
          {devVulnCount > 0 && (
            <label className="col-start-2 row-span-2 row-start-1 flex items-center gap-1.5 self-start justify-self-end text-xs text-muted-foreground">
              <Switch checked={showDev} onCheckedChange={setShowDev} aria-label="Show dev dependencies" />
              {devVulnCount} in dev dependencies
            </label>
          )}
        </CardHeader>
        <CardContent>
          {shownVulns.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              {vulns.length === 0 ? "No known vulnerabilities in this site's packages." : "No known vulnerabilities outside dev dependencies."}
            </p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Severity</TableHead>
                  <TableHead>Vulnerability</TableHead>
                  <TableHead>Package</TableHead>
                  <TableHead>Fixed in</TableHead>
                  <TableHead>Summary</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {shownVulns.map((v) => (
                  <TableRow key={v.id + v.package}>
                    <TableCell>
                      <SeverityBadge severity={v.severity} />
                    </TableCell>
                    <TableCell>
                      <a href={v.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 font-medium hover:underline">
                        {v.id} <ExternalLink className="size-3" />
                      </a>
                    </TableCell>
                    <TableCell>
                      {v.package} <span className="text-muted-foreground">{v.version}</span>
                      {!v.direct && (
                        <Badge variant="outline" className="ml-1.5">
                          transitive
                        </Badge>
                      )}
                      {v.dev && (
                        <Badge variant="outline" className="ml-1.5">
                          dev
                        </Badge>
                      )}
                    </TableCell>
                    <TableCell className="max-w-48 truncate text-muted-foreground" title={v.fixed_in.join(", ")}>
                      {v.fixed_in.join(", ") || "—"}
                    </TableCell>
                    <TableCell className="max-w-96 truncate text-muted-foreground" title={v.summary}>
                      {v.summary}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <VulnHistoryCard siteId={id!} />

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Packages ({packages.length})</CardTitle>
            <div className="col-start-2 row-span-2 row-start-1 flex items-center gap-3 self-start justify-self-end">
              {outdatedCount > 0 && (
                <label className="flex items-center gap-1.5 text-xs text-muted-foreground">
                  <Switch checked={outdatedOnly} onCheckedChange={setOutdatedOnly} aria-label="Outdated only" />
                  {outdatedCount} outdated
                </label>
              )}
              <Input placeholder="Filter packages…" value={pkgFilter} onChange={(e) => setPkgFilter(e.target.value)} className="h-7 w-48" aria-label="Filter packages" />
            </div>
          </CardHeader>
          <CardContent>
            {packages.length === 0 ? (
              <p className="text-sm text-muted-foreground">No lock files read for this site.</p>
            ) : (
              <div className="max-h-96 overflow-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Package</TableHead>
                      <TableHead>Version</TableHead>
                      <TableHead>Latest</TableHead>
                      <TableHead>Dependency</TableHead>
                      <TableHead className="text-right">Vulns</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {shownPkgs.map((p) => (
                      <TableRow key={p.ecosystem + p.name + p.version}>
                        <TableCell>
                          <span className="font-medium">{p.name}</span> <span className="text-xs text-muted-foreground">{p.ecosystem}</span>
                        </TableCell>
                        <TableCell className="tabular-nums">{p.version}</TableCell>
                        <TableCell className="whitespace-nowrap">
                          {p.latest ? (
                            <span className="inline-flex items-center gap-1.5">
                              <Upgrade version={p.version} sameMajor={p.latest_same_major} latest={p.latest} compact />
                              <UpdateBadge kind={p.update} />
                            </span>
                          ) : (
                            <span className="text-muted-foreground">—</span>
                          )}
                        </TableCell>
                        <TableCell className="text-muted-foreground">
                          {p.direct ? "direct" : "transitive"}
                          {p.dev && ", dev"}
                        </TableCell>
                        <TableCell className="text-right tabular-nums">{p.vulns > 0 ? <span className="font-semibold text-destructive">{p.vulns}</span> : <span className="text-muted-foreground">0</span>}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Details</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <div>
              <div className="text-xs text-muted-foreground">Domains</div>
              {s.domains.join(", ") || "—"}
            </div>
            <div>
              <div className="text-xs text-muted-foreground">Runtime</div>
              {runtimeLabel(s.runtime) || "—"}
            </div>
            <div>
              <div className="text-xs text-muted-foreground">Backends</div>
              {detail.backends?.map((b) => (
                <div key={b.addr} className="font-mono text-xs">
                  {b.addr}
                </div>
              )) ?? "—"}
            </div>
            {detail.modsecurity && (
              <div>
                <div className="text-xs text-muted-foreground">ModSecurity</div>
                <div className="flex items-center gap-2">
                  <WafBadge mode={wafMode(detail.modsecurity.mode)} />
                  {wafMode(detail.modsecurity.mode) !== "off" && (
                    <span className={detail.modsecurity.crs ? "text-muted-foreground" : "text-warn"}>{detail.modsecurity.crs ? "OWASP CRS" : "no OWASP CRS"}</span>
                  )}
                </div>
                {detail.modsecurity.exceptions?.map((e) => (
                  <div key={e} className="font-mono text-xs text-muted-foreground">
                    {e}
                  </div>
                ))}
              </div>
            )}
            <div>
              <div className="text-xs text-muted-foreground">Last inventory</div>
              {dateTime(s.seen_at)}
            </div>
            {detail.warnings && detail.warnings.length > 0 && (
              <div className="rounded-lg bg-muted p-2 text-xs text-muted-foreground">
                {detail.warnings.map((w) => (
                  <div key={w}>{w}</div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      <DeploysCard siteId={id!} />
    </>
  );
}
