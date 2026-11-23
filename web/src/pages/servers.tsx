// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { useQuery } from "@tanstack/react-query";
import { HardDrive } from "lucide-react";
import { useState } from "react";
import { Link, useParams } from "react-router";
import { AuthCard } from "@/components/auth";
import { byTag, TimeChart } from "@/components/charts";
import { Empty, ErrorBox, Loading, PageHeader, RangePicker } from "@/components/layout";
import { NginxCard } from "@/components/nginx";
import { AgentUpdateBadge, EOLBadge, Fail2banBadge, Meter, ServerStatusBadge, SeverityBadge } from "@/components/status";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import { ago, bytes, date, rate, runtimeLabel, stackLabel } from "@/lib/format";
import type { EOLComponent, Fail2banState, Host, MetricSeries, ServerDetail, ServerSummary, TlsLibrary } from "@/lib/types";

export function ServersPage() {
  const q = useQuery({ queryKey: ["servers"], queryFn: () => api.get<ServerSummary[]>("/servers"), refetchInterval: 30_000 });
  if (q.isPending) return <Loading rows={8} />;
  if (q.isError) return <ErrorBox error={q.error} />;
  return (
    <>
      <PageHeader title="Servers" description={`${q.data.length} in the fleet`} />
      {q.data.length === 0 ? (
        <Empty icon={HardDrive}>
          <p>No servers yet.</p>
          <Link to="/settings" className="text-foreground underline">
            Add a server
          </Link>
        </Empty>
      ) : (
        <Card>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Name</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>OS</TableHead>
                  <TableHead>nginx</TableHead>
                  <TableHead>fail2ban</TableHead>
                  <TableHead>Agent</TableHead>
                  <TableHead>CPU</TableHead>
                  <TableHead>Memory</TableHead>
                  <TableHead>Disk</TableHead>
                  <TableHead className="text-right">Load</TableHead>
                  <TableHead className="text-right">Sites</TableHead>
                  <TableHead className="text-right">Alerts</TableHead>
                  <TableHead className="text-right">Last report</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {q.data.map((s) => (
                  <TableRow key={s.id}>
                    <TableCell>
                      <Link to={`/servers/${s.id}`} className="font-medium hover:underline">
                        {s.name}
                      </Link>
                      {s.hostname && s.hostname !== s.name && <div className="text-xs text-muted-foreground">{s.hostname}</div>}
                    </TableCell>
                    <TableCell>
                      <ServerStatusBadge status={s.status} />
                    </TableCell>
                    <TableCell className="text-muted-foreground">{s.os || "—"}</TableCell>
                    <TableCell className="text-muted-foreground">
                      {s.nginx || "—"}
                      {s.modsecurity && (
                        <Badge variant="outline" className="ml-2">
                          ModSecurity
                        </Badge>
                      )}
                    </TableCell>
                    <TableCell>
                      <div className="flex flex-col items-start gap-1">
                        <Fail2banBadge state={s.fail2ban} />
                        {s.fail2ban_version && <span className="text-xs text-muted-foreground tabular-nums">{s.fail2ban_version}</span>}
                      </div>
                    </TableCell>
                    <TableCell className="text-muted-foreground">
                      <div className="flex flex-col items-start gap-1">
                        <span className="tabular-nums">{s.agent_version || "—"}</span>
                        <AgentUpdateBadge update={s.update} />
                      </div>
                    </TableCell>
                    <TableCell>
                      <Meter value={s.cpu_pct} />
                    </TableCell>
                    <TableCell>
                      <Meter value={s.mem_pct} />
                    </TableCell>
                    <TableCell>
                      <Meter value={s.disk_pct} />
                    </TableCell>
                    <TableCell className="text-right tabular-nums">{s.load != null ? `${s.load.toFixed(2)} / ${s.cores ?? "?"}` : "—"}</TableCell>
                    <TableCell className="text-right tabular-nums">{s.sites}</TableCell>
                    <TableCell className="text-right tabular-nums">
                      {s.critical + s.warning === 0 ? <span className="text-muted-foreground">0</span> : <span className={s.critical ? "font-semibold text-destructive" : ""}>{s.critical + s.warning}</span>}
                    </TableCell>
                    <TableCell className="text-right text-muted-foreground">{ago(s.last_seen_at)}</TableCell>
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

const chartMetrics = ["cpu.usage_pct", "cpu.iowait_pct", "cpu.steal_pct", "load.1", "mem.used_pct", "swap.used_pct", "disk.used_pct", "net.rx_bytes_per_s", "net.tx_bytes_per_s"];

function nginxFact(n: Host["nginx"]): string {
  if (!n) return "";
  const v = n.version ? `${n.product && n.product !== "nginx" ? n.product : "nginx"} ${n.version}` : "nginx (version unknown)";
  return `${v} · ModSecurity ${n.modsecurity ? "loaded" : "not loaded"}`;
}

const tlsNames: Record<string, string> = { openssl: "OpenSSL", libressl: "LibreSSL", boringssl: "BoringSSL", "aws-lc": "AWS-LC" };

function tlsLabel(l: TlsLibrary): string {
  const name = tlsNames[l.name ?? ""] ?? l.name ?? "";
  return [name, l.version, l.builtVersion && `(built ${l.builtVersion})`].filter(Boolean).join(" ");
}

/** dpkg/rpm package: the distro backports fixes, so upstream EOL is informational until the OS ends. */
function TlsPackage({ l }: { l: TlsLibrary }) {
  if (!l.package) return null;
  return (
    <span className="text-xs text-muted-foreground" title="Distro package: security fixes are backported; no alert while the OS is supported">
      {l.package}
    </span>
  );
}

/** System OpenSSL, plus nginx's when it runs another one; EOL badges from the server's eol list. */
function TlsFact({ host, eol }: { host: Host; eol: EOLComponent[] }) {
  const sys = host.openssl;
  const ngx = host.nginx?.tls;
  const own = ngx?.name && (ngx.name !== sys?.name || ngx.version !== sys?.version) ? ngx : undefined;
  if (!sys && !own) return <>—</>;
  const badge = (product: string) => {
    const c = eol.find((e) => e.product === product);
    return c && <EOLBadge status={c.status} />;
  };
  return (
    <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
      {sys && (
        <>
          {tlsLabel(sys)} {badge("OpenSSL")} <TlsPackage l={sys} />
        </>
      )}
      {own && (
        <>
          <span className="text-muted-foreground">{sys ? "· nginx:" : "nginx:"}</span> {tlsLabel(own)} {badge("OpenSSL (nginx)")} <TlsPackage l={own} />
        </>
      )}
    </span>
  );
}

/** Same rule as the server list (queries/api.sql ServersOverview). */
function fail2banState(f: NonNullable<Host["fail2ban"]>): Fail2banState {
  if (!f.active) return "unknown";
  if (f.active !== "active") return "off";
  return f.jails?.length ? "on" : "no_jails";
}

function Fail2banFact({ f }: { f: Host["fail2ban"] }) {
  if (!f) return <span className="text-muted-foreground">not installed</span>;
  const jails = f.jails ?? [];
  const boot = f.unitFileState && f.unitFileState !== "enabled" && f.unitFileState !== "static" ? `${f.unitFileState} at boot` : "";
  return (
    <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
      <Fail2banBadge state={fail2banState(f)} />
      {f.version ? `fail2ban ${f.version}` : "fail2ban (version unknown)"}
      {boot && <span className="text-xs text-muted-foreground">· {boot}</span>}
      <span className="text-xs text-muted-foreground" title="Jails enabled in jail.conf, jail.local and jail.d">
        · {jails.length ? `jails: ${jails.join(", ")}` : "no jails enabled"}
      </span>
    </span>
  );
}

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="text-sm">{children || "—"}</dd>
    </div>
  );
}

/** Size of each mount from the host snapshot (6 h), free/used from the latest metrics (30 s). */
function DisksFact({ mounts, metrics }: { mounts?: Host["mounts"]; metrics: ServerDetail["metrics"] }) {
  if (!mounts?.length) return null;
  const latest = (name: string, tag: string) => metrics.find((x) => x.name === name && x.tag === tag)?.value;
  return (
    <ul className="space-y-0.5">
      {mounts.map((mt) => {
        const free = latest("disk.free_bytes", mt.path);
        const used = latest("disk.used_pct", mt.path);
        return (
          <li key={mt.path} className="flex flex-wrap items-baseline gap-x-2">
            <span className="font-mono text-xs">{mt.path}</span>
            <span className="tabular-nums">{bytes(mt.total)}</span>
            {free != null && <span className="text-muted-foreground tabular-nums">· {bytes(free)} free</span>}
            {used != null && <span className="text-muted-foreground tabular-nums">({used.toFixed(0)}% used)</span>}
            <span className="text-xs text-muted-foreground">
              {mt.fstype} on {mt.device}
            </span>
          </li>
        );
      })}
    </ul>
  );
}

export function ServerPage() {
  const { id } = useParams();
  const [range, setRange] = useState("24h");
  const q = useQuery({ queryKey: ["server", id], queryFn: () => api.get<ServerDetail>(`/servers/${id}`), refetchInterval: 30_000 });
  const m = useQuery({
    queryKey: ["server-metrics", id, range],
    queryFn: () => api.get<MetricSeries>(`/servers/${id}/metrics?range=${range}&names=${chartMetrics.join(",")}`),
    refetchInterval: 60_000,
  });
  if (q.isPending) return <Loading rows={8} />;
  if (q.isError) return <ErrorBox error={q.error} />;
  const { server: s, host: h, sites, alerts } = q.data;
  const series = m.data?.series ?? {};
  // Docker hosts report a veth per container; chart only the busiest interfaces.
  const rx = byTag(series["net.rx_bytes_per_s"], "rx");
  const tx = byTag(series["net.tx_bytes_per_s"], "tx");
  const traffic = new Map<string, number>();
  for (const x of [...rx, ...tx]) traffic.set(x.key, (traffic.get(x.key) ?? 0) + x.points.reduce((sum, p) => sum + p.v, 0));
  const busiest = new Set([...traffic].sort((a, b) => b[1] - a[1]).slice(0, 2).map(([k]) => k));
  const net = [
    ...rx.filter((x) => busiest.has(x.key)).map((x) => ({ ...x, key: `${x.key} in` })),
    ...tx.filter((x) => busiest.has(x.key)).map((x) => ({ ...x, key: `${x.key} out` })),
  ];

  return (
    <>
      <PageHeader
        title={s.name}
        description={
          <span className="inline-flex items-center gap-2">
            <ServerStatusBadge status={s.status} /> last report {ago(s.last_seen_at)}
            {s.agent_version && <span>· agent {s.agent_version}</span>}
            <AgentUpdateBadge update={s.update} />
          </span>
        }
        actions={<RangePicker value={range} onChange={setRange} />}
      />

      {alerts.length > 0 && (
        <Card className="mb-4 border-destructive/30">
          <CardContent>
            <ul className="space-y-2">
              {alerts.map((a) => (
                <li key={a.id} className="flex items-center gap-3 text-sm">
                  <SeverityBadge severity={a.severity} />
                  <span className="font-medium">{a.title}</span>
                  <span className="text-muted-foreground">{ago(a.opened_at)}</span>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>CPU</CardTitle>
          </CardHeader>
          <CardContent>
            <TimeChart
              range={range}
              unit="%"
              domain={[0, 100]}
              series={[
                { key: "usage", points: series["cpu.usage_pct"] ?? [] },
                { key: "iowait", points: series["cpu.iowait_pct"] ?? [] },
                { key: "steal", points: series["cpu.steal_pct"] ?? [] },
              ].filter((x) => x.points.length > 0)}
            />
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Load average{s.cores ? ` (${s.cores} CPUs)` : ""}</CardTitle>
          </CardHeader>
          <CardContent>
            <TimeChart range={range} series={[{ key: "load", points: series["load.1"] ?? [] }].filter((x) => x.points.length > 0)} />
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Memory</CardTitle>
          </CardHeader>
          <CardContent>
            <TimeChart
              range={range}
              unit="%"
              domain={[0, 100]}
              series={[
                { key: "memory", points: series["mem.used_pct"] ?? [] },
                { key: "swap", points: series["swap.used_pct"] ?? [] },
              ].filter((x) => x.points.length > 0)}
            />
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Disk</CardTitle>
          </CardHeader>
          <CardContent>
            <TimeChart range={range} unit="%" domain={[0, 100]} series={byTag(series["disk.used_pct"], "disk")} />
          </CardContent>
        </Card>
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Network</CardTitle>
          </CardHeader>
          <CardContent>
            <TimeChart range={range} format={rate} series={net} />
          </CardContent>
        </Card>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Machine</CardTitle>
          </CardHeader>
          <CardContent>
            {!h ? (
              <p className="text-sm text-muted-foreground">No host snapshot yet.</p>
            ) : (
              <dl className="grid grid-cols-2 gap-x-6 gap-y-3">
                <Fact label="Operating system">{h.os?.prettyName}</Fact>
                <Fact label="Kernel">{h.kernel}</Fact>
                <Fact label="Web server">{nginxFact(h.nginx)}</Fact>
                <Fact label="TLS library">
                  <TlsFact host={h} eol={q.data.eol ?? []} />
                </Fact>
                <Fact label="Fail2ban">
                  <Fail2banFact f={h.fail2ban} />
                </Fact>
                <Fact label="CPU">{h.cpu?.model ? `${h.cpu.model} · ${h.cpu.threads ?? "?"} threads` : ""}</Fact>
                <Fact label="Memory">{bytes(h.memTotal)}</Fact>
                <Fact label="Swap">{bytes(h.swapTotal)}</Fact>
                <div className="col-span-2">
                  <Fact label="Disks">
                    <DisksFact mounts={h.mounts} metrics={q.data.metrics} />
                  </Fact>
                </div>
                <Fact label="Virtualization">{h.virtualization || "none detected"}</Fact>
                <Fact label="Booted">{date(h.bootTime)}</Fact>
                <Fact label="Timezone">{h.timezone}</Fact>
                <Fact label="Addresses">{h.addrs?.join(", ")}</Fact>
                <Fact label="Reboot">{h.rebootRequired ? <span className="text-destructive">required</span> : "not required"}</Fact>
              </dl>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Services</CardTitle>
          </CardHeader>
          <CardContent>
            {!h?.services?.length ? (
              <p className="text-sm text-muted-foreground">No watched services reported.</p>
            ) : (
              <Table>
                <TableBody>
                  {h.services.map((svc) => (
                    <TableRow key={svc.unit}>
                      <TableCell className="font-medium">{svc.unit.replace(/\.service$/, "")}</TableCell>
                      <TableCell>
                        <Badge variant={svc.active === "failed" ? "destructive" : "outline"}>
                          {svc.active} / {svc.sub}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-right text-muted-foreground tabular-nums">{svc.restarts ? `${svc.restarts} restarts` : ""}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>
      </div>

      <NginxCard serverId={id!} range={range} />

      <AuthCard serverId={id!} range={range} />

      <Card className="mt-4">
        <CardHeader>
          <CardTitle>Sites</CardTitle>
        </CardHeader>
        <CardContent>
          {sites.length === 0 ? (
            <p className="text-sm text-muted-foreground">No sites discovered on this server.</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Site</TableHead>
                  <TableHead>Stack</TableHead>
                  <TableHead>Runtime</TableHead>
                  <TableHead>Path</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {sites.map((site) => (
                  <TableRow key={site.id}>
                    <TableCell>
                      <Link to={`/sites/${site.id}`} className="font-medium hover:underline">
                        {site.name}
                      </Link>
                    </TableCell>
                    <TableCell>
                      {stackLabel[site.stack] ?? site.stack} {site.framework_version}
                    </TableCell>
                    <TableCell className="text-muted-foreground">{runtimeLabel(site.runtime) || "—"}</TableCell>
                    <TableCell className="font-mono text-xs text-muted-foreground">{site.path || "—"}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
          {q.data.inventory_warnings.length > 0 && (
            <div className="mt-3 rounded-lg bg-muted p-3 text-xs text-muted-foreground">
              {q.data.inventory_warnings.map((w) => (
                <div key={w}>{w}</div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </>
  );
}
