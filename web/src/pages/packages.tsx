// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { useQuery } from "@tanstack/react-query";
import { Package } from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router";
import { Empty, ErrorBox, Loading, PageHeader } from "@/components/layout";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { PackageUsage } from "@/lib/types";
import { cn } from "@/lib/utils";

interface Match {
  ecosystem: string;
  name: string;
}

export function PackagesPage() {
  const [term, setTerm] = useState("");
  const [debounced, setDebounced] = useState("");
  const [selected, setSelected] = useState<Match | null>(null);

  useEffect(() => {
    const t = setTimeout(() => setDebounced(term.trim()), 200);
    return () => clearTimeout(t);
  }, [term]);

  const matches = useQuery({
    queryKey: ["package-search", debounced],
    queryFn: () => api.get<Match[]>(`/packages?q=${encodeURIComponent(debounced)}`),
    enabled: debounced.length >= 2,
  });
  const usage = useQuery({
    queryKey: ["package-usage", selected],
    queryFn: () => api.get<PackageUsage[]>(`/packages?name=${encodeURIComponent(selected!.name)}&ecosystem=${selected!.ecosystem}`),
    enabled: selected != null,
  });

  return (
    <>
      <PageHeader title="Packages" description="Where is package X? Find every site running it, and which version." />
      <Input
        autoFocus
        placeholder="Search packages: laravel/framework, next, django…"
        value={term}
        onChange={(e) => {
          setTerm(e.target.value);
          setSelected(null);
        }}
        className="max-w-lg bg-card"
        aria-label="Search packages"
      />

      <div className="mt-4 grid gap-4 lg:grid-cols-4">
        <div className="lg:col-span-1">
          {debounced.length >= 2 && matches.data?.length === 0 && <p className="text-sm text-muted-foreground">No package matches.</p>}
          <ul className="space-y-0.5">
            {matches.data?.map((m) => {
              const active = selected?.name === m.name && selected.ecosystem === m.ecosystem;
              return (
                <li key={m.ecosystem + m.name}>
                  <button onClick={() => setSelected(m)} className={cn("w-full truncate rounded-lg px-3 py-1.5 text-left text-sm hover:bg-accent", active && "bg-accent font-medium")}>
                    {m.name} <span className="text-xs text-muted-foreground">{m.ecosystem}</span>
                  </button>
                </li>
              );
            })}
          </ul>
        </div>
        <div className="lg:col-span-3">
          {!selected ? (
            <Empty icon={Package}>Search above, then pick a package.</Empty>
          ) : usage.isPending ? (
            <Loading />
          ) : usage.isError ? (
            <ErrorBox error={usage.error} />
          ) : (
            <Card>
              <CardContent>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Version</TableHead>
                      <TableHead>Site</TableHead>
                      <TableHead>Server</TableHead>
                      <TableHead>Dependency</TableHead>
                      <TableHead className="text-right">Vulns</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {usage.data.map((u) => (
                      <TableRow key={u.site_id + u.version}>
                        <TableCell className="font-medium tabular-nums">{u.version}</TableCell>
                        <TableCell>
                          <Link to={`/sites/${u.site_id}`} className="hover:underline">
                            {u.domains[0] ?? u.path}
                          </Link>
                        </TableCell>
                        <TableCell className="text-muted-foreground">{u.server_name}</TableCell>
                        <TableCell className="text-muted-foreground">
                          {u.direct ? "direct" : "transitive"}
                          {u.dev && ", dev"}
                        </TableCell>
                        <TableCell className="text-right tabular-nums">{u.vulns > 0 ? <span className="font-semibold text-destructive">{u.vulns}</span> : <span className="text-muted-foreground">0</span>}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          )}
        </div>
      </div>
    </>
  );
}
