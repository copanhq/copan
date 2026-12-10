// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, RotateCcw, Trash2 } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import { Empty, ErrorBox, Loading, NativeSelect } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { AlertThresholds, ServerSummary, SSLReminders, SSLReminderValues, ThresholdMetric, ThresholdMetricKey, ThresholdValues } from "@/lib/types";

const fail = (e: Error) => toast.error(e.message);
/** Only the value fields: a ThresholdRow also carries id/server_id/updated_at, which the strict PUT decoder rejects. */
const values = ({ warn, critical, minutes }: ThresholdValues): ThresholdValues => ({ warn, critical, minutes });
const same = (a: ThresholdValues, b: ThresholdValues) => a.warn === b.warn && a.critical === b.critical && a.minutes === b.minutes;
const show = (v: ThresholdValues, m: ThresholdMetric) =>
  [v.warn > 0 && `warn > ${v.warn}${m.unit}`, v.critical > 0 && `critical > ${v.critical}${m.unit}`].filter(Boolean).join(", ") || "off";

function NumberCell({ value, onChange, label, unit, max, disabled }: { value: number; onChange: (v: number) => void; label: string; unit: string; max?: number; disabled?: boolean }) {
  return (
    <div className="flex items-center gap-1.5">
      <Input
        type="number"
        inputMode="decimal"
        min={0}
        max={max || undefined}
        step="any"
        aria-label={label}
        className="h-8 w-24 tabular-nums"
        value={Number.isFinite(value) ? value : ""}
        disabled={disabled}
        onChange={(e) => onChange(e.target.value === "" ? 0 : Number(e.target.value))}
      />
      <span className="text-xs text-muted-foreground">{unit.trim()}</span>
    </div>
  );
}

/** One editable row: the fleet default of a metric, or a server's override. */
function ThresholdEditor({
  metric,
  current,
  name,
  serverId,
  onReset,
  resetTitle,
}: {
  metric: ThresholdMetric;
  current: ThresholdValues;
  name: React.ReactNode;
  serverId: number | null;
  onReset?: () => void;
  resetTitle?: string;
}) {
  const qc = useQueryClient();
  const [draft, setDraft] = useState<ThresholdValues | null>(null);
  const v = draft ?? current;
  const set = (patch: Partial<ThresholdValues>) => setDraft({ ...v, ...patch });
  const save = useMutation({
    mutationFn: () => api.put("/alert-thresholds", { ...values(v), metric: metric.metric, server_id: serverId, minutes: metric.windowed ? v.minutes : 0 }),
    onSuccess: () => {
      setDraft(null);
      qc.invalidateQueries({ queryKey: ["alert-thresholds"] });
      toast.success("Saved");
    },
    onError: fail,
  });
  const changed = draft !== null && !same(draft, current);
  return (
    <TableRow>
      <TableCell className="font-medium">{name}</TableCell>
      <TableCell>
        <NumberCell label={`${metric.label} warning`} unit={metric.unit} max={metric.max} value={v.warn} onChange={(warn) => set({ warn })} />
      </TableCell>
      <TableCell>
        <NumberCell label={`${metric.label} critical`} unit={metric.unit} max={metric.max} value={v.critical} onChange={(critical) => set({ critical })} />
      </TableCell>
      <TableCell>
        {metric.windowed ? (
          <NumberCell label={`${metric.label} sustained for`} unit="min" max={1440} value={v.minutes} onChange={(minutes) => set({ minutes })} />
        ) : (
          <span className="text-xs text-muted-foreground">latest sample</span>
        )}
      </TableCell>
      <TableCell className="text-right whitespace-nowrap">
        {changed && (
          <>
            <Button size="sm" disabled={save.isPending} onClick={() => save.mutate()}>
              Save
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setDraft(null)}>
              Cancel
            </Button>
          </>
        )}
        {!changed && onReset && (
          <Button variant="ghost" size="icon-sm" title={resetTitle} onClick={onReset}>
            {serverId === null ? <RotateCcw /> : <Trash2 />}
          </Button>
        )}
      </TableCell>
    </TableRow>
  );
}

function Head() {
  return (
    <TableHeader>
      <TableRow>
        <TableHead />
        <TableHead>Warning above</TableHead>
        <TableHead>Critical above</TableHead>
        <TableHead>Sustained for</TableHead>
        <TableHead />
      </TableRow>
    </TableHeader>
  );
}

const dayList = (days: number[]) => days.join(", ");
/** "20, 15, 7" → [20, 15, 7], longest first; null when any entry isn't a whole number of days. */
function parseDays(text: string): number[] | null {
  const parts = text.split(/[\s,;]+/).filter(Boolean);
  if (parts.length === 0 || parts.some((p) => !/^\d+$/.test(p))) return null;
  return [...new Set(parts.map(Number))].sort((a, b) => b - a);
}
const describeReminders = (v: SSLReminderValues) => {
  const warn = v.days.filter((d) => d > v.critical_days);
  const crit = v.days.filter((d) => d <= v.critical_days);
  return [warn.length > 0 && `warning at ${dayList(warn)} days`, crit.length > 0 && `critical at ${dayList(crit)} days`].filter(Boolean).join(", ");
};

/** When certificate expiry alerts notify: once at each of these days before expiry. */
function SSLRemindersCard() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["ssl-reminders"], queryFn: () => api.get<SSLReminders>("/ssl-reminders") });
  const [draft, setDraft] = useState<{ days: string; critical: number } | null>(null);
  const done = (msg: string) => (r: SSLReminders) => {
    qc.setQueryData(["ssl-reminders"], r);
    setDraft(null);
    toast.success(msg);
  };
  const save = useMutation({
    mutationFn: (v: SSLReminderValues) => api.put<SSLReminders>("/ssl-reminders", v),
    onSuccess: done("Saved"),
    onError: fail,
  });
  const reset = useMutation({
    mutationFn: () => api.del("/ssl-reminders"),
    onSuccess: () => {
      setDraft(null);
      qc.invalidateQueries({ queryKey: ["ssl-reminders"] });
      toast.success("Reset to the built-in default");
    },
    onError: fail,
  });

  if (q.isPending) return <Loading />;
  if (q.isError) return <ErrorBox error={q.error} />;
  const current = q.data.fleet ?? q.data.default;
  const v = draft ?? { days: dayList(current.days), critical: current.critical_days };
  const days = parseDays(v.days);
  const invalid = days === null || days.length > 20 || days.some((d) => d < 1 || d > q.data.max_days);
  const changed = draft !== null && (invalid || dayList(days!) !== dayList(current.days) || v.critical !== current.critical_days);

  return (
    <Card>
      <CardHeader>
        <CardTitle>SSL certificate reminders</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="flex flex-wrap items-end gap-4">
          <label className="flex flex-col gap-1.5">
            <span className="text-sm font-medium">Notify at days before expiry</span>
            <Input
              aria-label="Reminder days"
              className="h-8 w-64 tabular-nums"
              value={v.days}
              aria-invalid={invalid || undefined}
              onChange={(e) => setDraft({ ...v, days: e.target.value })}
            />
          </label>
          <label className="flex flex-col gap-1.5">
            <span className="text-sm font-medium">Critical within</span>
            <NumberCell label="Critical within days" unit="days" max={q.data.max_days} value={v.critical} onChange={(critical) => setDraft({ ...v, critical: Math.trunc(critical) })} />
          </label>
          <div className="flex gap-1">
            {changed && (
              <>
                <Button size="sm" disabled={invalid || save.isPending} onClick={() => save.mutate({ days: days!, critical_days: v.critical })}>
                  Save
                </Button>
                <Button size="sm" variant="ghost" onClick={() => setDraft(null)}>
                  Cancel
                </Button>
              </>
            )}
            {!changed && q.data.fleet && (
              <Button variant="ghost" size="icon-sm" title="Reset to the built-in default" disabled={reset.isPending} onClick={() => reset.mutate()}>
                <RotateCcw />
              </Button>
            )}
          </div>
        </div>
        {invalid && <p className="text-xs text-destructive">Whole days from 1 to {q.data.max_days}, separated by commas; at most 20.</p>}
        <p className="text-xs text-muted-foreground">
          Now: {describeReminders(current)}
          {q.data.fleet && <> (built in: {describeReminders(q.data.default)})</>}. Each certificate has one alert that notifies once as expiry comes within each of these
          days, and once more if it expires or turns invalid; nothing in between. Renewal resolves it. 1 is the last day, in hours. A reminder an open alert already sent
          isn't sent again after an edit.
        </p>
      </CardContent>
    </Card>
  );
}

export function ThresholdsTab() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["alert-thresholds"], queryFn: () => api.get<AlertThresholds>("/alert-thresholds") });
  const servers = useQuery({ queryKey: ["servers"], queryFn: () => api.get<ServerSummary[]>("/servers") });
  const [newServer, setNewServer] = useState("");
  const [newMetric, setNewMetric] = useState<ThresholdMetricKey>("cpu");
  const remove = useMutation({
    mutationFn: (id: number) => api.del(`/alert-thresholds/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["alert-thresholds"] }),
    onError: fail,
  });
  const add = useMutation({
    mutationFn: (body: ThresholdValues & { metric: ThresholdMetricKey; server_id: number }) => api.put("/alert-thresholds", body),
    onSuccess: () => {
      setNewServer("");
      qc.invalidateQueries({ queryKey: ["alert-thresholds"] });
    },
    onError: fail,
  });

  if (q.isPending) return <Loading />;
  if (q.isError) return <ErrorBox error={q.error} />;
  const { metrics, overrides } = q.data;
  const byKey = Object.fromEntries(metrics.map((m) => [m.metric, m])) as Record<ThresholdMetricKey, ThresholdMetric>;
  const fleetOf = (m: ThresholdMetric): ThresholdValues => m.fleet ?? m.default;
  const taken = new Set(overrides.map((o) => `${o.server_id}:${o.metric}`));
  const serverOptions = (servers.data ?? []).filter((s) => !taken.has(`${s.id}:${newMetric}`));

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>Fleet defaults</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <Table>
            <Head />
            <TableBody>
              {metrics.map((m) => (
                <ThresholdEditor
                  key={`${m.metric}:${m.fleet?.updated_at ?? "default"}`}
                  metric={m}
                  current={fleetOf(m)}
                  serverId={null}
                  name={
                    <div>
                      {m.label}
                      {m.fleet && <div className="text-xs font-normal text-muted-foreground">built in: {show(m.default, m)}</div>}
                    </div>
                  }
                  onReset={m.fleet ? () => remove.mutate(m.fleet!.id) : undefined}
                  resetTitle="Reset to the built-in default"
                />
              ))}
            </TableBody>
          </Table>
          <p className="text-xs text-muted-foreground">
            0 turns a level off. CPU, memory and network alert when the average stays above the threshold for the whole period; network is per interface and direction, in
            Mbit/s, and off by default. Disk covers space and inodes of every mount. An alert that goes from warning to critical notifies again.
          </p>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Server overrides</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          {overrides.length === 0 ? (
            <Empty>Every server uses the fleet defaults.</Empty>
          ) : (
            <Table>
              <Head />
              <TableBody>
                {overrides.map((o) => (
                  <ThresholdEditor
                    key={`${o.id}:${o.updated_at}`}
                    metric={byKey[o.metric]}
                    current={o}
                    serverId={o.server_id}
                    name={
                      <div>
                        {o.server_name} <span className="font-normal text-muted-foreground">· {byKey[o.metric].label}</span>
                        <div className="text-xs font-normal text-muted-foreground">fleet: {show(fleetOf(byKey[o.metric]), byKey[o.metric])}</div>
                      </div>
                    }
                    onReset={() => remove.mutate(o.id)}
                    resetTitle="Remove the override: use the fleet default"
                  />
                ))}
              </TableBody>
            </Table>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <NativeSelect
              aria-label="Server"
              value={newServer}
              onChange={setNewServer}
              options={[{ value: "", label: "Choose a server…" }, ...serverOptions.map((s) => ({ value: String(s.id), label: s.name }))]}
            />
            <NativeSelect
              aria-label="Metric"
              value={newMetric}
              onChange={(v) => setNewMetric(v as ThresholdMetricKey)}
              options={metrics.map((m) => ({ value: m.metric, label: m.label }))}
            />
            <Button
              variant="outline"
              disabled={!newServer || add.isPending}
              onClick={() => add.mutate({ ...values(fleetOf(byKey[newMetric])), metric: newMetric, server_id: Number(newServer) })}
            >
              <Plus /> Add override
            </Button>
          </div>
        </CardContent>
      </Card>
      <SSLRemindersCard />
    </div>
  );
}
