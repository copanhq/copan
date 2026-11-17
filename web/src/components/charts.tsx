// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { Point } from "@/lib/types";

const palette = ["var(--chart-1)", "var(--chart-2)", "var(--chart-3)", "var(--chart-4)", "var(--chart-5)"];

export interface Series {
  key: string; // legend label
  points: Point[];
  color?: string; // default: the palette, in order
}

/** Merges series into rows keyed by time, for Recharts. */
function rows(series: Series[]) {
  const byT = new Map<string, Record<string, number | string>>();
  for (const s of series) {
    for (const p of s.points) {
      const row = byT.get(p.t) ?? { t: p.t };
      row[s.key] = p.v;
      byT.set(p.t, row);
    }
  }
  return [...byT.values()].sort((a, b) => String(a.t).localeCompare(String(b.t)));
}

/** Splits one metric's points by tag (mount, interface) into series. */
export function byTag(points: Point[] | undefined, fallback: string): Series[] {
  const m = new Map<string, Point[]>();
  for (const p of points ?? []) {
    const k = p.tag || fallback;
    m.set(k, [...(m.get(k) ?? []), p]);
  }
  return [...m.entries()].map(([key, pts]) => ({ key, points: pts }));
}

export function TimeChart({
  series,
  unit = "",
  domain,
  range,
  height = 180,
  format,
}: {
  series: Series[];
  unit?: string;
  domain?: [number, number];
  range: string;
  height?: number;
  format?: (v: number) => string;
}) {
  const data = rows(series);
  if (data.length === 0) {
    return (
      <div className="flex items-center justify-center text-sm text-muted-foreground" style={{ height }}>
        No data in this range yet
      </div>
    );
  }
  const long = ["7d", "30d", "90d", "1y"].includes(range);
  const tick = (t: string) =>
    new Date(t).toLocaleString(undefined, long ? { month: "short", day: "numeric" } : { hour: "2-digit", minute: "2-digit" });
  const fmt = format ?? ((v: number) => `${Number.isInteger(v) ? v : v.toFixed(1)}${unit}`);
  return (
    <ResponsiveContainer width="100%" height={height}>
      <LineChart data={data} margin={{ top: 4, right: 8, left: 0, bottom: 0 }}>
        <CartesianGrid stroke="var(--border)" vertical={false} />
        <XAxis dataKey="t" tickFormatter={tick} minTickGap={40} tick={{ fontSize: 11, fill: "var(--muted-foreground)" }} stroke="var(--border)" />
        <YAxis domain={domain ?? ["auto", "auto"]} width={52} tickFormatter={fmt} tick={{ fontSize: 11, fill: "var(--muted-foreground)" }} stroke="var(--border)" />
        <Tooltip
          labelFormatter={(t) => new Date(String(t)).toLocaleString()}
          formatter={(v) => fmt(Number(v))}
          contentStyle={{ borderRadius: 8, border: "1px solid var(--border)", fontSize: 12 }}
        />
        {series.length > 1 && <Legend wrapperStyle={{ fontSize: 12 }} />}
        {series.map((s, i) => (
          <Line key={s.key} dataKey={s.key} type="monotone" dot={false} strokeWidth={2} stroke={s.color ?? palette[i % palette.length]} isAnimationActive={false} connectNulls />
        ))}
      </LineChart>
    </ResponsiveContainer>
  );
}
