// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

/** Recharts tooltip box in theme colours; Recharts defaults to a white box. */
export const tooltipStyle = {
  contentStyle: { borderRadius: 8, border: "1px solid var(--border)", background: "var(--popover)", color: "var(--popover-foreground)", fontSize: 12 },
  cursor: { stroke: "var(--muted-foreground)", strokeOpacity: 0.4 },
} as const;
