// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { Badge } from "@/components/ui/badge";
import type { UpdateKind } from "@/lib/types";
import { cn } from "@/lib/utils";

/** How big the step to the latest release is: major in red, minor in amber, patch plain. */
export function UpdateBadge({ kind }: { kind?: UpdateKind }) {
  if (!kind) return null;
  return (
    <Badge variant="outline" className={cn(kind === "major" && "border-destructive/40 text-destructive", kind === "minor" && "border-warn/50 text-warn")}>
      {kind}
    </Badge>
  );
}

/**
 * "→ 11.46.1 · 12.3.0": the newest in the site's major first, then the newest
 * overall. compact shows only the first, with both in the tooltip.
 */
export function Upgrade({ version, sameMajor, latest, compact }: { version: string; sameMajor?: string; latest?: string; compact?: boolean }) {
  const norm = (v?: string) => v?.replace(/^v/i, "");
  const v = norm(version);
  const steps = [sameMajor, latest].map(norm).filter((s, i, all): s is string => !!s && s !== v && all.indexOf(s) === i);
  if (steps.length === 0) return <span className="text-muted-foreground">current</span>;
  const title = steps.length > 1 ? `newest in this major: ${steps[0]} · newest: ${steps[1]}` : `newest: ${steps[0]}`;
  return (
    <span className="tabular-nums" title={title}>
      → {steps[0]}
      {steps[1] && !compact && <span className="text-muted-foreground"> · {steps[1]}</span>}
    </span>
  );
}
