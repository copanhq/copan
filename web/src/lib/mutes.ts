// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { useQueryClient } from "@tanstack/react-query";
import { date } from "@/lib/format";
import type { Justification, MuteRef } from "@/lib/types";

export const justificationLabel: Record<Justification, string> = {
  vulnerable_code_not_in_execute_path: "Vulnerable code is never run",
  vulnerable_code_not_present: "Vulnerable code is not in our version",
  vulnerable_code_cannot_be_controlled_by_adversary: "Attacker can't reach or control it",
  inline_mitigations_already_exist: "Mitigated (WAF, config, …)",
  component_not_present: "Component is not actually used",
  risk_accepted: "Risk accepted",
};

/** "Risk accepted, fleet-wide, until Dec 1, 2026" */
export function muteLabel(m: MuteRef): string {
  return [justificationLabel[m.justification] ?? m.justification, m.fleet ? "fleet-wide" : "", m.expires_at ? `until ${date(m.expires_at)}` : ""].filter(Boolean).join(", ");
}

/** Refetch everything a mute changes: lists, counts and site pages. */
export function useInvalidateVulns() {
  const qc = useQueryClient();
  return () => Promise.all(["vulns", "overview", "site", "sites"].map((k) => qc.invalidateQueries({ queryKey: [k] })));
}
