// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { toast } from "sonner";
import { NativeSelect } from "@/components/layout";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { justificationLabel, useInvalidateVulns } from "@/lib/mutes";
import type { Justification } from "@/lib/types";

const expiries = [
  { value: "", label: "Until unmuted" },
  { value: "7", label: "For 7 days" },
  { value: "30", label: "For 30 days" },
  { value: "90", label: "For 90 days" },
];

/** Mutes one vulnerability on one of its sites or across the fleet. */
export function MuteDialog({ vuln, sites, open, onOpenChange }: { vuln: string; sites: { site_id: number; site: string }[]; open: boolean; onOpenChange: (open: boolean) => void }) {
  const invalidate = useInvalidateVulns();
  const [scope, setScope] = useState("");
  const [justification, setJustification] = useState<Justification>("vulnerable_code_not_in_execute_path");
  const [note, setNote] = useState("");
  const [days, setDays] = useState("30");

  const mute = useMutation({
    mutationFn: () =>
      api.post("/mutes", {
        vuln,
        site_id: scope ? Number(scope) : null,
        justification,
        note,
        expires_at: days ? new Date(Date.now() + Number(days) * 86_400_000).toISOString() : null,
      }),
    onSuccess: () => {
      toast.success(`Muted ${vuln}${scope ? ` on ${sites.find((s) => String(s.site_id) === scope)?.site}` : " across the fleet"}`);
      onOpenChange(false);
      setNote("");
      invalidate();
    },
    onError: (e: Error) => toast.error(e.message),
  });

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Mute {vuln}</DialogTitle>
          <DialogDescription>Left out of the lists, counts and alerts until the mute ends. The reason is kept for the record.</DialogDescription>
        </DialogHeader>
        <form
          id="mute-vuln"
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            mute.mutate();
          }}
        >
          <div className="space-y-1.5">
            <Label>Where</Label>
            <NativeSelect
              aria-label="Where to mute"
              className="w-full"
              value={scope}
              onChange={setScope}
              options={[{ value: "", label: "Every site, including future ones" }, ...sites.map((s) => ({ value: String(s.site_id), label: `Only on ${s.site}` }))]}
            />
          </div>
          <div className="space-y-1.5">
            <Label>Why</Label>
            <NativeSelect
              aria-label="Justification"
              className="w-full"
              value={justification}
              onChange={(v) => setJustification(v as Justification)}
              options={Object.entries(justificationLabel).map(([value, label]) => ({ value, label }))}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="mute-note">Note</Label>
            <Input id="mute-note" required value={note} onChange={(e) => setNote(e.target.value)} placeholder="e.g. queue worker is disabled on these sites" />
          </div>
          <div className="space-y-1.5">
            <Label>How long</Label>
            <NativeSelect aria-label="How long" className="w-full" value={days} onChange={setDays} options={expiries} />
          </div>
        </form>
        <DialogFooter>
          <Button type="submit" form="mute-vuln" disabled={mute.isPending}>
            Mute
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
