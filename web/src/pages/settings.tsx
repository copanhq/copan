// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, Pause, Pencil, Play, Plus, Send, Square, Trash2 } from "lucide-react";
import { useState } from "react";
import { Navigate } from "react-router";
import { toast } from "sonner";
import { Empty, ErrorBox, Loading, NativeSelect, PageHeader, useMe } from "@/components/layout";
import { AgentUpdateBadge, RolloutPhaseBadge } from "@/components/status";
import { ThresholdsTab } from "@/components/thresholds";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { ago } from "@/lib/format";
import type { AgentUpdates, Channel, ChannelType, ServerSummary, UserRow } from "@/lib/types";

const fail = (e: Error) => toast.error(e.message);

// What to put in each type's config, beyond its example.
const channelHints: Record<string, string> = {
  slack: "An incoming webhook URL: Slack → Apps → Incoming Webhooks. Mattermost's compatible webhooks work too.",
  email: 'STARTTLS on port 587 by default; "port": 465 uses TLS from the start. For Gmail or Microsoft 365, use an app password.',
  webhook: 'Generic JSON, signed if you add a "secret". For PagerDuty: {"preset": "pagerduty", "routing_key": "…"}. For Opsgenie: {"preset": "opsgenie", "api_key": "…"}.',
};

function CopyBlock({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <div className="relative rounded-lg bg-sidebar p-3 pr-11 font-mono text-xs break-all text-paper">
      {text}
      <Button
        variant="ghost"
        size="icon-sm"
        className="absolute top-2 right-2 text-paper hover:bg-sidebar-accent hover:text-white"
        title="Copy"
        onClick={() => {
          navigator.clipboard.writeText(text);
          setDone(true);
          setTimeout(() => setDone(false), 1500);
        }}
      >
        {done ? <Check /> : <Copy />}
      </Button>
    </div>
  );
}

function ServersTab() {
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [created, setCreated] = useState<{ command: string; name: string } | null>(null);
  const servers = useQuery({ queryKey: ["servers"], queryFn: () => api.get<ServerSummary[]>("/servers") });
  const add = useMutation({
    mutationFn: () => api.post<{ command: string }>("/servers", { name }),
    onSuccess: (r) => {
      setCreated({ command: r.command, name });
      setName("");
      qc.invalidateQueries({ queryKey: ["servers"] });
    },
    onError: fail,
  });
  const remove = useMutation({
    mutationFn: (id: number) => api.del(`/servers/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["servers"] }),
    onError: fail,
  });

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>Add a server</CardTitle>
        </CardHeader>
        <CardContent>
          <form
            className="flex max-w-md gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              add.mutate();
            }}
          >
            <Input placeholder="Server name, e.g. web-03" value={name} onChange={(e) => setName(e.target.value)} required aria-label="Server name" />
            <Button type="submit" disabled={add.isPending}>
              <Plus /> Add
            </Button>
          </form>
          {created && (
            <div className="mt-4 space-y-2">
              <p className="text-sm">
                Run this on <b>{created.name}</b>. The token works once and expires in 1 hour.
              </p>
              <CopyBlock text={created.command} />
            </div>
          )}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Servers</CardTitle>
        </CardHeader>
        <CardContent>
          {servers.isPending ? (
            <Loading />
          ) : servers.isError ? (
            <ErrorBox error={servers.error} />
          ) : (
            <Table>
              <TableBody>
                {servers.data.map((s) => (
                  <TableRow key={s.id}>
                    <TableCell className="font-medium">{s.name}</TableCell>
                    <TableCell className="text-muted-foreground capitalize">{s.status}</TableCell>
                    <TableCell className="text-muted-foreground">{ago(s.last_seen_at)}</TableCell>
                    <TableCell className="text-right">
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        title="Remove server"
                        onClick={() => {
                          if (confirm(`Remove ${s.name} and all its sites and alerts? Its agent stops being accepted.`)) remove.mutate(s.id);
                        }}
                      >
                        <Trash2 />
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

type RolloutForm = { target_version: string; canary_server_id: number | null; max_parallel: number; paused: boolean };

function AgentUpdatesTab() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["agent-updates"], queryFn: () => api.get<AgentUpdates>("/agent-updates"), refetchInterval: 15_000 });
  const [draft, setDraft] = useState<RolloutForm | null>(null);
  const save = useMutation({
    mutationFn: (body: RolloutForm) => api.put("/agent-updates/rollout", body),
    onSuccess: () => {
      setDraft(null);
      qc.invalidateQueries({ queryKey: ["agent-updates"] });
      qc.invalidateQueries({ queryKey: ["servers"] });
    },
    onError: fail,
  });

  if (q.isPending) return <Loading />;
  if (q.isError) return <ErrorBox error={q.error} />;
  const { releases, rollout, servers, counts } = q.data;
  const current: RolloutForm = { target_version: rollout.target_version, canary_server_id: rollout.canary_server_id, max_parallel: rollout.max_parallel, paused: rollout.paused };
  const form = draft ?? { ...current, target_version: current.target_version || releases[0]?.version || "" };
  const set = (patch: Partial<RolloutForm>) => setDraft({ ...form, ...patch });
  const active = rollout.target_version !== "";
  const changed = draft !== null && JSON.stringify(draft) !== JSON.stringify(current);
  const total = servers.length;
  const done = counts.done ?? 0;

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>Rollout</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {releases.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              No releases yet. Sign them on the release machine (<code>copan-release sign</code>), then publish them here with{" "}
              <code>copan-server release add dist/copan-agent-linux-*</code>.
            </p>
          ) : (
            <>
              {active && (
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm">
                  <span>
                    Rolling out <b>{rollout.target_version}</b>
                    {rollout.started_at && <span className="text-muted-foreground"> since {ago(rollout.started_at)}</span>}
                  </span>
                  <span className="tabular-nums">
                    {done} / {total} done
                  </span>
                  {(counts.updating ?? 0) > 0 && <span className="text-muted-foreground tabular-nums">{counts.updating} updating</span>}
                  {(counts.failed ?? 0) > 0 && <span className="font-medium text-destructive tabular-nums">{counts.failed} failed</span>}
                  {(counts.manual ?? 0) > 0 && <span className="text-muted-foreground tabular-nums">{counts.manual} need install.sh</span>}
                  {rollout.paused && <span className="font-medium text-warn">paused</span>}
                </div>
              )}
              {rollout.pause_reason && (
                <p className="rounded-lg border border-destructive/30 bg-destructive/8 p-3 text-sm text-destructive">
                  Paused after a failed update: {rollout.pause_reason}. Resuming continues with the other servers; the failed one is not retried.
                </p>
              )}
              <div className="grid max-w-2xl gap-4 sm:grid-cols-3">
                <div className="space-y-1.5">
                  <Label>Target version</Label>
                  <NativeSelect
                    aria-label="Target version"
                    className="w-full"
                    value={form.target_version}
                    onChange={(v) => set({ target_version: v })}
                    options={releases.map((r) => ({ value: r.version, label: `${r.version} (${r.arches.join(", ")})` }))}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label>Canary server</Label>
                  <NativeSelect
                    aria-label="Canary server"
                    className="w-full"
                    value={form.canary_server_id == null ? "" : String(form.canary_server_id)}
                    onChange={(v) => set({ canary_server_id: v === "" ? null : Number(v) })}
                    options={[{ value: "", label: "None" }, ...servers.map((s) => ({ value: String(s.id), label: s.name }))]}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="ro-parallel">At most updating at once</Label>
                  <Input id="ro-parallel" type="number" min={1} max={100} value={form.max_parallel} onChange={(e) => set({ max_parallel: Math.max(1, Number(e.target.value) || 1) })} />
                </div>
              </div>
              <p className="text-xs text-muted-foreground">
                The canary updates first; the rest wait until it runs the target. Agents verify every release against the signing keys compiled into them, refuse downgrades, and roll back
                if the new version doesn't report within 5 minutes. A failure pauses the rollout.
              </p>
              <div className="flex flex-wrap gap-2">
                {!active || rollout.target_version !== form.target_version ? (
                  <Button disabled={save.isPending || !form.target_version} onClick={() => save.mutate({ ...form, paused: false })}>
                    <Play /> {active ? `Switch to ${form.target_version}` : "Start rollout"}
                  </Button>
                ) : (
                  <>
                    {changed && (
                      <Button disabled={save.isPending} onClick={() => save.mutate(form)}>
                        Save
                      </Button>
                    )}
                    <Button variant="outline" disabled={save.isPending} onClick={() => save.mutate({ ...form, paused: !rollout.paused })}>
                      {rollout.paused ? <Play /> : <Pause />} {rollout.paused ? "Resume" : "Pause"}
                    </Button>
                    <Button
                      variant="ghost"
                      disabled={save.isPending}
                      onClick={() => {
                        if (confirm("Stop the rollout? Servers already updated stay on the new version.")) save.mutate({ ...form, target_version: "", paused: false });
                      }}
                    >
                      <Square /> Stop
                    </Button>
                  </>
                )}
              </div>
            </>
          )}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Agents</CardTitle>
        </CardHeader>
        <CardContent>
          {servers.length === 0 ? (
            <Empty>No enrolled servers.</Empty>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Server</TableHead>
                  <TableHead>Agent</TableHead>
                  <TableHead>Arch</TableHead>
                  <TableHead>Rollout</TableHead>
                  <TableHead>Last update status</TableHead>
                  <TableHead className="text-right">Last report</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {servers.map((s) => (
                  <TableRow key={s.id}>
                    <TableCell className="font-medium">
                      {s.name}
                      {s.id === rollout.canary_server_id && <span className="ml-2 text-xs text-muted-foreground">canary</span>}
                    </TableCell>
                    <TableCell className="tabular-nums">{s.agent_version || "—"}</TableCell>
                    <TableCell className="text-muted-foreground">{s.arch || "—"}</TableCell>
                    <TableCell>
                      <RolloutPhaseBadge phase={s.phase} />
                    </TableCell>
                    <TableCell className="max-w-md">
                      {s.update ? (
                        <div className="flex flex-col items-start gap-1">
                          <AgentUpdateBadge update={s.update} />
                          {s.update.state === "installed" && <span className="text-xs text-muted-foreground">installed {s.update.version}</span>}
                          {s.update.error && <span className="text-xs break-words text-muted-foreground">{s.update.error}</span>}
                        </div>
                      ) : (
                        <span className="text-xs text-muted-foreground">can't self-update</span>
                      )}
                    </TableCell>
                    <TableCell className="text-right text-muted-foreground">{ago(s.last_seen_at)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function ChannelsTab() {
  const qc = useQueryClient();
  const channels = useQuery({ queryKey: ["channels"], queryFn: () => api.get<Channel[]>("/channels") });
  const types = useQuery({ queryKey: ["channel-types"], queryFn: () => api.get<ChannelType[]>("/channel-types") });
  const [open, setOpen] = useState(false);
  // The channel being edited; null while adding. Its secrets are never sent to
  // the browser, so blank secret fields mean "keep what's stored".
  const [editing, setEditing] = useState<Channel | null>(null);
  const [form, setForm] = useState({ name: "", type: "telegram", min_severity: "warning", bot_token: "", chat_id: "", config: "" });
  const refresh = () => qc.invalidateQueries({ queryKey: ["channels"] });

  const openAdd = () => {
    const example = types.data?.find((t) => t.type === form.type)?.example;
    setEditing(null);
    setForm({ ...form, name: "", bot_token: "", chat_id: "", config: example && form.type !== "telegram" ? JSON.stringify(example, null, 2) : "" });
    setOpen(true);
  };
  const openEdit = (c: Channel) => {
    setEditing(c);
    setForm({ name: c.name, type: c.type, min_severity: c.min_severity, bot_token: "", chat_id: "", config: "" });
    setOpen(true);
  };

  const save = useMutation({
    mutationFn: () => {
      // Telegram gets a friendly form; other types take their JSON config.
      let config: Record<string, unknown>;
      if (form.type === "telegram") {
        config = {};
        if (form.bot_token.trim()) config.bot_token = form.bot_token.trim();
        if (form.chat_id.trim()) config.chat_id = form.chat_id.trim();
      } else {
        config = JSON.parse(form.config.trim() || "{}");
      }
      if (editing) {
        // Only the config keys given are replaced; the server keeps the rest.
        return api.patch<Channel>(`/channels/${editing.id}`, { name: form.name, min_severity: form.min_severity, config });
      }
      return api.post<Channel>("/channels", { name: form.name, type: form.type, min_severity: form.min_severity, config });
    },
    onSuccess: () => {
      toast.success(editing ? `Saved ${form.name}` : `Added ${form.name}`);
      setOpen(false);
      setEditing(null);
      setForm({ ...form, name: "", bot_token: "", chat_id: "", config: "" });
      refresh();
    },
    onError: fail,
  });
  const toggle = useMutation({
    mutationFn: (c: Channel) => api.patch<Channel>(`/channels/${c.id}`, { enabled: !c.enabled }),
    onSuccess: refresh,
    onError: fail,
  });
  const test = useMutation({
    mutationFn: (c: Channel) => api.post<{ ok: boolean; error?: string }>(`/channels/${c.id}/test`),
    onSuccess: (r, c) => (r.ok ? toast.success(`Test message sent to ${c.name}`) : toast.error(`${c.name}: ${r.error}`)),
    onError: fail,
  });
  const remove = useMutation({ mutationFn: (id: number) => api.del(`/channels/${id}`), onSuccess: refresh, onError: fail });

  return (
    <Card>
      <CardHeader>
        <CardTitle>Alert channels</CardTitle>
        <div className="col-start-2 row-span-2 row-start-1 self-start justify-self-end">
          <Button size="sm" onClick={openAdd}>
            <Plus /> Add channel
          </Button>
        </div>
      </CardHeader>
      <CardContent>
        {channels.isPending ? (
          <Loading />
        ) : channels.isError ? (
          <ErrorBox error={channels.error} />
        ) : channels.data.length === 0 ? (
          <Empty icon={Send}>No channels: alerts are recorded but not sent anywhere.</Empty>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Type</TableHead>
                <TableHead>Sends</TableHead>
                <TableHead>Enabled</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {channels.data.map((c) => (
                <TableRow key={c.id}>
                  <TableCell className="font-medium">{c.name}</TableCell>
                  <TableCell className="text-muted-foreground">{c.type}</TableCell>
                  <TableCell className="text-muted-foreground">{c.min_severity === "critical" ? "critical only" : "warnings and critical"}</TableCell>
                  <TableCell>
                    <Switch checked={c.enabled} onCheckedChange={() => toggle.mutate(c)} aria-label={`Enable ${c.name}`} />
                  </TableCell>
                  <TableCell className="text-right">
                    <Button variant="outline" size="sm" onClick={() => test.mutate(c)} disabled={test.isPending}>
                      <Send /> Test
                    </Button>
                    <Button variant="ghost" size="icon-sm" className="ml-1" title="Edit channel" aria-label={`Edit ${c.name}`} onClick={() => openEdit(c)}>
                      <Pencil />
                    </Button>
                    <Button
                      variant="ghost"
                      size="icon-sm"
                      className="ml-1"
                      title="Remove channel"
                      onClick={() => {
                        if (confirm(`Remove channel ${c.name}?`)) remove.mutate(c.id);
                      }}
                    >
                      <Trash2 />
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent>

      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{editing ? `Edit ${editing.name}` : "Add alert channel"}</DialogTitle>
            <DialogDescription>
              {editing ? "Secrets aren't shown. Leave a field blank to keep what's stored." : "Secrets are stored on the server and never shown again."}
            </DialogDescription>
          </DialogHeader>
          <form
            id="channel-form"
            className="space-y-3"
            onSubmit={(e) => {
              e.preventDefault();
              save.mutate();
            }}
          >
            <div className="space-y-1.5">
              <Label htmlFor="ch-name">Name</Label>
              <Input id="ch-name" required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="ops" />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label>Type</Label>
                <NativeSelect
                  aria-label="Channel type"
                  className="w-full"
                  disabled={!!editing}
                  value={form.type}
                  onChange={(v) => {
                    // Start from the type's example config rather than an empty box.
                    const example = types.data?.find((t) => t.type === v)?.example;
                    setForm({ ...form, type: v, config: example ? JSON.stringify(example, null, 2) : "" });
                  }}
                  options={(types.data ?? [{ type: "telegram", example: {} }]).map((t) => ({ value: t.type, label: t.type }))}
                />
              </div>
              <div className="space-y-1.5">
                <Label>Sends</Label>
                <NativeSelect
                  aria-label="Minimum severity"
                  className="w-full"
                  value={form.min_severity}
                  onChange={(v) => setForm({ ...form, min_severity: v })}
                  options={[
                    { value: "warning", label: "Warning and up" },
                    { value: "critical", label: "Critical only" },
                  ]}
                />
              </div>
            </div>
            {form.type === "telegram" ? (
              <>
                <div className="space-y-1.5">
                  <Label htmlFor="ch-token">Bot token</Label>
                  <Input
                    id="ch-token"
                    required={!editing}
                    autoComplete="off"
                    value={form.bot_token}
                    onChange={(e) => setForm({ ...form, bot_token: e.target.value })}
                    placeholder={editing ? "unchanged" : "123456789:AA… (from @BotFather)"}
                  />
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="ch-chat">Chat ID</Label>
                  <Input
                    id="ch-chat"
                    required={!editing}
                    autoComplete="off"
                    value={form.chat_id}
                    onChange={(e) => setForm({ ...form, chat_id: e.target.value })}
                    placeholder={editing ? "unchanged" : "-1001234567890 or @channel"}
                  />
                </div>
              </>
            ) : (
              <div className="space-y-1.5">
                <Label htmlFor="ch-config">Config (JSON)</Label>
                <textarea
                  id="ch-config"
                  required={!editing}
                  rows={7}
                  spellCheck={false}
                  autoComplete="off"
                  value={form.config}
                  onChange={(e) => setForm({ ...form, config: e.target.value })}
                  placeholder={editing ? '{"to": ["ops@example.com"]}' : undefined}
                  className="w-full rounded-lg border border-input bg-card px-2.5 py-1.5 font-mono text-xs outline-none focus-visible:ring-3 focus-visible:ring-ring/50"
                />
                {editing && <p className="text-xs text-muted-foreground">Only the keys you enter replace the stored config; leave it empty to keep it as is.</p>}
                {channelHints[form.type] && <p className="text-xs text-muted-foreground">{channelHints[form.type]}</p>}
              </div>
            )}
          </form>
          <DialogFooter>
            <Button type="submit" form="channel-form" disabled={save.isPending}>
              {editing ? "Save" : "Add channel"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}

function UsersTab() {
  const qc = useQueryClient();
  const me = useMe();
  const users = useQuery({ queryKey: ["users"], queryFn: () => api.get<UserRow[]>("/users") });
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ email: "", name: "", role: "viewer", password: "" });
  const refresh = () => qc.invalidateQueries({ queryKey: ["users"] });
  const add = useMutation({
    mutationFn: () => api.post("/users", form),
    onSuccess: () => {
      setOpen(false);
      setForm({ email: "", name: "", role: "viewer", password: "" });
      refresh();
    },
    onError: fail,
  });
  const update = useMutation({
    mutationFn: ({ id, ...body }: { id: number; role?: string; disabled?: boolean }) => api.patch(`/users/${id}`, body),
    onSuccess: refresh,
    onError: fail,
  });
  const remove = useMutation({ mutationFn: (id: number) => api.del(`/users/${id}`), onSuccess: refresh, onError: fail });

  return (
    <Card>
      <CardHeader>
        <CardTitle>Users</CardTitle>
        <div className="col-start-2 row-span-2 row-start-1 self-start justify-self-end">
          <Button size="sm" onClick={() => setOpen(true)}>
            <Plus /> Add user
          </Button>
        </div>
      </CardHeader>
      <CardContent>
        {users.isPending ? (
          <Loading />
        ) : users.isError ? (
          <ErrorBox error={users.error} />
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Email</TableHead>
                <TableHead>Name</TableHead>
                <TableHead>Role</TableHead>
                <TableHead>Enabled</TableHead>
                <TableHead>Last login</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {users.data.map((u) => {
                const self = u.id === me.data?.id;
                return (
                  <TableRow key={u.id}>
                    <TableCell className="font-medium">
                      {u.email}
                      {self && <span className="ml-1.5 text-xs text-muted-foreground">(you)</span>}
                    </TableCell>
                    <TableCell className="text-muted-foreground">{u.name || "—"}</TableCell>
                    <TableCell>
                      <NativeSelect
                        aria-label={`Role of ${u.email}`}
                        value={u.role}
                        onChange={(role) => update.mutate({ id: u.id, role })}
                        options={[
                          { value: "viewer", label: "Viewer" },
                          { value: "admin", label: "Admin" },
                        ]}
                      />
                    </TableCell>
                    <TableCell>
                      <Switch checked={!u.disabled} disabled={self} onCheckedChange={(on) => update.mutate({ id: u.id, disabled: !on })} aria-label={`Enable ${u.email}`} />
                    </TableCell>
                    <TableCell className="text-muted-foreground">{ago(u.last_login_at)}</TableCell>
                    <TableCell className="text-right">
                      {!self && (
                        <Button
                          variant="ghost"
                          size="icon-sm"
                          title="Remove user"
                          onClick={() => {
                            if (confirm(`Remove ${u.email}?`)) remove.mutate(u.id);
                          }}
                        >
                          <Trash2 />
                        </Button>
                      )}
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
      </CardContent>

      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Add user</DialogTitle>
            <DialogDescription>Viewers can see everything but change nothing.</DialogDescription>
          </DialogHeader>
          <form
            id="add-user"
            className="space-y-3"
            onSubmit={(e) => {
              e.preventDefault();
              add.mutate();
            }}
          >
            <div className="space-y-1.5">
              <Label htmlFor="u-email">Email</Label>
              <Input id="u-email" type="email" required value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="u-name">Name</Label>
              <Input id="u-name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
            </div>
            <div className="space-y-1.5">
              <Label>Role</Label>
              <NativeSelect
                aria-label="Role"
                className="w-full"
                value={form.role}
                onChange={(role) => setForm({ ...form, role })}
                options={[
                  { value: "viewer", label: "Viewer" },
                  { value: "admin", label: "Admin" },
                ]}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="u-pw">Password (at least 10 characters)</Label>
              <Input id="u-pw" type="password" autoComplete="new-password" required minLength={10} value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} />
            </div>
          </form>
          <DialogFooter>
            <Button type="submit" form="add-user" disabled={add.isPending}>
              Add user
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}

function AccountTab() {
  const [form, setForm] = useState({ current: "", new: "" });
  const change = useMutation({
    mutationFn: () => api.post("/auth/password", form),
    onSuccess: () => {
      toast.success("Password changed");
      setForm({ current: "", new: "" });
    },
    onError: fail,
  });
  return (
    <Card className="max-w-md">
      <CardHeader>
        <CardTitle>Change password</CardTitle>
      </CardHeader>
      <CardContent>
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            change.mutate();
          }}
        >
          <div className="space-y-1.5">
            <Label htmlFor="pw-cur">Current password</Label>
            <Input id="pw-cur" type="password" autoComplete="current-password" required value={form.current} onChange={(e) => setForm({ ...form, current: e.target.value })} />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="pw-new">New password (at least 10 characters)</Label>
            <Input id="pw-new" type="password" autoComplete="new-password" required minLength={10} value={form.new} onChange={(e) => setForm({ ...form, new: e.target.value })} />
          </div>
          <Button type="submit" disabled={change.isPending}>
            Change password
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}

export function SettingsPage() {
  const me = useMe();
  if (me.data && me.data.role !== "admin") return <Navigate to="/" replace />;
  return (
    <>
      <PageHeader title="Settings" />
      <Tabs defaultValue="servers">
        <TabsList>
          <TabsTrigger value="servers">Servers</TabsTrigger>
          <TabsTrigger value="agent-updates">Agent updates</TabsTrigger>
          <TabsTrigger value="channels">Alert channels</TabsTrigger>
          <TabsTrigger value="thresholds">Alert thresholds</TabsTrigger>
          <TabsTrigger value="users">Users</TabsTrigger>
          <TabsTrigger value="account">My account</TabsTrigger>
        </TabsList>
        <TabsContent value="servers" className="mt-4">
          <ServersTab />
        </TabsContent>
        <TabsContent value="agent-updates" className="mt-4">
          <AgentUpdatesTab />
        </TabsContent>
        <TabsContent value="channels" className="mt-4">
          <ChannelsTab />
        </TabsContent>
        <TabsContent value="thresholds" className="mt-4">
          <ThresholdsTab />
        </TabsContent>
        <TabsContent value="users" className="mt-4">
          <UsersTab />
        </TabsContent>
        <TabsContent value="account" className="mt-4">
          <AccountTab />
        </TabsContent>
      </Tabs>
    </>
  );
}
