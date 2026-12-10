// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

// Shapes of copan-server's /api responses (internal/server/api).

export type Role = "admin" | "viewer";
export interface User {
  id: number;
  email: string;
  name: string;
  role: Role;
}

export type ServerStatus = "online" | "silent" | "pending";
/** on: running with a jail; no_jails: running, bans nothing; unknown: no systemd state. */
export type Fail2banState = "on" | "no_jails" | "off" | "unknown";
export interface ServerSummary {
  id: number;
  name: string;
  hostname: string;
  os: string;
  /** "1.24.0", "openresty 1.25.3.1"; "" when unknown. */
  nginx: string;
  /** ModSecurity-nginx connector loaded. */
  modsecurity: boolean;
  /** "" when fail2ban is not installed. */
  fail2ban: Fail2banState | "";
  fail2ban_version: string;
  agent_version: string;
  /** Self-update status; null when the agent can't update itself (old agent, or a build without release keys). */
  update: AgentUpdateStatus | null;
  last_seen_at: string | null;
  status: ServerStatus;
  sites: number;
  critical: number;
  warning: number;
  cpu_pct: number | null;
  mem_pct: number | null;
  disk_pct: number | null;
  load: number | null;
  cores: number | null;
}

export type AgentUpdateState = "idle" | "downloading" | "staged" | "installed" | "failed" | "rolled_back";
export interface AgentUpdateStatus {
  state: AgentUpdateState;
  /** The release the state is about; "" when idle. */
  version: string;
  error: string;
  changed_at: string | null;
}

export type RolloutPhase = "" | "done" | "manual" | "no_build" | "failed" | "updating" | "waiting";
export interface AgentUpdates {
  releases: { version: string; arches: string[]; created_at: string }[];
  rollout: {
    target_version: string;
    canary_server_id: number | null;
    max_parallel: number;
    paused: boolean;
    /** Set when the rollout paused itself after a failure. */
    pause_reason: string;
    started_at: string | null;
  };
  servers: { id: number; name: string; agent_version: string; arch: string; last_seen_at: string | null; update: AgentUpdateStatus | null; phase: RolloutPhase }[];
  counts: Partial<Record<RolloutPhase, number>>;
}

export type Severity = "critical" | "warning";
export interface Delivery {
  channel: string;
  event: "opened" | "escalated" | "resolved";
  status: "pending" | "sent" | "failed";
  error?: string;
  sent_at: string | null;
}
export interface Alert {
  id: number;
  rule: string;
  subject: string;
  severity: Severity;
  title: string;
  detail: string;
  server_id: number | null;
  state: "open" | "resolved";
  opened_at: string;
  resolved_at: string | null;
  last_seen_at: string;
  deliveries: Delivery[];
}

export interface Overview {
  servers: { total: number; online: number; silent: number; pending: number };
  sites: number;
  alerts: { critical: number; warning: number };
  vulns: { critical: number; high: number; packages: number; fixed_30d: number; median_fix_seconds: number | null };
  eol: { ended: number; soon: number };
  uptime: { up: number; down: number; total: number };
  server_list: ServerSummary[];
  open_alerts: Alert[];
}

export type CheckStatus = "pending" | "ok" | "warn" | "fail" | "unknown";
export interface Check {
  id: number;
  target: string;
  type: "uptime" | "ssl" | "domain" | "dns" | "dns_zone";
  status: CheckStatus;
  fail_count: number;
  message: string;
  detail: Record<string, unknown>;
  checked_at: string | null;
  changed_at: string | null;
  active: boolean;
}

export type EOLStatus = "eol" | "soon" | "supported" | "unknown";
export interface EOLComponent {
  component: string;
  product: string;
  version: string;
  cycle: string;
  status: EOLStatus;
  eol_from: string | null;
  latest: string;
  package?: string; // distro package: fixes backported, no alert while the OS is supported
}

export interface SiteRow {
  id: number;
  name: string;
  domains: string[];
  path: string;
  stack: string;
  framework_version: string;
  runtime: Record<string, string> | null;
  server_id: number;
  server_name: string;
  seen_at: string;
  uptime: CheckStatus | "";
  ssl: CheckStatus | "";
  critical: number; // direct, non-dev
  high: number;
  vulns: number; // any severity, transitive included, dev excluded
  eol: EOLStatus | "";
  waf: WafMode | "";
}

export type WafMode = "off" | "detection_only" | "on";
/** protojson of the agent's ModSecurity message. */
export interface ModSecurity {
  mode?: "WAF_MODE_UNSPECIFIED" | "WAF_MODE_OFF" | "WAF_MODE_DETECTION_ONLY" | "WAF_MODE_ON";
  crs?: boolean;
  exceptions?: string[];
}

export interface Mount {
  path: string;
  device: string;
  fstype: string;
  total: string; // uint64 as protojson string
}
export interface Service {
  unit: string;
  active: string;
  sub: string;
  restarts?: number;
}
export interface Host {
  hostname?: string;
  machineId?: string;
  os?: { id?: string; versionId?: string; prettyName?: string; codename?: string };
  kernel?: string;
  arch?: string;
  virtualization?: string;
  bootTime?: string;
  timezone?: string;
  cpu?: { model?: string; cores?: number; threads?: number };
  memTotal?: string;
  swapTotal?: string;
  addrs?: string[];
  mounts?: Mount[];
  services?: Service[];
  rebootRequired?: boolean;
  rebootPackages?: string[];
  nginx?: { product?: string; version?: string; modsecurity?: boolean; tls?: TlsLibrary };
  openssl?: TlsLibrary;
  fail2ban?: Fail2ban;
  warnings?: string[];
}
export interface Fail2ban {
  version?: string;
  active?: string; // systemd ActiveState
  unitFileState?: string; // enabled | disabled | masked ...
  jails?: string[]; // enabled in the config; omitted when none
}
export interface TlsLibrary {
  name?: string; // openssl | libressl | boringssl | aws-lc
  version?: string;
  builtVersion?: string;
  package?: string; // "libssl3t64 3.0.13-0ubuntu3.6"; "" = not from dpkg/rpm
}

export interface ServerDetail {
  server: ServerSummary;
  host: Host | null;
  host_at: string | null;
  inventory_warnings: string[];
  sites: SiteRow[];
  metrics: { name: string; tag: string; value: number; time: string }[];
  alerts: Alert[];
  eol: EOLComponent[]; // OS and OpenSSL
}

export interface Point {
  t: string;
  tag?: string;
  v: number;
}
export interface MetricSeries {
  range: string;
  bucket: string;
  series: Record<string, Point[]>;
}

export interface SiteVuln {
  id: string;
  severity: string;
  score: number | null;
  summary: string;
  url: string;
  package: string;
  version: string;
  fixed_in: string[];
  direct: boolean;
  dev: boolean;
}
/** A site exposed to a vulnerability through one package version; closed_at null while it lasts. */
export interface Exposure {
  id: number;
  vuln: string;
  osv_id: string;
  severity: string;
  summary: string;
  url: string;
  ecosystem: string;
  package: string;
  version: string;
  direct: boolean;
  dev: boolean;
  opened_at: string;
  closed_at: string | null;
  close_reason?: "upgraded" | "removed" | "withdrawn" | "site_gone";
  backfilled: boolean;
}
export interface VulnHistory {
  since: string;
  exposures: Exposure[];
}
export type UpdateKind = "" | "patch" | "minor" | "major";
export interface SitePackage {
  ecosystem: string;
  name: string;
  version: string;
  direct: boolean;
  dev: boolean;
  vulns: number;
  /** From the registries, for direct dependencies looked up. */
  latest?: string;
  latest_same_major?: string;
  update?: UpdateKind;
}
export interface OutdatedSite {
  site_id: number;
  site: string;
  server_name: string;
  version: string;
  dev: boolean;
  latest: string;
  latest_same_major: string;
  update: UpdateKind;
}
/** A direct dependency with sites behind the registry. */
export interface OutdatedPackage {
  ecosystem: string;
  name: string;
  latest: string;
  using: number;
  major: number;
  minor: number;
  patch: number;
  sites: OutdatedSite[];
}
/** One package in a deploy: from is empty when added, to when removed. */
export interface PackageChange {
  ecosystem: string;
  name: string;
  from?: string;
  to?: string;
  direct: boolean;
  dev: boolean;
}
export interface Deploy {
  id: number;
  detected_at: string;
  old_hash: string;
  new_hash: string;
  bumped: PackageChange[];
  added: PackageChange[];
  removed: PackageChange[];
}
export interface DeployPage {
  deploys: Deploy[];
  next_before: number | null;
}
export interface AppHealthCheck {
  name: string;
  status: "ok" | "warn" | "fail";
  message?: string;
  duration_ms?: number;
}
/** The latest answer of the site's health endpoint (docs/app-health.md). */
export interface AppHealth {
  url: string;
  status: "ok" | "warn" | "fail" | "unreachable";
  streak: number;
  http_status: number | null;
  latency_ms: number | null;
  error: string;
  checks: AppHealthCheck[];
  failed_jobs: number | null;
  queue_size: number | null;
  scheduler_last_run_at: string | null;
  pending_migrations: number | null;
  debug: boolean;
  environment: string;
  checked_at: string;
  changed_at: string;
  /** No answer for 5 minutes: the agent stopped polling. */
  stale: boolean;
}
export interface SiteDetail {
  site: SiteRow;
  gone_at: string | null;
  detail: {
    backends?: { kind: string; addr: string }[];
    healthUrl?: string;
    source?: string;
    nginxFiles?: string[];
    lockFiles?: string[];
    modsecurity?: ModSecurity;
    warnings?: string[];
  };
  checks: Check[];
  dns: DNSView[];
  packages: SitePackage[];
  vulns: SiteVuln[];
  eol: EOLComponent[];
  app_health: AppHealth | null;
}

export interface CheckRuns {
  range: string;
  bucket: string;
  points: { t: string; latency_ms: number | null; fails: number; runs: number }[]; // latency_ms null: no run in the bucket answered
}

/** GET /sites/{id}/nginx: traffic from the site's nginx access log. Rates are per minute. */
export interface ServerNginx {
  range: string;
  bucket: string;
  requests: number;
  status_5xx: number;
  bytes: number;
  points: {
    t: string;
    requests: number;
    s2xx: number;
    s3xx: number;
    s4xx: number;
    s5xx: number;
    bytes: number;
    rt_p50: number | null;
    rt_p95: number | null;
    rt_p99: number | null;
    urt_p50: number | null;
    urt_p95: number | null;
    urt_p99: number | null;
  }[];
  /** "_": the catch-all server block; "": lines no block can be told from. */
  vhosts: { vhost: string; requests: number; s4xx: number; s5xx: number; bytes: number; rt_p95: number | null; last_minute: string }[];
  errors: { vhost: string; level: string; message: string; count: number; first_at: string; last_at: string }[];
}

/** GET /servers/{id}/nginx/ips: busiest client addresses in the access logs (raw lines: 30 days at most). */
export interface NginxTopIPs {
  range: string;
  from: string;
  to: string;
  ips: { ip: string; requests: number; status_4xx: number; status_5xx: number; bytes: number; vhosts: number; first_at: string; last_at: string }[];
  /** Every status seen, ascending; ips: its busiest clients. */
  statuses: { status: number; requests: number; clients: number; ips: { ip: string; requests: number; last_at: string }[] }[];
}

export interface NginxLogLine {
  time: string;
  id: string;
  kind: "access" | "error";
  file: string;
  vhost: string;
  remote_addr: string;
  method: string;
  uri: string;
  status: number | null;
  bytes: number | null;
  request_ms: number | null;
  upstream_ms: number | null;
  level: string;
  message: string;
  line: string;
}

export interface NginxLogPage {
  range: string;
  bucket: string;
  from: string;
  to: string;
  lines: NginxLogLine[];
  next: string | null;
  /** First page only: every match over the range. */
  total?: number;
  histogram?: { t: string; total: number; status_4xx: number; status_5xx: number; errors: number }[];
}

export interface VulnGroup {
  id: string;
  display: string;
  summary: string;
  severity: "critical" | "high" | "medium" | "low" | "unknown";
  url: string;
  score: number;
  has_score: boolean;
  first_seen: string;
  sites: {
    site_id: number;
    site: string;
    server_id: number;
    server_name: string;
    package: string;
    version: string;
    fixed_in: string[];
    direct: boolean;
    dev: boolean;
    /** Set only with ?muted=include. */
    muted?: MuteRef;
  }[];
}

/** VEX not_affected reasons, plus risk_accepted. */
export type Justification =
  | "component_not_present"
  | "vulnerable_code_not_present"
  | "vulnerable_code_not_in_execute_path"
  | "vulnerable_code_cannot_be_controlled_by_adversary"
  | "inline_mitigations_already_exist"
  | "risk_accepted";

/** The mute covering one affected site. */
export interface MuteRef {
  id: number;
  justification: Justification;
  fleet: boolean;
  expires_at: string | null;
}

export interface EOLRow {
  site_id: number;
  site: string;
  server_id: number;
  server_name: string;
  components: EOLComponent[];
}

export interface PackageUsage {
  ecosystem: string;
  name: string;
  version: string;
  direct: boolean;
  dev: boolean;
  site_id: number;
  domains: string[];
  path: string;
  server_name: string;
  vulns: number;
}

export interface Channel {
  id: number;
  name: string;
  type: string;
  enabled: boolean;
  min_severity: Severity;
  created_at: string;
}
export interface ChannelType {
  type: string;
  example: Record<string, unknown>;
}

export interface UserRow {
  id: number;
  email: string;
  name: string;
  role: Role;
  disabled: boolean;
  created_at: string;
  last_login_at: string | null;
}

/** Record sets by name ("NS", "A", "MX", "SPF", …), values sorted. */
export type DNSRecords = Record<string, string[]>;

export interface DNSChange {
  set: string;
  added?: string[];
  removed?: string[];
}

export interface DNSView {
  check_id: number;
  type: "dns" | "dns_zone";
  target: string;
  status: CheckStatus;
  message: string;
  checked_at: string | null;
  records: DNSRecords | null;
  approved: DNSRecords | null;
  approved_at: string | null;
  approved_by: string;
  ignore_addresses: boolean;
  changes: DNSChange[];
  hosting_addrs: string[];
}

/** An auth log event type (agent package authlog). */
export type AuthEventType =
  | "ssh_login"
  | "ssh_failed"
  | "sudo"
  | "sudo_failed"
  | "su"
  | "su_failed"
  | "user_created"
  | "user_deleted"
  | "user_modified"
  | "password_changed"
  | "group_created"
  | "group_deleted"
  | "group_member_added"
  | "group_member_removed";

export interface AuthEvent {
  time: string;
  id: string;
  identifier: string;
  /** "" when the agent didn't recognize the line. */
  event: AuthEventType | "";
  user: string;
  remote_addr: string;
  method: string;
  target: string;
  command: string;
  detail: string;
}

export interface AuthLogLine extends AuthEvent {
  pid: number | null;
  priority: number | null;
  message: string;
}

export interface AuthHistogramPoint {
  t: string;
  total: number;
  failed: number;
  logins: number;
  sudo: number;
}

/** GET /servers/{id}/auth: the server page's auth section. 403 for users limited to some sites. */
export interface ServerAuth {
  range: string;
  bucket: string;
  counts: Partial<Record<AuthEventType, number>>;
  histogram: AuthHistogramPoint[];
  /** Latest events except failed SSH attempts, newest first. */
  events: AuthEvent[];
  failed_sources: { remote_addr: string; attempts: number; users: string[]; last_at: string }[];
}

export interface AuthLogPage {
  range: string;
  bucket: string;
  from: string;
  to: string;
  lines: AuthLogLine[];
  next: string | null;
  total?: number;
  histogram?: AuthHistogramPoint[];
}

/** GET /alert-thresholds: CPU, memory, disk and network alert thresholds (admin). */
export type ThresholdMetricKey = "cpu" | "mem" | "disk" | "net";
export interface ThresholdValues {
  /** Above this: warning. 0 = no warning. Percent, or Mbit/s for net. */
  warn: number;
  /** Above this: critical. 0 = no critical. */
  critical: number;
  /** Sustained for, minutes; 0 for disk (latest sample). */
  minutes: number;
}
export interface ThresholdRow extends ThresholdValues {
  id: number;
  /** null: the fleet default. */
  server_id: number | null;
  server_name?: string;
  metric: ThresholdMetricKey;
  updated_at: string;
}
export interface ThresholdMetric {
  metric: ThresholdMetricKey;
  label: string;
  unit: string;
  /** Highest valid value; 0 = no limit. */
  max: number;
  windowed: boolean;
  default: ThresholdValues;
  /** Set in the dashboard; null = the built-in default applies. */
  fleet: ThresholdRow | null;
}
export interface AlertThresholds {
  metrics: ThresholdMetric[];
  overrides: ThresholdRow[];
}

/** GET /ssl-reminders: days before certificate expiry at which the SSL alert notifies (admin). */
export interface SSLReminderValues {
  /** Days before expiry, longest first. */
  days: number[];
  /** Within this many days the alert is critical; 0 = only once expired or invalid. */
  critical_days: number;
}
export interface SSLReminders {
  default: SSLReminderValues;
  /** Set in the dashboard; null = the built-in default applies. */
  fleet: SSLReminderValues | null;
  max_days: number;
  updated_at: string | null;
}
