/**
 * Quantum Status Dashboard: local HTTP server with SSE live updates.
 *
 * Collects a full snapshot of all quantum state every few seconds and
 * pushes it to connected browsers. Never exposes secret values.
 */

import { createServer, type IncomingMessage, type ServerResponse, type Server } from "node:http";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { listSecrets } from "./keyring.js";
import { checkDecay, type DecayStatus, type QuantumEnvelope } from "./envelope.js";
import { rotationStatus, type RotationStatus } from "./rotation.js";
import { listEntanglements, type EntanglementPair } from "./entanglement.js";
import { tunnelList } from "./tunnel.js";
import {
  queryAudit,
  detectAnomalies,
  verifyAuditChain,
  verifyAuditChainForAgent,
  type AuditEvent,
  type AccessAnomaly,
  type AuditAction,
  AGENT_HIDDEN_ACTIONS,
} from "./observer.js";
import { collapseEnvironment, readProjectConfig, type CollapseResult } from "./collapse.js";
import { listHooks, type HookEntry, type HookType } from "./hooks.js";
import { listApprovals } from "./approval.js";
import { listMemory } from "./memory.js";
import { checkKeyReadPolicy, getPolicySummary, loadPolicy, PolicyConfigError } from "./policy.js";
import { buildSessions, type AgentSession } from "./sessions.js";
import { getDashboardHtml } from "./dashboard-html.js";
import { PACKAGE_VERSION } from "../version.js";

export interface SecretSnapshot {
  key: string;
  scope: string;
  type: "collapsed" | "superposition";
  environments?: string[];
  defaultEnv?: string;
  decay: DecayStatus;
  accessCount: number;
  lastAccessedAt?: string;
  createdAt: string;
  updatedAt: string;
  description?: string;
  tags?: string[];
  entangled?: { service: string; key: string }[];
  /** Validation provider name (e.g. "openai", "stripe") */
  provider?: string;
  /** Whether reads require explicit approval via MCP */
  requiresApproval?: boolean;
  /** Just-In-Time provisioner name, if any */
  jitProvider?: string;
  /** Whether the rotation format is declared on this envelope */
  hasRotationFormat: boolean;
  /** Rotation-reminder age/due status (value-change based, not TTL) */
  rotation: RotationStatus;
}

export interface TunnelSnapshot {
  id: string;
  createdAt: number;
  expiresAt?: number;
  accessCount: number;
  maxReads?: number;
}

export interface ApprovalSnapshot {
  id: string;
  key: string;
  scope: string;
  reason: string;
  grantedBy: string;
  grantedAt: string;
  expiresAt: string;
  /** Seconds remaining until expiry; negative if expired */
  secondsRemaining: number;
  /** True if HMAC verifies and not expired */
  valid: boolean;
  /** True if HMAC failed (forged/tampered) */
  tampered: boolean;
}

export interface HookSnapshot {
  id: string;
  type: HookType;
  description?: string;
  enabled: boolean;
  match: HookEntry["match"];
  /** A short, human-readable summary of the match criteria */
  matchSummary: string;
}

/**
 * One planted canary for the operator's dashboard. Trips are counted over the
 * audit window (24h): `trips` is the number of `canary` audit events for this
 * key in the window, `lastTripAt` / `lastTripBy` describe the newest one.
 * Never sent to an agent-view dashboard (the field is an empty array there).
 */
export interface CanarySnapshot {
  key: string;
  scope: string;
  /** When the canary was planted (its envelope's createdAt) */
  plantedAt?: string;
  /** Trips (canary audit events) for this key in the audit window */
  trips: number;
  lastTripAt?: string;
  /** Source of the newest trip, with the agent label when one was stamped */
  lastTripBy?: string;
}

export interface ManifestSnapshot {
  /** Total declared keys in `.q-ring.json` `secrets` */
  declared: number;
  /** Number marked `required: true` */
  required: number;
  /** Required keys that are missing from project scope */
  missing: string[];
  /** Required keys that are present but expired */
  expired: string[];
  /** Required keys that are present but stale */
  stale: string[];
}

export interface PolicySnapshot {
  hasMcpPolicy: boolean;
  hasExecPolicy: boolean;
  hasSecretPolicy: boolean;
  /** Counts per restriction so the UI can render at-a-glance dots */
  counts: {
    allowTools: number;
    denyTools: number;
    deniedKeys: number;
    deniedTags: number;
    allowCommands: number;
    denyCommands: number;
    requireApprovalForTags: number;
    requireRotationFormatForTags: number;
  };
  maxTtlSeconds?: number;
  maxRuntimeSeconds?: number;
  /** policy.exec.mcpMaxProfile: least restrictive exec profile an MCP caller may pick. */
  mcpMaxProfile?: "restricted" | "ci" | "unrestricted";
  /**
   * Set when `.q-ring.json` cannot be loaded as a policy. Every policy gate
   * refuses while this is set; the dashboard reports it instead of failing.
   */
  policyError?: string;
}

export interface AuditMetrics {
  /** Counts grouped by action over the audited window */
  byAction: Record<AuditAction, number>;
  /** Counts by source (cli, mcp, agent, etc.) */
  bySource: Record<string, number>;
  /** Top accessed keys (read action) over the window */
  topRead: Array<{ key: string; reads: number }>;
  /** Total events read for the metrics window */
  total: number;
  /** Window covered by the metrics, in seconds */
  windowSeconds: number;
}

export interface ScopeBreakdown {
  global: number;
  project: number;
  team: number;
  org: number;
}

/**
 * One agent session for the dashboard: the summary plus a short tail of
 * recent event lines. Key NAMES only — the dashboard never renders values.
 */
export interface AgentSessionSnapshot extends Omit<AgentSession, "events"> {
  /** Last few events, most recent first */
  recent: Pick<AuditEvent, "timestamp" | "action" | "key" | "detail">[];
}

const SESSION_RECENT_EVENTS = 10;

/**
 * An audit event as the dashboard ships it. The operator's dashboard sends
 * whole events; an agent-view dashboard sends only the display fields, with
 * no prevHash, pid or correlation id (see projectForAgent).
 */
export type DashboardAuditEvent = Pick<AuditEvent, "timestamp" | "action" | "source"> &
  Partial<AuditEvent>;

/** An anomaly whose sample events follow the same projection. */
export type DashboardAnomaly = Omit<AccessAnomaly, "events"> & { events: DashboardAuditEvent[] };

/**
 * Agent-view projection of an audit event: what the dashboard renders and
 * nothing that links events to the hash chain. With prevHash an agent could
 * hash the visible lines and find the one whose predecessor was removed (a
 * canary trip), the tell C5 closed for export_audit and sessions.
 */
function projectForAgent(e: AuditEvent): DashboardAuditEvent {
  return {
    timestamp: e.timestamp,
    action: e.action,
    source: e.source,
    ...(e.key !== undefined ? { key: e.key } : {}),
    ...(e.scope !== undefined ? { scope: e.scope } : {}),
    ...(e.env !== undefined ? { env: e.env } : {}),
    ...(e.agent !== undefined ? { agent: e.agent } : {}),
    ...(e.detail !== undefined ? { detail: e.detail } : {}),
  };
}

export interface DashboardSnapshot {
  /** Snapshot generation timestamp (ISO) */
  timestamp: string;
  /** q-ring version that produced the snapshot */
  version: string;
  /** Project path in use (for manifest/policy resolution) */
  projectPath: string;
  /** All visible secrets (no values) */
  secrets: SecretSnapshot[];
  /** Headline counts of secret health */
  health: {
    healthy: number;
    stale: number;
    expired: number;
    noDecay: number;
    total: number;
    /** Secrets whose rotation reminder is due-soon or overdue */
    rotationDue: number;
  };
  /** Counts per scope */
  scopes: ScopeBreakdown;
  /** Secrets that require approval before MCP read */
  protectedCount: number;
  /** Active entanglement links */
  entanglements: EntanglementPair[];
  /** In-memory tunnels */
  tunnels: TunnelSnapshot[];
  /** Recent audit events (most recent first; "list" filtered out) */
  audit: DashboardAuditEvent[];
  /** Aggregate audit metrics (read counts, top keys, source breakdown) */
  auditMetrics: AuditMetrics;
  /** Detected access anomalies */
  anomalies: DashboardAnomaly[];
  /** Agent sessions in the audit window (per-agent timelines, canary trips included — operator surface) */
  sessions: AgentSessionSnapshot[];
  /** Auto-detected environment & detection source */
  environment: CollapseResult | null;
  /** `.q-ring.json` manifest analysis (declared vs missing) */
  manifest: ManifestSnapshot | null;
  /** Governance policy summary */
  policy: PolicySnapshot;
  /** Active approval tokens (HMAC-verified) */
  approvals: ApprovalSnapshot[];
  /** Registered hooks (shell/http/signal) */
  hooks: HookSnapshot[];
  /** Agent memory key count */
  memoryKeys: number;
  /**
   * Planted canaries with their trips in the audit window. Operator surface
   * only: always an empty array on an agent-view dashboard.
   */
  canaries: CanarySnapshot[];
  /** Audit hash-chain integrity (same data as `qring audit:verify`) */
  auditChain: {
    intact: boolean;
    totalEvents: number;
    validEvents: number;
    brokenAt?: number;
  };
}

const AUDIT_WINDOW_SECONDS = 24 * 60 * 60; // 24h

function toSecretSnapshot(entry: {
  key: string;
  scope: string;
  envelope?: QuantumEnvelope;
  decay?: DecayStatus;
}): SecretSnapshot {
  const envelope = entry.envelope;
  const decay = envelope
    ? checkDecay(envelope)
    : {
        isExpired: false,
        isStale: false,
        lifetimePercent: 0,
        secondsRemaining: null,
        timeRemaining: null,
      };

  return {
    key: entry.key,
    scope: entry.scope,
    type: envelope?.states ? "superposition" : "collapsed",
    environments: envelope?.states ? Object.keys(envelope.states) : undefined,
    defaultEnv: envelope?.defaultEnv,
    decay,
    accessCount: envelope?.meta.accessCount ?? 0,
    lastAccessedAt: envelope?.meta.lastAccessedAt,
    createdAt: envelope?.meta.createdAt ?? "",
    updatedAt: envelope?.meta.updatedAt ?? "",
    description: envelope?.meta.description,
    tags: envelope?.meta.tags,
    entangled: envelope?.meta.entangled,
    provider: envelope?.meta.provider,
    requiresApproval: envelope?.meta.requiresApproval,
    jitProvider: envelope?.meta.jitProvider,
    hasRotationFormat: !!envelope?.meta.rotationFormat,
    rotation: rotationStatus(envelope?.meta ?? { createdAt: "", updatedAt: "" }),
  };
}

function summariseHookMatch(match: HookEntry["match"]): string {
  const parts: string[] = [];
  if (match.key) parts.push(`key=${match.key}`);
  if (match.keyPattern) parts.push(`pattern=${match.keyPattern}`);
  if (match.tag) parts.push(`tag=${match.tag}`);
  if (match.scope) parts.push(`scope=${match.scope}`);
  if (match.action?.length) parts.push(`on=${match.action.join("|")}`);
  return parts.length ? parts.join(" · ") : "any change";
}

function buildManifest(projectPath: string, secrets: SecretSnapshot[]): ManifestSnapshot | null {
  const config = readProjectConfig(projectPath);
  if (!config?.secrets) return null;
  const declared = Object.keys(config.secrets);
  const projectSecrets = new Map(
    secrets.filter((s) => s.scope === "project").map((s) => [s.key, s]),
  );

  const required: string[] = [];
  const missing: string[] = [];
  const expired: string[] = [];
  const stale: string[] = [];

  for (const key of declared) {
    const entry = config.secrets[key];
    if (entry.required) required.push(key);
    const present = projectSecrets.get(key);
    if (!present) {
      if (entry.required) missing.push(key);
      continue;
    }
    if (present.decay.isExpired) expired.push(key);
    else if (present.decay.isStale) stale.push(key);
  }

  return {
    declared: declared.length,
    required: required.length,
    missing,
    expired,
    stale,
  };
}

function buildPolicySnapshot(projectPath: string): PolicySnapshot {
  let summary: ReturnType<typeof getPolicySummary>;
  try {
    summary = getPolicySummary(projectPath);
  } catch (err) {
    // The dashboard is long-running (SSE every 5s): a corrupt .q-ring.json
    // must show up as data, not crash /api/status, the stream or the process.
    if (!(err instanceof PolicyConfigError)) throw err;
    return {
      hasMcpPolicy: false,
      hasExecPolicy: false,
      hasSecretPolicy: false,
      counts: {
        allowTools: 0,
        denyTools: 0,
        deniedKeys: 0,
        deniedTags: 0,
        allowCommands: 0,
        denyCommands: 0,
        requireApprovalForTags: 0,
        requireRotationFormatForTags: 0,
      },
      policyError: err.message,
    };
  }
  const mcp = summary.details.mcp ?? {};
  const exec = summary.details.exec ?? {};
  const sec = summary.details.secrets ?? {};
  return {
    hasMcpPolicy: summary.hasMcpPolicy,
    hasExecPolicy: summary.hasExecPolicy,
    hasSecretPolicy: summary.hasSecretPolicy,
    counts: {
      allowTools: mcp.allowTools?.length ?? 0,
      denyTools: mcp.denyTools?.length ?? 0,
      deniedKeys: mcp.deniedKeys?.length ?? 0,
      deniedTags: mcp.deniedTags?.length ?? 0,
      allowCommands: exec.allowCommands?.length ?? 0,
      denyCommands: exec.denyCommands?.length ?? 0,
      requireApprovalForTags: sec.requireApprovalForTags?.length ?? 0,
      requireRotationFormatForTags: sec.requireRotationFormatForTags?.length ?? 0,
    },
    maxTtlSeconds: sec.maxTtlSeconds,
    maxRuntimeSeconds: exec.maxRuntimeSeconds,
    mcpMaxProfile: exec.mcpMaxProfile,
  };
}

function buildAuditMetrics(events: AuditEvent[]): AuditMetrics {
  const byAction = {} as Record<AuditAction, number>;
  const bySource: Record<string, number> = {};
  const readCounts = new Map<string, number>();

  for (const e of events) {
    byAction[e.action] = (byAction[e.action] ?? 0) + 1;
    bySource[e.source] = (bySource[e.source] ?? 0) + 1;
    if (e.action === "read" && e.key) {
      readCounts.set(e.key, (readCounts.get(e.key) ?? 0) + 1);
    }
  }

  const topRead = [...readCounts.entries()]
    .map(([key, reads]) => ({ key, reads }))
    .sort((a, b) => b.reads - a.reads)
    .slice(0, 10);

  return {
    byAction,
    bySource,
    topRead,
    total: events.length,
    windowSeconds: AUDIT_WINDOW_SECONDS,
  };
}

/**
 * Canaries from the entries collectSnapshot already listed (the same filter
 * as listCanaries() in canary.ts, without a second pass over the keyring),
 * joined with the `canary` trip events in the audit window.
 */
function buildCanaries(
  entries: { key: string; scope: string; envelope?: QuantumEnvelope }[],
  auditWindow: AuditEvent[],
): CanarySnapshot[] {
  const out: CanarySnapshot[] = [];
  for (const entry of entries) {
    const meta = entry.envelope?.meta;
    if (!meta?.canary) continue;
    const trips = auditWindow.filter(
      (e) =>
        e.action === "canary" &&
        e.key === entry.key &&
        (e.scope === undefined || e.scope === entry.scope),
    );
    let last: AuditEvent | undefined;
    for (const e of trips) {
      if (!last || e.timestamp > last.timestamp) last = e;
    }
    out.push({
      key: entry.key,
      scope: entry.scope,
      ...(meta.createdAt ? { plantedAt: meta.createdAt } : {}),
      trips: trips.length,
      ...(last
        ? {
            lastTripAt: last.timestamp,
            lastTripBy: last.agent ? `${last.source} (${last.agent})` : last.source,
          }
        : {}),
    });
  }
  return out;
}

interface AgentVisibility {
  /** Entries the caller may list (what `list_secrets` returns over MCP). */
  entries: ListedEntry[];
  isKeyVisible: (key: string) => boolean;
  /** An event passes when its key (if any) is visible and its detail names no hidden key. */
  isEventVisible: (e: AuditEvent) => boolean;
  /**
   * Teach the view more key names (every `key` in the audit window): a key
   * that was deleted after being named in another event's detail is not
   * listed, so it would otherwise slip past the detail scrub.
   */
  learnNames: (names: Iterable<string | undefined>) => void;
}

type ListedEntry = ReturnType<typeof listSecrets>[number];

const KEY_NAME_CHAR = /[A-Za-z0-9_.-]/;

/** True when `name` occurs in `text` as a whole key name, not inside a longer one. */
function mentionsKey(text: string, name: string): boolean {
  let from = 0;
  for (;;) {
    const i = text.indexOf(name, from);
    if (i < 0) return false;
    const before = i > 0 ? text[i - 1] : "";
    const after = text[i + name.length] ?? "";
    if (!KEY_NAME_CHAR.test(before) && !KEY_NAME_CHAR.test(after)) return true;
    from = i + 1;
  }
}

/**
 * Key-name visibility for an agent-view dashboard, the rule `list_secrets`
 * applies to an MCP caller (checkKeyReadPolicy). A listed key is visible when
 * at least one of its entries passes. A name that is not in the vault (a
 * deleted key still in the audit window, a missing manifest key) is judged on
 * its name alone, since there are no tags to check. An event whose detail
 * names a hidden key ("entangled with X") is dropped as well. A policy file
 * that cannot be loaded hides every key (the policy card reports the error).
 */
function agentVisibility(listed: ListedEntry[], projectPath: string): AgentVisibility {
  let entries: ListedEntry[];
  let deniedNames: string[];
  try {
    entries = listed.filter(
      (e) => checkKeyReadPolicy(e.key, e.envelope?.meta.tags, projectPath).allowed,
    );
    deniedNames = loadPolicy(projectPath).mcp?.deniedKeys ?? [];
  } catch (err) {
    if (!(err instanceof PolicyConfigError)) throw err;
    return {
      entries: [],
      isKeyVisible: () => false,
      isEventVisible: (e) => e.key === undefined,
      learnNames: () => {},
    };
  }

  const visible = new Set(entries.map((e) => e.key));
  const hidden = new Set(
    [...listed.map((e) => e.key), ...deniedNames].filter((k) => !visible.has(k)),
  );
  const isKeyVisible = (key: string): boolean =>
    visible.has(key) ||
    (!hidden.has(key) && checkKeyReadPolicy(key, undefined, projectPath).allowed);
  const learnNames = (names: Iterable<string | undefined>): void => {
    for (const name of names) {
      if (name !== undefined && !visible.has(name) && !hidden.has(name) && !isKeyVisible(name)) {
        hidden.add(name);
      }
    }
  };
  const isEventVisible = (e: AuditEvent): boolean => {
    if (e.key !== undefined && !isKeyVisible(e.key)) return false;
    const detail = e.detail;
    if (detail === undefined) return true;
    for (const name of hidden) if (mentionsKey(detail, name)) return false;
    return true;
  };
  return { entries, isKeyVisible, isEventVisible, learnNames };
}

/**
 * Agent view of the anomaly list: sample events the caller may not see are
 * dropped, and so is a count-based anomaly that counted any of them, since its
 * description would still reflect reads the caller may not see. A chain break
 * stays (the event goes, the verdict does not).
 */
function anomaliesForAgent(
  anomalies: AccessAnomaly[],
  isEventVisible: (e: AuditEvent) => boolean,
): AccessAnomaly[] {
  const out: AccessAnomaly[] = [];
  for (const a of anomalies) {
    const events = a.events.filter(isEventVisible);
    if (events.length < a.events.length && a.type !== "tampered") continue;
    out.push({ ...a, events });
  }
  return out;
}

function manifestForAgent(
  manifest: ManifestSnapshot | null,
  isKeyVisible: (key: string) => boolean,
): ManifestSnapshot | null {
  if (!manifest) return null;
  return {
    ...manifest,
    missing: manifest.missing.filter(isKeyVisible),
    expired: manifest.expired.filter(isKeyVisible),
    stale: manifest.stale.filter(isKeyVisible),
  };
}

/**
 * @param agentView the dashboard an MCP agent started: it holds the URL and
 *   token, so it can read every snapshot. Drop the actions agents must never
 *   see (canary trips and alert records), and apply the caller's key policy
 *   (policy.mcp deniedKeys / readableKeys / deniedTags) to every collection
 *   that names a key, so the page shows what `list_secrets` would.
 */
export function collectSnapshot(agentView = false): DashboardSnapshot {
  const projectPath = process.cwd();
  const listed = listSecrets({ source: "api", silent: true, projectPath });
  const view = agentView ? agentVisibility(listed, projectPath) : null;
  const entries = view ? view.entries : listed;
  const isKeyVisible = view ? view.isKeyVisible : (): boolean => true;

  const secrets = view
    ? entries
        .map(toSecretSnapshot)
        .map((s) =>
          s.entangled ? { ...s, entangled: s.entangled.filter((p) => isKeyVisible(p.key)) } : s,
        )
    : entries.map(toSecretSnapshot);

  let healthy = 0;
  let stale = 0;
  let expired = 0;
  let noDecay = 0;
  let rotationDue = 0;
  let protectedCount = 0;
  const scopes: ScopeBreakdown = { global: 0, project: 0, team: 0, org: 0 };

  for (const s of secrets) {
    if (!s.decay.timeRemaining) noDecay++;
    else if (s.decay.isExpired) expired++;
    else if (s.decay.isStale) stale++;
    else healthy++;
    if (s.requiresApproval) protectedCount++;
    if (s.rotation.state === "due-soon" || s.rotation.state === "overdue") rotationDue++;
    if (s.scope === "global") scopes.global++;
    else if (s.scope === "project") scopes.project++;
    else if (s.scope === "team") scopes.team++;
    else if (s.scope === "org") scopes.org++;
  }

  const rawWindow = queryAudit({
    since: new Date(Date.now() - AUDIT_WINDOW_SECONDS * 1000).toISOString(),
  });
  // Names of keys that only live in the audit window (deleted since) must be
  // judged too, or a detail such as "entangled with X" could still name them.
  view?.learnNames(rawWindow.map((e) => e.key));
  const auditWindow = rawWindow.filter(
    (e) =>
      e.action !== "list" &&
      !(agentView && AGENT_HIDDEN_ACTIONS.includes(e.action)) &&
      (!view || view.isEventVisible(e)),
  );

  const recent: DashboardAuditEvent[] = agentView
    ? auditWindow.slice(0, 80).map(projectForAgent)
    : auditWindow.slice(0, 80);
  const anomalies: DashboardAnomaly[] = view
    ? anomaliesForAgent(detectAnomalies(undefined, view), view.isEventVisible).map((a) => ({
        ...a,
        events: a.events.map(projectForAgent),
      }))
    : detectAnomalies();

  const sessions = buildSessions(auditWindow, SESSION_RECENT_EVENTS).map<AgentSessionSnapshot>(
    ({ events, ...summary }) => ({
      ...summary,
      recent: events.map((e) => ({
        timestamp: e.timestamp,
        action: e.action,
        ...(e.key ? { key: e.key } : {}),
        ...(e.detail ? { detail: e.detail } : {}),
      })),
    }),
  );

  const approvals = listApprovals()
    .filter((a) => !agentView || isKeyVisible(a.key))
    .map<ApprovalSnapshot>((a) => ({
      id: a.id,
      key: a.key,
      scope: a.scope,
      reason: a.reason,
      grantedBy: a.grantedBy,
      grantedAt: a.grantedAt,
      expiresAt: a.expiresAt,
      secondsRemaining: Math.floor((new Date(a.expiresAt).getTime() - Date.now()) / 1000),
      valid: a.valid && !a.tampered,
      tampered: a.tampered,
    }));

  const hookEntries = listHooks().map<HookSnapshot>((h) => ({
    id: h.id,
    type: h.type,
    description: h.description,
    enabled: h.enabled,
    match: h.match,
    matchSummary: summariseHookMatch(h.match),
  }));

  return {
    timestamp: new Date().toISOString(),
    version: PACKAGE_VERSION,
    projectPath,
    secrets,
    health: { healthy, stale, expired, noDecay, total: secrets.length, rotationDue },
    scopes,
    protectedCount,
    entanglements: agentView
      ? listEntanglements().filter((p) => isKeyVisible(p.source.key) && isKeyVisible(p.target.key))
      : listEntanglements(),
    tunnels: tunnelList(),
    audit: recent,
    auditMetrics: buildAuditMetrics(auditWindow),
    anomalies,
    sessions,
    environment: collapseEnvironment({ projectPath }),
    // Built from the full listing, then names filtered: built from the
    // filtered list, a hidden required key would surface as "missing".
    manifest: agentView
      ? manifestForAgent(buildManifest(projectPath, listed.map(toSecretSnapshot)), isKeyVisible)
      : buildManifest(projectPath, secrets),
    policy: buildPolicySnapshot(projectPath),
    approvals,
    hooks: hookEntries,
    memoryKeys: listMemory().length,
    // An agent-view dashboard never learns which keys are canaries: the
    // projection already drops canary actions, and this list is the other
    // way a tripwire could be read off the page.
    canaries: agentView ? [] : buildCanaries(entries, auditWindow),
    // Agent view: counts and the break position skip canary records
    // (verifyAuditChainForAgent), like MCP verify_audit_chain.
    auditChain: (() => {
      if (agentView) {
        const chain = verifyAuditChainForAgent();
        return {
          intact: chain.valid,
          totalEvents: chain.totalEvents,
          validEvents: chain.validEvents,
          ...(chain.brokenAt != null ? { brokenAt: chain.brokenAt } : {}),
        };
      }
      const chain = verifyAuditChain();
      return {
        intact: chain.intact,
        totalEvents: chain.totalEvents,
        validEvents: chain.validEvents,
        ...(chain.brokenAt != null ? { brokenAt: chain.brokenAt } : {}),
      };
    })(),
  };
}

export interface DashboardServerOptions {
  port?: number;
  /** Started for an MCP agent: snapshots omit canary records (see collectSnapshot). */
  agentView?: boolean;
}

// Enforced on every response. The page is fully self-contained (inline
// CSS/JS, no external fetches), so the CSP can deny everything except inline
// code and same-origin SSE. `no-referrer` keeps the ?token= URL out of any
// outbound Referer header; `no-store` keeps the token-bearing HTML out of
// shared caches.
const SECURITY_HEADERS: Record<string, string> = {
  "Content-Security-Policy":
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store",
};

function timingSafeStringEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}

export function startDashboardServer(options: DashboardServerOptions = {}): {
  port: number;
  token: string;
  url: string;
  close: () => void;
  server: Server;
} {
  const port = options.port ?? 9876;
  const clients = new Set<ServerResponse>();
  let intervalHandle: ReturnType<typeof setInterval> | null = null;

  // Per-launch bearer token. The dashboard binds to 127.0.0.1, but on a shared
  // host any local user/process could otherwise read key names, the audit log,
  // and approvals. Every route requires this token (passed as ?token=).
  const token = randomBytes(24).toString("base64url");
  const html = getDashboardHtml(token, { agentView: options.agentView === true });

  function broadcast() {
    const snapshot = collectSnapshot(options.agentView);
    const data = `data: ${JSON.stringify(snapshot)}\n\n`;
    for (const res of clients) {
      if (res.writableEnded || res.destroyed) {
        clients.delete(res);
        continue;
      }
      try {
        const ok = res.write(data);
        if (!ok) {
          clients.delete(res);
          try {
            res.end();
          } catch {
            try {
              res.destroy();
            } catch {
              /* noop */
            }
          }
        }
      } catch {
        clients.delete(res);
        try {
          res.end();
        } catch {
          try {
            res.destroy();
          } catch {
            /* noop */
          }
        }
      }
    }
  }

  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    let pathname: string;
    let query: URLSearchParams;
    try {
      const parsed = new URL(req.url ?? "/", "http://127.0.0.1");
      pathname = parsed.pathname;
      query = parsed.searchParams;
    } catch {
      res.writeHead(400, { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8" });
      res.end("Bad Request: invalid URL");
      return;
    }

    const provided = query.get("token") ?? "";
    if (!timingSafeStringEqual(provided, token)) {
      res.writeHead(403, { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8" });
      res.end("Forbidden: missing or invalid token");
      return;
    }

    if (pathname === "/events") {
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
      });

      const snapshot = collectSnapshot(options.agentView);
      res.write(`data: ${JSON.stringify(snapshot)}\n\n`);

      clients.add(res);
      req.on("close", () => clients.delete(res));
      return;
    }

    if (pathname === "/api/status") {
      const snapshot = collectSnapshot(options.agentView);
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        "Content-Type": "application/json",
      });
      res.end(JSON.stringify(snapshot, null, 2));
      return;
    }

    res.writeHead(200, { ...SECURITY_HEADERS, "Content-Type": "text/html; charset=utf-8" });
    res.end(html);
  });

  server.listen(port, "127.0.0.1", () => {
    intervalHandle = setInterval(broadcast, 5000);
    if (intervalHandle && typeof intervalHandle === "object" && "unref" in intervalHandle) {
      intervalHandle.unref();
    }
  });

  return {
    port,
    token,
    url: `http://127.0.0.1:${port}/?token=${token}`,
    close: () => {
      if (intervalHandle) clearInterval(intervalHandle);
      for (const res of clients) {
        try {
          res.end();
        } catch {
          /* noop */
        }
      }
      clients.clear();
      server.close();
    },
    server,
  };
}
