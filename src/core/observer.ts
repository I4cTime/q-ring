/**
 * Observer Effect: every secret read/write/delete is logged.
 * Audit trail stored at ~/.config/q-ring/audit.jsonl
 *
 * The act of observation changes the state — each access increments
 * the envelope's access counter and records a timestamp.
 *
 * Hash-chain integrity: each event includes a SHA-256 hash of the
 * previous event, creating a tamper-evident chain. If any event is
 * modified or deleted, the chain breaks and `audit:verify` reports it.
 */

import {
  existsSync,
  mkdirSync,
  appendFileSync,
  chmodSync,
  readFileSync,
  openSync,
  fstatSync,
  readSync,
  closeSync,
  statSync,
} from "node:fs";
import { join } from "node:path";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { Entry } from "./backend.js";
import { withFileLock } from "../utils/file-lock.js";
import { configDir } from "../utils/config-dir.js";

// The audit chain's tamper-evidence root is a keyed anchor — the HMAC of the
// head line — stored in the OS keyring, OUTSIDE the log file. The per-line
// SHA-256 chain (below) stays for cheap in-file consistency and backward
// compatibility, but it's forgeable on its own (no secret). The keyed anchor is
// what defeats tail-truncation and full-file rewrite: an attacker who can write
// audit.jsonl still can't produce a head line whose HMAC matches the anchor, nor
// update the anchor, without OS-keyring access. Fixed key, never rotated.
const AUDIT_KEYRING_SERVICE = "qring-audit-chain";
const AUDIT_KEY_ACCOUNT = "hmac-key";
const AUDIT_ANCHOR_ACCOUNT = "chain-head";

let warnedNoKeyring = false;

/** Random HMAC key from the OS keyring, or null (with a one-time warning). */
function getAuditKey(): Buffer | null {
  try {
    const entry = new Entry(AUDIT_KEYRING_SERVICE, AUDIT_KEY_ACCOUNT);
    const stored = entry.getPassword();
    if (stored) return Buffer.from(stored, "base64");
    const key = randomBytes(32);
    entry.setPassword(key.toString("base64"));
    return key;
  } catch {
    if (!warnedNoKeyring) {
      console.error(
        "q-ring: WARNING — OS keyring unavailable; the audit chain has no keyed " +
          "anchor on this host and is NOT tamper-evident against truncation or " +
          "full-file rewrite. (In-file SHA-256 chaining still detects edits.)",
      );
      warnedNoKeyring = true;
    }
    return null;
  }
}

function headAnchor(line: string, key: Buffer): string {
  return createHmac("sha256", key).update(line).digest("hex");
}

function readStoredAnchor(): string | null {
  try {
    return new Entry(AUDIT_KEYRING_SERVICE, AUDIT_ANCHOR_ACCOUNT).getPassword() ?? null;
  } catch {
    return null;
  }
}

function writeStoredAnchor(hash: string): void {
  try {
    new Entry(AUDIT_KEYRING_SERVICE, AUDIT_ANCHOR_ACCOUNT).setPassword(hash);
  } catch {
    /* ignore — anchor is best-effort when the keyring is unavailable */
  }
}

export type AuditAction =
  | "read"
  | "write"
  | "delete"
  | "list"
  | "export"
  | "generate"
  | "entangle"
  | "tunnel"
  | "teleport"
  | "collapse"
  | "approve"
  | "revoke"
  | "policy_deny"
  | "rotate"
  | "push"
  | "canary"
  | "canary_alert"
  | "wrap";

/**
 * Actions no agent-facing surface may show: canary trips and canary alert
 * delivery records (both name a canary). MCP audit_log, export_audit and the
 * qring://sessions resources drop them; the operator's CLI keeps them.
 */
export const AGENT_HIDDEN_ACTIONS: readonly AuditAction[] = ["canary", "canary_alert"];

export interface AuditEvent {
  timestamp: string;
  action: AuditAction;
  key?: string;
  scope?: string;
  env?: string;
  source: "cli" | "mcp" | "agent" | "api" | "hook" | "ci";
  detail?: string;
  pid: number;
  /** SHA-256 hash of the previous event line for chain integrity */
  prevHash?: string;
  /** Correlation ID to group related events across a single operation */
  correlationId?: string;
  /**
   * Client-supplied agent label (MCP clientInfo name@version). Audit metadata
   * ONLY — it is trivially spoofable and must never gate authorization.
   */
  agent?: string;
}

let auditAgentLabel: string | null = null;

/**
 * Set the agent label stamped on subsequent audit events from this process.
 * The label comes from the MCP initialize handshake (clientInfo) and is
 * untrusted input: printable ASCII only, capped at 128 chars.
 */
export function setAuditAgentLabel(label: string | null): void {
  if (label === null) {
    auditAgentLabel = null;
    return;
  }
  const cleaned = label
    .replace(/[^\x20-\x7e]/g, "")
    .trim()
    .slice(0, 128);
  auditAgentLabel = cleaned.length > 0 ? cleaned : null;
}

export function getAuditAgentLabel(): string | null {
  return auditAgentLabel;
}

/**
 * Strip C0/DEL control characters (ANSI escape injection into `qring audit`
 * output) and cap length. Unicode is kept — details legitimately carry it.
 */
function sanitizeAuditText(value: string, max: number): string {
  const cleaned = Array.from(value)
    .filter((ch) => {
      const cp = ch.codePointAt(0) ?? 0;
      return cp >= 0x20 && cp !== 0x7f;
    })
    .join("");
  return cleaned.length > max ? `${cleaned.slice(0, max)}…` : cleaned;
}

function getAuditDir(): string {
  if (process.env.QRING_AUDIT_DIR) {
    if (!existsSync(process.env.QRING_AUDIT_DIR)) {
      mkdirSync(process.env.QRING_AUDIT_DIR, { recursive: true, mode: 0o700 });
    }
    return process.env.QRING_AUDIT_DIR;
  }
  const dir = configDir();
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  return dir;
}

function getAuditPath(): string {
  return join(getAuditDir(), "audit.jsonl");
}

function getLastLineHash(): string | undefined {
  const path = getAuditPath();
  if (!existsSync(path)) return undefined;

  try {
    const fd = openSync(path, "r");
    const stat = fstatSync(fd);
    if (stat.size === 0) {
      closeSync(fd);
      return undefined;
    }

    // Read up to the last 8KB to find the last line
    const tailSize = Math.min(stat.size, 8192);
    const buf = Buffer.alloc(tailSize);
    readSync(fd, buf, 0, tailSize, stat.size - tailSize);
    closeSync(fd);

    const tail = buf.toString("utf8");
    const lines = tail.split("\n").filter((l) => l.trim());
    if (lines.length === 0) return undefined;

    const lastLine = lines[lines.length - 1];
    return createHash("sha256").update(lastLine).digest("hex");
  } catch {
    return undefined;
  }
}

export function logAudit(event: Omit<AuditEvent, "timestamp" | "pid" | "prevHash">): void {
  try {
    // Reading the previous head, appending, and updating the keyed anchor must
    // be one atomic critical section — otherwise two concurrent writers (MCP +
    // CLI + dashboard) can compute the same prevHash/anchor and branch the chain.
    // Reuses the same on-disk lock as the JIT path (B1).
    withFileLock(
      "audit-chain",
      () => {
        const prevHash = getLastLineHash();
        const full: AuditEvent = {
          ...event,
          timestamp: new Date().toISOString(),
          pid: process.pid,
          prevHash,
        };
        if (full.agent === undefined && auditAgentLabel) {
          full.agent = auditAgentLabel;
        }
        // key/detail can carry attacker-influenced text (wrapped-server tool
        // names and error messages, MCP-chosen key names). JSONL escapes
        // control chars at rest, but they revive on parse — strip at write so
        // no render site can be terminal-escape-injected.
        if (full.key !== undefined) full.key = sanitizeAuditText(full.key, 256);
        if (full.detail !== undefined) full.detail = sanitizeAuditText(full.detail, 600);
        if (full.scope !== undefined) full.scope = sanitizeAuditText(full.scope, 128);
        if (full.env !== undefined) full.env = sanitizeAuditText(full.env, 128);
        const line = JSON.stringify(full);
        const path = getAuditPath();
        appendFileSync(path, line + "\n", { mode: 0o600 });
        // `mode` only applies when appendFileSync creates the file; chmod fixes
        // the perms of a log created by an older (world-readable) version.
        try {
          chmodSync(path, 0o600);
        } catch {
          /* ignore */
        }
        // Advance the keyed anchor to the HMAC of the new head line.
        const key = getAuditKey();
        if (key) writeStoredAnchor(headAnchor(line, key));
      },
      { timeoutMs: 5000 },
    );
  } catch (err) {
    // audit logging (incl. a lock timeout) must never crash the app — but a
    // silently dropped event is undebuggable, so leave a trace on request.
    if (process.env.QRING_DEBUG) {
      console.error(
        `q-ring: audit event dropped (${event.action}${event.key ? ` ${event.key}` : ""}): ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }
}

export interface AuditQuery {
  key?: string;
  action?: AuditAction;
  since?: string;
  limit?: number;
  source?: AuditEvent["source"];
  correlationId?: string;
  agent?: string;
}

/** Cap bytes read from audit log to avoid loading multi-GB files into memory. */
const MAX_AUDIT_BYTES = 12 * 1024 * 1024;

export function queryAudit(query: AuditQuery = {}): AuditEvent[] {
  const path = getAuditPath();
  if (!existsSync(path)) return [];

  try {
    const st = statSync(path);
    const readStart = st.size > MAX_AUDIT_BYTES ? st.size - MAX_AUDIT_BYTES : 0;
    const readLen = st.size > MAX_AUDIT_BYTES ? MAX_AUDIT_BYTES : st.size;
    const buf = Buffer.alloc(readLen);
    const fd = openSync(path, "r");
    readSync(fd, buf, 0, readLen, readStart);
    closeSync(fd);
    let text = buf.toString("utf8");
    if (readStart > 0) {
      const firstNl = text.indexOf("\n");
      if (firstNl !== -1) text = text.slice(firstNl + 1);
    }
    const lines = text.split("\n").filter((l) => l.trim());

    let events: AuditEvent[] = lines
      .map((line) => {
        try {
          return JSON.parse(line) as AuditEvent;
        } catch {
          return null;
        }
      })
      .filter((e): e is AuditEvent => e !== null);

    if (query.key) events = events.filter((e) => e.key === query.key);
    if (query.action) events = events.filter((e) => e.action === query.action);
    if (query.source) events = events.filter((e) => e.source === query.source);
    if (query.correlationId) events = events.filter((e) => e.correlationId === query.correlationId);
    if (query.agent) events = events.filter((e) => e.agent === query.agent);
    if (query.since) {
      const since = new Date(query.since).getTime();
      events = events.filter((e) => new Date(e.timestamp).getTime() >= since);
    }

    events.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());

    if (query.limit) events = events.slice(0, query.limit);

    return events;
  } catch {
    return [];
  }
}

export interface VerifyResult {
  totalEvents: number;
  validEvents: number;
  brokenAt?: number;
  brokenEvent?: AuditEvent;
  intact: boolean;
  /** Set when the break is explained by something other than a per-line hash. */
  reason?: string;
}

/**
 * Verify the hash-chain integrity of the entire audit log.
 * Returns the first break point if the chain has been tampered with.
 */
export function verifyAuditChain(): VerifyResult {
  const path = getAuditPath();
  if (!existsSync(path)) {
    return { totalEvents: 0, validEvents: 0, intact: true };
  }

  const lines = readFileSync(path, "utf8")
    .split("\n")
    .filter((l) => l.trim());

  if (lines.length === 0) {
    return { totalEvents: 0, validEvents: 0, intact: true };
  }

  let validEvents = 0;

  for (let i = 0; i < lines.length; i++) {
    let event: AuditEvent;
    try {
      event = JSON.parse(lines[i]);
    } catch {
      return {
        totalEvents: lines.length,
        validEvents,
        brokenAt: i,
        intact: false,
      };
    }

    if (i === 0) {
      validEvents++;
      continue;
    }

    const expectedHash = createHash("sha256")
      .update(lines[i - 1])
      .digest("hex");

    if (event.prevHash !== expectedHash) {
      return {
        totalEvents: lines.length,
        validEvents,
        brokenAt: i,
        brokenEvent: event,
        intact: false,
      };
    }

    validEvents++;
  }

  // Keyed-anchor check: the head line's HMAC must match the anchor stored in the
  // keyring. This is what catches tail truncation (the head line changed) and a
  // full self-consistent rewrite (the attacker can't recompute a matching HMAC
  // without the key). Only enforced when both a key and a stored anchor exist —
  // a keyless host, or a log predating the anchor, degrades to per-line checks.
  const key = getAuditKey();
  const anchor = key ? readStoredAnchor() : null;
  if (key && anchor !== null) {
    const head = headAnchor(lines[lines.length - 1], key);
    if (head !== anchor) {
      return {
        totalEvents: lines.length,
        validEvents,
        brokenAt: lines.length - 1,
        intact: false,
        reason:
          "audit head does not match the keyed anchor in the OS keyring — the " +
          "log was truncated or rewritten",
      };
    }
  }

  return { totalEvents: lines.length, validEvents, intact: true };
}

/**
 * The agent's view of a chain verification. Counts and positions refer to the
 * agent-visible line sequence (lines whose action is not in
 * AGENT_HIDDEN_ACTIONS), so the payload cannot reveal how many canary records
 * the log holds or where they sit. `totalEvents` / `validEvents` are
 * deprecated on the MCP surface and go away in 1.0; `valid` + `brokenAt`
 * replace them.
 */
export interface AgentVerifyResult {
  ok: true;
  valid: boolean;
  /** Index of the first broken line among agent-visible lines. */
  brokenAt?: number;
  reason?: string;
  /** @deprecated Removed from the MCP payload in 1.0. */
  totalEvents: number;
  /** @deprecated Removed from the MCP payload in 1.0. */
  validEvents: number;
}

/**
 * verifyAuditChain() mapped onto the agent-visible line sequence. The raw
 * result (CLI, doctor, operator dashboard) is unchanged. A break on a hidden
 * line is reported at the next visible line (or at the visible count when
 * none follows); a keyed-anchor mismatch keeps `reason` and points at the
 * last visible line. The broken event itself is never returned.
 */
export function verifyAuditChainForAgent(): AgentVerifyResult {
  const raw = verifyAuditChain();
  const path = getAuditPath();
  const lines = existsSync(path)
    ? readFileSync(path, "utf8")
        .split("\n")
        .filter((l) => l.trim())
    : [];

  // Map over exactly the lines the raw verification saw: a writer may have
  // appended between the two reads, and appends only extend the tail.
  const hidden = new Set<string>(AGENT_HIDDEN_ACTIONS);
  const visible = lines.slice(0, raw.totalEvents).map((l) => {
    try {
      const event = JSON.parse(l) as Partial<AuditEvent>;
      return !(typeof event.action === "string" && hidden.has(event.action));
    } catch {
      // Unparseable: no action to hide by, and it is the break point anyway.
      return true;
    }
  });
  const visibleBefore = (end: number): number => visible.slice(0, end).filter(Boolean).length;

  const totalEvents = visibleBefore(visible.length);
  const result: AgentVerifyResult = {
    ok: true,
    valid: raw.intact,
    totalEvents,
    validEvents: visibleBefore(raw.validEvents),
  };

  if (!raw.intact) {
    if (raw.reason !== undefined) {
      result.reason = raw.reason;
      result.brokenAt = Math.max(totalEvents - 1, 0);
    } else if (raw.brokenAt !== undefined) {
      result.brokenAt = visibleBefore(raw.brokenAt);
    }
  }

  return result;
}

export interface ExportOptions {
  since?: string;
  until?: string;
  format?: "jsonl" | "json" | "csv";
  /**
   * Drop events with these actions before rendering (e.g. MCP-facing exports
   * hide canary trips). A filtered export also drops every event's
   * `prevHash`: each one is the SHA-256 of the line before it, so the event
   * after a removed line would name a hash that no exported line has, and
   * re-hashing the export would point at exactly where a trip was cut out.
   * A filtered export cannot be chain-verified anyway; `qring audit:export`
   * (unfiltered) and `audit:verify` remain the integrity surfaces.
   */
  excludeActions?: AuditAction[];
}

/**
 * Export audit events in a portable format, optionally filtered by time range.
 */
export function exportAudit(opts: ExportOptions = {}): string {
  const path = getAuditPath();
  if (!existsSync(path)) return opts.format === "json" ? "[]" : "";

  const lines = readFileSync(path, "utf8")
    .split("\n")
    .filter((l) => l.trim());

  let events: AuditEvent[] = lines
    .map((l) => {
      try {
        return JSON.parse(l) as AuditEvent;
      } catch {
        return null;
      }
    })
    .filter((e): e is AuditEvent => e !== null);

  if (opts.since) {
    const since = new Date(opts.since).getTime();
    events = events.filter((e) => new Date(e.timestamp).getTime() >= since);
  }
  if (opts.until) {
    const until = new Date(opts.until).getTime();
    events = events.filter((e) => new Date(e.timestamp).getTime() <= until);
  }
  if (opts.excludeActions?.length) {
    const excluded = new Set(opts.excludeActions);
    events = events
      .filter((e) => !excluded.has(e.action))
      .map(({ prevHash: _prevHash, ...rest }) => rest);
  }

  if (opts.format === "json") {
    return JSON.stringify(events, null, 2);
  }

  if (opts.format === "csv") {
    // RFC 4180 quoting plus a formula-injection guard: a field an agent can
    // influence must not become =cmd|… when the CSV lands in a spreadsheet.
    const csvField = (v: string | number | undefined): string => {
      let s = v === undefined ? "" : String(v);
      if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
      return `"${s.replace(/"/g, '""')}"`;
    };
    const header = "timestamp,action,key,scope,env,source,agent,pid,correlationId,detail";
    const rows = events.map((e) =>
      [
        csvField(e.timestamp),
        csvField(e.action),
        csvField(e.key),
        csvField(e.scope),
        csvField(e.env),
        csvField(e.source),
        csvField(e.agent),
        csvField(e.pid),
        csvField(e.correlationId),
        csvField(e.detail),
      ].join(","),
    );
    return [header, ...rows].join("\n");
  }

  return events.map((e) => JSON.stringify(e)).join("\n");
}

export interface AccessAnomaly {
  type: "burst" | "unusual-hour" | "new-source" | "tampered";
  description: string;
  events: AuditEvent[];
}

export interface AnomalyAgentView {
  /**
   * True when the caller's key policy lets it see this key. Reads of keys it
   * rejects are dropped before any anomaly is computed, so neither a key
   * name nor a count derived from hidden reads reaches the caller.
   */
  isKeyVisible: (key: string) => boolean;
}

/**
 * Heuristic anomaly scan over the last hour of reads plus a chain check.
 * Pass `agentView` for an agent-facing surface: reads of keys the caller may
 * not see are ignored, and a chain break is reported on the agent-visible
 * line numbering (verifyAuditChainForAgent) without the broken event.
 */
export function detectAnomalies(key?: string, agentView?: AnomalyAgentView): AccessAnomaly[] {
  let recent = queryAudit({
    key,
    action: "read",
    since: new Date(Date.now() - 3600000).toISOString(),
  });
  if (agentView) {
    recent = recent.filter((e) => e.key === undefined || agentView.isKeyVisible(e.key));
  }

  const anomalies: AccessAnomaly[] = [];

  if (key && recent.length > 50) {
    anomalies.push({
      type: "burst",
      description: `${recent.length} reads of "${key}" in the last hour`,
      events: recent.slice(0, 10),
    });
  }

  const nightAccess = recent.filter((e) => {
    const hour = new Date(e.timestamp).getHours();
    return hour >= 1 && hour < 5;
  });

  if (nightAccess.length > 0) {
    anomalies.push({
      type: "unusual-hour",
      description: `${nightAccess.length} access(es) during unusual hours (1am-5am)`,
      events: nightAccess,
    });
  }

  if (agentView) {
    const verification = verifyAuditChainForAgent();
    if (!verification.valid) {
      anomalies.push({
        type: "tampered",
        description: `Audit chain broken at event #${verification.brokenAt}`,
        events: [],
      });
    }
    return anomalies;
  }

  const verification = verifyAuditChain();
  if (!verification.intact) {
    anomalies.push({
      type: "tampered",
      description: `Audit chain broken at event #${verification.brokenAt}`,
      events: verification.brokenEvent ? [verification.brokenEvent] : [],
    });
  }

  return anomalies;
}
