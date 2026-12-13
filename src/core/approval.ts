/**
 * Stronger Approval Workflows (Zero-Trust Agent)
 *
 * Manages scoped, reasoned, time-limited approval tokens for accessing
 * protected secrets via MCP. Each token carries:
 * - Reason: why the approval was granted
 * - Workspace / session binding
 * - HMAC verification to prevent tampering
 * - Expiry enforcement
 *
 * Approvals are stored in a file so the CLI can grant them and the MCP
 * server can read and verify them.
 */

import { existsSync, readFileSync, writeFileSync, mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { loadJsonRegistry } from "../utils/registry.js";
import { configDir } from "../utils/config-dir.js";
import { Entry } from "./backend.js";

export interface ApprovalEntry {
  id: string;
  key: string;
  scope: string;
  /**
   * The resolved service identity the approval is bound to (e.g.
   * `q-ring:project:<hashProjectPath>`), not the coarse `scope` label. This is
   * what actually isolates one project from another — the `scope` string is
   * `"project"` for *every* project. Absent on pre-v0.14 entries; a check that
   * requires a service will not match those (fail closed) — they must be
   * re-granted.
   */
  service?: string;
  reason: string;
  grantedBy: string;
  grantedAt: string;
  expiresAt: string;
  workspace?: string;
  sessionId?: string;
  hmac: string;
}

interface ApprovalRegistry {
  approvals: ApprovalEntry[];
}

// The registry's HMAC key lives in the OS keyring (through the same `Entry`
// shim the audit anchor uses), so a same-user process that can read and write
// approvals.json still cannot mint a grant that verifies. A pre-0.20 install
// kept it in a plain 0600 `.approval-key` file beside the registry: on first
// use with a working keyring that file is imported (written, read back) and
// then deleted, so existing grants keep verifying. With no keyring the file
// path keeps working, with a one-time stderr warning.
const APPROVAL_KEYRING_SERVICE = "qring-approvals";
const APPROVAL_KEY_ACCOUNT = "hmac-key";
const APPROVAL_KEY_FILE = ".approval-key";

let keyCache: { dir: string; secret: string } | null = null;
let warnedFileFallback = false;

/** Forget the cached approval key and the one-time warning (for tests). */
export function resetApprovalKeyCache(): void {
  keyCache = null;
  warnedFileFallback = false;
}

function approvalKeyFilePath(dir: string): string {
  return join(dir, APPROVAL_KEY_FILE);
}

/** Trimmed content of the key file, or null when it is absent or empty. */
function readKeyFile(path: string): string | null {
  if (!existsSync(path)) return null;
  const content = readFileSync(path, "utf8").trim();
  return content || null;
}

function warnFileFallback(path: string): void {
  if (warnedFileFallback) return;
  warnedFileFallback = true;
  console.error(
    `q-ring: approval key: OS keyring unavailable, using ${path} ` +
      "(grants can be forged by any process running as this user)",
  );
}

/** Today's behaviour: read the key file, or create it 0600. */
function fileSecret(path: string): string {
  warnFileFallback(path);
  const existing = readKeyFile(path);
  if (existing) return existing;
  const secret = randomBytes(32).toString("hex");
  writeFileSync(path, secret, { mode: 0o600 });
  return secret;
}

/**
 * Store `secret` in the keyring and read it back. Returns the stored value
 * (another process may have won a concurrent first write), or null when the
 * write or the read-back fails.
 */
function storeInKeyring(entry: Entry, secret: string): string | null {
  try {
    entry.setPassword(secret);
    return entry.getPassword()?.trim() || null;
  } catch {
    return null;
  }
}

function resolveHmacSecret(dir: string): string {
  const path = approvalKeyFilePath(dir);
  let entry: Entry;
  let stored: string | null;
  try {
    entry = new Entry(APPROVAL_KEYRING_SERVICE, APPROVAL_KEY_ACCOUNT);
    stored = entry.getPassword()?.trim() || null;
  } catch {
    return fileSecret(path);
  }
  if (stored) return stored;

  // Keyring reachable but empty: migrate the legacy file, or start fresh.
  const legacy = readKeyFile(path);
  const candidate = legacy ?? randomBytes(32).toString("hex");
  const saved = storeInKeyring(entry, candidate);
  if (!saved) {
    // Readable but not writable: keep (or create) the file so grants still
    // verify, and say so once.
    return fileSecret(path);
  }
  // Delete the file only once its exact key is in the keyring and read back.
  // If another process stored a different key first, the keyring wins and the
  // file stays put (doctor reports it as a leftover).
  if (legacy && saved === legacy) rmSync(path, { force: true });
  return saved;
}

function getHmacSecret(): string {
  const dir = configDir();
  if (keyCache && keyCache.dir === dir) return keyCache.secret;
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true, mode: 0o700 });
  const secret = resolveHmacSecret(dir);
  keyCache = { dir, secret };
  return secret;
}

export interface ApprovalKeyStatus {
  location: "keyring" | "file" | "none";
  detail: string;
  /** False when the keyring threw on read (no Secret Service, locked store). */
  keyringAvailable: boolean;
  /** A key file still sits beside a keyring key (a failed or raced migration). */
  leftoverFile: boolean;
}

/**
 * Where the approval key lives right now, for `qring doctor`. Read-only: never
 * creates or migrates a key. Throws only when the key file exists but cannot
 * be read.
 */
export function approvalKeyStatus(): ApprovalKeyStatus {
  const path = approvalKeyFilePath(configDir());
  let inKeyring = false;
  let keyringUp = true;
  try {
    inKeyring = !!new Entry(APPROVAL_KEYRING_SERVICE, APPROVAL_KEY_ACCOUNT).getPassword();
  } catch {
    keyringUp = false;
  }
  const fileHasKey = readKeyFile(path) !== null;
  if (inKeyring) {
    return {
      location: "keyring",
      keyringAvailable: true,
      leftoverFile: fileHasKey,
      detail: fileHasKey
        ? `in OS keyring; file-leftover: a stale ${path} still exists, delete it`
        : "in OS keyring",
    };
  }
  if (fileHasKey) {
    return {
      location: "file",
      keyringAvailable: keyringUp,
      leftoverFile: false,
      detail: keyringUp
        ? `${path}, not yet migrated (the next approval check moves it into the OS keyring)`
        : `${path}, OS keyring unavailable`,
    };
  }
  return {
    location: "none",
    keyringAvailable: keyringUp,
    leftoverFile: false,
    detail: keyringUp ? "no key yet" : "no key yet, OS keyring unavailable",
  };
}

function computeHmac(entry: Omit<ApprovalEntry, "hmac">): string {
  // Include every persisted field so workspace/sessionId bindings stay
  // tamper-evident even if they are only surfaced informationally today.
  const payload = [
    entry.id,
    entry.key,
    entry.scope,
    entry.service ?? "",
    entry.reason,
    entry.grantedBy,
    entry.grantedAt,
    entry.expiresAt,
    entry.workspace ?? "",
    entry.sessionId ?? "",
  ].join("|");
  return createHmac("sha256", getHmacSecret()).update(payload).digest("hex");
}

function verifyHmac(entry: ApprovalEntry): boolean {
  const expected = computeHmac(entry);
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(entry.hmac, "utf8");
  if (a.length !== b.length) return false;
  try {
    return timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

function getRegistryPath(): string {
  const dir = configDir();
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  return join(dir, "approvals.json");
}

function loadRegistry(): ApprovalRegistry {
  return loadJsonRegistry<ApprovalRegistry>(getRegistryPath(), { approvals: [] });
}

function saveRegistry(registry: ApprovalRegistry): void {
  writeFileSync(getRegistryPath(), JSON.stringify(registry, null, 2), { mode: 0o600 });
}

function cleanup(registry: ApprovalRegistry): void {
  const now = Date.now();
  registry.approvals = registry.approvals.filter((a) => new Date(a.expiresAt).getTime() > now);
}

export interface GrantOptions {
  reason?: string;
  grantedBy?: string;
  workspace?: string;
  sessionId?: string;
}

export function grantApproval(
  key: string,
  scope: string,
  service: string,
  ttlSeconds: number = 3600,
  grantOpts: GrantOptions = {},
): ApprovalEntry {
  const registry = loadRegistry();
  cleanup(registry);

  const id = randomBytes(8).toString("hex");
  const grantedAt = new Date().toISOString();
  const expiresAt = new Date(Date.now() + ttlSeconds * 1000).toISOString();

  const partial: Omit<ApprovalEntry, "hmac"> = {
    id,
    key,
    scope,
    service,
    reason: grantOpts.reason ?? "no reason provided",
    grantedBy: grantOpts.grantedBy ?? "cli-user",
    grantedAt,
    expiresAt,
    workspace: grantOpts.workspace,
    sessionId: grantOpts.sessionId,
  };

  const entry: ApprovalEntry = { ...partial, hmac: computeHmac(partial) };

  const existingIdx = registry.approvals.findIndex(
    (a) => a.key === key && a.scope === scope && a.service === service,
  );
  if (existingIdx >= 0) {
    registry.approvals[existingIdx] = entry;
  } else {
    registry.approvals.push(entry);
  }

  saveRegistry(registry);
  return entry;
}

export function revokeApproval(key: string, scope: string, service: string): boolean {
  const registry = loadRegistry();
  const before = registry.approvals.length;
  registry.approvals = registry.approvals.filter(
    (a) => !(a.key === key && a.scope === scope && a.service === service),
  );
  saveRegistry(registry);
  return registry.approvals.length < before;
}

export function hasApproval(key: string, scope: string, service: string): boolean {
  const registry = loadRegistry();
  const entry = registry.approvals.find(
    (a) => a.key === key && a.scope === scope && a.service === service,
  );
  if (!entry) return false;
  if (new Date(entry.expiresAt).getTime() < Date.now()) return false;
  if (!verifyHmac(entry)) return false;
  return true;
}

export function getApprovalDetail(
  key: string,
  scope: string,
  service: string,
): ApprovalEntry | null {
  const registry = loadRegistry();
  const entry = registry.approvals.find(
    (a) => a.key === key && a.scope === scope && a.service === service,
  );
  if (!entry) return null;
  if (new Date(entry.expiresAt).getTime() < Date.now()) return null;
  return entry;
}

/** Count approvals with no service binding (pre-v0.14) — used by `qring doctor`. */
export function countLegacyApprovals(): number {
  return loadRegistry().approvals.filter((a) => a.service === undefined).length;
}

export function listApprovals(): (ApprovalEntry & { valid: boolean; tampered: boolean })[] {
  const registry = loadRegistry();
  const now = Date.now();
  return registry.approvals.map((a) => ({
    ...a,
    valid: new Date(a.expiresAt).getTime() > now,
    tampered: !verifyHmac(a),
  }));
}
