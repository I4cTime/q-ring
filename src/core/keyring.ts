import { withFileLock } from "../utils/file-lock.js";
import { Entry, findCredentials } from "./backend.js";
import {
  resolveScope,
  serviceForScope,
  globalService,
  projectService,
  teamService,
  orgService,
  parseServiceName,
  type Scope,
} from "./scope.js";
import {
  type QuantumEnvelope,
  type Environment,
  createEnvelope,
  parseEnvelope,
  wrapLegacy,
  serializeEnvelope,
  collapseValue,
  checkDecay,
  recordAccess,
  type DecayStatus,
} from "./envelope.js";
import { collapseEnvironment } from "./collapse.js";
import { logAudit } from "./observer.js";
import { findEntangled, entangle as entangleLink, disentangle as disentangleLink } from "./entanglement.js";
import { fireHooks } from "./hooks.js";
import { hasApproval } from "./approval.js";
import { notifyApprovalRequested } from "./notify.js";
import { recordCanaryTrip } from "./canary-alert.js";
import { registry as jitRegistry } from "./provision.js";
import {
  checkKeyReadPolicy,
  checkSecretLifecyclePolicy,
  getPolicyRoot,
  loadPolicy,
  type PolicyDecision,
} from "./policy.js";

function withJitEnvelopeLock<T>(service: string, key: string, fn: () => T): T {
  return withFileLock(`${service}\0${key}`, fn, { dir: "jit-locks" });
}

export interface SecretEntry {
  key: string;
  scope: Scope;
  value?: string;
  envelope?: QuantumEnvelope;
  decay?: DecayStatus;
  /**
   * The stored string is empty: the value was lost (typically by the OS
   * keyring), so there is no envelope and no decay to report.
   */
  emptyStored?: true;
}

export interface KeyringOptions {
  scope?: Scope;
  projectPath?: string;
  /** Team identifier for team-scoped secrets */
  teamId?: string;
  /** Org identifier for org-scoped secrets */
  orgId?: string;
  /** Environment for superposition collapse */
  env?: Environment;
  /** Audit source */
  source?: "cli" | "mcp" | "agent" | "api" | "hook" | "ci";
  /** Skip audit logging (for internal polling like the dashboard) */
  silent?: boolean;
}

export interface SetSecretOptions extends KeyringOptions {
  /** Environment states for superposition */
  states?: Record<Environment, string>;
  /** Default environment */
  defaultEnv?: Environment;
  /** TTL in seconds (quantum decay) */
  ttlSeconds?: number;
  /** Expiry timestamp */
  expiresAt?: string;
  /** Description */
  description?: string;
  /** Tags. Omitted: the existing secret's tags are kept. */
  tags?: string[];
  /** Remove the existing tags instead of keeping them (`qring set --clear-tags`). */
  clearTags?: boolean;
  /** Format for auto-rotation (e.g. "api-key", "password", "uuid") */
  rotationFormat?: string;
  /** Prefix for auto-rotation (e.g. "sk-") */
  rotationPrefix?: string;
  /** Rotation reminder interval in days (1–3650) */
  rotateEveryDays?: number;
  /** Provider for liveness validation (e.g. "openai", "stripe") */
  provider?: string;
  /** Whether reading this secret via MCP requires explicit user approval */
  requiresApproval?: boolean;
  /** Just-In-Time (JIT) provisioning provider name (e.g. "aws-sts") */
  jitProvider?: string;
  /** Honeytoken: any read fires a loud canary alert */
  canary?: boolean;
  /** Provider token shape the canary value imitates */
  canaryFormat?: string;
  /**
   * Start from fresh metadata instead of inheriting it from an envelope
   * already at this key: no createdAt, access count, entanglement, rotation,
   * provider, approval or JIT settings carry over. Used when a canary is
   * planted over an existing secret, which is a new credential, not an update.
   */
  freshMeta?: boolean;
}

export const MAX_ROTATE_EVERY_DAYS = 3650;

/** True for a whole number of days in 1..MAX_ROTATE_EVERY_DAYS. */
export function isValidRotateEveryDays(days: number): boolean {
  return Number.isInteger(days) && days >= 1 && days <= MAX_ROTATE_EVERY_DAYS;
}

/**
 * An entry whose stored string is empty. That is never a valid entry (see
 * docs/stability.md, "Storage"): it is not read as a plain value and nothing
 * is written back over it.
 */
export class EmptyStoredValueError extends Error {
  constructor(
    readonly key: string,
    readonly scope: Scope,
  ) {
    super(
      `Secret "${key}" (${scope} scope): the stored value is empty, likely lost by the OS keyring. ` +
        `Run \`qring doctor\` to check the keyring, then set the secret again.`,
    );
    this.name = "EmptyStoredValueError";
  }
}

function readEnvelope(service: string, key: string): QuantumEnvelope | null {
  const entry = new Entry(service, key);
  const raw = entry.getPassword();
  if (raw === null) return null;
  if (raw === "") throw new EmptyStoredValueError(key, parseServiceName(service).scope);

  const envelope = parseEnvelope(raw);
  return envelope ?? wrapLegacy(raw);
}

/**
 * readEnvelope for paths that must keep working on a key whose stored value
 * is empty (re-set, delete, tag lookups): the empty entry reads as "no
 * envelope here".
 */
function readEnvelopeOrNull(service: string, key: string): QuantumEnvelope | null {
  try {
    return readEnvelope(service, key);
  } catch (err) {
    if (err instanceof EmptyStoredValueError) return null;
    throw err;
  }
}

function writeEnvelope(
  service: string,
  key: string,
  envelope: QuantumEnvelope,
): void {
  const entry = new Entry(service, key);
  entry.setPassword(serializeEnvelope(envelope));
}

function resolveEnv(opts: KeyringOptions): Environment | undefined {
  if (opts.env) return opts.env;
  const result = collapseEnvironment({ projectPath: opts.projectPath });
  return result?.env;
}

function resolveTemplates(value: string, opts: KeyringOptions & { _seen?: Set<string> }, seen: Set<string>): string {
  if (!value.includes("{{") || !value.includes("}}")) return value;
  
  return value.replace(/\{\{([^}]+)\}\}/g, (_match, refKeyRaw) => {
    const refKey = refKeyRaw.trim();
    const refValue = getSecret(refKey, { ...opts, _seen: seen });
    if (refValue === null) {
      throw new Error(`Template resolution failed: referenced secret "${refKey}" not found`);
    }
    return refValue;
  });
}

export function resolveTemplatesOffline(value: string, rawValues: Map<string, string>, seen: Set<string>): string {
  if (!value.includes("{{") || !value.includes("}}")) return value;
  
  return value.replace(/\{\{([^}]+)\}\}/g, (_match, refKeyRaw) => {
    const refKey = refKeyRaw.trim();
    if (seen.has(refKey)) {
      throw new Error(`Circular dependency detected: ${[...seen].join(" -> ")} -> ${refKey}`);
    }
    const rawRef = rawValues.get(refKey);
    if (rawRef === undefined) {
      throw new Error(`Template resolution failed: referenced secret "${refKey}" not found`);
    }
    const nextSeen = new Set(seen);
    nextSeen.add(refKey);
    return resolveTemplatesOffline(rawRef, rawValues, nextSeen);
  });
}

/**
 * Tag half of the MCP key policy. `policy.mcp.deniedTags` can only be judged
 * once the envelope (and so its tags) is in hand; the key-name half runs
 * before any read. Throws like the key-name check does.
 */
function assertMcpTagPolicy(key: string, envelope: QuantumEnvelope, opts: KeyringOptions): void {
  if ((opts.source ?? "cli") !== "mcp" || !envelope.meta.tags?.length) return;
  const decision = checkKeyReadPolicy(key, envelope.meta.tags, opts.projectPath);
  if (!decision.allowed) {
    throw new Error(`Policy Denied: ${decision.reason}`);
  }
}

/**
 * The MCP approval gate as a predicate: true when an MCP caller may not see
 * or compare this key's value because it is `requiresApproval` with no live
 * grant bound to its concrete scope service. Used by surfaces that compare
 * values without returning them (promote, diff), which would otherwise be an
 * equality oracle on a gated key. `getSecret` and `exportSecrets` below keep
 * their own open-coded checks of the same rule.
 */
export function approvalGateBlocks(
  key: string,
  scope: Scope,
  meta: Pick<QuantumEnvelope["meta"], "requiresApproval"> | undefined,
  opts: KeyringOptions = {},
): boolean {
  if ((opts.source ?? "cli") !== "mcp" || !meta?.requiresApproval) return false;
  return !hasApproval(key, scope, serviceForScope(scope, opts));
}

/**
 * Retrieve a secret by key, with scope resolution and superposition collapse.
 * Records the access in the audit log (observer effect).
 */
export function getSecret(
  key: string,
  opts: KeyringOptions & { _seen?: Set<string> } = {},
): string | null {
  const scopes = resolveScope(opts);
  const env = resolveEnv(opts);
  const source = opts.source ?? "cli";
  const seen = opts._seen ?? new Set<string>();

  if (source === "mcp") {
    const policyDecision = checkKeyReadPolicy(key, undefined, opts.projectPath);
    if (!policyDecision.allowed) {
      throw new Error(`Policy Denied: ${policyDecision.reason}`);
    }
  }

  if (seen.has(key)) {
    throw new Error(`Circular dependency detected: ${[...seen].join(" -> ")} -> ${key}`);
  }
  const nextSeen = new Set(seen);
  nextSeen.add(key);

  for (const { service, scope } of scopes) {
    const envelope = readEnvelope(service, key);
    if (!envelope) continue;
    assertMcpTagPolicy(key, envelope, opts);

    // Check decay
    const decay = checkDecay(envelope);
    if (decay.isExpired) {
      if (!opts.silent) {
        logAudit({
          action: "read",
          key,
          scope,
          source,
          detail: "blocked: secret expired (quantum decay)",
        });
      }
      continue;
    }

    // Check approvals for MCP
    if (envelope.meta.requiresApproval && source === "mcp") {
      if (!hasApproval(key, scope, service)) {
        if (!opts.silent) {
          logAudit({
            action: "read",
            key,
            scope,
            source,
            detail: "blocked: requires user approval",
          });
          notifyApprovalRequested(key, source);
        }
        throw new Error(`Access Denied: This secret requires user approval. Please ask the user to run 'qring approve ${key}'`);
      }
    }

    // Collapse superposition
    let value = collapseValue(envelope, env);
    if (value === null) continue;

    // Just-In-Time Provisioning
    if (envelope.meta.jitProvider) {
      const provider = jitRegistry.get(envelope.meta.jitProvider);
      if (provider) {
        let isExpired = true;
        if (envelope.states && envelope.states["jit"] && envelope.meta.jitExpiresAt) {
          isExpired = new Date(envelope.meta.jitExpiresAt).getTime() <= Date.now();
        }

        if (isExpired) {
          const jitConfigSource = value;
          withJitEnvelopeLock(service, key, () => {
            let latest: QuantumEnvelope | null;
            try {
              latest = readEnvelope(service, key);
            } catch (err) {
              // Emptied by the keyring since the read above: provision from
              // the envelope in hand, whose write-back rescues the entry.
              if (!(err instanceof EmptyStoredValueError)) throw err;
              latest = envelope;
            }
            if (!latest?.meta.jitProvider) return;
            let innerExpired = true;
            if (
              latest.states &&
              latest.states["jit"] &&
              latest.meta.jitExpiresAt
            ) {
              innerExpired =
                new Date(latest.meta.jitExpiresAt).getTime() <= Date.now();
            }
            if (!innerExpired) {
              envelope.states = latest.states;
              envelope.meta.jitExpiresAt = latest.meta.jitExpiresAt;
              return;
            }
            const result = provider.provision(jitConfigSource);
            latest.states = latest.states ?? {};
            latest.states["jit"] = result.value;
            latest.meta.jitExpiresAt = result.expiresAt;
            writeEnvelope(service, key, latest);
            envelope.states = latest.states;
            envelope.meta.jitExpiresAt = latest.meta.jitExpiresAt;
          });
        }
        value = envelope.states!["jit"];
      }
    }

    // Resolve templates
    value = resolveTemplates(value, { ...opts, _seen: nextSeen }, nextSeen);

    // Observer effect: record access and persist. Re-read the current envelope
    // first so a value written concurrently between our read above and this
    // write-back is preserved — the access counter is deliberately
    // last-write-wins, but the secret value must never be clobbered (B4).
    // An entry the keyring emptied since the read above (a passwordless GNOME
    // keyring can drop it when it reloads its file) is written back from the
    // envelope in hand, in the safe form, which rescues it.
    if (!opts.silent) {
      const latest = readEnvelopeOrNull(service, key) ?? envelope;
      writeEnvelope(service, key, recordAccess(latest));
      logAudit({ action: "read", key, scope, env, source });
      // Honeytoken trip: still return the (fake) value so the reader has no
      // tell — the alarm is the side effect, not a denial. Silent reads
      // (dashboard polling) deliberately don't trip.
      if (envelope.meta.canary) {
        recordCanaryTrip({ key, scope, env, source });
      }
    }

    return value;
  }

  return null;
}

/**
 * Get the full envelope for a secret (for inspection, no value extraction).
 */
export function getEnvelope(
  key: string,
  opts: KeyringOptions = {},
): { envelope: QuantumEnvelope; scope: Scope } | null {
  const source = opts.source ?? "cli";

  if (source === "mcp") {
    const policyDecision = checkKeyReadPolicy(key, undefined, opts.projectPath);
    if (!policyDecision.allowed) {
      throw new Error(`Policy Denied: ${policyDecision.reason}`);
    }
  }

  const scopes = resolveScope(opts);

  for (const { service, scope } of scopes) {
    const envelope = readEnvelope(service, key);
    if (envelope) {
      assertMcpTagPolicy(key, envelope, opts);
      return { envelope, scope };
    }
  }

  return null;
}

/**
 * An MCP write is held to the same key policy as an MCP read or delete: an
 * agent that may not read or delete a key (deniedKeys, readableKeys,
 * deniedTags on the stored secret) may not overwrite it either. CLI and
 * other local writes are the operator's and stay unrestricted.
 */
function writeDecision(
  key: string,
  storedTags: string[] | undefined,
  opts: KeyringOptions,
): PolicyDecision {
  if ((opts.source ?? "cli") !== "mcp") return { allowed: true, policySource: "local" };
  return checkKeyReadPolicy(key, storedTags, opts.projectPath);
}

/**
 * Would `setSecret(key, …, opts)` be allowed by key policy? Bulk writers
 * (import_dotenv, teleport_unpack, lint_files --fix) call this for every key
 * before writing any, so one protected key is reported and skipped instead
 * of aborting the batch halfway with earlier keys already written. Judged
 * against the tags of the secret currently stored at the write scope.
 */
export function checkKeyWritePolicy(key: string, opts: KeyringOptions = {}): PolicyDecision {
  const source = opts.source ?? "cli";
  // Local writes are the operator's: no policy, and no keyring reads.
  if (source !== "mcp") return { allowed: true, policySource: "local" };

  const refuse = (decision: PolicyDecision): PolicyDecision => {
    logAudit({
      action: "policy_deny",
      key,
      scope: opts.scope ?? "global",
      source,
      detail: `write refused: ${decision.reason ?? "denied by policy"}`,
    });
    return decision;
  };

  // deniedKeys / readableKeys judge the name alone: no read needed.
  const byName = checkKeyReadPolicy(key, undefined, opts.projectPath);
  if (!byName.allowed) return refuse(byName);
  // Only deniedTags needs the stored envelopes; skip the reads without it.
  if (!loadPolicy(opts.projectPath).mcp?.deniedTags?.length) return byName;

  const { service } = resolveScope({ ...opts, scope: opts.scope ?? "global" })[0];
  // Every copy the operator's scope-less resolution could land on, not only
  // the write scope: an untagged project copy written over MCP would
  // otherwise shadow a tag-denied global one (project wins resolution) and
  // hand the agent's value to every `qring run` / `exec` in the project.
  const services = new Set([
    service,
    ...resolveScope({ ...opts, scope: undefined }).map((s) => s.service),
  ]);
  for (const svc of services) {
    const decision = writeDecision(key, readEnvelopeOrNull(svc, key)?.meta.tags, opts);
    if (!decision.allowed) return refuse(decision);
  }
  return byName;
}

/**
 * Entangled partners share deny tags: the tags of `tags` that the governing
 * policy lists in `policy.mcp.deniedTags`. Otherwise a key linked to a
 * secret that is later tagged (say `prod`) keeps receiving its value on
 * every write, untagged and readable by an agent. If the policy cannot be
 * read, every tag is shared (fail closed).
 */
function sharedDenyTags(tags: string[] | undefined, projectPath?: string): string[] {
  if (!tags?.length) return [];
  let denied: string[] | undefined;
  try {
    denied = loadPolicy(projectPath).mcp?.deniedTags;
  } catch {
    return [...tags];
  }
  if (!denied?.length) return [];
  return tags.filter((t) => denied.includes(t));
}

/** Add `extra` to an envelope's tags; returns the tags that were new. */
function inheritTags(envelope: QuantumEnvelope, extra: string[]): string[] {
  const current = envelope.meta.tags ?? [];
  const added = extra.filter((t) => !current.includes(t));
  if (added.length) envelope.meta.tags = [...current, ...added];
  return added;
}

/**
 * Store a secret with quantum metadata.
 */
export function setSecret(
  key: string,
  value: string,
  opts: SetSecretOptions = {},
): void {
  const scope = opts.scope ?? "global";
  const scopes = resolveScope({ ...opts, scope });
  const { service } = scopes[0];
  const source = opts.source ?? "cli";

  // An empty stored value is "no previous envelope": the key can be set again
  // and starts from fresh metadata.
  const current = readEnvelopeOrNull(service, key);

  const decision = checkKeyWritePolicy(key, { ...opts, scope });
  if (!decision.allowed) {
    throw new Error(`Policy Denied: ${decision.reason}`);
  }

  // Check if there's an existing envelope to preserve metadata
  const existing = opts.freshMeta ? null : current;

  let envelope: QuantumEnvelope;

  const rotFmt = opts.rotationFormat ?? existing?.meta.rotationFormat;
  const rotPfx = opts.rotationPrefix ?? existing?.meta.rotationPrefix;
  const rotEvery = opts.rotateEveryDays ?? existing?.meta.rotateEveryDays;
  if (rotEvery !== undefined && !isValidRotateEveryDays(rotEvery)) {
    throw new Error(
      `rotateEveryDays must be a whole number of days between 1 and ${MAX_ROTATE_EVERY_DAYS}`,
    );
  }
  // Rotation age is anchored to the last time the VALUE changed — a metadata-
  // only re-set (description, tags, interval) must not reset the clock.
  const valueChanged =
    !existing ||
    (opts.states
      ? JSON.stringify(existing.states ?? null) !== JSON.stringify(opts.states)
      : existing.states !== undefined || existing.value !== value);
  const rotatedAt = valueChanged
    ? new Date().toISOString()
    : (existing?.meta.rotatedAt ?? existing?.meta.updatedAt ?? existing?.meta.createdAt);
  const prov = opts.provider ?? existing?.meta.provider;
  const reqApp = opts.requiresApproval ?? existing?.meta.requiresApproval;
  const jitProv = opts.jitProvider ?? existing?.meta.jitProvider;
  const canaryFlag = opts.canary ?? existing?.meta.canary;
  const canaryFmt = opts.canaryFormat ?? existing?.meta.canaryFormat;

  // Tags and description carry over when the write passes none, like the
  // rotation, approval and JIT settings above: re-setting or rotating a
  // value must never silently drop a `prod` tag and with it the deniedTags
  // protection. `--clear-tags` removes tags explicitly; passing tags
  // replaces them.
  const mergedTags = opts.clearTags ? undefined : (opts.tags ?? existing?.meta.tags);
  const mergedDescription = opts.description ?? existing?.meta.description;
  const ttlForPolicy = opts.ttlSeconds ?? existing?.meta.ttlSeconds;
  const life = checkSecretLifecyclePolicy(
    {
      tags: mergedTags,
      ttlSeconds: ttlForPolicy,
      rotationFormat: rotFmt,
      requiresApproval: !!reqApp,
    },
    opts.projectPath,
  );
  if (!life.allowed) {
    throw new Error(life.reason ?? "Secret lifecycle policy denied");
  }

  if (opts.states) {
    envelope = createEnvelope("", {
      states: opts.states,
      defaultEnv: opts.defaultEnv,
      description: mergedDescription,
      tags: mergedTags,
      ttlSeconds: opts.ttlSeconds,
      expiresAt: opts.expiresAt,
      entangled: existing?.meta.entangled,
      rotationFormat: rotFmt,
      rotationPrefix: rotPfx,
      rotatedAt,
      rotateEveryDays: rotEvery,
      provider: prov,
      requiresApproval: reqApp,
      jitProvider: jitProv,
      canary: canaryFlag,
      canaryFormat: canaryFmt,
    });
  } else {
    envelope = createEnvelope(value, {
      description: mergedDescription,
      tags: mergedTags,
      ttlSeconds: opts.ttlSeconds,
      expiresAt: opts.expiresAt,
      entangled: existing?.meta.entangled,
      rotationFormat: rotFmt,
      rotationPrefix: rotPfx,
      rotatedAt,
      rotateEveryDays: rotEvery,
      provider: prov,
      requiresApproval: reqApp,
      jitProvider: jitProv,
      canary: canaryFlag,
      canaryFormat: canaryFmt,
    });
  }

  // Preserve access count from existing
  if (existing) {
    envelope.meta.createdAt = existing.meta.createdAt;
    envelope.meta.accessCount = existing.meta.accessCount;
  }

  writeEnvelope(service, key, envelope);
  logAudit({ action: "write", key, scope, source });

  // Propagate to entangled secrets. A canary never propagates: copying its
  // fake value into a partner would overwrite a real credential with noise.
  const entangled = canaryFlag ? [] : findEntangled({ service, key });
  const denyTagsToShare = sharedDenyTags(envelope.meta.tags, opts.projectPath);
  for (const target of entangled) {
    try {
      // An MCP-sourced write must not silently propagate into a key the
      // caller's policy forbids — otherwise entanglement is a write primitive
      // that bypasses deniedKeys/deniedTags (A2). CLI writes are unrestricted
      // by design (the local operator already has full access).
      const targetEnvelope = readEnvelope(target.service, target.key);
      if (source === "mcp") {
        // The target's stored tags count too: a deniedTags key is as
        // protected from a propagated write as a deniedKeys one.
        const decision = checkKeyReadPolicy(
          target.key,
          targetEnvelope?.meta.tags,
          opts.projectPath,
        );
        if (!decision.allowed) {
          logAudit({
            action: "policy_deny",
            key: target.key,
            scope: "global",
            source,
            detail: `blocked entangled propagation from ${key}: ${decision.reason}`,
          });
          continue;
        }
      }
      // Nor does a real value propagate INTO a canary: the honeytoken would
      // start holding a live credential.
      if (targetEnvelope && !targetEnvelope.meta.canary) {
        if (opts.states) {
          targetEnvelope.states = opts.states;
        } else {
          targetEnvelope.value = value;
        }
        targetEnvelope.meta.updatedAt = new Date().toISOString();
        const inherited = inheritTags(targetEnvelope, denyTagsToShare);
        writeEnvelope(target.service, target.key, targetEnvelope);
        logAudit({
          action: "entangle",
          key: target.key,
          scope: "global",
          source,
          detail: `propagated from ${key}${inherited.length ? `; tag: ${inherited.join(",")}` : ""}`,
        });
      }
    } catch {
      // entangled target may not exist
    }
  }

  fireHooks({
    action: "write",
    key,
    scope,
    timestamp: new Date().toISOString(),
    source,
  }, envelope.meta.tags).catch(() => {});
}

/**
 * Delete a secret from the specified scope (or both if unscoped).
 */
export function deleteSecret(
  key: string,
  opts: KeyringOptions = {},
): boolean {
  const scopes = resolveScope(opts);
  const source = opts.source ?? "cli";

  if (source === "mcp") {
    const policyDecision = checkKeyReadPolicy(key, undefined, opts.projectPath);
    if (!policyDecision.allowed) {
      throw new Error(`Policy Denied: ${policyDecision.reason}`);
    }
  }

  let deleted = false;

  // Read every copy and check policy on all of them before deleting any:
  // checking scope by scope deleted an allowed project copy and only then
  // refused a tag-denied global one. One read per copy serves both the tag
  // check and the canary check, so they judge the same envelope.
  const copies = scopes.map(({ service, scope }) => ({
    service,
    scope,
    existing: readEnvelopeOrNull(service, key),
  }));
  for (const { existing } of copies) {
    if (existing) assertMcpTagPolicy(key, existing, opts);
  }

  for (const { service, scope, existing } of copies) {
    const entry = new Entry(service, key);
    try {
      // Deleting a canary is how an attacker removes the tripwire before a
      // sweep — treat it as a trip, not a routine delete (S8, v0.16.2).
      if (entry.deleteCredential()) {
        deleted = true;
        if (existing?.meta.canary) {
          recordCanaryTrip({ key, scope, source, detail: "canary deleted" });
        }
        logAudit({ action: "delete", key, scope, source });
        fireHooks({
          action: "delete",
          key,
          scope,
          timestamp: new Date().toISOString(),
          source,
        }).catch(() => {});
      }
    } catch {
      // not found
    }
  }

  return deleted;
}

/**
 * Clear the canary flag on a key, turning it back into an ordinary secret.
 * CLI-only by design (agents must never disarm a tripwire); the stored value
 * remains the fake until the operator overwrites it.
 */
export function disarmCanary(key: string, opts: KeyringOptions = {}): boolean {
  const scopes = resolveScope(opts);
  for (const { service, scope } of scopes) {
    const envelope = readEnvelope(service, key);
    if (!envelope) continue;
    if (!envelope.meta.canary) return false;
    delete envelope.meta.canary;
    delete envelope.meta.canaryFormat;
    envelope.meta.updatedAt = new Date().toISOString();
    writeEnvelope(service, key, envelope);
    logAudit({
      action: "write",
      key,
      scope,
      source: opts.source ?? "cli",
      detail: "canary disarmed",
    });
    return true;
  }
  return false;
}

/**
 * Visibility check: does a live secret exist that this caller may see? For
 * an MCP caller a key hidden by key policy (deniedKeys, readableKeys,
 * deniedTags) answers false, exactly as get/list hide it.
 *
 * Write paths must not use this to decide "absent, so write": hidden is not
 * absent. They use `secretExists` (the truth) and `checkKeyWritePolicy`.
 */
export function hasSecret(
  key: string,
  opts: KeyringOptions = {},
): boolean {
  const source = opts.source ?? "cli";

  if (source === "mcp") {
    const policyDecision = checkKeyReadPolicy(key, undefined, opts.projectPath);
    if (!policyDecision.allowed) return false;
  }

  const scopes = resolveScope(opts);

  for (const { service } of scopes) {
    let envelope: QuantumEnvelope | null;
    try {
      envelope = readEnvelope(service, key);
    } catch (err) {
      // A lost value counts as absent: try the next scope.
      if (err instanceof EmptyStoredValueError) continue;
      throw err;
    }
    if (envelope) {
      if (source === "mcp" && envelope.meta.tags?.length) {
        if (!checkKeyReadPolicy(key, envelope.meta.tags, opts.projectPath).allowed) return false;
      }
      const decay = checkDecay(envelope);
      if (!decay.isExpired) return true;
    }
  }

  return false;
}

/**
 * Existence check for write paths: is there a live (non-expired) secret at
 * this key, whatever the caller may see? `skipExisting` in import_dotenv
 * and the existing-key check in lint --fix need the true answer, or a
 * secret hidden from the caller would read as absent and be overwritten.
 * Callers pair it with `checkKeyWritePolicy`, which runs first, so a key
 * the caller may not touch is reported as a policy skip, not as existing.
 */
export function secretExists(key: string, opts: KeyringOptions = {}): boolean {
  for (const { service } of resolveScope(opts)) {
    let envelope: QuantumEnvelope | null;
    try {
      envelope = readEnvelope(service, key);
    } catch (err) {
      // A lost value counts as absent, so skip-existing writers restore it.
      if (err instanceof EmptyStoredValueError) continue;
      throw err;
    }
    if (envelope && !checkDecay(envelope).isExpired) return true;
  }
  return false;
}

/**
 * List all secrets across applicable scopes with quantum metadata.
 */
export function listSecrets(opts: KeyringOptions = {}): SecretEntry[] {
  const source = opts.source ?? "cli";
  const services: { service: string; scope: Scope }[] = [];

  if (!opts.scope || opts.scope === "global") {
    services.push({ service: globalService(), scope: "global" });
  }

  if ((!opts.scope || opts.scope === "project") && opts.projectPath) {
    services.push({
      service: projectService(opts.projectPath),
      scope: "project",
    });
  }

  if ((!opts.scope || opts.scope === "team") && opts.teamId) {
    services.push({ service: teamService(opts.teamId), scope: "team" });
  }

  if ((!opts.scope || opts.scope === "org") && opts.orgId) {
    services.push({ service: orgService(opts.orgId), scope: "org" });
  }

  const results: SecretEntry[] = [];
  const seen = new Set<string>();

  for (const { service, scope } of services) {
    try {
      const credentials = findCredentials(service);
      for (const cred of credentials) {
        const id = `${scope}:${cred.account}`;
        if (seen.has(id)) continue;
        seen.add(id);

        if (cred.password === "") {
          results.push({ key: cred.account, scope, emptyStored: true });
          continue;
        }

        const envelope = parseEnvelope(cred.password) ?? wrapLegacy(cred.password);
        const decay = checkDecay(envelope);

        results.push({
          key: cred.account,
          scope,
          envelope,
          decay,
        });
      }
    } catch {
      // keyring unavailable
    }
  }

  if (!opts.silent) {
    logAudit({ action: "list", source });
  }

  const sorted = results.sort((a, b) => a.key.localeCompare(b.key));

  if (source === "mcp") {
    return sorted.filter((e) => {
      const decision = checkKeyReadPolicy(e.key, e.envelope?.meta.tags, opts.projectPath);
      return decision.allowed;
    });
  }

  return sorted;
}

export interface StorageRisk {
  key: string;
  scope: Scope;
  /**
   * "escape": stored as plain JSON that contains a backslash, so a
   * passwordless GNOME keyring empties it the next time the daemon reloads
   * its file (often on the next write, at the latest on restart);
   * `convertStorageRisks` (`qring doctor --fix`) rewrites it in the safe form.
   * "empty": the stored value is already empty (lost).
   */
  kind: "escape" | "empty";
}

/**
 * One snapshot of the raw stored strings in global scope and, with a
 * projectPath, that project's scope. Other projects are addressed by a hash
 * of their path and cannot be enumerated.
 */
function storedSnapshot(
  opts: { projectPath?: string },
): { service: string; scope: Scope; key: string; raw: string }[] {
  const services: { service: string; scope: Scope }[] = [
    { service: globalService(), scope: "global" },
  ];
  if (opts.projectPath) {
    services.push({ service: projectService(opts.projectPath), scope: "project" });
  }

  const out: { service: string; scope: Scope; key: string; raw: string }[] = [];
  for (const { service, scope } of services) {
    let credentials: { account: string; password: string }[];
    try {
      credentials = findCredentials(service);
    } catch {
      continue; // keyring unavailable; the backend check reports that
    }
    for (const cred of credentials) {
      out.push({ service, scope, key: cred.account, raw: cred.password });
    }
  }
  return out.sort((a, b) => a.key.localeCompare(b.key) || a.scope.localeCompare(b.scope));
}

/** The risk kind of one raw stored string, or null when it is safe as stored. */
function riskKind(raw: string): StorageRisk["kind"] | null {
  if (raw === "") return "empty";
  // The safe form never contains a backslash, so any backslash is at risk.
  if (raw.includes("\\")) return "escape";
  return null;
}

/**
 * Scan the raw stored strings (global scope and, with a projectPath, that
 * project's scope) for entries a plaintext keyring can damage. Returns key
 * names and scopes only, never values. Read-only: no writes, no audit
 * events, no access counts.
 */
export function findStorageRisks(opts: { projectPath?: string } = {}): StorageRisk[] {
  const risks: StorageRisk[] = [];
  for (const { key, scope, raw } of storedSnapshot(opts)) {
    const kind = riskKind(raw);
    if (kind) risks.push({ key, scope, kind });
  }
  return risks;
}

export interface StorageConversion {
  converted: { key: string; scope: Scope }[];
  failed: { key: string; scope: Scope }[];
}

/**
 * Rewrite every "escape" entry (see findStorageRisks) in the safe form, from
 * one snapshot of the stored strings held in memory, so it succeeds even if
 * the keyring empties the stored copy meanwhile. Bypasses getSecret: no
 * access count, no canary alert, no template resolution, and expired
 * entries are converted too. Never prints or returns a value. Writes one
 * audit event per converted key. The safe form is written on Linux only
 * (serializeEnvelope's default), the one platform where doctor calls this.
 */
export function convertStorageRisks(opts: { projectPath?: string } = {}): StorageConversion {
  const result: StorageConversion = { converted: [], failed: [] };
  for (const { service, scope, key, raw } of storedSnapshot(opts)) {
    if (riskKind(raw) !== "escape") continue;
    try {
      const envelope = parseEnvelope(raw) ?? wrapLegacy(raw);
      new Entry(service, key).setPassword(serializeEnvelope(envelope));
      result.converted.push({ key, scope });
    } catch {
      result.failed.push({ key, scope });
    }
  }
  // Audit after every write: an audit write touches the keyring too, and the
  // snapshot is what each conversion is written from.
  for (const { key, scope } of result.converted) {
    logAudit({ action: "write", key, scope, source: "cli", detail: "storage form converted" });
  }
  return result;
}

/**
 * Export all secrets with their values (for .env or JSON export).
 * Collapses superposition based on detected environment.
 */
export function exportSecrets(
  opts: KeyringOptions & { format?: "env" | "json"; keys?: string[]; tags?: string[] } = {},
): string {
  const format = opts.format ?? "env";
  const env = resolveEnv(opts);
  let entries = listSecrets(opts);
  const source = opts.source ?? "cli";

  if (opts.keys?.length) {
    const keySet = new Set(opts.keys);
    entries = entries.filter((e) => keySet.has(e.key));
  }

  if (opts.tags?.length) {
    entries = entries.filter((e) =>
      opts.tags!.some((t) => e.envelope?.meta.tags?.includes(t)),
    );
  }

  const rawValues = new Map<string, string>();

  // Process in precedence order: global < org < team < project
  const globalEntries = entries.filter((e) => e.scope === "global");
  const orgEntries = entries.filter((e) => e.scope === "org");
  const teamEntries = entries.filter((e) => e.scope === "team");
  const projectEntries = entries.filter((e) => e.scope === "project");

  for (const entry of [...globalEntries, ...orgEntries, ...teamEntries, ...projectEntries]) {
    if (entry.emptyStored) {
      console.warn(`Warning: skipped exporting ${entry.key} (${entry.scope} scope): its stored value is empty, likely lost by the OS keyring`);
      continue;
    }
    if (entry.envelope) {
      const decay = checkDecay(entry.envelope);
      if (decay.isExpired) continue;

      // Honor the approval gate on bulk reads too — otherwise export_secrets
      // would surface approval-protected values to an MCP agent that getSecret
      // would have denied. Silently skip (consistent with policy filtering).
      if (
        source === "mcp" &&
        entry.envelope.meta.requiresApproval &&
        !hasApproval(entry.key, entry.scope, serviceForScope(entry.scope, opts))
      ) {
        logAudit({
          action: "read",
          key: entry.key,
          scope: entry.scope,
          source,
          detail: "blocked: requires user approval (export)",
        });
        continue;
      }

      const value = collapseValue(entry.envelope, env);
      if (value !== null) {
        rawValues.set(entry.key, value);
        // A bulk export IS the ring sweep canaries exist to catch — reading
        // around getSecret must not read around the tripwire (S2, v0.16.2).
        if (entry.envelope.meta.canary) {
          recordCanaryTrip({ key: entry.key, scope: entry.scope, env, source });
        }
      }
    }
  }

  const merged = new Map<string, string>();
  for (const [key, value] of rawValues) {
    try {
      const resolved = resolveTemplatesOffline(value, rawValues, new Set([key]));
      merged.set(key, resolved);
    } catch (err) {
      // In export, if a template fails, we just don't export it
      console.warn(`Warning: skipped exporting ${key} due to template error: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  // Name what left the ring: an export that lists no keys is an audit trail
  // an exfiltrator would design (S2, v0.16.2).
  const exportedKeys = [...merged.keys()];
  const keyList =
    exportedKeys.length > 20
      ? `${exportedKeys.slice(0, 20).join(",")} +${exportedKeys.length - 20} more`
      : exportedKeys.join(",");
  logAudit({
    action: "export",
    source,
    detail: `format=${format} keys=${keyList}`,
  });

  if (format === "json") {
    const obj: Record<string, string> = {};
    for (const [key, value] of merged) {
      obj[key] = value;
    }
    return JSON.stringify(obj, null, 2);
  }

  const lines: string[] = [];
  for (const [key, value] of merged) {
    const escaped = value
      .replace(/\\/g, "\\\\")
      .replace(/"/g, '\\"')
      .replace(/\n/g, "\\n");
    lines.push(`${key}="${escaped}"`);
  }
  return lines.join("\n");
}

/**
 * Create an entanglement between two secrets.
 */
export function entangleSecrets(
  sourceKey: string,
  sourceOpts: KeyringOptions,
  targetKey: string,
  targetOpts: KeyringOptions,
): void {
  const sourceScopes = resolveScope({ ...sourceOpts, scope: sourceOpts.scope ?? "global" });
  const targetScopes = resolveScope({ ...targetOpts, scope: targetOpts.scope ?? "global" });

  const source = { service: sourceScopes[0].service, key: sourceKey };
  const target = { service: targetScopes[0].service, key: targetKey };

  entangleLink(source, target, {
    source: sourceOpts.source ?? "cli",
    policyRoot: getPolicyRoot(),
  });

  // The link is bidirectional, so each side takes the other's deny tags
  // now, before any value moves between them.
  const inherited: string[] = [];
  const sourceEnv = readEnvelopeOrNull(source.service, source.key);
  const targetEnv = readEnvelopeOrNull(target.service, target.key);
  if (sourceEnv && targetEnv) {
    const toTarget = sharedDenyTags(sourceEnv.meta.tags, sourceOpts.projectPath);
    const toSource = sharedDenyTags(targetEnv.meta.tags, sourceOpts.projectPath);
    const addedToTarget = inheritTags(targetEnv, toTarget);
    const addedToSource = inheritTags(sourceEnv, toSource);
    if (addedToTarget.length) {
      writeEnvelope(target.service, target.key, targetEnv);
      inherited.push(`${targetKey}+${addedToTarget.join(",")}`);
    }
    if (addedToSource.length) {
      writeEnvelope(source.service, source.key, sourceEnv);
      inherited.push(`${sourceKey}+${addedToSource.join(",")}`);
    }
  }

  logAudit({
    action: "entangle",
    key: sourceKey,
    source: sourceOpts.source ?? "cli",
    detail: `entangled with ${targetKey}${inherited.length ? `; tag: ${inherited.join(" ")}` : ""}`,
  });
}

/**
 * Remove an entanglement between two secrets.
 */
export function disentangleSecrets(
  sourceKey: string,
  sourceOpts: KeyringOptions,
  targetKey: string,
  targetOpts: KeyringOptions,
): void {
  const sourceScopes = resolveScope({ ...sourceOpts, scope: sourceOpts.scope ?? "global" });
  const targetScopes = resolveScope({ ...targetOpts, scope: targetOpts.scope ?? "global" });

  const source = { service: sourceScopes[0].service, key: sourceKey };
  const target = { service: targetScopes[0].service, key: targetKey };

  disentangleLink(source, target);
  logAudit({
    action: "entangle",
    key: sourceKey,
    source: sourceOpts.source ?? "cli",
    detail: `disentangled from ${targetKey}`,
  });
}
