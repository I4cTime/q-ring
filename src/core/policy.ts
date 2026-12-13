/**
 * Governance-As-Code Policy Engine
 *
 * Evaluates project-level policies declared in `.q-ring.json` under the
 * `policy` key. Enforces MCP tool gating, key/tag access restrictions,
 * exec allowlists, and mandatory metadata requirements.
 */

import { join } from "node:path";
import { z } from "zod";
import { clearConfigCache, readProjectConfigState, type ProjectConfigState } from "./collapse.js";

/**
 * Strict schema for the `.q-ring.json` `policy` object. `.strict()` at every
 * level is the point of B3: an unknown key (a typo like `denytools` for
 * `denyTools`) is a hard error rather than a silently-ignored no-op. Because
 * this object is a deny-by-default security control, a misspelled deny rule that
 * is silently dropped fails *open* — the tool/key the user meant to block stays
 * allowed. Validating strictly and failing closed (see loadPolicy) closes that.
 */
const stringArray = z.array(z.string());
const mcpPolicySchema = z
  .object({
    allowTools: stringArray.optional(),
    denyTools: stringArray.optional(),
    readableKeys: stringArray.optional(),
    deniedKeys: stringArray.optional(),
    deniedTags: stringArray.optional(),
  })
  .strict();
const execPolicySchema = z
  .object({
    allowCommands: stringArray.optional(),
    denyCommands: stringArray.optional(),
    maxRuntimeSeconds: z.number().optional(),
    allowNetwork: z.boolean().optional(),
    /**
     * Least restrictive exec profile an MCP caller (exec_with_secrets) may
     * select, and its default. Order: restricted < ci < unrestricted. The
     * CLI is the operator and is not bound by it.
     */
    mcpMaxProfile: z.enum(["restricted", "ci", "unrestricted"]).optional(),
  })
  .strict();
const secretsPolicySchema = z
  .object({
    requireApprovalForTags: stringArray.optional(),
    requireRotationFormatForTags: stringArray.optional(),
    maxTtlSeconds: z.number().optional(),
  })
  .strict();
const rateLimitSchema = z
  .object({
    maxCalls: z.number().int().positive(),
    perSeconds: z.number().positive(),
  })
  .strict();
/**
 * Airlock (`qring mcp wrap`) policy. Tool names accept `*` globs so a wrapped
 * server's whole namespace can be gated (`"github_*"`). `approveTools` are
 * allowed only while a `qring mcp approve <tool>` grant is live; rate limits
 * are sliding windows per tool, `toolRateLimits` overriding `rateLimit`.
 */
const wrapPolicySchema = z
  .object({
    allowTools: stringArray.optional(),
    denyTools: stringArray.optional(),
    approveTools: stringArray.optional(),
    rateLimit: rateLimitSchema.optional(),
    toolRateLimits: z.record(z.string(), rateLimitSchema).optional(),
    redactResults: z.boolean().optional(),
  })
  .strict();
const policySchema = z
  .object({
    mcp: mcpPolicySchema.optional(),
    exec: execPolicySchema.optional(),
    secrets: secretsPolicySchema.optional(),
    wrap: wrapPolicySchema.optional(),
  })
  .strict();

export type WrapRateLimit = z.infer<typeof rateLimitSchema>;

export type PolicyConfig = z.infer<typeof policySchema>;

/** Thrown when `.q-ring.json` has a `policy` object that fails validation. */
export class PolicyConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PolicyConfigError";
  }
}

export interface PolicyDecision {
  allowed: boolean;
  reason?: string;
  policySource: string;
}

// Keyed on the state object readProjectConfigState returns. That object is reused
// exactly while the file's text is unchanged and replaced when it changes, so
// this cache can never outlive an edit (an mtime key could, #132). A WeakMap
// gives every cached path its own entry and lets an entry go when the config
// cache drops its state.
type CachedPolicy =
  { policy: PolicyConfig; error?: undefined } | { error: PolicyConfigError; policy?: undefined };
let cachedPolicy = new WeakMap<ProjectConfigState, CachedPolicy>();

/**
 * Trusted policy root. When set (by the MCP server at startup), all policy
 * resolution is anchored here and ignores caller-supplied projectPath. This
 * prevents an MCP agent from escaping project governance by pointing
 * projectPath at a directory that has no (or a weaker) `.q-ring.json`.
 */
let policyRoot: string | null = null;

export function setPolicyRoot(root: string): void {
  policyRoot = root;
  cachedPolicy = new WeakMap();
}

/** The pinned policy root, if the MCP server set one (else null). */
export function getPolicyRoot(): string | null {
  return policyRoot;
}

function resolvePolicyPath(projectPath?: string): string {
  return policyRoot ?? projectPath ?? process.cwd();
}

export function loadPolicy(projectPath?: string): PolicyConfig {
  const pp = resolvePolicyPath(projectPath);
  const state = readProjectConfigState(pp);
  const hit = cachedPolicy.get(state);
  if (hit) {
    if (hit.error) throw hit.error;
    return hit.policy;
  }

  if (state.state === "invalid") {
    // The file exists but cannot be parsed, so whatever policy it holds is
    // unknown. Treating that as "no policy" would fail open.
    const error = new PolicyConfigError(
      `Invalid config: ${state.path} ${state.reason} — refusing to run under an ` +
        `unparseable security policy (fail closed). Fix the file and retry.`,
    );
    console.error(`q-ring: ${error.message}`);
    cachedPolicy.set(state, { error });
    throw error;
  }

  const config = state.config;
  const rawPolicy = (config as { policy?: unknown } | null)?.policy;

  if (rawPolicy === undefined || rawPolicy === null) {
    const policy: PolicyConfig = {};
    cachedPolicy.set(state, { policy });
    return policy;
  }

  const parsed = policySchema.safeParse(rawPolicy);
  if (!parsed.success) {
    const issues = parsed.error.issues
      .map((i) => `policy${i.path.length ? "." + i.path.join(".") : ""}: ${i.message}`)
      .join("; ");
    const error = new PolicyConfigError(
      `Invalid policy in ${join(pp, ".q-ring.json")} — refusing to run under an ` +
        `unparseable security policy (fail closed). Fix these and retry: ${issues}`,
    );
    // Loud, and cached so it keeps throwing on every call until the file's
    // content changes (a dropped deny rule must never silently allow access).
    console.error(`q-ring: ${error.message}`);
    cachedPolicy.set(state, { error });
    throw error;
  }

  cachedPolicy.set(state, { policy: parsed.data });
  return parsed.data;
}

/** Reset the policy cache and the `.q-ring.json` cache it reads through. */
export function clearPolicyCache(): void {
  cachedPolicy = new WeakMap();
  clearConfigCache();
}

export function checkToolPolicy(toolName: string, projectPath?: string): PolicyDecision {
  const policy = loadPolicy(projectPath);
  if (!policy.mcp) return { allowed: true, policySource: "no-policy" };

  if (policy.mcp.denyTools?.includes(toolName)) {
    return {
      allowed: false,
      reason: `Tool "${toolName}" is denied by project policy`,
      policySource: ".q-ring.json policy.mcp.denyTools",
    };
  }

  if (policy.mcp.allowTools && !policy.mcp.allowTools.includes(toolName)) {
    return {
      allowed: false,
      reason: `Tool "${toolName}" is not in the allowlist`,
      policySource: ".q-ring.json policy.mcp.allowTools",
    };
  }

  return { allowed: true, policySource: ".q-ring.json" };
}

/** Enforce `policy.secrets` from `.q-ring.json` on writes. */
export function checkSecretLifecyclePolicy(
  input: {
    tags?: string[];
    ttlSeconds?: number;
    rotationFormat?: string;
    requiresApproval?: boolean;
  },
  projectPath?: string,
): PolicyDecision {
  const policy = loadPolicy(projectPath);
  if (!policy.secrets) return { allowed: true, policySource: "no-policy" };
  const s = policy.secrets;

  if (s.maxTtlSeconds != null && input.ttlSeconds != null && input.ttlSeconds > s.maxTtlSeconds) {
    return {
      allowed: false,
      reason: `TTL ${input.ttlSeconds}s exceeds policy maximum ${s.maxTtlSeconds}s`,
      policySource: ".q-ring.json policy.secrets.maxTtlSeconds",
    };
  }

  if (s.requireApprovalForTags?.length && input.tags?.length) {
    const hit = input.tags.find((t) => s.requireApprovalForTags!.includes(t));
    if (hit && !input.requiresApproval) {
      return {
        allowed: false,
        reason: `Tag "${hit}" requires explicit approval metadata (set requiresApproval / --requires-approval)`,
        policySource: ".q-ring.json policy.secrets.requireApprovalForTags",
      };
    }
  }

  if (s.requireRotationFormatForTags?.length && input.tags?.length) {
    const hit = input.tags.find((t) => s.requireRotationFormatForTags!.includes(t));
    if (hit && !input.rotationFormat) {
      return {
        allowed: false,
        reason: `Tag "${hit}" requires a rotationFormat to be set`,
        policySource: ".q-ring.json policy.secrets.requireRotationFormatForTags",
      };
    }
  }

  return { allowed: true, policySource: ".q-ring.json" };
}

export function checkKeyReadPolicy(
  key: string,
  tags: string[] | undefined,
  projectPath?: string,
): PolicyDecision {
  const policy = loadPolicy(projectPath);
  if (!policy.mcp) return { allowed: true, policySource: "no-policy" };

  if (policy.mcp.deniedKeys?.includes(key)) {
    return {
      allowed: false,
      reason: `Key "${key}" is denied by project policy`,
      policySource: ".q-ring.json policy.mcp.deniedKeys",
    };
  }

  if (policy.mcp.readableKeys && !policy.mcp.readableKeys.includes(key)) {
    return {
      allowed: false,
      reason: `Key "${key}" is not in the readable keys allowlist`,
      policySource: ".q-ring.json policy.mcp.readableKeys",
    };
  }

  if (tags && policy.mcp.deniedTags) {
    const blocked = tags.find((t) => policy.mcp!.deniedTags!.includes(t));
    if (blocked) {
      return {
        allowed: false,
        reason: `Tag "${blocked}" is denied by project policy`,
        policySource: ".q-ring.json policy.mcp.deniedTags",
      };
    }
  }

  return { allowed: true, policySource: ".q-ring.json" };
}

export function checkExecPolicy(command: string, projectPath?: string): PolicyDecision {
  const policy = loadPolicy(projectPath);
  if (!policy.exec) return { allowed: true, policySource: "no-policy" };

  if (policy.exec.denyCommands) {
    // Match on token/path boundaries so denying "rm" does not also block
    // "charm" or "npm", while still catching "/usr/bin/rm" and "rm -rf".
    const denied = policy.exec.denyCommands.find((d) => {
      const pattern = new RegExp(
        `(^|[\\s/])${d.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(\\s|$)`,
        "i",
      );
      return pattern.test(command);
    });
    if (denied) {
      return {
        allowed: false,
        reason: `Command containing "${denied}" is denied by project policy`,
        policySource: ".q-ring.json policy.exec.denyCommands",
      };
    }
  }

  if (policy.exec.allowCommands) {
    const normalized = command.trimStart();
    const allowed = policy.exec.allowCommands.some((a) => normalized.startsWith(a));
    if (!allowed) {
      return {
        allowed: false,
        reason: `Command "${command}" is not in the exec allowlist`,
        policySource: ".q-ring.json policy.exec.allowCommands",
      };
    }
  }

  return { allowed: true, policySource: ".q-ring.json" };
}

export function getExecMaxRuntime(projectPath?: string): number | undefined {
  return loadPolicy(projectPath).exec?.maxRuntimeSeconds;
}

export function getPolicySummary(projectPath?: string): {
  hasMcpPolicy: boolean;
  hasExecPolicy: boolean;
  hasSecretPolicy: boolean;
  hasWrapPolicy: boolean;
  details: PolicyConfig;
} {
  const policy = loadPolicy(projectPath);
  return {
    hasMcpPolicy: !!policy.mcp,
    hasExecPolicy: !!policy.exec,
    hasSecretPolicy: !!policy.secrets,
    hasWrapPolicy: !!policy.wrap,
    details: policy,
  };
}

// ── Airlock (wrap) policy ────────────────────────────────────────────────

/** `*` matches any run of characters; everything else is literal. */
function matchesToolPattern(pattern: string, toolName: string): boolean {
  if (!pattern.includes("*")) return pattern === toolName;
  const re = new RegExp(
    "^" +
      pattern
        .split("*")
        .map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
        .join(".*") +
      "$",
    // dotAll: without it `*` stops at a newline, so a tool named
    // "delete_\nrepo" would slip past a "delete_*" deny.
    "s",
  );
  return re.test(toolName);
}

function anyPatternMatches(patterns: string[] | undefined, toolName: string): string | undefined {
  return patterns?.find((p) => matchesToolPattern(p, toolName));
}

/** Allow/deny decision for a tool call crossing the airlock. Deny wins. */
export function checkWrapToolPolicy(toolName: string, projectPath?: string): PolicyDecision {
  const wrap = loadPolicy(projectPath).wrap;
  if (!wrap) return { allowed: true, policySource: "no-policy" };

  const denied = anyPatternMatches(wrap.denyTools, toolName);
  if (denied) {
    return {
      allowed: false,
      reason: `wrapped tool "${toolName}" is denied by policy (${denied})`,
      policySource: ".q-ring.json policy.wrap.denyTools",
    };
  }
  if (wrap.allowTools && !anyPatternMatches(wrap.allowTools, toolName)) {
    return {
      allowed: false,
      reason: `wrapped tool "${toolName}" is not in the allow list`,
      policySource: ".q-ring.json policy.wrap.allowTools",
    };
  }
  return { allowed: true, policySource: ".q-ring.json policy.wrap" };
}

/** Whether a wrapped tool needs a live `qring mcp approve` grant. */
export function wrapToolRequiresApproval(toolName: string, projectPath?: string): boolean {
  const wrap = loadPolicy(projectPath).wrap;
  return !!anyPatternMatches(wrap?.approveTools, toolName);
}

/** Effective rate limit for a wrapped tool: per-tool override, else global. */
export function getWrapRateLimit(
  toolName: string,
  projectPath?: string,
): WrapRateLimit | undefined {
  const wrap = loadPolicy(projectPath).wrap;
  if (!wrap) return undefined;
  const perTool = wrap.toolRateLimits
    ? Object.entries(wrap.toolRateLimits).find(([pattern]) =>
        matchesToolPattern(pattern, toolName),
      )?.[1]
    : undefined;
  return perTool ?? wrap.rateLimit;
}

/** Whether airlock results are scrubbed of known secret values (default on). */
export function wrapRedactsResults(projectPath?: string): boolean {
  return loadPolicy(projectPath).wrap?.redactResults ?? true;
}
