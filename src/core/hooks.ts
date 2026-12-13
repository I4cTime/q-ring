/**
 * Hook system: fire callbacks when secrets are created, updated, or deleted.
 * Supports shell commands, HTTP webhooks, and process signals.
 *
 * Registry stored at ~/.config/q-ring/hooks.json
 */

import { existsSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { execFile, spawn, type ExecFileException } from "node:child_process";
import { randomUUID } from "node:crypto";
import { httpRequest } from "../utils/http-request.js";
import { loadJsonRegistry } from "../utils/registry.js";
import { logAudit } from "./observer.js";
import { checkSSRF } from "./ssrf.js";
import { withoutQringCredentials } from "./child-env.js";
import { configDir } from "../utils/config-dir.js";

export type HookType = "shell" | "http" | "signal";
export type HookAction = "write" | "delete" | "rotate";

export interface HookMatch {
  key?: string;
  keyPattern?: string;
  tag?: string;
  scope?: "global" | "project";
  action?: HookAction[];
}

export interface HookEntry {
  id: string;
  type: HookType;
  match: HookMatch;
  command?: string;
  url?: string;
  signal?: { target: string; signal?: string };
  description?: string;
  createdAt: string;
  enabled: boolean;
}

export interface HookPayload {
  action: HookAction;
  key: string;
  scope: string;
  timestamp: string;
  source: "cli" | "mcp" | "agent" | "api" | "hook" | "ci";
}

export interface HookResult {
  hookId: string;
  success: boolean;
  /** Human-readable outcome for the caller (CLI output). Never audited for shell hooks. */
  message: string;
  /**
   * Outcome recorded in the audit log instead of `message`, e.g. `ok` or
   * `fail (exit 3)`. Set by shell hooks, whose `message` carries command
   * output that must not reach the audit chain (readable over MCP).
   */
  auditStatus?: string;
}

interface HookRegistry {
  hooks: HookEntry[];
}

function getRegistryPath(): string {
  const dir = configDir();
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  return join(dir, "hooks.json");
}

function loadRegistry(): HookRegistry {
  return loadJsonRegistry<HookRegistry>(getRegistryPath(), { hooks: [] });
}

function saveRegistry(registry: HookRegistry): void {
  writeFileSync(getRegistryPath(), JSON.stringify(registry, null, 2), {
    mode: 0o600,
  });
}

export function registerHook(
  entry: Omit<HookEntry, "id" | "createdAt">,
): HookEntry {
  const registry = loadRegistry();
  const hook: HookEntry = {
    ...entry,
    id: randomUUID().slice(0, 8),
    createdAt: new Date().toISOString(),
  };
  registry.hooks.push(hook);
  saveRegistry(registry);
  return hook;
}

export function removeHook(id: string): boolean {
  const registry = loadRegistry();
  const before = registry.hooks.length;
  registry.hooks = registry.hooks.filter((h) => h.id !== id);
  if (registry.hooks.length < before) {
    saveRegistry(registry);
    return true;
  }
  return false;
}

export function listHooks(): HookEntry[] {
  return loadRegistry().hooks;
}

export function enableHook(id: string): boolean {
  const registry = loadRegistry();
  const hook = registry.hooks.find((h) => h.id === id);
  if (!hook) return false;
  hook.enabled = true;
  saveRegistry(registry);
  return true;
}

export function disableHook(id: string): boolean {
  const registry = loadRegistry();
  const hook = registry.hooks.find((h) => h.id === id);
  if (!hook) return false;
  hook.enabled = false;
  saveRegistry(registry);
  return true;
}

function matchesHook(
  hook: HookEntry,
  payload: HookPayload,
  tags?: string[],
): boolean {
  if (!hook.enabled) return false;

  const m = hook.match;

  if (m.action?.length && !m.action.includes(payload.action)) return false;

  if (m.key && m.key !== payload.key) return false;

  if (m.keyPattern) {
    const escaped = m.keyPattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
    const regex = new RegExp("^" + escaped + "$", "i");
    if (!regex.test(payload.key)) return false;
  }

  if (m.tag && (!tags || !tags.includes(m.tag))) return false;

  if (m.scope && m.scope !== payload.scope) return false;

  return true;
}

/** pgrep -f pattern: allow only literals safe from regex/shell metacharacters. */
const SAFE_PGREP_NAME = /^[a-zA-Z0-9._:/-]{1,256}$/;

function shellRunner(): { file: string; args: string[] } {
  if (process.platform === "win32") {
    const comspec = process.env.ComSpec ?? "cmd.exe";
    return { file: comspec, args: ["/d", "/s", "/c"] };
  }
  return { file: "/bin/sh", args: ["-c"] };
}

/** Longest hook output (in UTF-16 code units) handed back to the caller. */
const HOOK_OUTPUT_CAP = 1024;

/** Strip control characters other than newline and tab, then cap the length. */
function sanitizeHookOutput(text: string): string {
  let clean = "";
  for (const ch of text) {
    const code = ch.codePointAt(0) ?? 0;
    const isControl = code < 0x20 || (code >= 0x7f && code <= 0x9f);
    if (isControl && ch !== "\n" && ch !== "\t") continue;
    clean += ch;
  }
  return clean.length > HOOK_OUTPUT_CAP ? `${clean.slice(0, HOOK_OUTPUT_CAP)}...` : clean;
}

/**
 * Audit status for a failed shell hook: the exit status only, never the
 * command text, stdout or stderr (`err.message` carries all three).
 */
function shellFailureStatus(err: ExecFileException): string {
  if (typeof err.code === "number") return `fail (exit ${err.code})`;
  if (err.code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER") return "fail (output limit)";
  if (err.killed) return "fail (timeout)";
  if (err.signal) return `fail (signal ${err.signal})`;
  return "fail (spawn error)";
}

function executeShell(command: string, payload: HookPayload): Promise<HookResult> {
  return new Promise((resolve) => {
    // q-ring's own master keys never reach hook commands.
    const env = {
      ...withoutQringCredentials(process.env),
      QRING_HOOK_KEY: payload.key,
      QRING_HOOK_ACTION: payload.action,
      QRING_HOOK_SCOPE: payload.scope,
    };

    const { file, args } = shellRunner();
    execFile(
      file,
      [...args, command],
      {
        timeout: 30000,
        env,
        windowsHide: true,
        maxBuffer: 4 * 1024 * 1024,
        encoding: "utf8",
      },
      (err, stdout) => {
        if (err) {
          resolve({
            hookId: "",
            success: false,
            message: sanitizeHookOutput(`Shell error: ${err.message}`.trim()),
            auditStatus: shellFailureStatus(err),
          });
        } else {
          resolve({
            hookId: "",
            success: true,
            message: sanitizeHookOutput((stdout ?? "").trim()) || "OK",
            auditStatus: "ok",
          });
        }
      },
    );
  });
}

/** `scheme://host[:port]` of a URL, for logs; never the path or query. */
function urlOrigin(url: string): string {
  try {
    const u = new URL(url);
    return `${u.protocol}//${u.host}`;
  } catch {
    return "(unparseable URL)";
  }
}

async function executeHttp(url: string, payload: HookPayload): Promise<HookResult> {
  const ssrfBlock = await checkSSRF(url);
  if (ssrfBlock) {
    logAudit({
      action: "policy_deny",
      key: payload.key,
      scope: payload.scope,
      source: payload.source,
      // Scheme and host only: webhook paths and query strings are often the
      // credential (Slack/Discord paths, ?token=), and audit_log is readable
      // over MCP.
      detail: `hook SSRF blocked: ${urlOrigin(url)}`,
    });
    return { hookId: "", success: false, message: ssrfBlock };
  }

  try {
    const body = JSON.stringify(payload);
    const res = await httpRequest({
      url,
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "User-Agent": "q-ring-hooks/1.0",
      },
      body,
      timeoutMs: 10_000,
    });
    return {
      hookId: "",
      success: res.statusCode >= 200 && res.statusCode < 300,
      message: `HTTP ${res.statusCode}`,
    };
  } catch (err) {
    return {
      hookId: "",
      success: false,
      message: err instanceof Error ? err.message : "HTTP error",
    };
  }
}

function executeSignal(
  target: string,
  signal: string = "SIGHUP",
): Promise<HookResult> {
  return new Promise((resolve) => {
    const trimmed = target.trim();
    if (/^\d+$/.test(trimmed)) {
      const pid = parseInt(trimmed, 10);
      try {
        process.kill(pid, signal as NodeJS.Signals);
        resolve({
          hookId: "",
          success: true,
          message: `Signal ${signal} sent to PID ${pid}`,
        });
      } catch (err) {
        resolve({
          hookId: "",
          success: false,
          message: `Signal error: ${err instanceof Error ? err.message : String(err)}`,
        });
      }
      return;
    }

    if (!SAFE_PGREP_NAME.test(trimmed)) {
      resolve({
        hookId: "",
        success: false,
        message:
          'Signal target must be a numeric PID, or a process name matching /^[a-zA-Z0-9._:/-]{1,256}$/ (no spaces or shell metacharacters).',
      });
      return;
    }

    const child = spawn("pgrep", ["-f", trimmed], {
      timeout: 5000,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    child.stdout.on("data", (d: Buffer) => {
      stdout += d.toString();
    });
    child.on("close", (code) => {
      if (code !== 0 || !stdout.trim()) {
        resolve({
          hookId: "",
          success: false,
          message: `Process "${trimmed}" not found`,
        });
        return;
      }
      const pids = stdout
        .trim()
        .split("\n")
        .map((p) => parseInt(p.trim(), 10))
        .filter((p) => !isNaN(p));
      let sent = 0;
      for (const p of pids) {
        try {
          process.kill(p, signal as NodeJS.Signals);
          sent++;
        } catch {
          /* ignore dead PIDs */
        }
      }
      resolve({
        hookId: "",
        success: sent > 0,
        message: `Signal ${signal} sent to ${sent} process(es)`,
      });
    });
    child.on("error", () => {
      resolve({
        hookId: "",
        success: false,
        message: `Process "${trimmed}" not found`,
      });
    });
  });
}

async function executeHook(
  hook: HookEntry,
  payload: HookPayload,
): Promise<HookResult> {
  let result: HookResult;

  switch (hook.type) {
    case "shell":
      result = hook.command
        ? await executeShell(hook.command, payload)
        : { hookId: hook.id, success: false, message: "No command specified" };
      break;
    case "http":
      result = hook.url
        ? await executeHttp(hook.url, payload)
        : { hookId: hook.id, success: false, message: "No URL specified" };
      break;
    case "signal":
      result = hook.signal
        ? await executeSignal(hook.signal.target, hook.signal.signal)
        : { hookId: hook.id, success: false, message: "No signal target specified" };
      break;
    default:
      result = { hookId: hook.id, success: false, message: `Unknown hook type: ${hook.type}` };
  }

  result.hookId = hook.id;
  return result;
}

/**
 * Fire all matching hooks for a given payload. Fire-and-forget: never blocks
 * the caller on hook failures.
 */
export async function fireHooks(
  payload: HookPayload,
  tags?: string[],
): Promise<HookResult[]> {
  const hooks = listHooks();
  const matching = hooks.filter((h) => matchesHook(h, payload, tags));

  if (matching.length === 0) return [];

  const results = await Promise.allSettled(
    matching.map((h) => executeHook(h, payload)),
  );

  const hookResults: HookResult[] = [];
  for (const r of results) {
    if (r.status === "fulfilled") {
      hookResults.push(r.value);
    } else {
      hookResults.push({
        hookId: "unknown",
        success: false,
        message: r.reason?.message ?? "Hook execution failed",
      });
    }
  }

  for (const r of hookResults) {
    try {
      logAudit({
        action: "write",
        key: payload.key,
        scope: payload.scope,
        source: payload.source,
        detail:
          r.auditStatus !== undefined
            ? `hook:${r.hookId} ${r.auditStatus}`
            : `hook:${r.hookId} ${r.success ? "ok" : "fail"} - ${r.message}`,
      });
    } catch { /* never crash on audit logging */ }
  }

  return hookResults;
}
