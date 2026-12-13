/**
 * Secure Execution & Auto-Redaction
 *
 * Runs child processes with project secrets injected into the environment.
 * Captures stdout/stderr and redacts any known secret values before they
 * are printed to the terminal or returned to the MCP agent.
 *
 * Exec profiles restrict which commands may be run, with optional
 * network and timeout controls.
 */

import { spawn } from "node:child_process";
import { accessSync, constants as fsConstants, realpathSync, statSync } from "node:fs";
import { delimiter, join, resolve as resolvePath, sep } from "node:path";
import {
  withoutQringCredentials,
  isProcessControlEnvName,
  hasEnvNameShape,
  isCredentialShapedName,
} from "./child-env.js";
import { StringDecoder } from "node:string_decoder";
import { Transform } from "node:stream";
import { listSecrets, getSecret, EmptyStoredValueError, type KeyringOptions } from "./keyring.js";
import { checkDecay } from "./envelope.js";
import { checkExecPolicy, getExecMaxRuntime, getPolicyRoot } from "./policy.js";
import { readProjectConfig } from "./collapse.js";
import {
  RedactionSet,
  RedactionStream,
  MIN_REDACT_LENGTH,
  type RedactionEntry,
} from "./redaction.js";

export type { RedactionEntry } from "./redaction.js";

export interface ExecProfile {
  name: string;
  allowCommands?: string[];
  denyCommands?: string[];
  maxRuntimeSeconds?: number;
  allowNetwork?: boolean;
  stripEnvVars?: string[];
}

const BUILTIN_PROFILES: Record<string, ExecProfile> = {
  unrestricted: { name: "unrestricted" },
  restricted: {
    name: "restricted",
    // Entries without a space are also matched against the resolved binary
    // (see resolveCommandTarget): the basename after wrapper unwrapping, PATH
    // lookup and symlink resolution, with version suffixes (python3.12,
    // lua5.4) counted as the same command. Best effort, NOT a sandbox.
    // prettier-ignore
    denyCommands: [
      // Network tools.
      "curl", "wget", "ssh", "scp", "nc", "netcat", "ncat",
      // Interpreters and shells: given the secret env vars, `python -c`,
      // `node -e`, `bash -c`, etc. can perform arbitrary network I/O and
      // exfiltrate them, defeating allowNetwork. Denied in `restricted`; to
      // run them with secrets use the `ci` or `unrestricted` profile (over
      // MCP only up to the project's policy.exec.mcpMaxProfile ceiling).
      "python", "python2", "python3", "pypy", "pypy3",
      "node", "nodejs", "deno", "bun",
      "perl", "ruby", "php", "lua", "luajit", "tclsh",
      "awk", "gawk", "mawk", "nawk",
      "sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh",
      "pwsh", "powershell",
      // Command runners: run whatever they are handed (busybox carries a
      // shell and network applets of its own).
      "xargs", "busybox",
    ],
    maxRuntimeSeconds: 30,
    allowNetwork: false,
    stripEnvVars: ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"],
  },
  ci: {
    name: "ci",
    maxRuntimeSeconds: 300,
    allowNetwork: true,
    denyCommands: ["rm -rf /", "mkfs", "dd if="],
  },
};

/** Built-in profile names, least to most permissive. */
export type ExecProfileName = "restricted" | "ci" | "unrestricted";

/**
 * Restriction order of the built-in profiles: restricted < ci < unrestricted.
 * Runtime cap, network and deny list all loosen monotonically along it, so
 * one ceiling value (policy.exec.mcpMaxProfile) is enough to bound a caller.
 */
const PROFILE_RANK: Record<ExecProfileName, number> = { restricted: 0, ci: 1, unrestricted: 2 };

/** Rank of a built-in profile (0 = most restrictive). Unknown names throw. */
export function profileRank(name: string): number {
  if (!Object.hasOwn(PROFILE_RANK, name)) {
    throw new Error(`Unknown exec profile "${name}"`);
  }
  return PROFILE_RANK[name as ExecProfileName];
}

/** True when `requested` is less restrictive than the `ceiling` profile. */
export function profileExceeds(requested: string, ceiling: string): boolean {
  return profileRank(requested) > profileRank(ceiling);
}

/**
 * Resolve an exec profile by name. An unknown name is an error: falling back
 * to an empty profile would silently run a typo (`--profile restriced`) with
 * no restrictions at all. Own-property lookup so `constructor`/`__proto__`
 * cannot resolve to an Object.prototype member.
 */
export function getProfile(name?: string): ExecProfile {
  if (!name) return BUILTIN_PROFILES.unrestricted;
  if (!Object.hasOwn(BUILTIN_PROFILES, name)) {
    throw new Error(
      `Unknown exec profile "${name}". Known profiles: ${Object.keys(BUILTIN_PROFILES).join(", ")}`,
    );
  }
  return BUILTIN_PROFILES[name];
}

export function listProfiles(): ExecProfile[] {
  return Object.values(BUILTIN_PROFILES);
}

export interface ExecOptions extends KeyringOptions {
  tags?: string[];
  keys?: string[];
  command: string;
  args: string[];
  /** If true, return output as string instead of piping to process.stdout */
  captureOutput?: boolean;
  /** Exec profile name (unrestricted, restricted, ci) */
  profile?: string;
}

export interface ExecResult {
  code: number;
  stdout: string;
  stderr: string;
  /** A note for the caller about what was injected (MCP exec without a manifest). */
  note?: string;
}

/**
 * Shown to an MCP caller when no manifest limits what exec injects. Names
 * the keys the credential-shape rule skipped (names only, never values).
 */
export function noManifestNote(skipped: string[]): string {
  return (
    "no manifest in .q-ring.json: only credential-shaped secret names (…_KEY, …_TOKEN, …_SECRET, …_URL, …_DSN, …) were injected" +
    (skipped.length ? `; skipped: ${skipped.join(", ")}` : "") +
    "; declare secrets there to lift this rule and choose exactly what exec_with_secrets injects"
  );
}

/**
 * Best-effort output redaction over a child process's stdout/stderr. Matching
 * lives in redaction.ts (shared with the MCP airlock): verbatim values longer
 * than 5 chars, their base64/hex/URL/JSON-encoded forms (values up to 256
 * chars), and any run of 16+ consecutive characters of a value's
 * credential-bearing parts (parts up to 1024 chars). Hits become
 * `[QRING:REDACTED:<KEY>]` (`[QRING:REDACTED]` when the key is unknown). This
 * is a safety net, NOT a guarantee: a child that transforms a secret in other
 * ways (encrypts, compresses, prints under 16 chars of it) gets through.
 *
 * Streaming (RedactionStream): only the shortest tail that could still grow
 * into a hit is held back raw and re-examined with the next chunk, so a value
 * split across writes is still matched whole while ordinary output flushes at
 * once; the held tail is bounded.
 */
export class RedactionTransform extends Transform {
  private readonly stream: RedactionStream | null;
  // Decodes UTF-8 across chunk boundaries: a multi-byte character split between
  // two Buffer chunks would otherwise be corrupted to U+FFFD by chunk.toString()
  // BEFORE matching runs, letting a multi-byte secret slip through unredacted.
  // StringDecoder buffers the incomplete trailing bytes until the rest arrives.
  private decoder = new StringDecoder("utf8");

  /** Takes `{ name, value }` entries, or a prebuilt set shared between streams. */
  constructor(secretsToRedact: readonly RedactionEntry[] | RedactionSet) {
    super();
    const set =
      secretsToRedact instanceof RedactionSet ? secretsToRedact : new RedactionSet(secretsToRedact);
    this.stream = set.empty ? null : new RedactionStream(set);
  }

  _transform(chunk: Buffer | string, _encoding: string, callback: () => void) {
    if (!this.stream) {
      this.push(chunk);
      return callback();
    }

    const decoded = typeof chunk === "string" ? chunk : this.decoder.write(chunk);
    const out = this.stream.write(decoded);
    if (out) this.push(out);
    callback();
  }

  _flush(callback: () => void) {
    // Flush any bytes the decoder is still holding (an incomplete sequence at
    // end-of-stream) along with the held-back raw tail, then redact once more.
    if (this.stream) {
      const out = this.stream.end(this.decoder.end());
      if (out) this.push(out);
    }
    callback();
  }
}

/**
 * Build the redaction set for a spawn. A full build never fails on one bad
 * value (derivation is per value), but if it does throw anyway, fall back to
 * verbatim-only matching rather than running unredacted. Throws only when
 * even that fails; callers must not spawn then.
 */
export function buildRedactionSet(entries: readonly RedactionEntry[]): RedactionSet {
  try {
    return new RedactionSet(entries);
  } catch {
    return new RedactionSet(entries, { verbatimOnly: true });
  }
}

// ── Command resolution (deny lists match the binary that really runs) ──

/** Wrappers that run the command they are given; unwrapped before matching. */
const WRAPPER_COMMANDS = new Set(["env", "busybox", "nice", "nohup", "timeout"]);
/**
 * Binaries that dispatch on argv[0]: a symlink to one runs the command it is
 * named after (multi-call binaries, and version-manager shims such as mise's).
 */
const MULTICALL_BINARIES = new Set(["busybox", "toybox", "coreutils", "mise", "rtx", "volta-shim"]);
/** At most this many wrappers are peeled; deeper nesting is reported. */
export const MAX_UNWRAP_DEPTH = 4;

export interface CommandTarget {
  /** Basename of the binary that would run (lower case, `.exe` stripped). */
  basename: string;
  /** Resolved path of that binary, when it was found on disk. */
  realPath?: string;
  /** Wrapper commands peeled off, outermost first (e.g. ["env", "nice"]). */
  unwrapped: string[];
  /** `env -S` / `--split-string`: the real command hides inside one string. */
  splitString?: boolean;
  /** More than MAX_UNWRAP_DEPTH wrappers: the real command was not reached. */
  depthExceeded?: boolean;
}

/** Last path component of a token, lower case, Windows `.exe` stripped. */
function tokenBasename(token: string): string {
  const base = token.split(/[\\/]/).pop() || token;
  return base.replace(/\.exe$/i, "").toLowerCase();
}

function hasPathSeparator(token: string): boolean {
  return token.includes("/") || token.includes(sep);
}

function isFile(p: string): boolean {
  try {
    return statSync(p).isFile();
  } catch {
    return false;
  }
}

/** What execvp would pick from PATH: the first executable regular file. */
function isExecutableFile(p: string): boolean {
  if (!isFile(p)) return false;
  if (process.platform === "win32") return true;
  try {
    accessSync(p, fsConstants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function lookupOnPath(
  name: string,
  pathVar: string | undefined,
  cwd: string,
  pathExt: string | undefined,
): string | undefined {
  if (pathVar === undefined) return undefined;
  const exts =
    process.platform === "win32"
      ? ["", ...(pathExt ?? ".COM;.EXE;.BAT;.CMD").split(";").filter(Boolean)]
      : [""];
  for (const dir of pathVar.split(delimiter)) {
    // POSIX: an empty PATH entry means the current directory.
    const base = resolvePath(cwd, dir === "" ? "." : dir);
    for (const ext of exts) {
      const candidate = join(base, name + ext);
      if (isExecutableFile(candidate)) return candidate;
    }
  }
  return undefined;
}

interface Identified {
  /** Name as invoked (argv[0] basename). */
  name: string;
  /** Effective command name: the real binary, or the applet of a multi-call binary. */
  basename: string;
  realPath?: string;
}

function identify(
  token: string,
  ctx: { pathVar: string | undefined; cwd: string; pathExt: string | undefined },
  argv0?: string,
): Identified {
  const name = tokenBasename(argv0 ?? token);
  const file = hasPathSeparator(token)
    ? isFile(resolvePath(ctx.cwd, token))
      ? resolvePath(ctx.cwd, token)
      : undefined
    : lookupOnPath(token, ctx.pathVar, ctx.cwd, ctx.pathExt);
  if (!file) return { name, basename: name };
  let realPath: string;
  try {
    realPath = realpathSync(file);
  } catch {
    return { name, basename: name };
  }
  const real = tokenBasename(realPath);
  // busybox and friends dispatch on argv[0]: `ls -> busybox` runs `ls`.
  const basename = MULTICALL_BINARIES.has(real) && name !== real ? name : real;
  return { name, basename, realPath };
}

/**
 * Split a short-option cluster (`-iu NAME`, `-k5`). `withArg` names the
 * letters that take an argument. Returns the letters seen, the argument (from
 * the rest of the cluster or the next token) and how many tokens were used.
 */
function shortCluster(
  token: string,
  next: string | undefined,
  withArg: string,
): { letters: string; arg?: string; used: number } {
  const body = token.slice(1);
  for (let i = 0; i < body.length; i++) {
    if (withArg.includes(body[i])) {
      const inline = body.slice(i + 1);
      return inline
        ? { letters: body.slice(0, i + 1), arg: inline, used: 1 }
        : { letters: body.slice(0, i + 1), arg: next, used: 2 };
    }
  }
  return { letters: body, used: 1 };
}

type EnvUnwrap =
  | { split: true }
  | { split?: false; rest: string[]; pathVar?: string; cwd?: string; argv0?: string };

/** GNU/BSD `env [OPTION]... [NAME=VALUE]... COMMAND [ARG]...` */
function unwrapEnv(rest: string[]): EnvUnwrap {
  let pathVar: string | undefined;
  let cwd: string | undefined;
  let argv0: string | undefined;
  const longWithArg = ["--unset", "--chdir", "--argv0"];
  let i = 0;
  while (i < rest.length) {
    const t = rest[i];
    if (t === "--") {
      i++;
      break;
    }
    if (t === "-") {
      i++;
      continue;
    }
    if (t.startsWith("--")) {
      const [opt, inline] = t.includes("=")
        ? [t.slice(0, t.indexOf("=")), t.slice(t.indexOf("=") + 1)]
        : [t, undefined];
      if (opt === "--split-string") return { split: true };
      if (longWithArg.includes(opt)) {
        const arg = inline ?? rest[i + 1];
        if (opt === "--chdir" && arg !== undefined) cwd = arg;
        if (opt === "--argv0" && arg !== undefined) argv0 = arg;
        i += inline === undefined ? 2 : 1;
      } else {
        i++;
      }
      continue;
    }
    if (t.startsWith("-")) {
      // -u NAME, -C DIR, -P PATH (BSD), -a ARGV0, -S STRING; -i -0 -v flags.
      const c = shortCluster(t, rest[i + 1], "uCPaS");
      if (c.letters.includes("S")) return { split: true };
      const last = c.letters[c.letters.length - 1];
      if (c.arg !== undefined) {
        if (last === "C") cwd = c.arg;
        if (last === "P") pathVar = c.arg;
        if (last === "a") argv0 = c.arg;
      }
      i += c.used;
      continue;
    }
    const eq = t.indexOf("=");
    if (eq > 0) {
      // An assignment; PATH= changes where the command is looked up.
      // env(1) applies assignments in order, so the last PATH= wins.
      if (t.slice(0, eq) === "PATH") pathVar = t.slice(eq + 1);
      i++;
      continue;
    }
    break;
  }
  return { rest: rest.slice(i), pathVar, cwd, argv0 };
}

/** `nice [-n N | -N | --adjustment=N] COMMAND...` */
function unwrapNice(rest: string[]): string[] {
  let i = 0;
  while (i < rest.length) {
    const t = rest[i];
    if (t === "--") return rest.slice(i + 1);
    if (t === "--adjustment") i += 2;
    else if (t.startsWith("--")) i++;
    else if (t.startsWith("-") && t.length > 1) i += shortCluster(t, rest[i + 1], "n").used;
    else break;
  }
  return rest.slice(i);
}

/** `nohup [--] COMMAND...` */
function unwrapNohup(rest: string[]): string[] {
  return rest[0] === "--" ? rest.slice(1) : rest;
}

/** `timeout [OPTION]... DURATION COMMAND...` */
function unwrapTimeout(rest: string[]): string[] {
  let i = 0;
  while (i < rest.length) {
    const t = rest[i];
    if (t === "--") {
      i++;
      break;
    }
    if (t === "--kill-after" || t === "--signal") i += 2;
    else if (t.startsWith("--")) i++;
    else if (t.startsWith("-") && t.length > 1) i += shortCluster(t, rest[i + 1], "ks").used;
    else break;
  }
  // Then one duration token.
  return rest.slice(i + 1);
}

/**
 * Work out which binary `command args` would really run, without spawning:
 * unwrap `env` (options, NAME=value assignments), `busybox <applet>`, `nice`,
 * `nohup` and `timeout <duration>` (at most MAX_UNWRAP_DEPTH levels), look a
 * bare name up on PATH (first executable match), resolve symlinks with
 * realpathSync, and take the basename. A name that is not found on disk keeps
 * its raw basename. `env -S` sets `splitString`, since the command it runs is
 * hidden inside one string. Never throws.
 */
export function resolveCommandTarget(
  command: string,
  args: string[],
  env: NodeJS.ProcessEnv = process.env,
): CommandTarget {
  try {
    const ctx = {
      pathVar:
        env.PATH ??
        env.Path ??
        (process.platform === "win32" ? undefined : "/usr/local/bin:/usr/bin:/bin"),
      cwd: process.cwd(),
      pathExt: env.PATHEXT,
    };
    const unwrapped: string[] = [];
    let tokens = [command, ...args];
    let argv0: string | undefined;
    // After `busybox`, the next token is an applet name, not a PATH lookup.
    let applet = false;

    for (;;) {
      const head = tokens[0] ?? "";
      const id: Identified = applet
        ? { name: tokenBasename(head), basename: tokenBasename(head) }
        : identify(head, ctx, argv0);
      argv0 = undefined;
      applet = false;
      const result: CommandTarget = {
        basename: id.basename,
        ...(id.realPath ? { realPath: id.realPath } : {}),
        unwrapped,
      };
      const wrapper = WRAPPER_COMMANDS.has(id.basename)
        ? id.basename
        : WRAPPER_COMMANDS.has(id.name)
          ? id.name
          : undefined;
      if (!wrapper) return result;
      if (unwrapped.length >= MAX_UNWRAP_DEPTH) return { ...result, depthExceeded: true };

      const rest = tokens.slice(1);
      let next: string[];
      switch (wrapper) {
        case "env": {
          const e = unwrapEnv(rest);
          if (e.split) return { ...result, splitString: true };
          if (e.pathVar !== undefined) ctx.pathVar = e.pathVar;
          if (e.cwd !== undefined) ctx.cwd = resolvePath(ctx.cwd, e.cwd);
          argv0 = e.argv0;
          next = e.rest;
          break;
        }
        case "busybox":
          // `busybox --list` and friends: busybox itself is the command.
          if (rest[0] === undefined || rest[0].startsWith("-")) return result;
          applet = true;
          next = rest;
          break;
        case "nice":
          next = unwrapNice(rest);
          break;
        case "nohup":
          next = unwrapNohup(rest);
          break;
        default:
          next = unwrapTimeout(rest);
      }
      // A wrapper with nothing to run (`env` alone prints the environment).
      if (next.length === 0) return result;
      unwrapped.push(wrapper);
      tokens = next;
    }
  } catch {
    return { basename: tokenBasename(command), unwrapped: [] };
  }
}

/**
 * Does a profile deny entry name this resolved basename? Only single-word
 * entries take part. Equal (case-insensitive), or the entry plus a version
 * suffix (python3.12, node22, pypy3, lua5.4); `nodejs` counts as `node`.
 */
function denyEntryMatchesBasename(entry: string, basename: string): boolean {
  if (/\s/.test(entry) || !entry) return false;
  const e = entry.toLowerCase();
  const b = basename.toLowerCase();
  if (b === e) return true;
  if (e === "node" && b === "nodejs") return true;
  const escaped = e.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`^${escaped}\\d*(\\.\\d+)*$`).test(b);
}

/**
 * Enforce the exec policy and profile allow/deny lists for a command.
 * Shared by `qring exec` (scope-wide injection) and `qring run` (declared-only
 * injection). Throws on denial.
 */
export function enforceExecPolicy(
  profile: ExecProfile,
  command: string,
  args: string[],
  projectPath?: string,
): void {
  const fullCommand = [command, ...args].join(" ");

  const policyDecision = checkExecPolicy(fullCommand, projectPath);
  if (!policyDecision.allowed) {
    throw new Error(`Policy Denied: ${policyDecision.reason}`);
  }

  if (profile.denyCommands) {
    // First net: the binary that would really run, after unwrapping
    // wrappers, PATH lookup and symlink resolution.
    const target = resolveCommandTarget(command, args);
    if (target.splitString) {
      throw new Error(`Exec profile "${profile.name}" denies "env -S"`);
    }
    if (target.depthExceeded) {
      throw new Error(
        `Exec profile "${profile.name}" denies more than ${MAX_UNWRAP_DEPTH} nested wrapper commands (resolved from "${command}")`,
      );
    }
    const byBinary = profile.denyCommands.find((d) => denyEntryMatchesBasename(d, target.basename));
    if (byBinary) {
      throw new Error(
        `Exec profile "${profile.name}" denies command "${target.basename}" (resolved from "${command}")`,
      );
    }
    // Second net: the joined command line, word or path boundaries.
    const denied = profile.denyCommands.find((d) => {
      const pattern = new RegExp(
        `(^|[\\s/])${d.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(\\s|$)`,
        "i",
      );
      return pattern.test(fullCommand);
    });
    if (denied) {
      throw new Error(`Exec profile "${profile.name}" denies command containing "${denied}"`);
    }
  }
  if (profile.allowCommands) {
    const allowed = profile.allowCommands.some((a) => fullCommand.startsWith(a));
    if (!allowed) {
      throw new Error(`Exec profile "${profile.name}" does not allow command "${command}"`);
    }
  }
}

export async function execCommand(opts: ExecOptions): Promise<ExecResult> {
  const profile = getProfile(opts.profile);
  enforceExecPolicy(profile, opts.command, opts.args, opts.projectPath);

  const envMap: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v !== undefined) envMap[k] = v;
  }

  if (profile.stripEnvVars) {
    for (const key of profile.stripEnvVars) {
      delete envMap[key];
    }
  }

  // value -> key name; the first key that supplies a value names it.
  const secretsToRedact = new Map<string, string>();

  let entries = listSecrets({
    scope: opts.scope,
    projectPath: opts.projectPath,
    source: opts.source ?? "cli",
    silent: true, // list silently
  });

  // The boundary for an MCP caller is the operator's manifest: when the
  // project declares its secrets, exec_with_secrets injects only those (the
  // same least-privilege set `qring run` uses), intersected with `keys`. A
  // key an agent planted with set_secret is inert unless the operator
  // declared it. Read from the pinned policy root, not a caller-chosen path.
  // Without a manifest only credential-shaped names are injected (below,
  // after the shape rule and denylist), and the result says which were
  // skipped.
  let note: string | undefined;
  let credentialShapedOnly = false;
  if ((opts.source ?? "cli") === "mcp") {
    const root = getPolicyRoot() ?? opts.projectPath ?? process.cwd();
    const declared = Object.keys(readProjectConfig(root)?.secrets ?? {});
    if (declared.length > 0) {
      const allowed = new Set(declared);
      entries = entries.filter((e) => allowed.has(e.key));
    } else {
      credentialShapedOnly = true;
    }
  }

  if (opts.keys?.length) {
    const keySet = new Set(opts.keys);
    entries = entries.filter((e) => keySet.has(e.key));
  }

  if (opts.tags?.length) {
    entries = entries.filter((e) => opts.tags!.some((t) => e.envelope?.meta.tags?.includes(t)));
  }

  // A secret named NODE_OPTIONS, LD_PRELOAD, PATH, BASH_ENV, ... is code
  // that runs inside whatever command is allowed (`--import=data:...` needs
  // no file). Anyone who can write a key (an MCP agent, a teleport bundle)
  // could otherwise turn policy.exec.allowCommands into arbitrary
  // execution. Only the local operator may inject one, by naming it in --keys.
  entries = entries.filter((e) => {
    // Shape first, never overridable: `BASH_FUNC_ls%%` is a bash function
    // definition, not a variable.
    if (!hasEnvNameShape(e.key)) {
      if ((opts.source ?? "cli") !== "mcp") {
        process.stderr.write(
          `[QRING] not injecting "${e.key}": not a plain environment variable name\n`,
        );
      }
      return false;
    }
    if (!isProcessControlEnvName(e.key)) return true;
    if ((opts.source ?? "cli") !== "mcp" && opts.keys?.includes(e.key)) return true;
    if ((opts.source ?? "cli") !== "mcp") {
      process.stderr.write(
        `[QRING] not injecting "${e.key}": it controls process start-up; pass --keys ${e.key} to inject it deliberately\n`,
      );
    }
    return false;
  });

  // Third tier, MCP without a manifest: a denylist of hook variables cannot
  // be finished (GOAUTH, CGO_*, MAVEN_OPTS, ... keep appearing), so only
  // names that read as credentials are injected.
  if (credentialShapedOnly) {
    const skipped = entries.filter((e) => !isCredentialShapedName(e.key)).map((e) => e.key);
    entries = entries.filter((e) => isCredentialShapedName(e.key));
    note = noManifestNote(skipped);
  }

  // A lost value is skipped, not injected as "" and not allowed to fail the
  // whole run. It can be empty in the listing, or be emptied by the keyring
  // between the listing and the read (a passwordless GNOME keyring drops an
  // at-risk entry when it reloads its file, which a write can trigger).
  const emptyKeys: string[] = [];
  const skipEmpty = (key: string) => {
    emptyKeys.push(key);
    if ((opts.source ?? "cli") !== "mcp") {
      process.stderr.write(
        `[QRING] not injecting "${key}": its stored value is empty, likely lost by the OS keyring (see qring doctor)\n`,
      );
    }
  };

  for (const entry of entries) {
    if (entry.emptyStored) {
      skipEmpty(entry.key);
      continue;
    }
    if (entry.envelope) {
      const decay = checkDecay(entry.envelope);
      if (decay.isExpired) continue;
    }

    let val: string | null;
    try {
      val = getSecret(entry.key, {
        scope: entry.scope,
        projectPath: opts.projectPath,
        env: opts.env,
        source: opts.source ?? "cli",
        silent: false, // Log access for execution
      });
    } catch (err) {
      if (!(err instanceof EmptyStoredValueError)) throw err;
      skipEmpty(entry.key);
      continue;
    }

    if (val !== null) {
      envMap[entry.key] = val;
      if (val.length >= MIN_REDACT_LENGTH && !secretsToRedact.has(val)) {
        secretsToRedact.set(val, entry.key);
      }
    }
  }

  if (emptyKeys.length && (opts.source ?? "cli") === "mcp") {
    const emptyNote = `not injected, stored value empty (likely lost by the OS keyring): ${emptyKeys.join(", ")}`;
    note = note ? `${note}; ${emptyNote}` : emptyNote;
  }

  const result = await spawnRedacted({
    profile,
    command: opts.command,
    args: opts.args,
    envMap,
    secretsToRedact: [...secretsToRedact].map(([value, name]) => ({ name, value })),
    captureOutput: opts.captureOutput,
    projectPath: opts.projectPath,
  });
  return note ? { ...result, note } : result;
}

export interface SpawnRedactedOptions {
  profile: ExecProfile;
  command: string;
  args: string[];
  /** Complete child environment (caller composes inheritance + injection). */
  envMap: Record<string, string>;
  /** Values to redact from the child's stdout/stderr, with the key each came from. */
  secretsToRedact: RedactionEntry[];
  captureOutput?: boolean;
  /** Used only to resolve the policy-configured max runtime. */
  projectPath?: string;
}

/** Binaries treated as network tools when a profile disallows network access. */
// prettier-ignore
const NETWORK_TOOLS = new Set([
  "curl", "wget", "ping", "nc", "netcat", "ssh", "telnet", "ftp", "dig", "nslookup",
]);

/**
 * Spawn a child process with a fully-composed environment, enforcing the
 * profile's network restriction and runtime limit, and redacting known
 * secret values from its output.
 */
export function spawnRedacted(opts: SpawnRedactedOptions): Promise<ExecResult> {
  const { profile, secretsToRedact } = opts;
  // q-ring's own master keys never reach a child (see child-env.ts).
  const envMap = withoutQringCredentials(opts.envMap);
  const maxRuntime = profile.maxRuntimeSeconds ?? getExecMaxRuntime(opts.projectPath);

  return new Promise((resolve, reject) => {
    // Compare on the binary that would really run (wrappers unwrapped, PATH
    // lookup and symlinks resolved, as the child's PATH sees it), so
    // /usr/bin/curl, `env curl` and a symlink to curl are all caught.
    // (Interpreter-based egress, python -c or node -e, is out of scope here;
    // this is best-effort, not a sandbox.)
    const commandBase = resolveCommandTarget(opts.command, opts.args, envMap).basename;

    if (profile.allowNetwork === false && NETWORK_TOOLS.has(commandBase)) {
      const msg = `[QRING] Execution blocked: network access is disabled for profile "${profile.name}", command "${opts.command}" is considered network-related`;
      if (opts.captureOutput) {
        return resolve({ code: 126, stdout: "", stderr: msg });
      }
      process.stderr.write(msg + "\n");
      return resolve({ code: 126, stdout: "", stderr: "" });
    }

    // Build the redaction set BEFORE spawning: if it cannot be built, the
    // child must never run with secrets in its environment and unredacted
    // output.
    let redactionSet: RedactionSet;
    try {
      redactionSet = buildRedactionSet(secretsToRedact);
    } catch (err) {
      reject(
        new Error(
          `[QRING] Execution blocked: output redaction could not be set up (${err instanceof Error ? err.name : "error"})`,
        ),
      );
      return;
    }

    const child = spawn(opts.command, opts.args, {
      env: envMap,
      stdio: ["inherit", "pipe", "pipe"],
      shell: false,
    });

    let timedOut = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    if (maxRuntime) {
      timer = setTimeout(() => {
        timedOut = true;
        child.kill("SIGKILL");
      }, maxRuntime * 1000);
    }

    const stdoutRedact = new RedactionTransform(redactionSet);
    const stderrRedact = new RedactionTransform(redactionSet);

    if (child.stdout) child.stdout.pipe(stdoutRedact);
    if (child.stderr) child.stderr.pipe(stderrRedact);

    let stdoutStr = "";
    let stderrStr = "";

    if (opts.captureOutput) {
      stdoutRedact.on("data", (d) => (stdoutStr += d.toString()));
      stderrRedact.on("data", (d) => (stderrStr += d.toString()));
    } else {
      stdoutRedact.pipe(process.stdout);
      stderrRedact.pipe(process.stderr);
    }

    child.on("close", (code) => {
      if (timer) clearTimeout(timer);
      if (timedOut) {
        resolve({
          code: 124,
          stdout: stdoutStr,
          stderr: stderrStr + `\n[QRING] Process killed: exceeded ${maxRuntime}s runtime limit`,
        });
      } else {
        resolve({ code: code ?? 0, stdout: stdoutStr, stderr: stderrStr });
      }
    });

    child.on("error", (err) => {
      if (timer) clearTimeout(timer);
      reject(err);
    });
  });
}
