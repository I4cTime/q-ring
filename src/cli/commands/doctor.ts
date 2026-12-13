import type { Command } from "commander";
import {
  existsSync,
  readFileSync,
  writeFileSync,
  rmSync,
  openSync,
  readSync,
  closeSync,
} from "node:fs";
import { join, delimiter } from "node:path";
import { homedir } from "node:os";
import { verifyAuditChain } from "../../core/observer.js";
import { getPolicySummary, PolicyConfigError } from "../../core/policy.js";
import { countLegacyApprovals, approvalKeyStatus } from "../../core/approval.js";
import { findStorageRisks, convertStorageRisks } from "../../core/keyring.js";
import { activeBackend } from "../../core/backend.js";
import { c, SYMBOLS } from "../../utils/colors.js";
import { emitJson } from "../helpers.js";
import { PACKAGE_VERSION } from "../../version.js";
import { configDir } from "../../utils/config-dir.js";

type CheckStatus = "ok" | "warn" | "fail";

interface CheckResult {
  name: string;
  status: CheckStatus;
  detail: string;
  /** `--fix` on the keyring storage format check: keys rewritten in the safe form. */
  converted?: { key: string; scope: string }[];
  /** `--fix` on the keyring storage format check: keys whose rewrite failed. */
  convertFailed?: { key: string; scope: string }[];
}

function auditDir(): string {
  return process.env.QRING_AUDIT_DIR ?? configDir();
}

/** Mirrors `engines.node` in package.json. */
const MIN_NODE_MAJOR = 24;

function checkNode(): CheckResult {
  const major = Number(process.versions.node.split(".")[0]);
  const ok = major >= MIN_NODE_MAJOR;
  return {
    name: "node runtime",
    status: ok ? "ok" : "fail",
    detail: `v${process.versions.node}${ok ? "" : ` - q-ring requires Node >= ${MIN_NODE_MAJOR}`}`,
  };
}

async function checkKeyringBackend(): Promise<CheckResult> {
  // Probe the OS keychain end-to-end with a dedicated service name so real
  // secrets and the audit log are never touched. This is the check that
  // fails on headless Linux without a Secret Service (gnome-keyring, etc.).
  try {
    const { Entry } = await import("@napi-rs/keyring");
    const probe = new Entry("q-ring-doctor-probe", "PROBE");
    probe.setPassword("ok");
    const read = probe.getPassword();
    probe.deletePassword();
    if (read !== "ok") {
      return {
        name: "keyring backend",
        status: "fail",
        detail: "probe round-trip returned unexpected value",
      };
    }
    return {
      name: "keyring backend",
      status: "ok",
      detail: "write/read/delete round-trip succeeded",
    };
  } catch (err) {
    return {
      name: "keyring backend",
      status: "fail",
      detail: `${err instanceof Error ? err.message : String(err)} — on headless Linux, install and unlock a Secret Service (e.g. gnome-keyring)`,
    };
  }
}

function checkAuditLog(): CheckResult {
  const dir = auditDir();
  try {
    const probeFile = join(dir, ".doctor-probe");
    writeFileSync(probeFile, "ok");
    rmSync(probeFile);
  } catch (err) {
    return {
      name: "audit log",
      status: "fail",
      detail: `${dir} not writable: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  const chain = verifyAuditChain();
  if (chain.totalEvents === 0) {
    return { name: "audit log", status: "ok", detail: `${dir} writable, no events yet` };
  }
  if (!chain.intact) {
    return {
      name: "audit log",
      status: "fail",
      detail: `hash chain BROKEN at event #${chain.brokenAt} (${chain.validEvents}/${chain.totalEvents} valid) — see qring audit:verify`,
    };
  }
  return {
    name: "audit log",
    status: "ok",
    detail: `${dir} writable, chain intact (${chain.totalEvents} events)`,
  };
}

function checkManifest(projectPath: string): CheckResult {
  const manifestPath = join(projectPath, ".q-ring.json");
  if (!existsSync(manifestPath)) {
    return {
      name: "project manifest",
      status: "warn",
      detail: `no .q-ring.json in ${projectPath} (optional — run qring wizard or /qring-setup-project)`,
    };
  }
  try {
    const config = JSON.parse(readFileSync(manifestPath, "utf8"));
    const declared = Object.keys(config.secrets ?? {}).length;
    const hasPolicy = !!config.policy;
    return {
      name: "project manifest",
      status: "ok",
      detail: `${declared} secret(s) declared${hasPolicy ? ", policy present" : ""}`,
    };
  } catch (err) {
    return {
      name: "project manifest",
      status: "fail",
      detail: `.q-ring.json is not valid JSON: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

function checkPolicy(projectPath: string): CheckResult {
  let summary: ReturnType<typeof getPolicySummary>;
  try {
    summary = getPolicySummary(projectPath);
  } catch (err) {
    // A corrupt .q-ring.json makes every policy gate refuse (fail closed);
    // doctor's job is to say so, not to die before printing the report.
    if (!(err instanceof PolicyConfigError)) throw err;
    return { name: "governance policy", status: "fail", detail: err.message };
  }
  const active = [
    summary.hasMcpPolicy && "mcp",
    summary.hasExecPolicy && "exec",
    summary.hasSecretPolicy && "secrets",
  ].filter(Boolean);
  return {
    name: "governance policy",
    status: "ok",
    detail: active.length
      ? `active: ${active.join(", ")}`
      : 'none configured (add a "policy" section to .q-ring.json to enable)',
  };
}

function checkApprovalKey(): CheckResult {
  const name = "approval key";
  let status;
  try {
    status = approvalKeyStatus();
  } catch (err) {
    return {
      name,
      status: "fail",
      detail: `cannot read the approval key: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  if (status.location === "keyring") {
    // A .approval-key beside a keyring key is a second signing key on disk,
    // written by a keyring-less shell (or a raced migration). Grants signed
    // with it still verify, so it stays; warn because it is forgeable.
    return { name, status: status.leftoverFile ? "warn" : "ok", detail: status.detail };
  }
  if (status.location === "file") {
    return {
      name,
      status: "warn",
      detail: status.keyringAvailable
        ? "file (.approval-key) not yet moved into the OS keyring; the next approval check moves it"
        : "file fallback (.approval-key): OS keyring unavailable, grants forgeable by same-user processes",
    };
  }
  // The key is created on the first grant; nothing to check yet.
  return { name, status: "ok", detail: "no grants signed yet" };
}

function checkLegacyApprovals(): CheckResult {
  const n = countLegacyApprovals();
  if (n === 0) {
    return {
      name: "approval bindings",
      status: "ok",
      detail: "no legacy approvals; all bound to a project/team/org identity",
    };
  }
  return {
    name: "approval bindings",
    status: "warn",
    detail: `${n} pre-v0.14 approval(s) have no project binding and will NOT grant access — re-run \`qring approve\` for each`,
  };
}

/** Where GNOME Keyring keeps its keyring files. */
function gnomeKeyringsDir(): string {
  const dataHome = process.env.XDG_DATA_HOME || join(homedir(), ".local", "share");
  return join(dataHome, "keyrings");
}

export interface KeyringFileSniff {
  /**
   * "no-dir": no keyrings folder. "plaintext": passwordless keyring kept as
   * a plain text file. "encrypted": the encrypted binary format. "missing":
   * no file for the default keyring. "unknown": a file in neither format.
   */
  format: "no-dir" | "plaintext" | "encrypted" | "missing" | "unknown";
  /** Default keyring name (the `default` alias file, else "login"). */
  name?: string;
}

/**
 * Tell the default GNOME keyring's on-disk format from the first 16 bytes
 * of its file. Never reads or parses more of the file.
 */
export function sniffDefaultKeyring(dir: string): KeyringFileSniff {
  if (!existsSync(dir)) return { format: "no-dir" };

  let name = "login";
  try {
    const alias = readFileSync(join(dir, "default"), "utf8").trim();
    // A name, never a path.
    if (alias && !/[\\/]/.test(alias) && !alias.startsWith(".")) name = alias;
  } catch {
    // no alias file: GNOME Keyring falls back to "login"
  }

  const head = Buffer.alloc(16);
  let read: number;
  let fd: number | undefined;
  try {
    fd = openSync(join(dir, `${name}.keyring`), "r");
    read = readSync(fd, head, 0, head.length, 0);
  } catch {
    return { format: "missing", name };
  } finally {
    if (fd !== undefined) closeSync(fd);
  }

  const magic = head.subarray(0, read).toString("latin1");
  if (magic.startsWith("[keyring]")) return { format: "plaintext", name };
  if (magic.startsWith("GnomeKeyring")) return { format: "encrypted", name };
  return { format: "unknown", name };
}

function checkKeyringStorage(projectPath: string, fix: boolean): CheckResult {
  const name = "keyring storage format";
  if (process.platform !== "linux") {
    return { name, status: "ok", detail: `not applicable on ${process.platform}` };
  }
  try {
    if (activeBackend() === "file") {
      return { name, status: "ok", detail: "file backend in use; not applicable" };
    }
  } catch {
    // an unknown QRING_BACKEND is reported by the keyring backend check
  }

  const sniff = sniffDefaultKeyring(gnomeKeyringsDir());
  switch (sniff.format) {
    case "no-dir":
      return { name, status: "ok", detail: "no GNOME keyring folder; not applicable" };
    case "encrypted":
      return { name, status: "ok", detail: `default keyring "${sniff.name}" is encrypted` };
    case "missing":
      return { name, status: "ok", detail: `no file for default keyring "${sniff.name}"` };
    case "unknown":
      return {
        name,
        status: "ok",
        detail: `default keyring "${sniff.name}" is in an unrecognised format`,
      };
    case "plaintext":
      break;
  }

  // Rewrite from one in-memory snapshot first, then report what is left.
  const conversion = fix ? convertStorageRisks({ projectPath }) : undefined;
  const risks = findStorageRisks({ projectPath });
  const label = (r: { key: string; scope: string }) => `${r.key} (${r.scope})`;
  const escape = risks.filter((r) => r.kind === "escape");
  const empty = risks.filter((r) => r.kind === "empty");
  // Other projects (keyed by a hash of their path), team and org scopes
  // cannot be enumerated from here.
  const scanned = "global scope and this project";
  const parts = [
    `default keyring "${sniff.name}" is passwordless and kept as plain text on disk; q-ring stores entries that carry escapes in a safe form`,
  ];
  if (conversion?.converted.length) {
    parts.push(`converted to the safe form: ${conversion.converted.map(label).join(", ")}`);
  }
  if (conversion?.failed.length) {
    parts.push(`could not convert: ${conversion.failed.map(label).join(", ")}`);
  }
  if (risks.length === 0) {
    parts.push(`no entries at risk in ${scanned}`);
  }
  if (escape.length) {
    parts.push(
      `still at risk: ${escape.map(label).join(", ")} - run \`qring doctor --fix\` to convert them`,
    );
  }
  if (empty.length) {
    parts.push(`already empty: ${empty.map(label).join(", ")} - value lost, set it again`);
  }
  return {
    name,
    status: "warn",
    detail: parts.join("; "),
    ...(conversion ? { converted: conversion.converted, convertFailed: conversion.failed } : {}),
  };
}

function checkMcpBinary(): CheckResult {
  const exts = process.platform === "win32" ? [".cmd", ".exe", ".bat", ""] : [""];
  for (const dir of (process.env.PATH ?? "").split(delimiter)) {
    if (!dir) continue;
    for (const ext of exts) {
      if (existsSync(join(dir, `qring-mcp${ext}`))) {
        return {
          name: "qring-mcp binary",
          status: "ok",
          detail: `found at ${join(dir, `qring-mcp${ext}`)}`,
        };
      }
    }
  }
  return {
    name: "qring-mcp binary",
    status: "warn",
    detail:
      "not on PATH — editor MCP configs that spawn `qring-mcp` will fail; install globally (pnpm add -g @i4ctime/q-ring)",
  };
}

export function registerDoctorCommand(program: Command): void {
  program
    .command("doctor")
    .description("Diagnose the q-ring installation (keyring, audit, manifest, MCP)")
    .option("--project-path <path>", "Project path (defaults to cwd)")
    .option("--json", "Output as JSON")
    .option(
      "--fix",
      "Rewrite keyring entries still at risk in a passwordless GNOME keyring in the safe form",
    )
    .action(async (cmd) => {
      const projectPath = cmd.projectPath ?? process.cwd();

      // Runs before the backend probe: the probe writes to the keyring, and a
      // passwordless GNOME keyring can drop at-risk entries on any write.
      const storage = checkKeyringStorage(projectPath, cmd.fix === true);
      const checks: CheckResult[] = [
        checkNode(),
        await checkKeyringBackend(),
        storage,
        checkAuditLog(),
        checkApprovalKey(),
        checkManifest(projectPath),
        checkPolicy(projectPath),
        checkLegacyApprovals(),
        checkMcpBinary(),
      ];

      const failed = checks.filter((r) => r.status === "fail").length;
      const warned = checks.filter((r) => r.status === "warn").length;

      if (
        emitJson(program, cmd, {
          version: PACKAGE_VERSION,
          projectPath,
          checks,
          healthy: failed === 0,
        })
      ) {
        if (failed > 0) process.exitCode = 1;
        return;
      }

      console.log(c.bold(`\n  ${SYMBOLS.shield} qring doctor — v${PACKAGE_VERSION}\n`));

      for (const r of checks) {
        const icon =
          r.status === "ok"
            ? c.green(SYMBOLS.check)
            : r.status === "warn"
              ? c.yellow(SYMBOLS.warning)
              : c.red(SYMBOLS.cross);
        console.log(`  ${icon} ${c.bold(r.name.padEnd(18))} ${c.dim(r.detail)}`);
      }

      console.log();
      if (failed > 0) {
        console.log(
          `  ${c.red(`${failed} check(s) failed`)}${warned ? c.dim(`, ${warned} warning(s)`) : ""}\n`,
        );
        process.exitCode = 1;
      } else if (warned > 0) {
        console.log(
          `  ${c.yellow(`${warned} warning(s)`)} ${c.dim("— everything critical is healthy")}\n`,
        );
      } else {
        console.log(`  ${c.green("All checks passed.")}\n`);
      }
    });
}
