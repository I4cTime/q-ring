import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

// fireHooks -> logAudit writes the audit anchor to the keyring; keep it in the
// fake so a run never touches the developer's real qring-audit-chain entry.
vi.mock("@napi-rs/keyring", async () => {
  const fake = await import("../helpers/fake-keyring.js");
  return { Entry: fake.FakeEntry, findCredentials: fake.findCredentials };
});

import { registerHook, fireHooks, type HookEntry } from "../../core/hooks.js";
import { queryAudit } from "../../core/observer.js";
import { resetFakeKeyring } from "../helpers/fake-keyring.js";

const MASTER_KEY = "test-master-key";
const MEMORY_KEY = "test-memory-key";
const posixOnly = it.skipIf(process.platform === "win32");

let configDir: string;
let auditDir: string;
let savedFile: string | undefined;
let savedMemory: string | undefined;

beforeEach(() => {
  resetFakeKeyring();
  configDir = mkdtempSync(join(tmpdir(), "qring-hook-env-cfg-"));
  auditDir = mkdtempSync(join(tmpdir(), "qring-hook-env-audit-"));
  process.env.QRING_CONFIG_DIR = configDir;
  process.env.QRING_AUDIT_DIR = auditDir;
  savedFile = process.env.QRING_FILE_PASSPHRASE;
  savedMemory = process.env.QRING_MEMORY_PASSPHRASE;
  process.env.QRING_FILE_PASSPHRASE = MASTER_KEY;
  process.env.QRING_MEMORY_PASSPHRASE = MEMORY_KEY;
});

afterEach(() => {
  if (savedFile === undefined) delete process.env.QRING_FILE_PASSPHRASE;
  else process.env.QRING_FILE_PASSPHRASE = savedFile;
  if (savedMemory === undefined) delete process.env.QRING_MEMORY_PASSPHRASE;
  else process.env.QRING_MEMORY_PASSPHRASE = savedMemory;
  delete process.env.QRING_CONFIG_DIR;
  delete process.env.QRING_AUDIT_DIR;
  rmSync(configDir, { recursive: true, force: true });
  rmSync(auditDir, { recursive: true, force: true });
});

function shellHook(command: string): HookEntry {
  return registerHook({
    type: "shell",
    match: { key: "THE_KEY", action: ["write"] },
    command,
    enabled: true,
  });
}

async function fire() {
  return fireHooks({
    action: "write",
    key: "THE_KEY",
    scope: "global",
    timestamp: new Date().toISOString(),
    source: "cli",
  });
}

function hookDetails(): string[] {
  return queryAudit({ key: "THE_KEY" })
    .map((e) => e.detail ?? "")
    .filter((d) => d.startsWith("hook:"));
}

describe("shell hook environment and audit detail", () => {
  posixOnly(
    "strips q-ring master keys from the hook env and keeps the hook variables",
    async () => {
      const hook = shellHook(
        `printf '%s|%s|%s' "$QRING_FILE_PASSPHRASE" "$QRING_MEMORY_PASSPHRASE" "$QRING_HOOK_KEY"`,
      );

      const [result] = await fire();

      expect(result.success).toBe(true);
      expect(result.message).toBe("||THE_KEY");
      expect(hookDetails()).toEqual([`hook:${hook.id} ok`]);
      const everything = JSON.stringify(queryAudit());
      expect(everything).not.toContain(MASTER_KEY);
      expect(everything).not.toContain(MEMORY_KEY);
      expect(everything).not.toContain("||THE_KEY");
    },
  );

  posixOnly("records only the exit status of a failing hook", async () => {
    const hook = shellHook("echo hook-stdout-marker; echo hook-stderr-marker >&2; exit 3");

    const [result] = await fire();

    expect(result.success).toBe(false);
    expect(hookDetails()).toEqual([`hook:${hook.id} fail (exit 3)`]);
    const everything = JSON.stringify(queryAudit());
    expect(everything).not.toContain("hook-stdout-marker");
    expect(everything).not.toContain("hook-stderr-marker");
    expect(everything).not.toContain("echo");
  });

  posixOnly("caps the caller message at 1 KiB and never audits the output", async () => {
    const hook = shellHook("head -c 5000 /dev/zero | tr '\\0' 'a'");

    const [result] = await fire();

    expect(result.success).toBe(true);
    expect(result.message.length).toBeLessThanOrEqual(1027);
    expect(result.message.endsWith("...")).toBe(true);
    expect(hookDetails()).toEqual([`hook:${hook.id} ok`]);
    expect(JSON.stringify(queryAudit())).not.toContain("aaaa");
  });

  posixOnly(
    "strips control characters other than newline and tab from the caller message",
    async () => {
      shellHook(`printf 'a\\033[31mb\\tc\\nd\\001e'`);

      const [result] = await fire();

      expect(result.message).toBe("a[31mb\tc\nde");
    },
  );
});
