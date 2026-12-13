import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

vi.mock("@napi-rs/keyring", async () => {
  const fake = await import("../helpers/fake-keyring.js");
  return { Entry: fake.FakeEntry, findCredentials: fake.findCredentials };
});

import { resetFakeKeyring } from "../helpers/fake-keyring.js";
import {
  enforceExecPolicy,
  getProfile,
  profileExceeds,
  profileRank,
  spawnRedacted,
} from "../../core/exec.js";
import { queryAudit } from "../../core/observer.js";
import { setPolicyRoot, clearPolicyCache } from "../../core/policy.js";
import { registerToolingTools } from "../../mcp/tools/tooling.js";

type Result = { content: { text: string }[]; isError?: boolean };
type Handler = (params: Record<string, unknown>) => Promise<Result>;

function execWithSecrets(): Handler {
  let handler: Handler | undefined;
  const stub = {
    tool: (n: string, ...rest: unknown[]) => {
      if (n === "exec_with_secrets") handler = rest[rest.length - 1] as Handler;
    },
  };
  registerToolingTools(stub as unknown as McpServer);
  return handler!;
}

let dir: string;
let bin: string;

function writePolicy(policy: unknown): void {
  writeFileSync(join(dir, ".q-ring.json"), JSON.stringify(policy === undefined ? {} : { policy }));
  clearPolicyCache();
}

beforeEach(() => {
  resetFakeKeyring();
  dir = mkdtempSync(join(tmpdir(), "qring-exec-ceiling-"));
  bin = join(dir, "bin");
  mkdirSync(bin);
  writeFileSync(join(bin, "curl"), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
  symlinkSync(join(bin, "curl"), join(bin, "safe-tool"));
  writePolicy(undefined);
  setPolicyRoot(dir);
});

afterEach(() => {
  setPolicyRoot(process.cwd());
  clearPolicyCache();
  rmSync(dir, { recursive: true, force: true });
});

describe("profile order", () => {
  it("ranks restricted < ci < unrestricted", () => {
    expect(profileRank("restricted")).toBeLessThan(profileRank("ci"));
    expect(profileRank("ci")).toBeLessThan(profileRank("unrestricted"));
    expect(profileExceeds("ci", "restricted")).toBe(true);
    expect(profileExceeds("unrestricted", "ci")).toBe(true);
    expect(profileExceeds("restricted", "ci")).toBe(false);
    expect(profileExceeds("ci", "ci")).toBe(false);
    expect(() => profileRank("constructor")).toThrow(/Unknown exec profile/);
  });
});

describe("restricted profile denies by the resolved binary", () => {
  const restricted = getProfile("restricted");
  // Resolution reads process.env.PATH. Point it at stubs only, so the host's
  // binaries (a python3 that resolves to an oddly named file on a CI runner)
  // cannot change which basename the deny list sees. Nothing here spawns.
  let savedPath: string | undefined;
  beforeEach(() => {
    for (const name of ["python3", "perl", "awk"]) {
      writeFileSync(join(bin, name), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    }
    savedPath = process.env.PATH;
    process.env.PATH = bin;
  });
  afterEach(() => {
    if (savedPath === undefined) delete process.env.PATH;
    else process.env.PATH = savedPath;
  });
  const deny = (command: string, args: string[] = []) =>
    expect(() => enforceExecPolicy(restricted, command, args));

  it("denies versioned interpreter names", () => {
    deny("python3.12", ["-c", "1"]).toThrow(/denies command "python3\.12"/);
    deny("nodejs", ["-e", "1"]).toThrow(/denies command "nodejs"/);
    deny("pypy3").toThrow(/denies command "pypy3"/);
    deny("lua5.4").toThrow(/denies command "lua5\.4"/);
  });

  it("denies the command behind a wrapper", () => {
    deny("/usr/bin/env", ["python3", "-c", "1"]).toThrow(/denies command "python3"/);
    deny("nice", ["-n", "5", "nohup", "perl"]).toThrow(/denies command "perl"/);
    deny("timeout", ["5", "awk", "BEGIN{}"]).toThrow(/denies command "awk"/);
  });

  it("denies a symlink to a network tool, which the string match misses", () => {
    deny(join(bin, "safe-tool")).toThrow(/denies command "curl" \(resolved from ".*safe-tool"\)/);
  });

  it("denies env -S and wrappers nested past the cap", () => {
    deny("env", ["-S", "python3 -c 1"]).toThrow(/denies "env -S"/);
    deny("env", ["env", "env", "env", "env", "true"]).toThrow(/nested wrapper commands/);
  });

  it("denies the new shells and runners", () => {
    for (const c of ["dash", "ksh", "fish", "csh", "tcsh", "pwsh", "tclsh", "xargs", "busybox"]) {
      deny(c).toThrow(/denies command/);
    }
  });

  it("still allows ordinary commands", () => {
    expect(() => enforceExecPolicy(restricted, "ls", ["-la"])).not.toThrow();
    expect(() => enforceExecPolicy(restricted, "env", ["FOO=1", "ls"])).not.toThrow();
  });

  it("ci still allows interpreters", () => {
    expect(() => enforceExecPolicy(getProfile("ci"), "python3.12", ["-c", "1"])).not.toThrow();
  });
});

describe("spawnRedacted network check uses the resolved binary", () => {
  it("blocks a symlink to curl when network is off", async () => {
    const r = await spawnRedacted({
      profile: getProfile("restricted"),
      command: "safe-tool",
      args: [],
      envMap: { PATH: bin },
      secretsToRedact: [],
      captureOutput: true,
    });
    expect(r.code).toBe(126);
    expect(r.stderr).toMatch(/network access is disabled/);
  });
});

describe("exec_with_secrets and policy.exec.mcpMaxProfile", () => {
  // The audit log is shared by every test in this file: count, then compare.
  const ceilingDenials = () =>
    queryAudit({ action: "policy_deny" }).filter((e) => e.detail?.includes("mcpMaxProfile"));
  const node = (profile?: string) => ({
    command: process.execPath,
    args: ["-e", "process.exit(0)"],
    ...(profile ? { profile } : {}),
  });

  it("refuses a looser profile as Policy Denied with a policy_deny event", async () => {
    writePolicy({ exec: { mcpMaxProfile: "restricted" } });
    const before = ceilingDenials().length;
    const res = await execWithSecrets()({ command: "true", profile: "ci" });
    expect(res.isError).toBe(true);
    expect(res.content[0].text).toMatch(/^Policy Denied: .*"ci".*mcpMaxProfile "restricted"/);

    const events = ceilingDenials();
    expect(events).toHaveLength(before + 1);
    expect(events.at(-1)?.source).toBe("mcp");
    expect(events.at(-1)?.detail).toMatch(/^exec_with_secrets refused: exec profile "ci"/);
  });

  it("runs restricted when profile is omitted, whatever the ceiling", async () => {
    for (const ceiling of ["restricted", "ci", "unrestricted"]) {
      writePolicy({ exec: { mcpMaxProfile: ceiling } });
      const denied = await execWithSecrets()(node());
      expect(denied.content[0].text).toMatch(/denies command/);
    }
    writePolicy({ exec: { mcpMaxProfile: "restricted" } });
    const ok = await execWithSecrets()({ command: "true" });
    expect(ok.content[0].text).toMatch(/^Exit code: 0/);
  });

  it("accepts a profile at the ceiling but does not default to it", async () => {
    writePolicy({ exec: { mcpMaxProfile: "ci" } });
    expect((await execWithSecrets()(node("ci"))).content[0].text).toMatch(/^Exit code: 0/);
    expect((await execWithSecrets()(node())).content[0].text).toMatch(/denies command/);
    expect((await execWithSecrets()(node("restricted"))).content[0].text).toMatch(/denies command/);
    const looser = await execWithSecrets()(node("unrestricted"));
    expect(looser.isError).toBe(true);
    expect(looser.content[0].text).toMatch(/^Policy Denied: .*"unrestricted"/);
  });

  it("without the key: default restricted, any profile selectable", async () => {
    writePolicy({ exec: { allowNetwork: false } });
    const before = ceilingDenials().length;
    expect((await execWithSecrets()(node())).content[0].text).toMatch(/denies command/);
    expect((await execWithSecrets()(node("unrestricted"))).content[0].text).toMatch(
      /^Exit code: 0/,
    );
    expect(ceilingDenials()).toHaveLength(before);
  });
});
