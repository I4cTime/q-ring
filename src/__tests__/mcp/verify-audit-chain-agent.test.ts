import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

vi.mock("@napi-rs/keyring", async () => {
  const fake = await import("../helpers/fake-keyring.js");
  return { Entry: fake.FakeEntry, findCredentials: fake.findCredentials };
});

import { resetFakeKeyring } from "../helpers/fake-keyring.js";
import { logAudit } from "../../core/observer.js";
import { setSecret } from "../../core/keyring.js";
import { setPolicyRoot, clearPolicyCache } from "../../core/policy.js";
import { registerAuditTools } from "../../mcp/tools/audit.js";

type Result = { content: { type: "text"; text: string }[]; isError?: boolean };
type Handler = (params: Record<string, unknown>) => Promise<Result>;

function captureTools(): Map<string, Handler> {
  const tools = new Map<string, Handler>();
  const stub = {
    tool: (name: string, ...rest: unknown[]) => {
      tools.set(name, rest[rest.length - 1] as Handler);
    },
  };
  registerAuditTools(stub as unknown as McpServer);
  return tools;
}

async function run(name: string, params: Record<string, unknown> = {}): Promise<string> {
  const res = await tools.get(name)!(params);
  return res.content.map((c) => c.text).join("\n");
}

const read = (key: string) =>
  logAudit({ action: "read", key, scope: "q-ring:global", source: "mcp" });

let auditDir: string;
let policyDir: string;
let tools: Map<string, Handler>;
const auditFile = () => join(auditDir, "audit.jsonl");

beforeEach(() => {
  resetFakeKeyring();
  auditDir = mkdtempSync(join(tmpdir(), "qring-verify-agent-"));
  process.env.QRING_AUDIT_DIR = auditDir;
  policyDir = mkdtempSync(join(tmpdir(), "qring-verify-agent-policy-"));
  writeFileSync(
    join(policyDir, ".q-ring.json"),
    JSON.stringify({ policy: { mcp: { deniedKeys: ["HIDDEN_KEY"], deniedTags: ["prod"] } } }),
  );
  setPolicyRoot(policyDir);
  clearPolicyCache();
  tools = captureTools();
});

afterEach(() => {
  vi.useRealTimers();
  setPolicyRoot(process.cwd());
  clearPolicyCache();
  delete process.env.QRING_AUDIT_DIR;
  rmSync(auditDir, { recursive: true, force: true });
  rmSync(policyDir, { recursive: true, force: true });
});

describe("MCP verify_audit_chain returns the agent view", () => {
  function seedWithCanary(): void {
    read("K0");
    logAudit({ action: "canary", key: "HONEY", scope: "q-ring:global", source: "cli" });
    read("K1");
    logAudit({ action: "canary_alert", key: "HONEY", scope: "q-ring:global", source: "hook" });
    read("K2");
  }

  it("an intact chain counts only the lines an agent can see", async () => {
    seedWithCanary();
    const payload = JSON.parse(await run("verify_audit_chain"));
    expect(payload).toEqual({ ok: true, valid: true, totalEvents: 3, validEvents: 3 });
  });

  it("a broken chain names no event and no canary", async () => {
    seedWithCanary();
    // Edit the canary line: the raw break is at line 2, the agent sees index 1.
    const lines = readFileSync(auditFile(), "utf8").split("\n").filter(Boolean);
    const ev = JSON.parse(lines[1]);
    ev.detail = "edited";
    lines[1] = JSON.stringify(ev);
    writeFileSync(auditFile(), lines.join("\n") + "\n");

    const out = await run("verify_audit_chain");
    const payload = JSON.parse(out);
    expect(payload).toEqual({
      ok: true,
      valid: false,
      brokenAt: 1,
      totalEvents: 3,
      validEvents: 1,
    });
    expect(payload).not.toHaveProperty("brokenEvent");
    expect(out).not.toContain("HONEY");
  });
});

describe("MCP anomaly surfaces honor the key policy", () => {
  beforeEach(() => {
    // Stored and untagged, so it resolves as visible under deniedTags.
    setSecret("OPEN_KEY", "open-value", { scope: "global", source: "cli" });
  });

  it("detect_anomalies drops a burst on a denied key", async () => {
    for (let i = 0; i < 51; i++) read("HIDDEN_KEY");
    const out = await run("detect_anomalies", { key: "HIDDEN_KEY" });
    expect(out).toBe("No anomalies detected");
    expect(out).not.toContain("HIDDEN_KEY");
  });

  it("detect_anomalies still reports a burst on a visible key", async () => {
    for (let i = 0; i < 51; i++) read("OPEN_KEY");
    const out = await run("detect_anomalies", { key: "OPEN_KEY" });
    expect(out).toContain("[burst]");
    expect(out).toContain("51 reads");
  });

  it("detect_anomalies counts only visible keys in an unusual-hour finding", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date(2026, 0, 15, 3, 0, 0));
    read("HIDDEN_KEY");
    read("HIDDEN_KEY");
    read("OPEN_KEY");
    const out = await run("detect_anomalies");
    expect(out).toContain("[unusual-hour] 1 access(es)");
    expect(out).not.toContain("HIDDEN_KEY");
  });

  it("health_check counts anomalies after the filter", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date(2026, 0, 15, 3, 0, 0));
    read("HIDDEN_KEY");
    read("HIDDEN_KEY");
    const hiddenOnly = await run("health_check", { scope: "global" });
    expect(hiddenOnly).toContain("Anomalies: 0");
    expect(hiddenOnly).not.toContain("unusual-hour");

    read("OPEN_KEY");
    const mixed = await run("health_check", { scope: "global" });
    expect(mixed).toContain("Anomalies: 1");
    expect(mixed).toContain("[unusual-hour] 1 access(es)");
  });

  it("health_check hides reads of a key whose stored tags are denied", async () => {
    setSecret("TAGGED_KEY", "tagged-value", { scope: "global", tags: ["prod"], source: "cli" });
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date(2026, 0, 15, 3, 0, 0));
    read("TAGGED_KEY");
    const out = await run("health_check", { scope: "global" });
    expect(out).toContain("Anomalies: 0");
    expect(out).not.toContain("TAGGED_KEY");
  });

  it("health_check with scope project hides a night read of a global key tagged prod", async () => {
    setSecret("PROD_GLOBAL", "v", { scope: "global", tags: ["prod"], source: "cli" });
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date(2026, 0, 15, 3, 0, 0));
    read("PROD_GLOBAL");
    const out = await run("health_check", { scope: "project", projectPath: policyDir });
    expect(out).toContain("Anomalies: 0");
    expect(out).not.toContain("PROD_GLOBAL");
    expect(out).not.toContain("unusual-hour");
  });
});
