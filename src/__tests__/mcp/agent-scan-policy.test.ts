import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

vi.mock("@napi-rs/keyring", async () => {
  const fake = await import("../helpers/fake-keyring.js");
  return { Entry: fake.FakeEntry, findCredentials: fake.findCredentials };
});

import { resetFakeKeyring } from "../helpers/fake-keyring.js";
import { setSecret, getEnvelope, getSecret } from "../../core/keyring.js";
import { runHealthScan, type AgentReport } from "../../core/agent.js";
import { queryAudit, logAudit } from "../../core/observer.js";
import { setPolicyRoot, clearPolicyCache } from "../../core/policy.js";
import { registerToolingTools } from "../../mcp/tools/tooling.js";

type Handler = (params: Record<string, unknown>) => Promise<{ content: { text: string }[] }>;

function agentScan(): Handler {
  let handler: Handler | undefined;
  const stub = {
    tool: (n: string, ...rest: unknown[]) => {
      if (n === "agent_scan") handler = rest[rest.length - 1] as Handler;
    },
  };
  registerToolingTools(stub as unknown as McpServer);
  return handler!;
}

let dir: string;
const expired = () => new Date(Date.now() - 60_000).toISOString();
const storedValue = (key: string) => getEnvelope(key, { scope: "global" })?.envelope.value;

beforeEach(() => {
  resetFakeKeyring();
  clearPolicyCache();
  dir = mkdtempSync(join(tmpdir(), "qring-agent-scan-"));
  // A fresh audit log per test: the anomaly cases read keys at a fixed
  // night time, and one test's reads must not land in the next one's window.
  process.env.QRING_AUDIT_DIR = join(dir, "audit");
  writeFileSync(
    join(dir, ".q-ring.json"),
    JSON.stringify({ policy: { mcp: { deniedKeys: ["DENIED_KEY"], deniedTags: ["prod"] } } }),
  );
  setPolicyRoot(dir);
  setSecret("DENIED_KEY", "protected-1", { scope: "global", source: "cli", expiresAt: expired() });
  setSecret("TAGGED_KEY", "protected-2", {
    scope: "global",
    source: "cli",
    tags: ["prod"],
    expiresAt: expired(),
  });
  setSecret("OPEN_KEY", "old-open-value", { scope: "global", source: "cli", expiresAt: expired() });
});

afterEach(() => {
  vi.useRealTimers();
  delete process.env.QRING_AUDIT_DIR;
  setPolicyRoot(process.cwd());
  clearPolicyCache();
  rmSync(dir, { recursive: true, force: true });
});

describe("agent_scan autoRotate over MCP", () => {
  it("never rotates or names a policy-protected key, and audits writes as mcp", async () => {
    const res = await agentScan()({ autoRotate: true, projectPaths: [dir] });
    const raw = res.content[0].text;
    const report = JSON.parse(raw) as {
      rotated: string[];
      rotationSkipped: { key: string; reason: string }[];
    };

    expect(storedValue("DENIED_KEY")).toBe("protected-1");
    expect(storedValue("TAGGED_KEY")).toBe("protected-2");
    expect(storedValue("OPEN_KEY")).not.toBe("old-open-value");

    expect(report.rotated).toEqual(["OPEN_KEY"]);
    // Keys the caller may not list are out of the scan altogether (#155), so
    // they are not reported as skipped either.
    expect(report.rotationSkipped).toEqual([]);
    expect(raw).not.toContain("DENIED_KEY");
    expect(raw).not.toContain("TAGGED_KEY");

    const writes = queryAudit({ action: "write", key: "OPEN_KEY" }).filter(
      (e) => e.detail === "auto-rotated by agent (expired)",
    );
    expect(writes[0].source).toBe("mcp");
  });
});

const HIDDEN = ["DENIED_KEY", "TAGGED_KEY"];

async function mcpReport(): Promise<AgentReport> {
  const res = await agentScan()({ projectPaths: [dir] });
  return JSON.parse(res.content[0].text) as AgentReport;
}

// The next 02:30 local time: inside the 1am-5am unusual-hour window, and
// after the seeded expiries, so the expired keys stay expired.
function atNight(): void {
  const night = new Date();
  night.setHours(2, 30, 0, 0);
  if (night.getTime() <= Date.now()) night.setDate(night.getDate() + 1);
  vi.useFakeTimers({ toFake: ["Date"], now: night });
}

describe("agent_scan over MCP applies the caller's key policy", () => {
  it("counts and warns only on keys the caller may list", async () => {
    const res = await agentScan()({ projectPaths: [dir] });
    const raw = res.content[0].text;
    const report = JSON.parse(raw) as AgentReport;

    expect(report.totalSecrets).toBe(1);
    expect(report.expired).toBe(1);
    expect(report.stale).toBe(0);
    expect(report.healthy).toBe(0);
    expect(report.warnings.some((w) => w.includes("OPEN_KEY"))).toBe(true);
    for (const key of HIDDEN) expect(raw).not.toContain(key);
  });

  it("counts only visible reads in an anomaly (hidden reads are dropped first)", async () => {
    atNight();
    getSecret("DENIED_KEY", { scope: "global", source: "cli" });
    getSecret("OPEN_KEY", { scope: "global", source: "cli" });

    // detectAnomalies drops the hidden read before the finding is built, so
    // the caller sees one night read, not two, and no hidden key name.
    const report = await mcpReport();
    expect(report.anomalies).toBe(1);
    expect(report.warnings).toContain(
      "ANOMALY [unusual-hour]: 1 access(es) during unusual hours (1am-5am)",
    );
    expect(JSON.stringify(report)).not.toContain("DENIED_KEY");
  });

  it("drops a night read of a key that is no longer stored when tags are denied", async () => {
    atNight();
    // Never stored: the envelope cannot be found, so deniedTags cannot be
    // checked and the key must be hidden rather than counted.
    logAudit({ action: "read", key: "GHOST_PROD", scope: "q-ring:global", source: "cli" });

    const report = await mcpReport();
    expect(report.anomalies).toBe(0);
    expect(report.warnings.some((w) => w.startsWith("ANOMALY"))).toBe(false);
    expect(JSON.stringify(report)).not.toContain("GHOST_PROD");
  });

  it("keeps an anomaly built only from visible reads", async () => {
    atNight();
    getSecret("OPEN_KEY", { scope: "global", source: "cli" });

    const report = await mcpReport();
    expect(report.anomalies).toBe(1);
    expect(report.warnings).toContain(
      "ANOMALY [unusual-hour]: 1 access(es) during unusual hours (1am-5am)",
    );
  });
});

describe("the local agent daemon still sees every key", () => {
  it("counts, warns and flags anomalies on hidden keys too", () => {
    atNight();
    getSecret("DENIED_KEY", { scope: "global", source: "cli" });

    const report = runHealthScan({ projectPaths: [dir] });
    expect(report.totalSecrets).toBe(3);
    expect(report.expired).toBe(3);
    for (const key of [...HIDDEN, "OPEN_KEY"]) {
      expect(report.warnings.some((w) => w.includes(`EXPIRED: ${key} `))).toBe(true);
    }
    expect(report.anomalies).toBe(1);
  });
});
