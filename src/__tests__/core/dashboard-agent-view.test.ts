import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

vi.mock("@napi-rs/keyring", async () => {
  const fake = await import("../helpers/fake-keyring.js");
  return { Entry: fake.FakeEntry, findCredentials: fake.findCredentials };
});

vi.mock("../../core/notify.js", () => ({
  notificationsEnabled: vi.fn(() => false),
  notifyUser: vi.fn(() => true),
  notifyApprovalRequested: vi.fn(),
}));

import { setSecret, getSecret, deleteSecret, entangleSecrets } from "../../core/keyring.js";
import { plantCanary } from "../../core/canary.js";
import { resetCanaryAlertThrottle } from "../../core/canary-alert.js";
import { startDashboardServer, collectSnapshot } from "../../core/dashboard.js";
import { grantApproval } from "../../core/approval.js";
import { globalService } from "../../core/scope.js";
import { setPolicyRoot, clearPolicyCache } from "../../core/policy.js";
import { logAudit } from "../../core/observer.js";
import { resetFakeKeyring } from "../helpers/fake-keyring.js";

type Snapshot = {
  audit: Record<string, unknown>[];
  anomalies: { events: Record<string, unknown>[] }[];
  canaries: {
    key: string;
    scope: string;
    plantedAt?: string;
    trips: number;
    lastTripAt?: string;
    lastTripBy?: string;
  }[];
};

let auditDir: string;
let dash: ReturnType<typeof startDashboardServer>;
let base: string;

beforeEach(async () => {
  resetFakeKeyring();
  resetCanaryAlertThrottle();
  auditDir = mkdtempSync(join(tmpdir(), "qring-dash-agent-"));
  process.env.QRING_AUDIT_DIR = auditDir;
  setSecret("REAL_KEY", "real-value-1", { scope: "global", source: "cli" });
  plantCanary("TRAP_KEY", { format: "github" });
  getSecret("REAL_KEY", { scope: "global", source: "mcp" });
  getSecret("TRAP_KEY", { scope: "global", source: "mcp" }); // read + hidden trip
  getSecret("REAL_KEY", { scope: "global", source: "mcp" });

  // The dashboard the status_dashboard MCP tool starts.
  await startDashboard(true);
});

async function startDashboard(agentView: boolean): Promise<void> {
  dash = startDashboardServer({ port: 0, agentView });
  await new Promise<void>((resolve) => dash.server.once("listening", resolve));
  const addr = dash.server.address();
  if (addr === null || typeof addr === "string") throw new Error("no address");
  base = `http://127.0.0.1:${addr.port}`;
}

afterEach(() => {
  dash.close();
  delete process.env.QRING_AUDIT_DIR;
  rmSync(auditDir, { recursive: true, force: true });
});

const CHAIN_FIELDS = ["prevHash", "pid", "correlationId"];

function assertNoChain(snap: Snapshot): void {
  const events = [...snap.audit, ...snap.anomalies.flatMap((a) => a.events)];
  expect(events.length).toBeGreaterThan(0);
  for (const e of events) {
    for (const field of CHAIN_FIELDS) expect(e[field], field).toBeUndefined();
    expect(["canary", "canary_alert"]).not.toContain(e.action);
  }
  const json = JSON.stringify(snap.audit);
  expect(json).not.toContain("CANARY TRIPPED");
  expect(json).not.toContain("canary");
  // The canaries list is the other way a tripwire could be read off the page.
  expect(snap.canaries).toEqual([]);
}

describe("an agent-view dashboard ships no hash-chain links", () => {
  it("in /api/status", async () => {
    const res = await fetch(`${base}/api/status?token=${dash.token}`);
    assertNoChain((await res.json()) as Snapshot);
  });

  it("in the first SSE frame", async () => {
    const controller = new AbortController();
    const res = await fetch(`${base}/events?token=${dash.token}`, { signal: controller.signal });
    const reader = res.body!.getReader();
    let buffer = "";
    while (!buffer.includes("\n\n")) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += new TextDecoder().decode(value);
    }
    controller.abort();
    const frame = buffer.split("\n\n")[0].replace(/^data: /, "");
    assertNoChain(JSON.parse(frame) as Snapshot);
  });
});

describe("an agent-view dashboard hides the Canary card", () => {
  it("tells the client it is an agent view", async () => {
    const res = await fetch(`${base}/?token=${dash.token}`);
    expect(await res.text()).toContain("agentView:true");
  });
});

describe("the operator's dashboard lists canaries with their trips", () => {
  it("reports the planted canary, its trip count and who tripped it", async () => {
    // Same vault and audit as above, served as the operator's `qring status`.
    dash.close();
    await startDashboard(false);

    const res = await fetch(`${base}/api/status?token=${dash.token}`);
    const snap = (await res.json()) as Snapshot;
    expect(snap.canaries).toHaveLength(1);
    const [canary] = snap.canaries;
    expect(canary.key).toBe("TRAP_KEY");
    expect(canary.scope).toBe("global");
    expect(typeof canary.plantedAt).toBe("string");
    expect(canary.trips).toBe(1);
    expect(typeof canary.lastTripAt).toBe("string");
    expect(canary.lastTripBy).toMatch(/^mcp/);
    // The real key is not a canary.
    expect(snap.canaries.map((c) => c.key)).not.toContain("REAL_KEY");

    const page = await fetch(`${base}/?token=${dash.token}`);
    expect(await page.text()).toContain("agentView:false");
  });
});

async function firstSseFrame(): Promise<string> {
  const controller = new AbortController();
  const res = await fetch(`${base}/events?token=${dash.token}`, { signal: controller.signal });
  const reader = res.body!.getReader();
  let buffer = "";
  while (!buffer.includes("\n\n")) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += new TextDecoder().decode(value);
  }
  controller.abort();
  return buffer.split("\n\n")[0].replace(/^data: /, "");
}

describe("an agent-view dashboard applies the caller's key policy", () => {
  const HIDDEN = ["HIDDEN_KEY", "TAGGED_HIDDEN"];
  let policyDir: string;

  beforeEach(() => {
    policyDir = mkdtempSync(join(tmpdir(), "qring-dash-policy-"));
    // Fresh registries (entanglements, approvals) for this block only.
    process.env.QRING_CONFIG_DIR = join(policyDir, "config");
    writeFileSync(
      join(policyDir, ".q-ring.json"),
      JSON.stringify({
        secrets: {
          HIDDEN_KEY: { required: true },
          TAGGED_HIDDEN: { required: true },
          WANTED_KEY: { required: true },
        },
        policy: { mcp: { deniedKeys: ["HIDDEN_KEY"], deniedTags: ["prod"] } },
      }),
    );
    setPolicyRoot(policyDir);
    clearPolicyCache();
    // The dashboard resolves its manifest from the cwd.
    vi.spyOn(process, "cwd").mockReturnValue(policyDir);

    const cli = { scope: "global" as const, source: "cli" as const };
    setSecret("VISIBLE_KEY", "visible-1", cli);
    setSecret("HIDDEN_KEY", "hidden-1", cli);
    setSecret("TAGGED_HIDDEN", "hidden-2", { ...cli, tags: ["prod"] });
    entangleSecrets("VISIBLE_KEY", cli, "HIDDEN_KEY", cli);
    entangleSecrets("VISIBLE_KEY", cli, "REAL_KEY", cli);
    grantApproval("HIDDEN_KEY", "global", globalService());
    grantApproval("VISIBLE_KEY", "global", globalService());
    getSecret("HIDDEN_KEY", cli);
    getSecret("TAGGED_HIDDEN", cli);
    getSecret("VISIBLE_KEY", cli);
    // An MCP session that read the tagged key before the policy denied it.
    logAudit({ action: "read", key: "TAGGED_HIDDEN", source: "mcp", detail: "earlier read" });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    setPolicyRoot(process.cwd());
    clearPolicyCache();
    delete process.env.QRING_CONFIG_DIR;
    rmSync(policyDir, { recursive: true, force: true });
  });

  it("collectSnapshot(true) names no hidden key in any collection", () => {
    const snap = collectSnapshot(true);

    const keys = snap.secrets.map((s) => s.key);
    expect(keys).toContain("VISIBLE_KEY");
    expect(keys).toContain("REAL_KEY");
    for (const key of HIDDEN) expect(keys).not.toContain(key);
    expect(snap.health.total).toBe(keys.length);

    // Links are stored both ways: only VISIBLE_KEY <-> REAL_KEY survives.
    expect(snap.entanglements.map((p) => `${p.source.key}>${p.target.key}`).sort()).toEqual([
      "REAL_KEY>VISIBLE_KEY",
      "VISIBLE_KEY>REAL_KEY",
    ]);
    expect(snap.approvals.map((a) => a.key)).toEqual(["VISIBLE_KEY"]);

    expect(snap.audit.some((e) => e.key === "VISIBLE_KEY")).toBe(true);
    expect(snap.audit.some((e) => e.detail === "entangled with REAL_KEY")).toBe(true);
    expect(snap.manifest?.missing).toEqual(["WANTED_KEY"]);
    expect(snap.manifest?.declared).toBe(3);

    const json = JSON.stringify(snap);
    for (const key of HIDDEN) expect(json, key).not.toContain(key);
  });

  it("collectSnapshot(false) still shows the operator everything", () => {
    const snap = collectSnapshot(false);

    const keys = snap.secrets.map((s) => s.key);
    for (const key of [...HIDDEN, "VISIBLE_KEY"]) expect(keys).toContain(key);
    expect(snap.entanglements).toHaveLength(4);
    expect(snap.approvals.map((a) => a.key).sort()).toEqual(["HIDDEN_KEY", "VISIBLE_KEY"]);
    expect(snap.audit.some((e) => e.key === "HIDDEN_KEY" && e.action === "read")).toBe(true);
    expect(snap.audit.some((e) => e.detail === "entangled with HIDDEN_KEY")).toBe(true);
    expect(snap.sessions.flatMap((s) => s.keys)).toContain("TAGGED_HIDDEN");
    expect(snap.auditMetrics.topRead.map((r) => r.key)).toContain("HIDDEN_KEY");
    expect(snap.manifest?.missing).toEqual(["HIDDEN_KEY", "TAGGED_HIDDEN", "WANTED_KEY"]);
  });

  it("/api/status names no hidden key", async () => {
    const res = await fetch(`${base}/api/status?token=${dash.token}`);
    const raw = await res.text();
    expect(raw).toContain("VISIBLE_KEY");
    for (const key of HIDDEN) expect(raw, key).not.toContain(key);
  });

  it("the first SSE frame names no hidden key", async () => {
    const raw = await firstSseFrame();
    expect(raw).toContain("VISIBLE_KEY");
    for (const key of HIDDEN) expect(raw, key).not.toContain(key);
  });

  it("an unreadable policy hides every key instead of failing the snapshot", () => {
    writeFileSync(join(policyDir, ".q-ring.json"), "{ not json");
    clearPolicyCache();

    const snap = collectSnapshot(true);
    expect(snap.secrets).toEqual([]);
    expect(snap.approvals).toEqual([]);
    expect(snap.entanglements).toEqual([]);
    expect(snap.audit.every((e) => e.key === undefined)).toBe(true);
    expect(snap.policy.policyError).toBeDefined();
  });
});

describe("an agent-view dashboard scrubs the name of a deleted hidden key", () => {
  let policyDir: string;

  beforeEach(() => {
    policyDir = mkdtempSync(join(tmpdir(), "qring-dash-deleted-"));
    process.env.QRING_CONFIG_DIR = join(policyDir, "config");
    writeFileSync(
      join(policyDir, ".q-ring.json"),
      JSON.stringify({ policy: { mcp: { readableKeys: ["PUBLIC"] } } }),
    );
    setPolicyRoot(policyDir);
    clearPolicyCache();
    vi.spyOn(process, "cwd").mockReturnValue(policyDir);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    setPolicyRoot(process.cwd());
    clearPolicyCache();
    delete process.env.QRING_CONFIG_DIR;
    rmSync(policyDir, { recursive: true, force: true });
  });

  it("does not leak a deleted key through an audit detail", () => {
    const cli = { scope: "global" as const, source: "cli" as const };
    setSecret("PUBLIC", "public-1", cli);
    setSecret("PAYMENTS_KEY", "pay-1", cli);
    logAudit({
      action: "write",
      key: "PUBLIC",
      scope: "q-ring:global",
      source: "cli",
      detail: "entangled with PAYMENTS_KEY",
    });
    deleteSecret("PAYMENTS_KEY", cli);

    const snap = collectSnapshot(true);
    expect(snap.secrets.map((s) => s.key)).toContain("PUBLIC");
    expect(JSON.stringify(snap)).not.toContain("PAYMENTS_KEY");
  });
});
