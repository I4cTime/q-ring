import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

vi.mock("@napi-rs/keyring", async () => {
  const fake = await import("../helpers/fake-keyring.js");
  return { Entry: fake.FakeEntry, findCredentials: fake.findCredentials };
});

vi.mock("../../core/notify.js", () => ({
  notificationsEnabled: vi.fn(() => false),
  notifyUser: vi.fn(() => true),
  notifyApprovalRequested: vi.fn(),
}));

import { resetFakeKeyring } from "../helpers/fake-keyring.js";
import { getEnvelope, setSecret } from "../../core/keyring.js";
import { grantApproval, revokeApproval } from "../../core/approval.js";
import { serviceForScope } from "../../core/scope.js";
import { queryAudit } from "../../core/observer.js";
import { notifyApprovalRequested } from "../../core/notify.js";
import { diffEnvironments, promoteSecret, PromoteConflictError } from "../../core/promote.js";

const silent = { silent: true } as const;

function states(key: string) {
  return getEnvelope(key, { scope: "global" })?.envelope.states;
}

describe("promoteSecret", () => {
  beforeEach(() => {
    resetFakeKeyring();
    setSecret("API_KEY", "", {
      states: { dev: "dev-1", staging: "stg-1" },
      defaultEnv: "dev",
      ...silent,
    });
  });

  it("copies the source state into a missing target state", () => {
    const r = promoteSecret("API_KEY", { from: "staging", to: "prod", ...silent });
    expect(r).toMatchObject({
      from: "staging",
      to: "prod",
      previous: "absent",
      changed: true,
      scope: "global",
    });
    expect(states("API_KEY")).toEqual({ dev: "dev-1", staging: "stg-1", prod: "stg-1" });
    // metadata such as defaultEnv survives
    expect(getEnvelope("API_KEY", { scope: "global" })?.envelope.defaultEnv).toBe("dev");
  });

  it("is a no-op when the target already matches", () => {
    promoteSecret("API_KEY", { from: "staging", to: "prod", ...silent });
    const again = promoteSecret("API_KEY", { from: "staging", to: "prod", ...silent });
    expect(again.previous).toBe("same");
    expect(again.changed).toBe(false);
  });

  it("refuses to overwrite a differing target without force, then obeys force", () => {
    setSecret("API_KEY", "", {
      states: { dev: "dev-1", staging: "stg-1", prod: "old" },
      defaultEnv: "dev",
      ...silent,
    });
    expect(() => promoteSecret("API_KEY", { from: "staging", to: "prod", ...silent })).toThrow(
      PromoteConflictError,
    );
    expect(states("API_KEY")?.prod).toBe("old");
    const r = promoteSecret("API_KEY", { from: "staging", to: "prod", force: true, ...silent });
    expect(r.previous).toBe("different");
    expect(states("API_KEY")?.prod).toBe("stg-1");
  });

  it("explains missing sources, collapsed secrets and bad names", () => {
    expect(() => promoteSecret("API_KEY", { from: "qa", to: "prod", ...silent })).toThrow(
      /no value for env "qa" \(available: dev, staging\)/,
    );
    setSecret("FLAT", "single", silent);
    expect(() => promoteSecret("FLAT", { from: "dev", to: "prod", ...silent })).toThrow(
      /single value/,
    );
    expect(() => promoteSecret("NOPE", { from: "dev", to: "prod", ...silent })).toThrow(
      /not found/,
    );
    expect(() => promoteSecret("API_KEY", { from: "dev", to: "dev", ...silent })).toThrow(
      /both "dev"/,
    );
    expect(() => promoteSecret("API_KEY", { from: "de v", to: "prod", ...silent })).toThrow(
      /invalid/,
    );
  });
});

describe("diffEnvironments", () => {
  beforeEach(() => {
    resetFakeKeyring();
    setSecret("SAME", "", { states: { dev: "x", prod: "x" }, ...silent });
    setSecret("DIFF", "", { states: { dev: "x", prod: "y" }, ...silent });
    setSecret("DEV_ONLY", "", { states: { dev: "x" }, ...silent });
    setSecret("PROD_ONLY", "", { states: { prod: "x" }, ...silent });
    setSecret("FLAT", "single", silent);
    setSecret("OTHER_ENVS", "", { states: { qa: "x" }, ...silent });
  });

  it("classifies every key without returning values", () => {
    const d = diffEnvironments({ a: "dev", b: "prod", ...silent });
    const byKey = Object.fromEntries(d.entries.map((e) => [e.key, e.status]));
    expect(byKey).toEqual({
      SAME: "same",
      DIFF: "different",
      DEV_ONLY: "only-a",
      PROD_ONLY: "only-b",
      FLAT: "collapsed",
    });
    expect(d.summary).toEqual({
      same: 1,
      different: 1,
      "only-a": 1,
      "only-b": 1,
      collapsed: 1,
      "approval-required": 0,
    });
    expect(d.drift).toBe(true);
    expect(JSON.stringify(d)).not.toMatch(/"x"|"y"|single/);
  });

  it("restricts to requested keys and reports no drift when aligned", () => {
    const d = diffEnvironments({ a: "dev", b: "prod", keys: ["SAME", "FLAT"], ...silent });
    expect(d.entries.map((e) => e.key).sort()).toEqual(["FLAT", "SAME"]);
    expect(d.drift).toBe(false);
  });
});

describe("approval gate on promote and diff (MCP equality oracle, #149)", () => {
  const GLOBAL = serviceForScope("global");
  let auditDir: string;

  beforeEach(() => {
    resetFakeKeyring();
    revokeApproval("GATED", "global", GLOBAL);
    vi.mocked(notifyApprovalRequested).mockClear();
    auditDir = mkdtempSync(join(tmpdir(), "qring-promote-gate-audit-"));
    process.env.QRING_AUDIT_DIR = auditDir;
    setSecret("GATED", "", {
      states: { default: "real-value", probe: "guess-value" },
      defaultEnv: "default",
      requiresApproval: true,
      ...silent,
    });
    setSecret("OPEN", "", {
      states: { default: "a", probe: "b" },
      defaultEnv: "default",
      ...silent,
    });
  });

  afterEach(() => {
    revokeApproval("GATED", "global", GLOBAL);
    delete process.env.QRING_AUDIT_DIR;
    rmSync(auditDir, { recursive: true, force: true });
  });

  const blocked = (detail: string) =>
    queryAudit({ key: "GATED", action: "read" }).filter((e) => e.detail === detail);

  it("diff reports approval-required over MCP without comparing, and audits it", () => {
    const d = diffEnvironments({ a: "probe", b: "default", scope: "global", source: "mcp" });
    const byKey = Object.fromEntries(d.entries.map((e) => [e.key, e.status]));
    expect(byKey).toEqual({ GATED: "approval-required", OPEN: "different" });
    expect(d.summary["approval-required"]).toBe(1);
    expect(JSON.stringify(d)).not.toMatch(/real-value|guess-value/);
    const events = blocked("blocked: requires user approval (diff)");
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ source: "mcp", scope: "global" });
    expect(JSON.stringify(events)).not.toMatch(/real-value|guess-value/);
  });

  it("diff skips a gated key that is in neither environment, with no audit event", () => {
    const d = diffEnvironments({ a: "qa", b: "staging", scope: "global", source: "mcp" });
    expect(d.entries).toEqual([]);
    expect(blocked("blocked: requires user approval (diff)")).toHaveLength(0);
  });

  it("promote is refused over MCP with the get_secret wording, audited, and writes nothing", () => {
    expect(() =>
      promoteSecret("GATED", {
        from: "probe",
        to: "default",
        force: true,
        scope: "global",
        source: "mcp",
      }),
    ).toThrow(
      "Access Denied: This secret requires user approval. Please ask the user to run 'qring approve GATED'",
    );
    expect(states("GATED")).toEqual({ default: "real-value", probe: "guess-value" });
    expect(blocked("blocked: requires user approval (promote)")).toHaveLength(1);
    expect(notifyApprovalRequested).toHaveBeenCalledWith("GATED", "mcp");
    expect(queryAudit({ key: "GATED", action: "write", source: "mcp" })).toHaveLength(0);
  });

  it("a live grant lets both proceed over MCP", () => {
    grantApproval("GATED", "global", GLOBAL, 3600);
    const d = diffEnvironments({ a: "probe", b: "default", scope: "global", source: "mcp" });
    expect(d.entries.find((e) => e.key === "GATED")?.status).toBe("different");
    const r = promoteSecret("GATED", {
      from: "default",
      to: "copy",
      scope: "global",
      source: "mcp",
    });
    expect(r).toMatchObject({ previous: "absent", changed: true });
    expect(states("GATED")?.copy).toBe("real-value");
    expect(queryAudit({ key: "GATED" }).some((e) => e.detail?.startsWith("blocked"))).toBe(false);
  });

  it("CLI diff and promote are unaffected by the gate", () => {
    const d = diffEnvironments({ a: "probe", b: "default", scope: "global", source: "cli" });
    expect(d.entries.find((e) => e.key === "GATED")?.status).toBe("different");
    const r = promoteSecret("GATED", {
      from: "default",
      to: "copy",
      scope: "global",
      source: "cli",
    });
    expect(r.changed).toBe(true);
    expect(queryAudit({ key: "GATED" }).some((e) => e.detail?.startsWith("blocked"))).toBe(false);
    expect(notifyApprovalRequested).not.toHaveBeenCalled();
  });
});
