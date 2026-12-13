/**
 * #149: over MCP, diff_environments and promote_secret must not act as an
 * equality oracle on an approval-gated key. The probe: write a guess into a
 * new env of the gated key with set_secret, then diff that env against the
 * real one (or promote between them) to learn whether the guess matches.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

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
import { setPolicyRoot, clearPolicyCache } from "../../core/policy.js";
import { registerSecretTools } from "../../mcp/tools/secrets.js";
import { registerEnvironmentTools } from "../../mcp/tools/environments.js";

type Result = { content: { type: "text"; text: string }[]; isError?: boolean };
type Handler = (params: Record<string, unknown>) => Promise<Result>;

function captureTools(): Map<string, Handler> {
  const tools = new Map<string, Handler>();
  const stub = {
    tool: (name: string, ...rest: unknown[]) => {
      tools.set(name, rest[rest.length - 1] as Handler);
    },
  };
  registerSecretTools(stub as unknown as McpServer);
  registerEnvironmentTools(stub as unknown as McpServer);
  return tools;
}

const REAL = "real-gated-value";
const GUESS = "guessed-value";
const GLOBAL = serviceForScope("global");

let dir: string;
let auditDir: string;
let tools: Map<string, Handler>;

async function callJson(name: string, params: Record<string, unknown>) {
  const res = await tools.get(name)!({ scope: "global", projectPath: dir, ...params });
  return { isError: res.isError === true, body: JSON.parse(res.content[0].text) };
}

beforeEach(async () => {
  resetFakeKeyring();
  clearPolicyCache();
  dir = mkdtempSync(join(tmpdir(), "qring-env-approval-"));
  auditDir = mkdtempSync(join(tmpdir(), "qring-env-approval-audit-"));
  process.env.QRING_AUDIT_DIR = auditDir;
  setPolicyRoot(dir);
  revokeApproval("GATED", "global", GLOBAL);
  tools = captureTools();
  setSecret("GATED", REAL, { scope: "global", source: "cli", requiresApproval: true });

  // The probe: the agent writes its guess into a fresh env of the gated key.
  const res = await tools.get("set_secret")!({
    key: "GATED",
    value: GUESS,
    env: "probe",
    scope: "global",
    projectPath: dir,
  });
  expect(res.isError).toBeFalsy();
});

afterEach(() => {
  revokeApproval("GATED", "global", GLOBAL);
  setPolicyRoot(process.cwd());
  clearPolicyCache();
  delete process.env.QRING_AUDIT_DIR;
  rmSync(dir, { recursive: true, force: true });
  rmSync(auditDir, { recursive: true, force: true });
});

describe("approval gate on diff_environments / promote_secret over MCP (#149)", () => {
  it("diff_environments reports approval-required for the gated key instead of comparing", async () => {
    const { isError, body } = await callJson("diff_environments", {
      envA: "probe",
      envB: "default",
    });
    expect(isError).toBe(false);
    expect(body.ok).toBe(true);
    expect(body.data.entries).toEqual([
      { key: "GATED", scope: "global", status: "approval-required" },
    ]);
    expect(body.data.summary).toMatchObject({ same: 0, different: 0, "approval-required": 1 });
    expect(JSON.stringify(body)).not.toContain(REAL);
    expect(JSON.stringify(body)).not.toContain(GUESS);
    const blocked = queryAudit({ key: "GATED", action: "read" }).filter(
      (e) => e.detail === "blocked: requires user approval (diff)",
    );
    expect(blocked).toHaveLength(1);
    expect(blocked[0].source).toBe("mcp");
  });

  it("promote_secret returns ok:false with Access Denied and leaves the states alone", async () => {
    const { isError, body } = await callJson("promote_secret", {
      key: "GATED",
      from: "probe",
      to: "default",
      force: true,
    });
    expect(isError).toBe(true);
    expect(body).toEqual({
      ok: false,
      code: "ERR_PROMOTE",
      error:
        "Access Denied: This secret requires user approval. Please ask the user to run 'qring approve GATED'",
    });
    expect(getEnvelope("GATED", { scope: "global" })?.envelope.states).toEqual({
      default: REAL,
      probe: GUESS,
    });
    expect(
      queryAudit({ key: "GATED", action: "read" }).some(
        (e) => e.detail === "blocked: requires user approval (promote)",
      ),
    ).toBe(true);
  });

  it("with a live grant both tools work as before", async () => {
    grantApproval("GATED", "global", GLOBAL, 3600);
    const diff = await callJson("diff_environments", { envA: "probe", envB: "default" });
    expect(diff.body.data.entries).toEqual([
      { key: "GATED", scope: "global", status: "different" },
    ]);
    const promote = await callJson("promote_secret", {
      key: "GATED",
      from: "default",
      to: "copy",
      force: false,
    });
    expect(promote.body).toMatchObject({ ok: true, data: { previous: "absent", changed: true } });
  });
});
