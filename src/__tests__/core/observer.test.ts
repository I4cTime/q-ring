import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtempSync, rmSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { createHash } from "node:crypto";

vi.mock("@napi-rs/keyring", async () => {
  const fake = await import("../helpers/fake-keyring.js");
  return { Entry: fake.FakeEntry, findCredentials: fake.findCredentials };
});

import {
  logAudit,
  queryAudit,
  verifyAuditChain,
  exportAudit,
  detectAnomalies,
  verifyAuditChainForAgent,
} from "../../core/observer.js";
import { resetFakeKeyring, setKeyringUnavailable } from "../helpers/fake-keyring.js";

let auditDir: string;
const auditFile = () => join(auditDir, "audit.jsonl");

function seed(n = 3): void {
  for (let i = 0; i < n; i++) {
    logAudit({ action: "read", key: `K${i}`, scope: "q-ring:global", source: "cli" });
  }
}

beforeEach(() => {
  resetFakeKeyring();
  auditDir = mkdtempSync(join(tmpdir(), "qring-audit-"));
  process.env.QRING_AUDIT_DIR = auditDir;
});
afterEach(() => {
  delete process.env.QRING_AUDIT_DIR;
  rmSync(auditDir, { recursive: true, force: true });
});

describe("observer / audit basics", () => {
  it("logAudit does not throw and queryAudit filters by key", () => {
    expect(() => seed()).not.toThrow();
    logAudit({ action: "write", key: "FIND_ME", scope: "q-ring:global", source: "cli" });
    const events = queryAudit({ key: "FIND_ME" });
    expect(events.length).toBeGreaterThanOrEqual(1);
    expect(events.every((e) => e.key === "FIND_ME")).toBe(true);
  });

  it("exportAudit json is valid JSON and detectAnomalies returns an array", () => {
    seed();
    expect(() => JSON.parse(exportAudit({ format: "json" }))).not.toThrow();
    expect(Array.isArray(detectAnomalies())).toBe(true);
  });
});

describe("audit chain tamper-evidence (A6)", () => {
  it("an intact chain verifies", () => {
    seed(4);
    expect(verifyAuditChain().intact).toBe(true);
  });

  it("detects a mid-file edit via the per-line hash", () => {
    seed(4);
    const lines = readFileSync(auditFile(), "utf8").split("\n").filter(Boolean);
    const ev = JSON.parse(lines[1]);
    ev.key = "TAMPERED";
    lines[1] = JSON.stringify(ev);
    writeFileSync(auditFile(), lines.join("\n") + "\n");
    expect(verifyAuditChain().intact).toBe(false);
  });

  it("detects tail truncation via the keyed anchor (self-consistent prefix)", () => {
    seed(4);
    // Drop the last line. The remaining prefix is a perfectly valid SHA-256
    // chain — only the keyed anchor (head no longer matches) reveals the cut.
    const lines = readFileSync(auditFile(), "utf8").split("\n").filter(Boolean);
    writeFileSync(auditFile(), lines.slice(0, -1).join("\n") + "\n");

    const result = verifyAuditChain();
    expect(result.intact).toBe(false);
    expect(result.reason).toMatch(/anchor/i);
  });

  it("detects a full self-consistent rewrite via the keyed anchor", () => {
    seed(3);
    // Attacker rebuilds a fresh, internally-consistent SHA-256 chain from
    // scratch (no HMAC key), then can't match the anchor stored in the keyring.
    const rebuilt: string[] = [];
    let prev: string | undefined;
    for (let i = 0; i < 3; i++) {
      const ev = {
        timestamp: new Date(Date.now() + i).toISOString(),
        action: "read",
        key: `FAKE${i}`,
        scope: "q-ring:global",
        source: "cli",
        pid: 1,
        prevHash: prev,
      };
      const line = JSON.stringify(ev);
      rebuilt.push(line);
      prev = createHash("sha256").update(line).digest("hex");
    }
    writeFileSync(auditFile(), rebuilt.join("\n") + "\n");

    const result = verifyAuditChain();
    expect(result.intact).toBe(false);
    expect(result.reason).toMatch(/anchor/i);
  });

  it("without a keyring, still verifies per-line (anchor check skipped)", () => {
    // No anchor was ever written; the log is a valid SHA-256 chain.
    seed(3);
    setKeyringUnavailable(new Error("no secret service"));
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    expect(verifyAuditChain().intact).toBe(true);
    errSpy.mockRestore();
  });
});

describe("verifyAuditChainForAgent (agent-visible numbering)", () => {
  // Raw lines: 0 read, 1 canary, 2 read, 3 canary_alert, 4 read.
  // Agent-visible lines: 0 (raw 0), 1 (raw 2), 2 (raw 4).
  function seedWithCanaries(): void {
    logAudit({ action: "read", key: "K0", scope: "q-ring:global", source: "cli" });
    logAudit({ action: "canary", key: "HONEY", scope: "q-ring:global", source: "cli" });
    logAudit({ action: "read", key: "K1", scope: "q-ring:global", source: "cli" });
    logAudit({ action: "canary_alert", key: "HONEY", scope: "q-ring:global", source: "hook" });
    logAudit({ action: "read", key: "K2", scope: "q-ring:global", source: "cli" });
  }

  function tamperLine(index: number): void {
    const lines = readFileSync(auditFile(), "utf8").split("\n").filter(Boolean);
    const ev = JSON.parse(lines[index]);
    ev.detail = "edited";
    lines[index] = JSON.stringify(ev);
    writeFileSync(auditFile(), lines.join("\n") + "\n");
  }

  it("an intact chain with interleaved canary lines counts visible lines only", () => {
    seedWithCanaries();
    expect(verifyAuditChain().totalEvents).toBe(5);
    expect(verifyAuditChainForAgent()).toEqual({
      ok: true,
      valid: true,
      totalEvents: 3,
      validEvents: 3,
    });
  });

  it("a break on a visible line is reported at its visible index", () => {
    seedWithCanaries();
    // Editing raw line 3 (canary_alert) breaks raw line 4, visible index 2.
    tamperLine(3);
    expect(verifyAuditChain().brokenAt).toBe(4);
    const result = verifyAuditChainForAgent();
    expect(result).toEqual({
      ok: true,
      valid: false,
      brokenAt: 2,
      totalEvents: 3,
      validEvents: 2,
    });
    expect(result).not.toHaveProperty("brokenEvent");
  });

  it("a tampered canary line is reported at the next visible index", () => {
    seedWithCanaries();
    // Editing raw line 1 (canary) breaks raw line 2, visible index 1.
    tamperLine(1);
    expect(verifyAuditChain().brokenAt).toBe(2);
    const result = verifyAuditChainForAgent();
    expect(result.valid).toBe(false);
    expect(result.brokenAt).toBe(1);
    expect(result.validEvents).toBe(1);
    expect(result).not.toHaveProperty("brokenEvent");
  });

  it("a break landing on a hidden line points at the next visible line", () => {
    seedWithCanaries();
    // Editing raw line 2 (read) breaks raw line 3 (canary_alert, hidden):
    // the agent sees the break at the next visible line, visible index 2.
    tamperLine(2);
    const raw = verifyAuditChain();
    expect(raw.brokenAt).toBe(3);
    expect(raw.brokenEvent?.action).toBe("canary_alert");
    const result = verifyAuditChainForAgent();
    expect(result.brokenAt).toBe(2);
    expect(result.validEvents).toBe(2);
    expect(JSON.stringify(result)).not.toContain("HONEY");
  });

  it("a break with no visible line after it reports the visible count", () => {
    logAudit({ action: "read", key: "K0", scope: "q-ring:global", source: "cli" });
    logAudit({ action: "read", key: "K1", scope: "q-ring:global", source: "cli" });
    logAudit({ action: "canary", key: "HONEY", scope: "q-ring:global", source: "cli" });
    tamperLine(1);
    expect(verifyAuditChain().brokenAt).toBe(2);
    expect(verifyAuditChainForAgent()).toMatchObject({ valid: false, brokenAt: 2, totalEvents: 2 });
  });

  it("an anchor mismatch keeps the reason and points at the last visible line", () => {
    seedWithCanaries();
    logAudit({ action: "read", key: "K3", scope: "q-ring:global", source: "cli" });
    // Drop the head line: the prefix still chains, only the anchor reveals it.
    const lines = readFileSync(auditFile(), "utf8").split("\n").filter(Boolean);
    writeFileSync(auditFile(), lines.slice(0, -1).join("\n") + "\n");
    const raw = verifyAuditChain();
    expect(raw.reason).toMatch(/anchor/i);
    expect(raw.brokenAt).toBe(4);
    const result = verifyAuditChainForAgent();
    expect(result.valid).toBe(false);
    expect(result.reason).toBe(raw.reason);
    expect(result.brokenAt).toBe(2);
    expect(result.totalEvents).toBe(3);
  });

  it("an empty log is intact with zero counts", () => {
    expect(verifyAuditChainForAgent()).toEqual({
      ok: true,
      valid: true,
      totalEvents: 0,
      validEvents: 0,
    });
  });
});
