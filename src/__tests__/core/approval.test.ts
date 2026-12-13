import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { readFileSync, writeFileSync, rmSync, mkdirSync, existsSync, statSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

vi.mock("@napi-rs/keyring", async () => {
  const fake = await import("../helpers/fake-keyring.js");
  return { Entry: fake.FakeEntry, findCredentials: fake.findCredentials };
});

import {
  grantApproval,
  hasApproval,
  listApprovals,
  countLegacyApprovals,
  approvalKeyStatus,
  resetApprovalKeyCache,
} from "../../core/approval.js";
import { serviceForScope } from "../../core/scope.js";
import {
  FakeEntry,
  fakeKeyringDump,
  resetFakeKeyring,
  setKeyringUnavailable,
} from "../helpers/fake-keyring.js";

const GLOBAL = serviceForScope("global");

describe("approval HMAC + project binding", () => {
  let prevHome: string | undefined;
  let prevUserProfile: string | undefined;
  let dir: string;

  beforeEach(() => {
    resetFakeKeyring();
    resetApprovalKeyCache();
    prevHome = process.env.HOME;
    // The approval registry resolves through QRING_CONFIG_DIR first; this
    // test wants it under the swapped HOME, so clear the override for the
    // duration (test-env restores the isolated default afterEach).
    delete process.env.QRING_CONFIG_DIR;
    prevUserProfile = process.env.USERPROFILE;
    dir = join(tmpdir(), `qring-approval-${Date.now()}-${Math.random().toString(16).slice(2)}`);
    mkdirSync(dir, { recursive: true });
    process.env.HOME = dir;
    process.env.USERPROFILE = dir;
  });

  afterEach(() => {
    if (prevHome === undefined) delete process.env.HOME;
    else process.env.HOME = prevHome;
    if (prevUserProfile === undefined) delete process.env.USERPROFILE;
    else process.env.USERPROFILE = prevUserProfile;
    rmSync(dir, { recursive: true, force: true });
  });

  const storePath = () => join(dir, ".config", "q-ring", "approvals.json");

  it("accepts a freshly granted approval", () => {
    grantApproval("API_KEY", "global", GLOBAL, 3600);
    expect(hasApproval("API_KEY", "global", GLOBAL)).toBe(true);
  });

  it("rejects tampered HMAC (timing-safe compare)", () => {
    grantApproval("API_KEY", "global", GLOBAL, 3600);
    const data = JSON.parse(readFileSync(storePath(), "utf8")) as {
      approvals: { hmac: string }[];
    };
    data.approvals[0].hmac = "f".repeat(64);
    writeFileSync(storePath(), JSON.stringify(data));
    expect(hasApproval("API_KEY", "global", GLOBAL)).toBe(false);
    expect(listApprovals()[0].tampered).toBe(true);
  });

  it("rejects wrong-length HMAC without throwing", () => {
    grantApproval("API_KEY", "global", GLOBAL, 3600);
    const data = JSON.parse(readFileSync(storePath(), "utf8")) as {
      approvals: { hmac: string }[];
    };
    data.approvals[0].hmac = "abc";
    writeFileSync(storePath(), JSON.stringify(data));
    expect(hasApproval("API_KEY", "global", GLOBAL)).toBe(false);
  });

  it("HMAC covers workspace, sessionId, and service so none can be silently forged", () => {
    grantApproval("API_KEY", "global", GLOBAL, 3600, {
      workspace: "/work/a",
      sessionId: "sess-1",
    });
    const data = JSON.parse(readFileSync(storePath(), "utf8")) as {
      approvals: { workspace?: string; service?: string; hmac: string }[];
    };
    data.approvals[0].workspace = "/attacker";
    data.approvals[0].service = "q-ring:project:someone-else";
    writeFileSync(storePath(), JSON.stringify(data));
    expect(hasApproval("API_KEY", "global", GLOBAL)).toBe(false);
    expect(listApprovals()[0].tampered).toBe(true);
  });

  // ---- A5: cross-project isolation ----

  it("an approval for project A does NOT satisfy project B (same key, same scope label)", () => {
    const svcA = serviceForScope("project", { projectPath: "/home/me/project-a" });
    const svcB = serviceForScope("project", { projectPath: "/home/me/project-b" });
    expect(svcA).not.toBe(svcB);

    grantApproval("API_KEY", "project", svcA, 3600);
    expect(hasApproval("API_KEY", "project", svcA)).toBe(true);
    expect(hasApproval("API_KEY", "project", svcB)).toBe(false);
  });

  it("a pre-v0.14 approval without a service binding fails closed", () => {
    // Simulate a legacy entry: valid HMAC-less shape as written by old code —
    // easiest is to grant then strip the service field, which invalidates the
    // HMAC (service is now in the payload), so it must not be honored.
    grantApproval("API_KEY", "project", serviceForScope("project", { projectPath: "/p" }), 3600);
    const data = JSON.parse(readFileSync(storePath(), "utf8")) as {
      approvals: { service?: string }[];
    };
    delete data.approvals[0].service;
    writeFileSync(storePath(), JSON.stringify(data));

    expect(countLegacyApprovals()).toBe(1);
    // no service matches an entry that has none
    expect(
      hasApproval("API_KEY", "project", serviceForScope("project", { projectPath: "/p" })),
    ).toBe(false);
  });
});

describe("approval HMAC key storage (#151)", () => {
  const KEY_ID = "qring-approvals\0hmac-key";
  let dir: string;
  let prevConfigDir: string | undefined;

  const keyFile = () => join(dir, ".approval-key");
  const keyringKey = () => fakeKeyringDump().get(KEY_ID);

  beforeEach(() => {
    resetFakeKeyring();
    resetApprovalKeyCache();
    prevConfigDir = process.env.QRING_CONFIG_DIR;
    dir = join(tmpdir(), `qring-approval-key-${Date.now()}-${Math.random().toString(16).slice(2)}`);
    mkdirSync(dir, { recursive: true });
    process.env.QRING_CONFIG_DIR = dir;
  });

  afterEach(() => {
    vi.restoreAllMocks();
    resetFakeKeyring();
    resetApprovalKeyCache();
    if (prevConfigDir === undefined) delete process.env.QRING_CONFIG_DIR;
    else process.env.QRING_CONFIG_DIR = prevConfigDir;
    rmSync(dir, { recursive: true, force: true });
  });

  it("a fresh grant stores the key in the keyring and writes no key file", () => {
    grantApproval("API_KEY", "global", GLOBAL, 3600);
    expect(keyringKey()).toMatch(/^[0-9a-f]{64}$/);
    expect(existsSync(keyFile())).toBe(false);
    expect(hasApproval("API_KEY", "global", GLOBAL)).toBe(true);
    // A new process (cache cleared) reads the same key back from the keyring.
    resetApprovalKeyCache();
    expect(hasApproval("API_KEY", "global", GLOBAL)).toBe(true);
  });

  it("migrates an existing .approval-key into the keyring, then deletes the file", () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    // Pre-0.20 state: the grant is signed with the file key.
    setKeyringUnavailable(new Error("no Secret Service"));
    grantApproval("API_KEY", "global", GLOBAL, 3600);
    const fileKey = readFileSync(keyFile(), "utf8").trim();
    expect(fileKey).toMatch(/^[0-9a-f]{64}$/);

    // The keyring comes up (an upgrade, or a new session with gnome-keyring).
    setKeyringUnavailable(null);
    resetApprovalKeyCache();
    expect(hasApproval("API_KEY", "global", GLOBAL)).toBe(true);
    expect(keyringKey()).toBe(fileKey);
    expect(existsSync(keyFile())).toBe(false);
    expect(listApprovals()[0].tampered).toBe(false);
    // The key value is never printed.
    for (const call of errSpy.mock.calls) {
      expect(call.map(String).join(" ")).not.toContain(fileKey);
    }
  });

  it("keeps the file when the keyring reads but refuses writes", () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    writeFileSync(keyFile(), "a".repeat(64), { mode: 0o600 });
    vi.spyOn(FakeEntry.prototype, "setPassword").mockImplementation(() => {
      throw new Error("read-only keyring");
    });
    grantApproval("API_KEY", "global", GLOBAL, 3600);
    expect(existsSync(keyFile())).toBe(true);
    expect(keyringKey()).toBeUndefined();
    expect(hasApproval("API_KEY", "global", GLOBAL)).toBe(true);
    expect(errSpy).toHaveBeenCalledTimes(1);
  });

  it("falls back to the file with one stderr line when the keyring is unavailable", () => {
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    setKeyringUnavailable(new Error("no Secret Service"));
    grantApproval("API_KEY", "global", GLOBAL, 3600);
    grantApproval("OTHER", "global", GLOBAL, 3600);
    expect(hasApproval("API_KEY", "global", GLOBAL)).toBe(true);
    expect(hasApproval("OTHER", "global", GLOBAL)).toBe(true);

    expect(existsSync(keyFile())).toBe(true);
    if (process.platform !== "win32") {
      expect(statSync(keyFile()).mode & 0o777).toBe(0o600);
    }
    expect(errSpy).toHaveBeenCalledTimes(1);
    expect(errSpy.mock.calls[0][0]).toBe(
      `q-ring: approval key: OS keyring unavailable, using ${keyFile()} ` +
        "(grants can be forged by any process running as this user)",
    );
  });

  it("a grant signed in a keyring-less shell verifies once the keyring is back", () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    // Desktop process: the key K1 lives in the keyring.
    grantApproval("DESKTOP", "global", GLOBAL, 3600);
    const keyringK1 = keyringKey();
    expect(keyringK1).toMatch(/^[0-9a-f]{64}$/);

    // SSH / tmux shell with no session bus: signs with a new file key K2.
    resetApprovalKeyCache();
    setKeyringUnavailable(new Error("no Secret Service"));
    grantApproval("API_KEY", "global", GLOBAL, 3600);
    const fileK2 = readFileSync(keyFile(), "utf8").trim();
    expect(fileK2).not.toBe(keyringK1);

    // The MCP server on the desktop (keyring up, fresh process) honours it.
    setKeyringUnavailable(null);
    resetApprovalKeyCache();
    expect(hasApproval("API_KEY", "global", GLOBAL)).toBe(true);
    expect(hasApproval("DESKTOP", "global", GLOBAL)).toBe(true);
    expect(listApprovals().every((a) => !a.tampered)).toBe(true);
    // The keyring key is not replaced and the file stays, since it signs live grants.
    expect(keyringKey()).toBe(keyringK1);
    expect(existsSync(keyFile())).toBe(true);
    expect(approvalKeyStatus().leftoverFile).toBe(true);
  });

  it("a long-running server sees a file key created after it resolved its own key", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    // The server resolves K1 from the keyring and caches it.
    grantApproval("DESKTOP", "global", GLOBAL, 3600);
    expect(hasApproval("DESKTOP", "global", GLOBAL)).toBe(true);

    // A separate process (a fresh module instance, so a cold key cache) with
    // no keyring grants with a new file key.
    vi.resetModules();
    const shell = await import("../../core/approval.js");
    setKeyringUnavailable(new Error("no Secret Service"));
    shell.grantApproval("API_KEY", "global", GLOBAL, 3600);
    setKeyringUnavailable(null);
    expect(existsSync(keyFile())).toBe(true);
    expect(readFileSync(keyFile(), "utf8").trim()).not.toBe(keyringKey());

    // The server, cache untouched, verifies it because the file is re-read.
    expect(hasApproval("API_KEY", "global", GLOBAL)).toBe(true);
  });

  it("a keyring-signed grant does not verify in a keyring-less shell after a clean migration (no file holds the key)", () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    // Pre-0.20 file key, migrated cleanly into the keyring: the file is gone.
    writeFileSync(keyFile(), "c".repeat(64), { mode: 0o600 });
    grantApproval("API_KEY", "global", GLOBAL, 3600);
    expect(keyringKey()).toBe("c".repeat(64));
    expect(existsSync(keyFile())).toBe(false);

    // A keyring-less shell cannot read K1 and mints its own file key, so the
    // desktop grant does not verify there (defence in depth needs the keyring
    // in every context that checks approvals).
    resetApprovalKeyCache();
    setKeyringUnavailable(new Error("no Secret Service"));
    expect(hasApproval("API_KEY", "global", GLOBAL)).toBe(false);

    // When the file does hold K1 (a migration that left it), the grant verifies.
    writeFileSync(keyFile(), "c".repeat(64), { mode: 0o600 });
    resetApprovalKeyCache();
    expect(hasApproval("API_KEY", "global", GLOBAL)).toBe(true);
  });

  it("approvalKeyStatus reports keyring / file / none without creating a key", () => {
    vi.spyOn(console, "error").mockImplementation(() => {});

    expect(approvalKeyStatus()).toMatchObject({ location: "none", keyringAvailable: true });
    expect(keyringKey()).toBeUndefined();
    expect(existsSync(keyFile())).toBe(false);

    setKeyringUnavailable(new Error("no Secret Service"));
    expect(approvalKeyStatus()).toMatchObject({ location: "none", keyringAvailable: false });
    grantApproval("API_KEY", "global", GLOBAL, 3600);
    expect(approvalKeyStatus()).toMatchObject({ location: "file", keyringAvailable: false });

    // Keyring back, file not yet migrated: the probe does not migrate it.
    setKeyringUnavailable(null);
    expect(approvalKeyStatus()).toMatchObject({ location: "file", keyringAvailable: true });
    expect(existsSync(keyFile())).toBe(true);
    expect(keyringKey()).toBeUndefined();

    resetApprovalKeyCache();
    expect(hasApproval("API_KEY", "global", GLOBAL)).toBe(true);
    expect(approvalKeyStatus()).toEqual({
      location: "keyring",
      keyringAvailable: true,
      leftoverFile: false,
      detail: "in OS keyring",
    });

    // A stale file next to a keyring key is reported, not silently ignored.
    writeFileSync(keyFile(), "b".repeat(64), { mode: 0o600 });
    const status = approvalKeyStatus();
    expect(status.location).toBe("keyring");
    expect(status.leftoverFile).toBe(true);
    expect(status.detail).toContain("file-leftover");
  });
});
