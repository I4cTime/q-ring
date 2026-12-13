import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mkdtempSync, rmSync, writeFileSync, symlinkSync, realpathSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { resolveCommandTarget, MAX_UNWRAP_DEPTH } from "../../core/exec.js";

// A fake PATH: no real binaries are found, nothing is spawned.
let root: string;
let bin: string;
let env: NodeJS.ProcessEnv;

function exe(name: string): string {
  const p = join(bin, name);
  writeFileSync(p, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
  return p;
}

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "qring-exec-resolve-"));
  bin = join(root, "bin");
  mkdirSync(bin);
  exe("curl");
  symlinkSync(join(bin, "curl"), join(bin, "safe-tool"));
  exe("python3.12");
  symlinkSync(join(bin, "python3.12"), join(bin, "python3"));
  exe("busybox");
  symlinkSync(join(bin, "busybox"), join(bin, "ls"));
  symlinkSync(join(bin, "busybox"), join(bin, "sh"));
  // Version-manager shims dispatch on argv[0] too (mise: shims/node -> mise).
  exe("mise");
  symlinkSync(join(bin, "mise"), join(bin, "node"));
  // Not executable: execvp skips it, so the lookup must too.
  writeFileSync(join(bin, "not-exec"), "data", { mode: 0o644 });
  env = { PATH: bin };
});

afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

describe("resolveCommandTarget", () => {
  it("resolves a symlink found on PATH to the real binary's basename", () => {
    const t = resolveCommandTarget("safe-tool", [], env);
    expect(t.basename).toBe("curl");
    expect(t.realPath).toBe(realpathSync(join(bin, "curl")));
    expect(t.unwrapped).toEqual([]);
  });

  it("resolves a symlink given by path", () => {
    expect(resolveCommandTarget(join(bin, "safe-tool"), [], {}).basename).toBe("curl");
  });

  it("follows a versioned symlink (python3 -> python3.12)", () => {
    expect(resolveCommandTarget("python3", ["-c", "1"], env).basename).toBe("python3.12");
  });

  it("unwraps env options and assignments", () => {
    const t = resolveCommandTarget("env", ["-u", "X", "FOO=1", "python3", "x"], env);
    expect(t.basename).toBe("python3.12");
    expect(t.unwrapped).toEqual(["env"]);
    expect(
      resolveCommandTarget("/usr/bin/env", ["-i", "--unset=Y", "safe-tool"], env).basename,
    ).toBe("curl");
    expect(resolveCommandTarget("env", ["-C", "/", "--", "safe-tool"], env).basename).toBe("curl");
  });

  it("looks the command up on a PATH that env itself sets", () => {
    const t = resolveCommandTarget("env", [`PATH=${bin}`, "safe-tool"], { PATH: "/nonexistent" });
    expect(t.basename).toBe("curl");
  });

  it("uses the last PATH= assignment, as env(1) does", () => {
    const decoy = join(root, "decoy");
    const evil = join(root, "evil");
    mkdirSync(decoy);
    mkdirSync(evil);
    writeFileSync(join(decoy, "tool"), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    writeFileSync(join(evil, "tool"), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    const t = resolveCommandTarget("env", [`PATH=${decoy}`, `PATH=${evil}`, "tool"], {
      PATH: "/nonexistent",
    });
    expect(t.realPath).toBe(realpathSync(join(evil, "tool")));
  });

  it("flags env -S / --split-string in every spelling", () => {
    for (const args of [
      ["-S", "python3 -c 1"],
      ["-Spython3 -c 1"],
      ["-iS", "python3"],
      ["--split-string=python3 -c 1"],
      ["--split-string", "python3"],
    ]) {
      const t = resolveCommandTarget("env", args, env);
      expect(t.splitString).toBe(true);
      expect(t.basename).toBe("env");
    }
  });

  it("treats the busybox argument as the applet", () => {
    const t = resolveCommandTarget("busybox", ["sh", "-c", "id"], env);
    expect(t.basename).toBe("sh");
    expect(t.unwrapped).toEqual(["busybox"]);
    expect(resolveCommandTarget("busybox", ["--list"], env).basename).toBe("busybox");
  });

  it("names the applet when a multi-call binary is reached through a symlink", () => {
    expect(resolveCommandTarget("ls", [], env).basename).toBe("ls");
    expect(resolveCommandTarget("sh", [], env).basename).toBe("sh");
    expect(resolveCommandTarget("node", ["-e", "1"], env).basename).toBe("node");
  });

  it("unwraps timeout options and the duration", () => {
    const t = resolveCommandTarget("timeout", ["-k", "5", "10s", "node", "x"], env);
    expect(t.basename).toBe("node");
    expect(t.unwrapped).toEqual(["timeout"]);
    expect(
      resolveCommandTarget("timeout", ["--signal=KILL", "-k5", "10", "safe-tool"], env).basename,
    ).toBe("curl");
  });

  it("unwraps nice and nohup in a chain", () => {
    const t = resolveCommandTarget("nice", ["-n", "5", "nohup", "perl"], env);
    expect(t.basename).toBe("perl");
    expect(t.unwrapped).toEqual(["nice", "nohup"]);
    expect(resolveCommandTarget("nice", ["-10", "safe-tool"], env).basename).toBe("curl");
  });

  it("keeps the raw basename of a binary that is not on disk", () => {
    const t = resolveCommandTarget("/nope/missing-tool", ["x"], env);
    expect(t.basename).toBe("missing-tool");
    expect(t.realPath).toBeUndefined();
    expect(resolveCommandTarget("missing-tool", [], env).basename).toBe("missing-tool");
  });

  // Windows has no execute mode bit: any regular file on PATH counts there.
  it.skipIf(process.platform === "win32")("skips a PATH match that is not executable", () => {
    const t = resolveCommandTarget("not-exec", [], env);
    expect(t.basename).toBe("not-exec");
    expect(t.realPath).toBeUndefined();
  });

  it("strips a Windows .exe suffix and lower-cases", () => {
    expect(resolveCommandTarget("C:\\Python312\\Python.EXE", [], env).basename).toBe("python");
  });

  it("caps unwrapping depth", () => {
    expect(MAX_UNWRAP_DEPTH).toBe(4);
    const deep = resolveCommandTarget("env", ["env", "env", "env", "env", "sh"], env);
    expect(deep.depthExceeded).toBe(true);
    expect(deep.basename).toBe("env");
    expect(deep.unwrapped).toHaveLength(MAX_UNWRAP_DEPTH);
    const four = resolveCommandTarget("env", ["env", "env", "env", "sh"], env);
    expect(four.depthExceeded).toBeUndefined();
    expect(four.basename).toBe("sh");
  });

  it("returns the wrapper itself when it has nothing to run", () => {
    expect(resolveCommandTarget("env", [], env).basename).toBe("env");
    expect(resolveCommandTarget("env", ["FOO=1"], env).basename).toBe("env");
    expect(resolveCommandTarget("timeout", ["5"], env).basename).toBe("timeout");
  });

  it("never throws on odd input", () => {
    expect(resolveCommandTarget("", [], env).basename).toBe("");
    expect(() => resolveCommandTarget("\0weird", ["\0"], env)).not.toThrow();
    expect(() => resolveCommandTarget("env", ["-u"], env)).not.toThrow();
    expect(() => resolveCommandTarget("timeout", ["-k"], env)).not.toThrow();
    expect(resolveCommandTarget("x", [], {}).basename).toBe("x");
  });
});
