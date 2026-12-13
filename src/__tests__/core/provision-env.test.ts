import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";

interface SpawnCall {
  file: string;
  args: readonly string[];
  env: Record<string, string | undefined> | undefined;
}

const calls: SpawnCall[] = [];

vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  return {
    ...actual,
    spawnSync: vi.fn(
      (file: string, args: readonly string[], opts: { env?: Record<string, string> }) => {
        calls.push({ file, args, env: opts?.env });
        return {
          status: 0,
          stdout: '{"token":"jit-value"}',
          stderr: "",
          pid: 0,
          output: [],
          signal: null,
        };
      },
    ),
    execFileSync: vi.fn(
      (file: string, args: readonly string[], opts: { env?: Record<string, string> }) => {
        calls.push({ file, args, env: opts?.env });
        return JSON.stringify({
          Credentials: {
            AccessKeyId: "AKIA-test",
            SecretAccessKey: "sts-secret",
            SessionToken: "sts-session",
            Expiration: "2099-01-01T00:00:00Z",
          },
        });
      },
    ),
  };
});

// The URL guard does sync DNS; the env is what is under test here.
vi.mock("../../core/ssrf.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../core/ssrf.js")>();
  return { ...actual, checkJitHttpProvisionUrl: () => null };
});

const { registry } = await import("../../core/provision.js");

let savedFile: string | undefined;
let savedMemory: string | undefined;

beforeEach(() => {
  calls.length = 0;
  savedFile = process.env.QRING_FILE_PASSPHRASE;
  savedMemory = process.env.QRING_MEMORY_PASSPHRASE;
  process.env.QRING_FILE_PASSPHRASE = "test-master-key";
  process.env.QRING_MEMORY_PASSPHRASE = "test-memory-key";
});

afterEach(() => {
  if (savedFile === undefined) delete process.env.QRING_FILE_PASSPHRASE;
  else process.env.QRING_FILE_PASSPHRASE = savedFile;
  if (savedMemory === undefined) delete process.env.QRING_MEMORY_PASSPHRASE;
  else process.env.QRING_MEMORY_PASSPHRASE = savedMemory;
});

describe("JIT provider child environment", () => {
  it("http provider spawns its helper without q-ring master keys", () => {
    const result = registry
      .get("http")!
      .provision(JSON.stringify({ url: "https://example.invalid/token" }));

    expect(result.value).toBe("jit-value");
    expect(calls).toHaveLength(1);
    const env = calls[0].env!;
    expect(env).toBeDefined();
    expect(env.QRING_FILE_PASSPHRASE).toBeUndefined();
    expect(env.QRING_MEMORY_PASSPHRASE).toBeUndefined();
    expect(JSON.parse(env.__QRING_HTTP_CFG!).url).toBe("https://example.invalid/token");
    expect(env.PATH).toBe(process.env.PATH);
  });

  it("aws-sts provider runs the aws CLI without q-ring master keys", () => {
    const result = registry
      .get("aws-sts")!
      .provision(JSON.stringify({ roleArn: "arn:aws:iam::123456789012:role/test" }));

    expect(JSON.parse(result.value).AWS_SESSION_TOKEN).toBe("sts-session");
    expect(calls).toHaveLength(1);
    expect(calls[0].file).toBe("aws");
    const env = calls[0].env!;
    expect(env).toBeDefined();
    expect(env.QRING_FILE_PASSPHRASE).toBeUndefined();
    expect(env.QRING_MEMORY_PASSPHRASE).toBeUndefined();
    expect(env.PATH).toBe(process.env.PATH);
  });
});
