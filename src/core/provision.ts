/**
 * Just-In-Time (JIT) Credential Provisioning
 *
 * Dynamically generates short-lived credentials when requested, caching them
 * until they expire.
 */

import { execFileSync, spawnSync } from "node:child_process";
import { z } from "zod";
import { checkJitHttpProvisionUrl } from "./ssrf.js";
import { withoutQringCredentials } from "./child-env.js";

const AwsStsConfigSchema = z.object({
  roleArn: z.string(),
  sessionName: z.string().optional(),
  durationSeconds: z.number().optional(),
});

const HttpJitConfigSchema = z.object({
  url: z.string(),
  method: z.string().optional(),
  valuePath: z.string().optional(),
  expiresInSeconds: z.number().optional(),
  headers: z.record(z.string(), z.string()).optional(),
  body: z.unknown().optional(),
});

export interface ProvisionResult {
  value: string;
  expiresAt: string;
}

export interface JitProvider {
  name: string;
  description: string;
  provision(configRaw: string): ProvisionResult;
}

export class ProvisionRegistry {
  private providers = new Map<string, JitProvider>();

  register(provider: JitProvider): void {
    this.providers.set(provider.name, provider);
  }

  get(name: string): JitProvider | undefined {
    return this.providers.get(name);
  }

  listProviders(): JitProvider[] {
    return [...this.providers.values()];
  }
}

// Built-in Providers

const awsStsProvider: JitProvider = {
  name: "aws-sts",
  description: "AWS STS AssumeRole (requires existing local AWS CLI credentials)",
  provision(configRaw: string): ProvisionResult {
    let raw: unknown;
    try {
      raw = JSON.parse(configRaw);
    } catch {
      throw new Error("aws-sts requires valid JSON config (e.g. {\"roleArn\":\"arn:aws:...\"})");
    }
    const parsed = AwsStsConfigSchema.safeParse(raw);
    if (!parsed.success) {
      throw new Error(`aws-sts invalid config: ${parsed.error.message}`);
    }
    const config = parsed.data;

    const roleArn = config.roleArn;
    const sessionName = config.sessionName || "q-ring-agent";
    const duration = config.durationSeconds || 3600;

    try {
      const output = execFileSync("aws", [
        "sts", "assume-role",
        "--role-arn", roleArn,
        "--role-session-name", sessionName,
        "--duration-seconds", String(duration),
        "--output", "json",
      ], { encoding: "utf8", env: withoutQringCredentials(process.env) });
      const parsed = JSON.parse(output);
      const creds = parsed.Credentials;
      
      const value = JSON.stringify({
        AWS_ACCESS_KEY_ID: creds.AccessKeyId,
        AWS_SECRET_ACCESS_KEY: creds.SecretAccessKey,
        AWS_SESSION_TOKEN: creds.SessionToken,
      });
      
      return {
        value,
        expiresAt: creds.Expiration
      };
    } catch (err) {
      throw new Error(`AWS STS provision failed: ${err instanceof Error ? err.message : String(err)}`, { cause: err });
    }
  }
};

const httpProvider: JitProvider = {
  name: "http",
  description: "Generic HTTP token endpoint using Node.js http/https",
  provision(configRaw: string): ProvisionResult {
    let raw: unknown;
    try {
      raw = JSON.parse(configRaw);
    } catch {
      throw new Error("http provider requires valid JSON config");
    }
    const parsed = HttpJitConfigSchema.safeParse(raw);
    if (!parsed.success) {
      throw new Error(`http provider invalid config: ${parsed.error.message}`);
    }
    const config = parsed.data;

    const url = config.url;
    const method = config.method || "POST";
    const valuePath = config.valuePath || "token"; // dot notation path to value
    const expiresInSeconds = config.expiresInSeconds || 3600;

    if (!url) throw new Error("http provider requires url in config");

    const ssrfBlock = checkJitHttpProvisionUrl(url);
    if (ssrfBlock) throw new Error(`SSRF blocked: ${ssrfBlock}`);

    const headers: Record<string, string> = {
      "User-Agent": "q-ring-jit/1.0",
      ...(config.headers ?? {}),
    };
    let bodyStr: string | undefined;
    if (config.body) {
      headers["Content-Type"] = "application/json";
      bodyStr = JSON.stringify(config.body);
    }

    // Pass config via environment variable to avoid code interpolation
    const scriptConfig = JSON.stringify({ url, method, headers, bodyStr });

    // Static script that reads config from env var
    const script = `
const cfg = JSON.parse(process.env.__QRING_HTTP_CFG);
const parsedUrl = new URL(cfg.url);
const http = require(parsedUrl.protocol === "https:" ? "node:https" : "node:http");
const req = http.request(cfg.url, { method: cfg.method, headers: cfg.headers, timeout: 30000 }, (res) => {
  let body = "";
  res.on("data", (chunk) => body += chunk);
  res.on("end", () => process.stdout.write(body));
});
req.on("error", (e) => { process.stderr.write(e.message); process.exit(1); });
if (cfg.bodyStr) req.write(cfg.bodyStr);
req.end();
`;

    try {
      const result = spawnSync("node", ["-e", script], {
        encoding: "utf8",
        timeout: 35000,
        env: { ...withoutQringCredentials(process.env), __QRING_HTTP_CFG: scriptConfig },
      });

      if (result.status !== 0) {
        throw new Error(result.stderr || "HTTP request failed");
      }

      const parsed = JSON.parse(result.stdout);
      let val = parsed;
      for (const key of valuePath.split(".")) {
        val = val[key];
      }
      return {
        value: String(val),
        expiresAt: new Date(Date.now() + expiresInSeconds * 1000).toISOString()
      };
    } catch (err) {
      throw new Error(`HTTP provision failed: ${err instanceof Error ? err.message : String(err)}`, { cause: err });
    }
  }
};

export const registry = new ProvisionRegistry();
registry.register(awsStsProvider);
registry.register(httpProvider);
