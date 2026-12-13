import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";

vi.mock("@napi-rs/keyring", async () => {
  const fake = await import("../helpers/fake-keyring.js");
  return { Entry: fake.FakeEntry, findCredentials: fake.findCredentials };
});

// Record what the airlock hands the HTTP transport; never dial anything.
const transportCalls: { url: URL; opts: { requestInit?: { headers?: Record<string, string> } } }[] =
  [];
vi.mock("@modelcontextprotocol/sdk/client/streamableHttp.js", () => ({
  StreamableHTTPClientTransport: class {
    constructor(url: URL, opts: { requestInit?: { headers?: Record<string, string> } }) {
      transportCalls.push({ url, opts });
    }
  },
}));

vi.mock("@modelcontextprotocol/sdk/client/index.js", () => ({
  Client: class {
    connect = vi.fn(async () => {});
    close = vi.fn(async () => {});
  },
}));

import { resetFakeKeyring } from "../helpers/fake-keyring.js";
import { setSecret } from "../../core/keyring.js";
import { queryAudit } from "../../core/observer.js";
import {
  assertAuthTransportAllowed,
  connectDownstream,
  isLoopbackHostname,
  wrapSessionLabel,
  wrapUrlOrigin,
} from "../../core/wrap.js";

const REFUSED = /refusing to send a bearer token over plain http to example\.com/;

beforeEach(() => {
  resetFakeKeyring();
  transportCalls.length = 0;
  vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("assertAuthTransportAllowed", () => {
  it("allows https to any host", () => {
    expect(assertAuthTransportAllowed("https://example.com/mcp", {}, true, false)).toEqual({
      insecure: false,
      origin: "https://example.com",
    });
  });

  it.each([
    "http://localhost:3000/mcp",
    "http://127.0.0.1/mcp",
    "http://127.8.9.10/x",
    "http://[::1]:8080/mcp",
  ])("allows plain http to loopback %s", (url) => {
    expect(assertAuthTransportAllowed(url, {}, true, false).insecure).toBe(false);
  });

  it("refuses --auth-secret over plain http to a remote host", () => {
    expect(() => assertAuthTransportAllowed("http://example.com/mcp", {}, true, false)).toThrow(
      REFUSED,
    );
  });

  it("refuses an Authorization header over plain http, any casing", () => {
    for (const name of ["Authorization", "authorization", "AUTHORIZATION"]) {
      expect(() =>
        assertAuthTransportAllowed("http://example.com/mcp", { [name]: "Bearer x" }, false, false),
      ).toThrow(REFUSED);
    }
  });

  it("does not treat a 127.-prefixed DNS name as loopback", () => {
    expect(() =>
      assertAuthTransportAllowed("http://127.0.0.1.example.com/mcp", {}, true, false),
    ).toThrow(/refusing/);
  });

  it("lets plain http through without credentials", () => {
    expect(
      assertAuthTransportAllowed("http://example.com/mcp", { "X-Trace": "1" }, false, false)
        .insecure,
    ).toBe(false);
  });

  it("flags the insecure send when --allow-insecure-auth is set", () => {
    expect(
      assertAuthTransportAllowed("http://example.com:8080/mcp?token=1", {}, true, true),
    ).toEqual({ insecure: true, origin: "http://example.com:8080" });
  });

  it("rejects an unparseable URL", () => {
    expect(() => assertAuthTransportAllowed("not a url", {}, true, false)).toThrow(
      /--url is not a valid URL/,
    );
  });
});

describe("isLoopbackHostname", () => {
  it("matches the loopback spellings the URL parser produces", () => {
    expect(isLoopbackHostname(new URL("http://127.1/").hostname)).toBe(true);
    expect(isLoopbackHostname(new URL("http://LOCALHOST/").hostname)).toBe(true);
    expect(isLoopbackHostname(new URL("http://[::1]/").hostname)).toBe(true);
    expect(isLoopbackHostname("::1")).toBe(true);
    expect(isLoopbackHostname("example.com")).toBe(false);
    expect(isLoopbackHostname("10.0.0.1")).toBe(false);
  });
});

describe("connectDownstream --url", () => {
  it("refuses before reading the secret or building a transport", async () => {
    setSecret("REMOTE_TOKEN", "tok-123", { source: "cli" });
    await expect(
      connectDownstream({ url: "http://example.com/mcp", authSecret: "REMOTE_TOKEN" }),
    ).rejects.toThrow(REFUSED);
    expect(transportCalls).toHaveLength(0);
    expect(queryAudit({ action: "read", key: "REMOTE_TOKEN" })).toHaveLength(0);
  });

  it("refuses an explicit Authorization header over plain http", async () => {
    await expect(
      connectDownstream({ url: "http://example.com/mcp", headers: ["authorization:Bearer x"] }),
    ).rejects.toThrow(REFUSED);
    expect(transportCalls).toHaveLength(0);
  });

  it("sends the bearer over https", async () => {
    setSecret("REMOTE_TOKEN", "tok-123", { source: "cli" });
    await connectDownstream({ url: "https://example.com/mcp", authSecret: "REMOTE_TOKEN" });
    expect(transportCalls).toHaveLength(1);
    expect(transportCalls[0].opts.requestInit?.headers).toEqual({
      Authorization: "Bearer tok-123",
    });
  });

  it("keeps a single Authorization header when --auth-secret and --header both set it", async () => {
    setSecret("REMOTE_TOKEN", "tok-123", { source: "cli" });
    await connectDownstream({
      url: "https://example.com/mcp",
      authSecret: "REMOTE_TOKEN",
      headers: ["authorization: Bearer other"],
    });
    expect(transportCalls[0].opts.requestInit?.headers).toEqual({
      Authorization: "Bearer tok-123",
    });
  });

  it("with --allow-insecure-auth connects and audits only the origin", async () => {
    setSecret("REMOTE_TOKEN", "tok-123", { source: "cli" });
    await connectDownstream(
      {
        url: "http://user:pw@example.com/private/path?token=abc",
        authSecret: "REMOTE_TOKEN",
        allowInsecureAuth: true,
      },
      "corr-1",
    );
    expect(transportCalls).toHaveLength(1);
    const events = queryAudit({ action: "wrap" }).filter((e) =>
      e.detail?.startsWith("insecure auth allowed"),
    );
    expect(events).toHaveLength(1);
    expect(events[0].detail).toBe("insecure auth allowed: http://example.com");
    expect(events[0].correlationId).toBe("corr-1");
    expect(console.error).toHaveBeenCalledWith(expect.stringContaining("http://example.com"));
    const all = JSON.stringify(queryAudit());
    for (const leak of ["user:pw", "private", "token=abc", "tok-123"]) {
      expect(all).not.toContain(leak);
    }
  });

  it("writes no insecure-auth event for loopback", async () => {
    setSecret("REMOTE_TOKEN", "tok-123", { source: "cli" });
    await connectDownstream(
      { url: "http://127.0.0.1:9000/mcp", authSecret: "REMOTE_TOKEN" },
      "corr-loopback",
    );
    expect(transportCalls).toHaveLength(1);
    expect(queryAudit({ action: "wrap", correlationId: "corr-loopback" })).toHaveLength(0);
  });

  it.each([
    ["LF in the value", "X-Test: a\nInjected: b"],
    ["CR in the value", "X-Test: a\rb"],
    ["CRLF in the name", "X-\r\nTest: a"],
  ])("refuses a header with %s", async (_label, header) => {
    await expect(
      connectDownstream({ url: "https://example.com/mcp", headers: [header] }),
    ).rejects.toThrow(/must not contain CR or LF/);
    expect(transportCalls).toHaveLength(0);
  });

  it.each([":value", "  : value", "no-colon"])(
    "refuses a header without a name: %s",
    async (header) => {
      await expect(
        connectDownstream({ url: "https://example.com/mcp", headers: [header] }),
      ).rejects.toThrow(/--header expects "Name: value"/);
    },
  );
});

describe("wrapSessionLabel", () => {
  it("uses the URL origin, never userinfo, path or query", () => {
    const label = wrapSessionLabel({ url: "https://user:pw@host.example/path?token=1" });
    expect(label).toBe("https://host.example");
  });

  it("keeps an explicit --label and the command line", () => {
    expect(wrapSessionLabel({ url: "https://h/x?token=1", label: "mine" })).toBe("mine");
    expect(wrapSessionLabel({ command: "npx", args: ["some-server", "--x"] })).toBe(
      "npx some-server --x",
    );
  });

  it("wrapUrlOrigin keeps the port and survives garbage", () => {
    expect(wrapUrlOrigin("http://h.example:8443/a?b=c")).toBe("http://h.example:8443");
    expect(wrapUrlOrigin("::::")).toBe("(unparseable URL)");
  });
});
