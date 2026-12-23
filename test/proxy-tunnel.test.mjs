// The governance call (checkAcpGovernance) reaching ACP through a proxy and a
// company CA configured in ~/.acp/network.json, with the tier posture on
// failures unchanged. Plus source checks: the only call to ACP goes through
// acpFetch, and the network modules are never imported statically.
// Run with: npm test (builds src/ first, then node --test test/)
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { CERT, NO_CERT_REASON, startBlockedDirect, startConnectProxy, startTlsGateway } from "./_net-stubs.mjs";

const { checkAcpGovernance } = await import("../dist/govern.js");

const NEEDS_CERT = { skip: CERT ? false : NO_CERT_REASON };
const SRC = join(dirname(fileURLToPath(import.meta.url)), "..", "src");

const DEFAULT_REPLY = () => ({ status: 200, json: { decision: "allow" } });
let reply = DEFAULT_REPLY;

const proxy = await startConnectProxy();
const gw = CERT ? await startTlsGateway((req, body) => reply(req, body)) : null;
after(() => {
  proxy.close();
  gw?.close();
});

// Restored key by key (never `process.env = snapshot`: os.homedir() reads the
// real environment, which a wholesale reassignment would detach).
const MANAGED_ENV_KEYS = ["HOME", "ACP_API_BASE", "ACP_BEARER_TOKEN", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"];

/** Runs one governance check with HOME holding `.acp/network.json` = `network` (none when undefined). */
async function govern(network, base = gw?.base, agentTier = "background") {
  const saved = Object.fromEntries(MANAGED_ENV_KEYS.map((k) => [k, process.env[k]]));
  const home = mkdtempSync(join(tmpdir(), "acp-tunnel-home-"));
  mkdirSync(join(home, ".acp"), { recursive: true });
  // A machine that has had an answer from ACP before: the ordinary outage posture.
  writeFileSync(join(home, ".acp", "first-contact"), '{"at":"2026-01-01T00:00:00.000Z","client":"test/0"}\n');
  if (network !== undefined) writeFileSync(join(home, ".acp", "network.json"), JSON.stringify(network));
  for (const k of ["HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"]) delete process.env[k];
  process.env.HOME = home;
  process.env.ACP_API_BASE = base;
  process.env.ACP_BEARER_TOKEN = "gsk_test";
  try {
    return await checkAcpGovernance({
      toolName: "Bash",
      toolInput: "echo hi",
      agentId: "sub",
      sessionKey: "s",
      agentTier,
    });
  } finally {
    for (const k of MANAGED_ENV_KEYS) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
  }
}

test("a. proxy and caFile: the governance call goes through the proxy and is allowed", NEEDS_CERT, async () => {
  const connectsBefore = proxy.connects.length;
  const seenBefore = gw.seen.length;
  const result = await govern({ proxy: proxy.url, caFile: CERT });
  assert.equal(result.allowed, true);
  assert.equal(result.decision, "allow");
  const connects = proxy.connects.slice(connectsBefore);
  assert.equal(connects.length, 1);
  assert.equal(connects[0].target, `localhost:${gw.port}`);
  const seen = gw.seen.slice(seenBefore);
  assert.equal(seen.length, 1);
  assert.equal(seen[0].method, "POST");
  assert.equal(seen[0].url, "/govern/tool-use");
  assert.equal(seen[0].headers.authorization, "Bearer gsk_test");
});

test("b. a deny through the proxy is the gateway's deny", NEEDS_CERT, async () => {
  reply = () => ({ status: 200, json: { decision: "deny", reason: "blast radius" } });
  try {
    const result = await govern({ proxy: proxy.url, caFile: CERT });
    assert.equal(result.allowed, false);
    assert.equal(result.decision, "deny");
    assert.equal(result.reason, "blast radius");
  } finally {
    reply = DEFAULT_REPLY;
  }
});

const proxyWithAuth = () => proxy.url.replace("http://", "http://pxuser:pxsecret@");

test("c. a proxy refusal (407, 403): the governance call goes direct once and is allowed", NEEDS_CERT, async () => {
  for (const status of [407, 403]) {
    const connectsBefore = proxy.connects.length;
    const seenBefore = gw.seen.length;
    proxy.status = status;
    let result;
    try {
      result = await govern({ proxy: proxyWithAuth(), caFile: CERT });
    } finally {
      proxy.status = 200;
    }
    assert.equal(result.allowed, true, result.reason);
    assert.equal(result.decision, "allow");
    assert.equal(proxy.connects.length - connectsBefore, 1);
    assert.equal(gw.seen.length - seenBefore, 1);
  }
});

test("c2. a refusal with no direct route: the outage posture, never the key", NEEDS_CERT, async () => {
  const srv = createServer();
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const { port } = srv.address();
  await new Promise((r) => srv.close(r));
  proxy.status = 407;
  let background, interactive;
  try {
    background = await govern({ proxy: proxyWithAuth(), caFile: CERT }, `https://localhost:${port}`);
    interactive = await govern({ proxy: proxyWithAuth(), caFile: CERT }, `https://localhost:${port}`, "interactive");
  } finally {
    proxy.status = 200;
  }
  // Unattended: blocked, as for any outage.
  assert.equal(background.allowed, false);
  assert.equal(background.decision, "acp-network-error");
  // Interactive: proceeds, as for any outage.
  assert.equal(interactive.allowed, true);
  assert.equal(interactive.decision, "acp-network-error");
  for (const result of [background, interactive]) {
    assert.ok(result.reason.includes("refused the connection (HTTP 407)"), result.reason);
    assert.ok(result.reason.includes("direct connection also failed"), result.reason);
    assert.doesNotMatch(result.reason, /key|rejected/i);
    for (const s of ["pxuser", "pxsecret", "gsk_test", "Basic"]) assert.equal(result.reason.includes(s), false, s);
  }
});

test("c3. proxy refused, and ACP rejects the key on the direct attempt: the key-rejected outcome", NEEDS_CERT, async () => {
  reply = () => ({ status: 401, json: { ok: false, reason: "unauthenticated" } });
  proxy.status = 407;
  let result;
  try {
    result = await govern({ proxy: proxy.url, caFile: CERT });
  } finally {
    proxy.status = 200;
    reply = DEFAULT_REPLY;
  }
  assert.equal(result.allowed, false);
  assert.equal(result.decision, "acp-key-rejected");
  assert.match(result.reason, /Key rejected \(HTTP 401\)/);
});

for (const status of [401, 403]) {
  test(`c4. proxy refused, and a ${status} block page on the direct attempt: the outage posture, not a rejected key`, NEEDS_CERT, async () => {
    reply = () => ({ status, raw: "<html>Blocked by your network administrator</html>", type: "text/html" });
    proxy.status = 407;
    let result;
    try {
      result = await govern({ proxy: proxyWithAuth(), caFile: CERT });
    } finally {
      proxy.status = 200;
      reply = DEFAULT_REPLY;
    }
    assert.equal(result.allowed, false);
    assert.equal(result.decision, "acp-network-error");
    assert.match(result.reason, /unreachable/);
    assert.ok(result.reason.includes(`direct connection got HTTP ${status} that is not from ACP`), result.reason);
    assert.doesNotMatch(result.reason, /Key rejected/);
    for (const s of ["pxuser", "pxsecret", "gsk_test", "Basic"]) assert.equal(result.reason.includes(s), false, s);
  });
}

test("c5. through a working proxy (the normal path), a 401 without ACP's body is still the key-rejected outcome, as before", NEEDS_CERT, async () => {
  reply = () => ({ status: 401, raw: "", type: "text/plain" });
  const connectsBefore = proxy.connects.length;
  let result;
  try {
    result = await govern({ proxy: proxy.url, caFile: CERT });
  } finally {
    reply = DEFAULT_REPLY;
  }
  assert.equal(result.decision, "acp-key-rejected");
  assert.match(result.reason, /Key rejected \(HTTP 401\)/);
  assert.equal(proxy.connects.length - connectsBefore, 1, "the check went through the proxy");
});

test("c6. the governance call passes its 4 s timeout as the budget: a proxy answering after 1.5 s is used", { ...NEEDS_CERT, timeout: 20000 }, async () => {
  const blocked = await startBlockedDirect();
  const connectsBefore = proxy.connects.length;
  proxy.delayMs = 1500;
  proxy.upstreamPort = gw.port;
  let result;
  try {
    result = await govern({ proxy: proxy.url, caFile: CERT }, `https://localhost:${blocked.port}`);
  } finally {
    proxy.delayMs = 0;
    proxy.upstreamPort = null;
    blocked.close();
  }
  assert.equal(result.allowed, true, result.reason);
  assert.equal(result.decision, "allow");
  assert.equal(proxy.connects.length - connectsBefore, 1);
  assert.equal(blocked.connections, 0, "nothing went direct");
});

test("d. caFile only: allowed, and the proxy is not used", NEEDS_CERT, async () => {
  const connectsBefore = proxy.connects.length;
  const result = await govern({ proxy: null, caFile: CERT });
  assert.equal(result.allowed, true);
  assert.equal(result.decision, "allow");
  assert.equal(proxy.connects.length, connectsBefore);
});

test("e. no network.json: the bare fetch, which does not trust the stub, reads as an ordinary network error", NEEDS_CERT, async () => {
  const result = await govern(undefined);
  assert.equal(result.allowed, false);
  assert.equal(result.decision, "acp-network-error");
  assert.ok(result.reason.includes("network error"), result.reason);
});

test("f. nothing configured: a platform fetch error whose text looks like a tunnel message still reads as network error", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    throw new Error("request to https://govern.example.invalid/govern/tool-use failed, reason: getaddrinfo ENOTFOUND");
  };
  try {
    const result = await govern(undefined, "https://govern.example.invalid");
    assert.equal(result.allowed, false);
    assert.equal(result.decision, "acp-network-error");
    assert.equal(result.reason.includes("request to"), false, result.reason);
    assert.ok(result.reason.includes("network error"), result.reason);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("no bare fetch( call is left in govern.ts, plugin.ts or credentials.ts", () => {
  for (const file of ["govern.ts", "plugin.ts", "credentials.ts"]) {
    const text = readFileSync(join(SRC, file), "utf8");
    assert.doesNotMatch(text, /(^|[^\w$])fetch\s*\(/m, `${file} calls fetch( directly`);
  }
});

test("tunnel error messages in net.ts carry an error code, never an error's free text", () => {
  const text = readFileSync(join(SRC, "net.ts"), "utf8");
  // Re-using an AcpNetError's own message is fine; interpolating any other
  // error's message into a new one is not.
  assert.doesNotMatch(text, /\$\{[^}]*\.message\b/, "net.ts puts an error's message into a tunnel error");
});

test("no file under src/ imports http, https, tls or net statically", () => {
  const files = readdirSync(SRC).filter((f) => f.endsWith(".ts"));
  assert.ok(files.includes("net.ts"));
  const mod = `["'](?:node:)?(?:http|https|tls|net)["']`;
  const patterns = [
    new RegExp(`^\\s*import\\s[^;]*?\\bfrom\\s*${mod}`, "m"),
    new RegExp(`^\\s*import\\s*${mod}`, "m"),
    new RegExp(`^\\s*export\\s[^;]*?\\bfrom\\s*${mod}`, "m"),
    new RegExp(`\\brequire\\s*\\(\\s*${mod}\\s*\\)`),
  ];
  for (const file of files) {
    const text = readFileSync(join(SRC, file), "utf8");
    for (const re of patterns) assert.doesNotMatch(text, re, `${file} imports a network module statically`);
  }
});
