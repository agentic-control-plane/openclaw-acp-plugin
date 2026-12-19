// The network route for calls to ACP (src/net.ts): through an HTTP CONNECT
// proxy and/or trusting an extra CA file when one is configured, and the bare
// platform fetch, untouched, when nothing is.
// Run with: npm test (builds src/ first, then node --test test/)
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CERT, NO_CERT_REASON, startConnectProxy, startTlsGateway } from "./_net-stubs.mjs";

const { parseProxy, noProxyMatch, readNetworkFile, resolveNetwork, routeFor, acpFetch, AcpNetError } = await import("../dist/net.js");

const NEEDS_CERT = { skip: CERT ? false : NO_CERT_REASON };

const DEFAULT_REPLY = () => ({ status: 200, json: { decision: "allow" }, headers: { "x-acp-test": "through" } });
let reply = DEFAULT_REPLY;

// The CONNECT proxy is plain HTTP and always available; the TLS gateway
// needs the generated certificate.
const proxy = await startConnectProxy();
const gw = CERT ? await startTlsGateway((req, body) => reply(req, body)) : null;
after(() => {
  proxy.close();
  gw?.close();
});

const makeInit = () => ({
  method: "POST",
  headers: { Authorization: "Bearer gsk_test", "Content-Type": "application/json" },
  body: JSON.stringify({ a: "é" }),
});

/** A fresh ~/.acp stand-in; `config` (when given) is written as network.json. */
function netDir(config) {
  const dir = mkdtempSync(join(tmpdir(), "acp-net-dir-"));
  if (config !== undefined) writeFileSync(join(dir, "network.json"), JSON.stringify(config));
  return dir;
}

async function withReply(fn, run) {
  reply = fn;
  try {
    return await run();
  } finally {
    reply = DEFAULT_REPLY;
  }
}

test("1. proxy and caFile from network.json: tunnelled through CONNECT, request and response intact", NEEDS_CERT, async () => {
  const connectsBefore = proxy.connects.length;
  const seenBefore = gw.seen.length;
  const init = makeInit();
  const res = await acpFetch(`${gw.base}/govern/tool-use?x=1&y=two`, init, {
    env: {},
    dir: netDir({ proxy: proxy.url, caFile: CERT, source: "test", writtenAt: new Date().toISOString() }),
  });
  assert.equal(res.status, 200);
  assert.ok(res.ok);
  assert.equal(res.headers.get("x-acp-test"), "through");
  const json = await res.json();
  assert.equal(json.decision, "allow");

  const connects = proxy.connects.slice(connectsBefore);
  assert.equal(connects.length, 1);
  assert.equal(connects[0].target, `localhost:${gw.port}`);
  assert.equal(connects[0].auth, undefined);

  assert.equal(gw.seen.length, seenBefore + 1);
  const seen = gw.seen.at(-1);
  assert.equal(seen.method, "POST");
  assert.equal(seen.url, "/govern/tool-use?x=1&y=two");
  assert.equal(seen.headers.authorization, "Bearer gsk_test");
  assert.deepEqual(Buffer.from(seen.body, "utf8"), Buffer.from(init.body, "utf8"));
  assert.equal(seen.headers["content-length"], String(Buffer.byteLength(init.body)));
});

test("2. HTTPS_PROXY wins over the file, its userinfo becomes Proxy-Authorization, and a 4xx is a response", NEEDS_CERT, async () => {
  const connectsBefore = proxy.connects.length;
  const res = await withReply(
    () => ({ status: 429, json: { decision: "deny" } }),
    () =>
      acpFetch(`${gw.base}/govern/tool-use`, makeInit(), {
        env: { HTTPS_PROXY: `http://us%40er:p%3Ass@127.0.0.1:${proxy.port}` },
        // The file's proxy has nothing listening: had it been used, the
        // request would have gone direct and the stub proxy seen nothing.
        dir: netDir({ proxy: "http://127.0.0.1:1", caFile: CERT }),
      }),
  );
  const connects = proxy.connects.slice(connectsBefore);
  assert.equal(connects.length, 1);
  assert.equal(connects[0].auth, `Basic ${Buffer.from("us@er:p:ss").toString("base64")}`);
  assert.equal(res.status, 429);
  assert.equal(res.ok, false);
  assert.deepEqual(await res.json(), { decision: "deny" });
});

test("3. NO_PROXY skips the proxy and still trusts caFile", NEEDS_CERT, async () => {
  const connectsBefore = proxy.connects.length;
  const res = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), {
    env: { NO_PROXY: "example.com, localhost" },
    dir: netDir({ proxy: proxy.url, caFile: CERT }),
  });
  assert.equal(res.status, 200);
  assert.equal((await res.json()).decision, "allow");
  assert.equal(proxy.connects.length, connectsBefore);
});

/** A loopback port with nothing listening on it. */
async function closedPort() {
  const srv = createServer();
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const { port } = srv.address();
  await new Promise((r) => srv.close(r));
  return port;
}

/** proxy.url with throwaway credentials in it. */
const proxyWithAuth = () => proxy.url.replace("http://", "http://pxuser:pxsecret@");

test("4. a proxy that refuses (407, 403) is tried once, then the request goes direct", NEEDS_CERT, async () => {
  for (const status of [407, 403]) {
    const connectsBefore = proxy.connects.length;
    const seenBefore = gw.seen.length;
    proxy.status = status;
    try {
      const res = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), {
        env: {},
        dir: netDir({ proxy: proxyWithAuth(), caFile: CERT }),
      });
      assert.equal(res.status, 200);
      assert.equal((await res.json()).decision, "allow");
    } finally {
      proxy.status = 200;
    }
    assert.equal(proxy.connects.length - connectsBefore, 1);
    assert.equal(gw.seen.length - seenBefore, 1);
  }
});

test("4b. a refusal with no direct route names both hops, and no credentials", NEEDS_CERT, async () => {
  const base = `https://localhost:${await closedPort()}`;
  proxy.status = 407;
  try {
    await assert.rejects(
      acpFetch(`${base}/govern/tool-use`, makeInit(), {
        env: {},
        dir: netDir({ proxy: proxyWithAuth(), caFile: CERT }),
      }),
      (err) => {
        assert.ok(err instanceof AcpNetError);
        assert.match(
          err.message,
          /^proxy 127\.0\.0\.1:\d+ refused the connection \(HTTP 407\); direct connection also failed \(secure connection to localhost failed \(ECONNREFUSED\)\)$/,
        );
        for (const s of ["pxuser", "pxsecret", "gsk_test", "Basic"]) assert.equal(err.message.includes(s), false, s);
        return true;
      },
    );
  } finally {
    proxy.status = 200;
  }
});

test("4c. a refusal and no caFile: the bare fetch goes direct with the same url and init", async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  const sentinel = new Response("{}", { status: 200 });
  globalThis.fetch = async (...args) => {
    calls.push(args);
    return sentinel;
  };
  proxy.status = 403;
  try {
    const url = "https://govern.example.invalid/govern/tool-use";
    const init = makeInit();
    const res = await acpFetch(url, init, { env: {}, dir: netDir({ proxy: proxy.url, caFile: null }) });
    assert.equal(res, sentinel);
    assert.equal(calls.length, 1);
    assert.equal(calls[0][0], url);
    assert.equal(calls[0][1], init);
  } finally {
    proxy.status = 200;
    globalThis.fetch = originalFetch;
  }
});

test("5. a proxy that cannot be reached at all: the request goes direct", NEEDS_CERT, async () => {
  const res = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), {
    env: {},
    dir: netDir({ proxy: "http://127.0.0.1:1", caFile: CERT }),
  });
  assert.equal(res.status, 200);
  assert.equal((await res.json()).decision, "allow");
});

test("6. init.signal aborting a request rejects with an AbortError", NEEDS_CERT, async () => {
  await withReply(
    () => null,
    async () => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 150);
      try {
        await assert.rejects(
          acpFetch(`${gw.base}/govern/tool-use`, { ...makeInit(), signal: controller.signal }, {
            env: {},
            dir: netDir({ proxy: proxy.url, caFile: CERT }),
          }),
          (err) => {
            assert.equal(err.name, "AbortError");
            return true;
          },
        );
      } finally {
        clearTimeout(timer);
      }
    },
  );
});

test("7. without caFile the self-signed gateway certificate is refused", NEEDS_CERT, async () => {
  await assert.rejects(
    acpFetch(`${gw.base}/govern/tool-use`, makeInit(), {
      env: {},
      dir: netDir({ proxy: proxy.url, caFile: null }),
    }),
    (err) => {
      assert.match(
        err.message,
        /secure connection to localhost failed \((DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|UNABLE_TO_VERIFY_LEAF_SIGNATURE)\)/,
      );
      return true;
    },
  );
});

test("8. nothing configured is today's path: the bare fetch with the same url and init", async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  const sentinel = new Response("{}", { status: 200 });
  globalThis.fetch = async (...args) => {
    calls.push(args);
    return sentinel;
  };
  try {
    // (a) No env, no network.json, an https:// URL.
    const emptyDir = netDir();
    const url = "https://govern.example.invalid/govern/tool-use";
    const init = makeInit();
    const res = await acpFetch(url, init, { env: {}, dir: emptyDir });
    assert.equal(res, sentinel);
    assert.equal(calls.length, 1);
    assert.equal(calls[0][0], url);
    assert.equal(calls[0][1], init);
    assert.equal(routeFor(url, resolveNetwork({}, emptyDir)), null);

    // (b) A proxy is set but the URL is plain http://: never routed.
    const connectsBefore = proxy.connects.length;
    const httpUrl = "http://127.0.0.1:9/govern/tool-use";
    const httpInit = makeInit();
    await acpFetch(httpUrl, httpInit, { env: { HTTPS_PROXY: proxy.url }, dir: emptyDir });
    assert.equal(calls.length, 2);
    assert.equal(calls[1][0], httpUrl);
    assert.equal(calls[1][1], httpInit);
    assert.equal(proxy.connects.length, connectsBefore);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("11. proxy unreachable and no caFile: the bare fetch goes direct with the same url and init", async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  const sentinel = new Response("{}", { status: 200 });
  let fail = null;
  globalThis.fetch = async (...args) => {
    calls.push(args);
    if (fail) throw fail;
    return sentinel;
  };
  try {
    // Nothing listens on port 1: the CONNECT fails at once.
    const dir = netDir({ proxy: "http://u:secret@127.0.0.1:1", caFile: null });
    const url = "https://govern.example.invalid/govern/tool-use";
    const init = makeInit();
    const res = await acpFetch(url, init, { env: {}, dir });
    assert.equal(res, sentinel);
    assert.equal(calls.length, 1);
    assert.equal(calls[0][0], url);
    assert.equal(calls[0][1], init);

    // The direct attempt fails too: both hops are named, by code only. (The
    // 2xx above came from the direct route, so this call skips the proxy;
    // the failure ends the skip, and the calls below ask the proxy again.)
    fail = Object.assign(new TypeError("fetch failed: https://govern.example.invalid free text"), {
      cause: { code: "ENOTFOUND" },
    });
    await assert.rejects(acpFetch(url, makeInit(), { env: {}, dir }), (err) => {
      assert.ok(err instanceof AcpNetError);
      assert.match(err.message, /^proxy 127\.0\.0\.1:1 failed recently and is skipped; direct connection also failed \(ENOTFOUND\)$/);
      assert.equal(err.message.includes("secret"), false);
      return true;
    });

    // Something that is not an error code is never copied into the message.
    fail = Object.assign(new Error("free text"), { cause: { code: "token secret leaked here" } });
    await assert.rejects(acpFetch(url, makeInit(), { env: {}, dir }), (err) => {
      assert.ok(err instanceof AcpNetError);
      assert.match(err.message, /^proxy 127\.0\.0\.1:1 unreachable \(\w+\); direct connection also failed \(error\)$/);
      assert.equal(err.message.includes("secret"), false);
      return true;
    });

    // An abort on the direct attempt stays an AbortError.
    fail = Object.assign(new Error("aborted"), { name: "AbortError" });
    await assert.rejects(acpFetch(url, makeInit(), { env: {}, dir }), (err) => {
      assert.equal(err.name, "AbortError");
      return true;
    });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("12. errors from the bare fetch on the unconfigured path are passed on untouched, never as AcpNetError", async () => {
  const originalFetch = globalThis.fetch;
  const thrown = new Error("request to https://govern.example.invalid/ failed, reason: x");
  globalThis.fetch = async () => {
    throw thrown;
  };
  try {
    await assert.rejects(acpFetch("https://govern.example.invalid/", makeInit(), { env: {}, dir: netDir() }), (err) => {
      assert.equal(err, thrown);
      assert.equal(err instanceof AcpNetError, false);
      return true;
    });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

/** A FIFO in a fresh directory, or null where mkfifo is not available. */
function makeFifo() {
  if (process.platform === "win32") return null;
  const p = join(mkdtempSync(join(tmpdir(), "acp-net-fifo-")), "ca.pem");
  try {
    execFileSync("mkfifo", [p], { stdio: "ignore" });
    return p;
  } catch {
    return null;
  }
}
const FIFO = makeFifo();
const NEEDS_FIFO = { skip: !CERT ? NO_CERT_REASON : FIFO ? false : "mkfifo is not available" };

const SELF_SIGNED = /secure connection to localhost failed \((DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|UNABLE_TO_VERIFY_LEAF_SIGNATURE)\)/;

test("13. a FIFO as caFile or NODE_EXTRA_CA_CERTS is skipped at once, never read", NEEDS_FIFO, async () => {
  // caFile is a FIFO: no extra CA, so the self-signed gateway is refused, promptly.
  let started = Date.now();
  await assert.rejects(
    acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir: netDir({ proxy: null, caFile: FIFO }) }),
    (err) => {
      assert.match(err.message, SELF_SIGNED);
      return true;
    },
  );
  assert.ok(Date.now() - started < 1000, `took ${Date.now() - started} ms`);

  // NODE_EXTRA_CA_CERTS is a FIFO: skipped, and caFile is still trusted.
  started = Date.now();
  const res = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), {
    env: { NODE_EXTRA_CA_CERTS: FIFO },
    dir: netDir({ proxy: null, caFile: CERT }),
  });
  assert.equal(res.status, 200);
  assert.ok(Date.now() - started < 1000, `took ${Date.now() - started} ms`);
});

test("14. an oversized caFile or a directory as caFile adds no CA and does not throw", NEEDS_CERT, async () => {
  const dir = mkdtempSync(join(tmpdir(), "acp-net-ca-"));
  const big = join(dir, "big.pem");
  writeFileSync(big, readFileSync(CERT, "utf8") + "\n".repeat(4 * 1024 * 1024 + 1));
  const asDir = join(dir, "ca-dir");
  mkdirSync(asDir);
  for (const caFile of [big, asDir]) {
    await assert.rejects(
      acpFetch(`${gw.base}/govern/tool-use`, makeInit(), { env: {}, dir: netDir({ proxy: null, caFile }) }),
      (err) => {
        assert.ok(err instanceof AcpNetError);
        assert.match(err.message, SELF_SIGNED);
        return true;
      },
    );
  }
  // An oversized NODE_EXTRA_CA_CERTS is skipped the same way; caFile still works.
  const res = await acpFetch(`${gw.base}/govern/tool-use`, makeInit(), {
    env: { NODE_EXTRA_CA_CERTS: big },
    dir: netDir({ proxy: null, caFile: CERT }),
  });
  assert.equal(res.status, 200);
});

test("15. an aborted signal rejects at once and opens no connection", NEEDS_CERT, async () => {
  const connectsBefore = proxy.connects.length;
  const seenBefore = gw.seen.length;
  const opts = () => ({ env: {}, dir: netDir({ proxy: proxy.url, caFile: CERT }) });

  // Already aborted before the call.
  const pre = new AbortController();
  pre.abort();
  await assert.rejects(acpFetch(`${gw.base}/govern/tool-use`, { ...makeInit(), signal: pre.signal }, opts()), (err) => {
    assert.equal(err.name, "AbortError");
    return true;
  });

  // Aborted while the network modules load (right after the call returns).
  const mid = new AbortController();
  const pending = acpFetch(`${gw.base}/govern/tool-use`, { ...makeInit(), signal: mid.signal }, opts());
  mid.abort();
  await assert.rejects(pending, (err) => {
    assert.equal(err.name, "AbortError");
    return true;
  });

  assert.equal(proxy.connects.length, connectsBefore);
  assert.equal(gw.seen.length, seenBefore);
});

test("16. an https:// proxy is ignored exactly as if no proxy were set", async () => {
  const emptyDir = netDir();
  const url = "https://govern.example.invalid/govern/tool-use";
  assert.equal(resolveNetwork({ HTTPS_PROXY: "https://u:secret@proxy.corp:3128" }, emptyDir).proxy, null);
  assert.equal(routeFor(url, resolveNetwork({ HTTPS_PROXY: "https://proxy.corp:3128" }, emptyDir)), null);
  const fromFile = netDir({ proxy: "https://proxy.corp:3128", caFile: null });
  assert.equal(routeFor(url, resolveNetwork({}, fromFile)), null);

  const originalFetch = globalThis.fetch;
  const calls = [];
  const sentinel = new Response("{}", { status: 200 });
  globalThis.fetch = async (...args) => {
    calls.push(args);
    return sentinel;
  };
  try {
    const init = makeInit();
    const res = await acpFetch(url, init, { env: { HTTPS_PROXY: "https://proxy.corp:3128" }, dir: fromFile });
    assert.equal(res, sentinel);
    assert.equal(calls.length, 1);
    assert.equal(calls[0][0], url);
    assert.equal(calls[0][1], init);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("9. a 204 from the gateway is a 204 response", NEEDS_CERT, async () => {
  const res = await withReply(
    () => ({ status: 204 }),
    () =>
      acpFetch(`${gw.base}/govern/tool-use`, makeInit(), {
        env: {},
        dir: netDir({ proxy: proxy.url, caFile: CERT }),
      }),
  );
  assert.equal(res.status, 204);
});

test("10. units: parseProxy, noProxyMatch, readNetworkFile", () => {
  assert.equal(parseProxy("https://p:1"), null);
  assert.equal(parseProxy("socks5://p:1"), null);
  assert.equal(parseProxy(""), null);
  assert.deepEqual(parseProxy("proxy.corp:8080"), { host: "proxy.corp", port: 8080, auth: null, label: "proxy.corp:8080" });
  const withAuth = parseProxy("http://u:secret@proxy.corp:3128");
  assert.equal(withAuth.label, "proxy.corp:3128");
  assert.equal(withAuth.label.includes("secret"), false);

  assert.equal(noProxyMatch("govern.agenticcontrolplane.com", 443, ".agenticcontrolplane.com"), true);
  assert.equal(noProxyMatch("govern.agenticcontrolplane.com", 443, "agenticcontrolplane.com:8443"), false);
  assert.equal(noProxyMatch("govern.agenticcontrolplane.com", 443, "*"), true);
  assert.equal(noProxyMatch("notagenticcontrolplane.com", 443, "agenticcontrolplane.com"), false);

  const none = { proxy: null, caFile: null };
  // Missing file.
  assert.deepEqual(readNetworkFile(netDir()), none);
  // Bad JSON.
  const bad = netDir();
  writeFileSync(join(bad, "network.json"), "{not json");
  assert.deepEqual(readNetworkFile(bad), none);
  // network.json is a symlink (even to a valid file).
  const elsewhere = netDir({ proxy: "http://proxy.corp:8080", caFile: "/etc/ssl/corp.pem" });
  const linked = netDir();
  symlinkSync(join(elsewhere, "network.json"), join(linked, "network.json"));
  assert.deepEqual(readNetworkFile(linked), none);
  // A relative caFile is dropped; the proxy is kept.
  assert.deepEqual(readNetworkFile(netDir({ proxy: "http://proxy.corp:8080", caFile: "certs/corp.pem" })), {
    proxy: "http://proxy.corp:8080",
    caFile: null,
  });
});
