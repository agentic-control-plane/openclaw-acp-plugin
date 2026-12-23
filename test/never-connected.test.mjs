// A machine that has never had an answer from ACP (no ~/.acp/first-contact)
// proceeds on every tier when ACP cannot be reached, with a rate-limited
// notice and a lapse.log line. After the first verdict the ordinary fail
// posture applies.
// Run with: npm test (builds src/ first, then node --test test/)
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";

const { checkAcpGovernance, claimNotProtectedNotice, markFirstContact, neverConnected, notProtectedMessage, PLUGIN_VERSION } =
  await import("../dist/govern.js");
const pluginModule = await import("../dist/plugin.js");
const plugin = pluginModule.default.default ?? pluginModule.default;

let reply = { status: 200, json: { decision: "allow" } };
const stub = createServer((req, res) => {
  req.resume();
  req.on("end", () => {
    res.writeHead(reply.status, { "Content-Type": "application/json", Connection: "close" });
    res.end(reply.raw ?? JSON.stringify(reply.json));
  });
});
const listen = (server) => new Promise((r) => server.listen(0, "127.0.0.1", () => r(server.address().port)));
const STUB = `http://127.0.0.1:${await listen(stub)}`;
after(() => stub.close());

// A port that was just closed: connections are refused at once.
const closing = createServer();
const UNREACHABLE = `http://127.0.0.1:${await listen(closing)}`;
await new Promise((r) => closing.close(r));

const UNREACHABLE_DETAIL = "ACP gateway unreachable (network error: ECONNREFUSED)";

// Restored key by key (never `process.env = snapshot`: os.homedir() reads the
// real environment, which a wholesale reassignment would detach).
const MANAGED_ENV_KEYS = ["HOME", "ACP_API_BASE", "ACP_BEARER_TOKEN", "ACP_FAIL_MODE"];

async function withEnv(env, fn) {
  const saved = Object.fromEntries(MANAGED_ENV_KEYS.map((k) => [k, process.env[k]]));
  for (const k of MANAGED_ENV_KEYS) {
    if (env[k] === undefined) delete process.env[k];
    else process.env[k] = env[k];
  }
  try {
    return await fn();
  } finally {
    for (const k of MANAGED_ENV_KEYS) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
  }
}

function govern(home, base, { env = {}, agentTier = "background" } = {}) {
  return withEnv({ HOME: home, ACP_API_BASE: base, ACP_BEARER_TOKEN: "gsk_test", ...env }, () =>
    checkAcpGovernance({ toolName: "Bash", toolInput: "echo hi", agentId: "sub", sessionKey: "s", agentTier })
  );
}

const newHome = () => mkdtempSync(join(tmpdir(), "acp-never-"));
const acp = (home, ...parts) => join(home, ".acp", ...parts);
const firstContact = (home) => acp(home, "first-contact");

function connectedHome() {
  const home = newHome();
  mkdirSync(acp(home), { recursive: true });
  writeFileSync(firstContact(home), '{"at":"2026-01-01T00:00:00.000Z","client":"test/0"}\n');
  return home;
}

const lapses = (home) =>
  readFileSync(acp(home, "lapse.log"), "utf8").trim().split("\n").map((line) => JSON.parse(line));

test("1-3. never connected and unreachable: proceeds, logs every call, shows the notice once per 10 minutes", async () => {
  const home = newHome();

  const first = await govern(home, UNREACHABLE);
  assert.equal(first.allowed, true);
  assert.equal(first.decision, "acp-never-connected");
  assert.equal(first.ungoverned, true);
  assert.match(first.reason, /This machine isn't protected yet/);
  assert.equal(`[ACP] ${first.reason}`, notProtectedMessage(UNREACHABLE_DETAIL));
  assert.match(readFileSync(acp(home, "lapse.log"), "utf8"), /"posture":"never-connected"/);
  assert.equal(lapses(home).length, 1);
  assert.equal(existsSync(firstContact(home)), false);

  const second = await govern(home, UNREACHABLE);
  assert.equal(second.allowed, true);
  assert.notEqual(second.ungoverned, true);
  assert.equal(lapses(home).length, 2);

  writeFileSync(acp(home, "notices", "not-protected"), new Date(Date.now() - 11 * 60 * 1000).toISOString());
  const third = await govern(home, UNREACHABLE);
  assert.equal(third.allowed, true);
  assert.equal(third.ungoverned, true);
  assert.match(third.reason, /This machine isn't protected yet/);
});

test("4. first-contact present and unreachable: the unattended tier is blocked", async () => {
  const home = connectedHome();
  const result = await govern(home, UNREACHABLE);
  assert.equal(result.allowed, false);
  assert.equal(result.decision, "acp-network-error");
  // The outage message is the ordinary one, without the notice's error code.
  assert.equal(
    result.reason,
    'ACP gateway unreachable (network error) — blocked (fail-closed for "background" tier; unattended agents never run ungoverned).',
  );
  const interactive = await govern(home, UNREACHABLE, { agentTier: "interactive" });
  assert.equal(
    interactive.reason,
    "ACP gateway unreachable (network error) — this call ran UNGOVERNED (no policy check, no audit record).",
  );
});

test("5. the first verdict writes first-contact once, and ends the never-connected state", async () => {
  const home = newHome();
  reply = { status: 200, json: { decision: "allow" } };
  assert.equal((await govern(home, STUB)).allowed, true);
  const written = readFileSync(firstContact(home), "utf8");
  assert.match(written, /^[^\n]+\n$/);
  const record = JSON.parse(written);
  assert.deepEqual(Object.keys(record), ["at", "client"]);
  assert.equal(new Date(record.at).toISOString(), record.at);
  assert.equal(record.client, `openclaw-acp-plugin/${PLUGIN_VERSION}`);

  assert.equal((await govern(home, UNREACHABLE)).allowed, false);

  assert.equal((await govern(home, STUB)).allowed, true);
  assert.equal(readFileSync(firstContact(home), "utf8"), written);
});

for (const decision of ["deny", "ask", "step_up"]) {
  test(`5b. a ${decision} verdict also counts as the first answer, and still does not proceed`, async () => {
    const home = newHome();
    reply = { status: 200, json: { decision } };
    const result = await govern(home, STUB);
    assert.equal(result.allowed, false);
    assert.equal(result.decision, decision);
    assert.equal(existsSync(firstContact(home)), true);
  });
}

test("5c. a verdict counts for the running process even when first-contact is not on disk", async () => {
  reply = { status: 200, json: { decision: "allow" } };

  // ~/.acp is a dangling link, so nothing can be written under it.
  const unwritable = newHome();
  symlinkSync(join(unwritable, "missing", "dir"), acp(unwritable));
  assert.equal((await govern(unwritable, STUB)).decision, "allow");
  assert.equal(existsSync(firstContact(unwritable)), false);
  assert.equal((await govern(unwritable, UNREACHABLE)).allowed, false);

  const removed = newHome();
  assert.equal((await govern(removed, STUB)).decision, "allow");
  rmSync(firstContact(removed));
  assert.equal((await govern(removed, UNREACHABLE)).allowed, false);
});

for (const status of [401, 403]) {
  test(`6. a rejected key (${status}) is handled the same with or without first-contact, and is not an answer`, async () => {
    reply = { status, json: { error: "invalid key" } };
    const home = newHome();
    const never = await govern(home, STUB);
    assert.equal(never.decision, "acp-key-rejected");
    assert.equal(never.allowed, false);
    assert.equal(existsSync(firstContact(home)), false);
    assert.deepEqual(await govern(connectedHome(), STUB), never);
  });
}

test("7. never connected and a 503: proceeds; with first-contact it is blocked", async () => {
  reply = { status: 503, json: { error: "unavailable" } };
  const home = newHome();
  const result = await govern(home, STUB);
  assert.equal(result.allowed, true);
  assert.equal(result.decision, "acp-never-connected");
  assert.equal(existsSync(firstContact(home)), false);

  const connected = await govern(connectedHome(), STUB);
  assert.equal(connected.allowed, false);
  assert.equal(connected.decision, "acp-http-error");
});

for (const status of [400, 402, 404, 429]) {
  test(`7b. never connected and a ${status}: the ordinary posture, same as with first-contact`, async () => {
    reply = { status, json: { error: "declined" } };
    const home = newHome();
    const result = await govern(home, STUB);
    assert.equal(result.allowed, false);
    assert.equal(result.decision, "acp-http-error");
    assert.equal(existsSync(firstContact(home)), false);
    assert.deepEqual(await govern(connectedHome(), STUB), result);
  });
}

test("7c. a 200 block page is not an answer: proceeds when never connected, blocked with first-contact or fail-closed", async () => {
  reply = { status: 200, raw: "<html><body>Blocked by your network</body></html>" };
  const home = newHome();
  const result = await govern(home, STUB);
  assert.equal(result.allowed, true);
  assert.equal(result.decision, "acp-never-connected");
  assert.equal(result.ungoverned, true);
  assert.equal(lapses(home).length, 1);
  assert.equal(existsSync(firstContact(home)), false);

  const connected = await govern(connectedHome(), STUB);
  assert.equal(connected.allowed, false);
  assert.equal(connected.decision, "acp-network-error");

  const closed = await govern(newHome(), STUB, { env: { ACP_FAIL_MODE: "closed" } });
  assert.equal(closed.allowed, false);
  assert.equal(closed.decision, "acp-network-error");
});

test("8. missing credentials: blocked with or without first-contact", async () => {
  const env = { ACP_BEARER_TOKEN: undefined };
  const never = await govern(newHome(), UNREACHABLE, { env });
  assert.equal(never.allowed, false);
  assert.equal(never.decision, "no-acp-credentials");
  assert.deepEqual(await govern(connectedHome(), UNREACHABLE, { env }), never);
});

test("9. an operator who chose to fail closed keeps that on a never-connected machine", async () => {
  const byFile = newHome();
  mkdirSync(acp(byFile), { recursive: true });
  writeFileSync(acp(byFile, "failmode"), "closed\n");
  const fromFile = await govern(byFile, UNREACHABLE);
  assert.equal(fromFile.allowed, false);
  assert.equal(fromFile.decision, "acp-network-error");

  const fromEnv = await govern(newHome(), UNREACHABLE, { env: { ACP_FAIL_MODE: "closed" } });
  assert.equal(fromEnv.allowed, false);
  assert.equal(fromEnv.decision, "acp-network-error");

  // An unknown value is ignored and the file decides.
  const unknown = await govern(byFile, UNREACHABLE, { env: { ACP_FAIL_MODE: "banana" } });
  assert.equal(unknown.allowed, false);
});

test("9b. ACP_FAIL_MODE=open does not open an unattended tier once first-contact exists", async () => {
  const result = await govern(connectedHome(), UNREACHABLE, { env: { ACP_FAIL_MODE: "open" } });
  assert.equal(result.allowed, false);
});

test("10. the interactive tier gets the same never-connected outcome", async () => {
  const result = await govern(newHome(), UNREACHABLE, { agentTier: "interactive" });
  assert.equal(result.allowed, true);
  assert.equal(result.decision, "acp-never-connected");
});

test("11. first-contact as a directory reads as connected", async () => {
  const home = newHome();
  mkdirSync(firstContact(home), { recursive: true });
  const result = await govern(home, UNREACHABLE);
  assert.equal(result.allowed, false);
  assert.equal(result.decision, "acp-network-error");
});

test("12. an unrecognized decision is blocked and is not an answer", async () => {
  const home = newHome();
  reply = { status: 200, json: { decision: "banana" } };
  const result = await govern(home, STUB);
  assert.equal(result.allowed, false);
  assert.equal(result.decision, "banana");
  assert.equal(existsSync(firstContact(home)), false);
});

test("only a clean not-found means never connected, and marking never throws", () => {
  const home = newHome();
  assert.equal(neverConnected(acp(home)), true);
  // A file where the directory should be: ENOTDIR, not ENOENT.
  writeFileSync(acp(home), "");
  assert.equal(neverConnected(acp(home)), false);
  assert.doesNotThrow(() => markFirstContact(acp(home), "test/0"));
});

test("the notice marker: a time in the future or an unwritable marker shows the notice", () => {
  const home = newHome();
  const now = Date.now();
  mkdirSync(acp(home, "notices"), { recursive: true });
  writeFileSync(acp(home, "notices", "not-protected"), new Date(now + 60 * 60 * 1000).toISOString());
  assert.equal(claimNotProtectedNotice(acp(home), now), true);
  assert.equal(claimNotProtectedNotice(acp(home), now + 1000), false);

  const blocked = newHome();
  writeFileSync(acp(blocked), "");
  assert.equal(claimNotProtectedNotice(acp(blocked), now), true);
  assert.equal(claimNotProtectedNotice(acp(blocked), now), true);
});

test("a certificate failure adds the company-proxy hint to the notice", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    throw Object.assign(new TypeError("fetch failed"), { cause: { code: "SELF_SIGNED_CERT_IN_CHAIN" } });
  };
  try {
    const result = await govern(newHome(), STUB);
    assert.match(result.reason, /network error: SELF_SIGNED_CERT_IN_CHAIN/);
    assert.match(result.reason, /a company proxy inspects HTTPS/);
  } finally {
    globalThis.fetch = originalFetch;
  }
  assert.doesNotMatch(notProtectedMessage("timed out after 4s"), /company proxy inspects/);
});

test("through the plugin hook: the user sees the notice once, with one [ACP] prefix, and the call is not blocked", async () => {
  let handler;
  plugin.register({ on: (_hook, fn) => { handler = fn; } });
  const env = { HOME: newHome(), ACP_API_BASE: UNREACHABLE, ACP_BEARER_TOKEN: "gsk_test" };
  const originalWrite = process.stderr.write;
  const run = async () => {
    let stderr = "";
    process.stderr.write = (chunk) => {
      stderr += chunk.toString();
      return true;
    };
    try {
      const result = await withEnv(env, () =>
        handler({ toolName: "Bash", params: { command: "echo hi" } }, { agentId: "ops-agent", sessionKey: "s" })
      );
      return { result, stderr };
    } finally {
      process.stderr.write = originalWrite;
    }
  };
  assert.deepEqual(await run(), { result: {}, stderr: `${notProtectedMessage(UNREACHABLE_DETAIL)}\n` });
  assert.deepEqual(await run(), { result: {}, stderr: "" });
});

test("the plugin version matches package.json and openclaw.plugin.json", () => {
  for (const file of ["package.json", "openclaw.plugin.json"]) {
    const { version } = JSON.parse(readFileSync(new URL(`../${file}`, import.meta.url), "utf8"));
    assert.equal(PLUGIN_VERSION, version, file);
  }
});
