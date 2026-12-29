// The real approval-support probe, run against stub hosts and never through
// __testing.approvalSupportOverride. Older hosts export
// PluginApprovalResolutions from openclaw/plugin-sdk/plugin-runtime; newer
// ones (seen on 2026.12.19) do not, and are recognised by api.runtime.version.
// The stubs model the host: they do not prove what a real host exposes.
import { test } from "node:test";
import assert from "node:assert/strict";
import Module, { createRequire } from "node:module";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

const home = mkdtempSync(join(tmpdir(), "acp-openclaw-probe-"));
mkdirSync(join(home, ".acp"), { recursive: true });
writeFileSync(join(home, ".acp", "credentials"), "test-token\n");
process.env.HOME = home;

// Loaded with require so that the plugin's own require() calls go through
// Module._load, where the stub SDK is served.
const pluginModule = createRequire(import.meta.url)("../dist/plugin.js");
const plugin = pluginModule.default;

const SDK_RUNTIME = "openclaw/plugin-sdk/plugin-runtime";
const RESOLUTIONS = {
  ALLOW_ONCE: "allow-once",
  ALLOW_ALWAYS: "allow-always",
  DENY: "deny",
  TIMEOUT: "timeout",
  CANCELLED: "cancelled",
};
const OLD_SDK = { PluginApprovalResolutions: RESOLUTIONS };
const CURRENT_SDK = {};

// sdk undefined: the SDK module cannot be resolved.
async function askOn({ sdk, api = {}, decision = "ask" }) {
  assert.equal(pluginModule.__testing.approvalSupportOverride, undefined);
  let handler;
  const hostApi = { on: (_hook, fn) => { handler = fn; } };
  Object.defineProperties(hostApi, Object.getOwnPropertyDescriptors(api));
  plugin.register(hostApi);

  const originalLoad = Module._load;
  const originalFetch = globalThis.fetch;
  let body;
  let sdkLoads = 0;
  Module._load = function (request, ...rest) {
    if (request !== SDK_RUNTIME) return originalLoad.call(this, request, ...rest);
    sdkLoads += 1;
    if (sdk === undefined) throw new Error(`Cannot find module '${SDK_RUNTIME}'`);
    return sdk;
  };
  globalThis.fetch = async (_url, init) => {
    body = JSON.parse(init.body);
    return new Response(JSON.stringify({ decision, reason: "needs approval" }), { status: 200 });
  };
  try {
    const result = await handler(
      { toolName: "Bash", params: { command: "echo hi" } },
      { agentId: "main", sessionKey: "s1", trigger: "user" }
    );
    assert.ok(sdkLoads > 0, "the real probe did not run");
    return { result, body };
  } finally {
    Module._load = originalLoad;
    globalThis.fetch = originalFetch;
  }
}

const runtime = (version) => ({ runtime: { version } });

const PROMPTS = [
  ["an old host with the export and no readable version", { sdk: OLD_SDK }],
  ["an old host with the export and its version", { sdk: OLD_SDK, api: runtime("2026.4.5") }],
  ["a current host without the export", { sdk: CURRENT_SDK, api: runtime("2026.12.19") }],
  ["a current host whose SDK module does not resolve", { sdk: undefined, api: runtime("2026.12.19") }],
  ["the floor version without the export", { sdk: CURRENT_SDK, api: runtime("2026.4.5") }],
  ["a later pre-release without the export", { sdk: CURRENT_SDK, api: runtime("2026.12.19-beta.1") }],
  ["a later year with a lower month", { sdk: CURRENT_SDK, api: runtime("2027.1.2") }],
];

for (const [label, host] of PROMPTS) {
  for (const decision of ["ask", "step_up"]) {
    test(`${decision} on ${label} opens a prompt and claims a person`, async () => {
      const { result, body } = await askOn({ ...host, decision });
      assert.deepEqual(Object.keys(result), ["requireApproval"]);
      assert.equal(body.attended.claim, true);
      assert.deepEqual(body.capabilities, ["native_ask"]);
    });
  }
}

const throwingRuntime = {
  get runtime() {
    throw new Error("runtime not available");
  },
};

const BLOCKS = [
  ["no version", {}],
  ["a runtime that throws", throwingRuntime],
  ["version \"unknown\"", runtime("unknown")],
  ["an empty version", runtime("")],
  ["a version that is not a string", runtime(2026)],
  ["a version with trailing text", runtime("2026.12.19 or so")],
  ["a version below the floor", runtime("2026.4.4")],
  ["an earlier year with a higher month", runtime("2025.12.30")],
  ["a pre-release of the floor", runtime("2026.4.5-beta.1")],
  // api.version is the plugin's own version, never the host's.
  ["only the plugin's own version", { version: "2026.12.19" }],
];

for (const [label, api] of BLOCKS) {
  test(`ask on a host without the export and with ${label} blocks, never requireApproval`, async () => {
    const { result, body } = await askOn({ sdk: CURRENT_SDK, api });
    assert.equal(result.block, true);
    assert.equal(result.requireApproval, undefined);
    assert.match(result.blockReason, /no approval prompt/);
    assert.match(result.blockReason, /needs approval/);
    assert.equal(body.attended.claim, false);
    assert.equal(body.capabilities, undefined);
  });
}
