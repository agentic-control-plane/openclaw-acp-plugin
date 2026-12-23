// Verdict-handling conformance: only an
// explicit "allow" proceeds. "ask" blocks (OpenClaw has no ask primitive —
// matches the server's fail-closed step_up wire decision), "deny" blocks,
// and UNKNOWN decision values block — a verdict this client doesn't
// understand must never fall open. Infra failures keep the documented
// fail-open posture.
// Run with: npm test  (builds, then node --test test/)
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

// Throwaway HOME with credentials so readToken() finds a token and the
// govern call actually runs (never touches the real ~/.acp).
const home = mkdtempSync(join(tmpdir(), "acp-openclaw-"));
mkdirSync(join(home, ".acp"), { recursive: true });
writeFileSync(join(home, ".acp", "credentials"), "test-token\n");
writeFileSync(join(home, ".acp", "first-contact"), '{"at":"2026-01-01T00:00:00.000Z","client":"test/0"}\n');
process.env.HOME = home;

const { checkAcpGovernance } = await import("../dist/govern.js");

function withDecision(body) {
  globalThis.fetch = async () =>
    new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
}

const CALL = { toolName: "Bash", toolInput: '{"command":"ls"}', agentId: "a1" };

test("allow proceeds", async () => {
  withDecision({ decision: "allow", reason: "allowed by policy" });
  const r = await checkAcpGovernance(CALL);
  assert.equal(r.allowed, true);
});

test("deny blocks", async () => {
  withDecision({ decision: "deny", reason: "denied by policy" });
  const r = await checkAcpGovernance(CALL);
  assert.equal(r.allowed, false);
  assert.equal(r.decision, "deny");
});

test("ask blocks with the approval reason (no ask primitive in OpenClaw)", async () => {
  withDecision({ decision: "ask", reason: "step_up by background tier policy" });
  const r = await checkAcpGovernance(CALL);
  assert.equal(r.allowed, false);
  assert.equal(r.decision, "ask");
  assert.match(r.reason, /step_up/);
});

test("unknown decision values fail closed", async () => {
  withDecision({ decision: "quarantine" });
  const r = await checkAcpGovernance(CALL);
  assert.equal(r.allowed, false);
});

test("network error keeps the documented fail-open posture", async () => {
  globalThis.fetch = async () => {
    throw new Error("ECONNREFUSED");
  };
  const r = await checkAcpGovernance(CALL);
  assert.equal(r.allowed, true);
  // The posture is unchanged; the reason is no longer an opaque slug. An
  // outage that runs a call ungoverned has to say so where a human sees it.
  assert.equal(r.ungoverned, true);
  assert.match(r.reason, /unreachable .*network error.*UNGOVERNED/);
});
