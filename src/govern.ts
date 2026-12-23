import { appendFileSync, lstatSync, mkdirSync, readFileSync, writeFileSync } from "fs";
import { homedir } from "os";
import { join } from "path";
import { getApiBase, readToken } from "./credentials.js";
import { AcpNetError, acpFetch } from "./net.js";

export const PLUGIN_VERSION = "0.4.0";

export const KEY_REJECTED_FIX =
  "Fix: re-run the installer (curl -sf https://agenticcontrolplane.com/install.sh | bash) or create a key at https://cloud.agenticcontrolplane.com/settings/api-keys and save it: echo 'gsk_...' > ~/.acp/credentials";
export const WORKSPACE_DELETED_FIX =
  "The ACP workspace this machine was connected to has been deleted. To remove ACP from this machine: acp-uninstall (older installs without it: curl -sf https://agenticcontrolplane.com/uninstall.sh | bash). To keep using ACP, re-run the installer: curl -sf https://agenticcontrolplane.com/install.sh | bash";

const DELETED_NOTICE_WINDOW_MS = 24 * 60 * 60 * 1000;

function lapseLine(fields: Record<string, unknown>): void {
  try {
    mkdirSync(join(homedir(), ".acp"), { recursive: true });
    appendFileSync(
      join(homedir(), ".acp", "lapse.log"),
      `${JSON.stringify({ at: new Date().toISOString(), client: "openclaw-plugin", ...fields })}\n`,
    );
  } catch {
    /* the lapse log is best-effort — never block a call on it */
  }
}

// Written once, the first time the policy check gets a real answer. Shared
// with the other ACP harness plugins on this machine.
const FIRST_CONTACT_FILE = "first-contact";
const NOT_PROTECTED_NOTICE_MS = 10 * 60 * 1000;
// Directories whose first contact this process has seen. OpenClaw keeps the
// plugin loaded, so a verdict still counts here when the file could not be
// written or was removed later.
const contactedDirs = new Set<string>();

/**
 * True only when this process has had no verdict and <dir>/first-contact is
 * cleanly absent. Any other error reads as "connected".
 */
export function neverConnected(dir: string): boolean {
  if (contactedDirs.has(dir)) return false;
  try {
    lstatSync(join(dir, FIRST_CONTACT_FILE));
    return false;
  } catch (e) {
    return (e as NodeJS.ErrnoException)?.code === "ENOENT";
  }
}

/** Called when the policy check returns a verdict. Writes once; never throws; never rewrites. */
export function markFirstContact(dir: string, client: string): void {
  contactedDirs.add(dir);
  try {
    lstatSync(join(dir, FIRST_CONTACT_FILE));
    return;
  } catch (e) {
    if ((e as NodeJS.ErrnoException)?.code !== "ENOENT") return;
  }
  try {
    mkdirSync(dir, { recursive: true });
    writeFileSync(
      join(dir, FIRST_CONTACT_FILE),
      `${JSON.stringify({ at: new Date().toISOString(), client })}\n`,
      { flag: "wx" },
    );
  } catch {
    /* already there, or not writable: never touch the call path */
  }
}

/**
 * True when the not-protected notice should be shown now: at most once per 10
 * minutes per machine. Fails toward showing: an unwritable marker repeats the
 * notice, it never hides it.
 */
export function claimNotProtectedNotice(dir: string, now = Date.now()): boolean {
  const marker = join(dir, "notices", "not-protected");
  try {
    let last = 0;
    try {
      last = Date.parse(readFileSync(marker, "utf8").trim()) || 0;
    } catch {
      /* absent */
    }
    if (last <= now && now - last < NOT_PROTECTED_NOTICE_MS) return false;
    mkdirSync(join(dir, "notices"), { recursive: true });
    writeFileSync(marker, new Date(now).toISOString());
    return true;
  } catch {
    return true;
  }
}

// The operator's explicit choice to fail closed: env first, then the file.
// Used only to switch the never-connected rule off.
function operatorFailClosed(dir: string, env: NodeJS.ProcessEnv = process.env): boolean {
  const v = String(env.ACP_FAIL_MODE || "").trim().toLowerCase();
  if (v === "open" || v === "closed") return v === "closed";
  try {
    return readFileSync(join(dir, "failmode"), "utf8").trim().toLowerCase() === "closed";
  } catch {
    return false;
  }
}

export function notProtectedMessage(detail: string): string {
  const cert = /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|certificate/i.test(String(detail));
  return (
    `[ACP] This machine isn't protected yet: ACP has never been reached from here (${detail}). ` +
    "This call ran without a policy check and was not recorded. " +
    "Check that your network allows https://govern.agenticcontrolplane.com (a proxy or firewall may be blocking it), then re-run the installer. " +
    (cert
      ? "The certificate was not trusted, which usually means a company proxy inspects HTTPS: re-running the installer lets it pick up your company's certificate. "
      : "") +
    "Unchecked calls are listed in ~/.acp/lapse.log."
  );
}

// Reason text for the not-protected notice: what failed, plus the system error
// code when there is one. Tunnel errors (src/net.ts) name the failed hop and never carry
// credentials; for anything else, the platform fetch included, only the code
// is shown, never the error's free text.
function failureDetail(err: unknown, timeoutText: string, fallback = "network error"): string {
  const e = err as { name?: string; cause?: { code?: unknown } } | undefined;
  if (e?.name === "AbortError" || e?.name === "TimeoutError") return timeoutText;
  const msg = err instanceof AcpNetError ? err.message : fallback;
  const code = e?.cause?.code;
  return typeof code === "string" && /^[A-Z0-9_]+$/.test(code) && !msg.includes(code) ? `${msg}: ${code}` : msg;
}

/**
 * True the first time the workspace-deleted notice is asked for in a session,
 * false after (marker ~/.acp/notices/workspace-deleted.<session>, created with
 * the `wx` flag — shared with the other ACP harness plugins on this machine).
 * With no session id, at most once per 24h via a timestamp marker. Fails
 * toward showing: an unwritable marker repeats, never vanishes.
 */
export function firstDeletedNotice(sessionId: string | undefined, now = Date.now()): boolean {
  const dir = join(homedir(), ".acp", "notices");
  const id = String(sessionId ?? "").replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 120);
  try {
    mkdirSync(dir, { recursive: true });
    if (!id || id === "unknown") {
      const marker = join(dir, "workspace-deleted.no-session");
      let last = 0;
      try {
        last = Date.parse(readFileSync(marker, "utf8").trim()) || 0;
      } catch {
        /* absent */
      }
      if (now - last < DELETED_NOTICE_WINDOW_MS) return false;
      writeFileSync(marker, new Date(now).toISOString());
      return true;
    }
    writeFileSync(join(dir, `workspace-deleted.${id}`), new Date(now).toISOString(), { flag: "wx" });
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException)?.code !== "EEXIST";
  }
}

export type GovernResult = {
  allowed: boolean;
  decision: string;
  reason: string;
  // Set when this verdict came from an infrastructure failure (no
  // credentials, HTTP error, network error/timeout) rather than a real
  // policy answer. The caller must surface `reason` to the user regardless
  // of `allowed` — see plugin.ts.
  ungoverned?: boolean;
};

/**
 * Call ACP's governance endpoint and return a verdict.
 *
 * Policy decisions map as follows:
 *   allow              → allowed
 *   deny               → blocked, server's reason
 *   ask / step_up      → not allowed, raw server reason returned as-is.
 *                        plugin.ts decides how to surface this: OpenClaw's
 *                        requireApproval primitive when a person can be
 *                        asked (attended claim true), otherwise a hard block
 *                        telling the human to approve in the ACP console
 *                        and re-run.
 *   anything else       → blocked (unrecognized/missing decision — a verdict
 *                        this client can't interpret must never fall open)
 *
 * Infrastructure failures (no credentials / non-2xx / network error) fail
 * open on the interactive tier only — an ACP outage must not freeze a
 * session with a human watching it. Unattended tiers (subagent, background,
 * api) have nobody to notice a silent lapse, so they fail closed instead.
 * Every failure path is loud either way (`ungoverned: true` + a reason the
 * caller must surface) — fail-open is never fail-open-silent.
 *
 * A machine that has never had a verdict from ACP (no ~/.acp/first-contact)
 * proceeds on every tier when ACP cannot be reached or answers with a 5xx,
 * with a "not protected yet" notice at most every 10 minutes and a lapse.log
 * line per call. Any other HTTP error keeps the posture above. The first
 * verdict ends the never-connected state, and an operator's explicit
 * fail-closed choice switches it off.
 */
export async function checkAcpGovernance(opts: {
  toolName: string;
  toolInput: string;
  agentId: string;
  sessionKey?: string;
  agentTier?: string;
  // Whether a person can be asked on this call, as computed by plugin.ts:
  // the host supports plugin approvals AND the turn was started by a user
  // AND the agent is interactive. `mode` is the turn's trigger ("user",
  // "cron" ...) or "none". Sent only on the PreToolUse call. When the claim
  // is true, the plugin renders a native approval prompt on "ask". Absent
  // means nothing is sent.
  attended?: { claim: boolean; mode?: string };
}): Promise<GovernResult> {
  const tier = opts.agentTier || "interactive";
  const failsOpen = tier === "interactive";

  function outage(code: string, detail: string): GovernResult {
    if (failsOpen) {
      return {
        allowed: true,
        decision: code,
        reason: `${detail} — this call ran UNGOVERNED (no policy check, no audit record).`,
        ungoverned: true,
      };
    }
    return {
      allowed: false,
      decision: code,
      reason: `${detail} — blocked (fail-closed for "${tier}" tier; unattended agents never run ungoverned).`,
      ungoverned: true,
    };
  }

  // The gateway could not be reached or answered with a 5xx, or the body of a
  // 200 could not be read as an answer (a captive portal or proxy block page).
  // Missing credentials, a rejected key and other 4xx answers never come here.
  // `noticeDetail` is the text for the never-connected notice and its lapse
  // line; the ordinary outage message uses `detail`.
  function unreachable(code: string, detail: string, noticeDetail = detail): GovernResult {
    const dir = join(homedir(), ".acp");
    if (!operatorFailClosed(dir) && neverConnected(dir)) {
      lapseLine({ kind: "UNGOVERNED", tool: opts.toolName, tier, detail: noticeDetail, posture: "never-connected" });
      // plugin.ts adds its own "[ACP] " when it shows an ungoverned reason.
      return claimNotProtectedNotice(dir)
        ? {
            allowed: true,
            decision: "acp-never-connected",
            reason: notProtectedMessage(noticeDetail).replace(/^\[ACP\] /, ""),
            ungoverned: true,
          }
        : { allowed: true, decision: "acp-never-connected", reason: "not protected yet (notice already shown)" };
    }
    return outage(code, detail);
  }

  // A 401/403 is NOT the gateway being down — it is this machine's key being
  // revoked, mistyped, or from a deleted workspace. Reading it as "gateway
  // returned HTTP 401" left a user running ungoverned believing it was our
  // outage. Same tier posture as an outage (interactive fails open,
  // unattended stays blocked), but the message names the cause and the fix.
  // `code: "workspace_deleted"`: the owner deleted the workspace on purpose —
  // say so once per session with how to remove ACP, then proceed silently
  // (the lapse is still logged).
  // One exception, decided in src/net.ts: on the direct attempt after a proxy
  // failure, a 401/403 whose body is not ACP's (a firewall's block page)
  // arrives as a tunnel error, so it reads as unreachable.
  function keyRejected(status: number, code: string | undefined): GovernResult {
    const deleted = code === "workspace_deleted";
    const fix = deleted ? WORKSPACE_DELETED_FIX : KEY_REJECTED_FIX;
    if (failsOpen) {
      lapseLine({ kind: "UNGOVERNED", tool: opts.toolName, tier, detail: `key rejected (HTTP ${status})` });
      if (deleted && !firstDeletedNotice(opts.sessionKey)) {
        return { allowed: true, decision: "acp-key-rejected", reason: "workspace deleted (notice already shown)" };
      }
      return {
        allowed: true,
        decision: "acp-key-rejected",
        reason: `⚠ KEY REJECTED (HTTP ${status}): the key in ~/.acp/credentials is revoked or invalid — this call proceeded UNGOVERNED and unlogged, and every call will until it is fixed. ${fix}`,
        ungoverned: true,
      };
    }
    return {
      allowed: false,
      decision: "acp-key-rejected",
      reason: `Key rejected (HTTP ${status}) — the key in ~/.acp/credentials is revoked or invalid; ${tier} tier stays blocked until it is fixed. ${fix}`,
      ungoverned: true,
    };
  }

  const token = readToken();
  if (!token) {
    return outage("no-acp-credentials", "no ACP credentials found at ~/.acp/credentials");
  }

  // One attempt, no retry: this abort timer is the whole budget, and it is
  // passed to acpFetch so a proxy gets at most half of it to answer.
  const budgetMs = 4000;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), budgetMs);

  try {
    // Read the network configuration on each call (third argument), so a
    // ~/.acp/network.json written later is picked up without a restart.
    const res = await acpFetch(`${getApiBase()}/govern/tool-use`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
        "X-GS-Client": `openclaw-acp-plugin/${PLUGIN_VERSION}`,
      },
      body: JSON.stringify({
        tool_name: opts.toolName,
        tool_input: opts.toolInput.slice(0, 2000),
        session_id: opts.sessionKey,
        agent_tier: tier,
        client: { name: "OpenClaw", version: "0.1.0" },
        // Positive claim only when plugin.ts computed one; false is a
        // positive "nobody will see a dialog" and always wins at the gateway.
        ...(opts.attended && typeof opts.attended.claim === "boolean"
          ? {
              attended: {
                claim: opts.attended.claim === true,
                source: "approval-service",
                ...(typeof opts.attended.mode === "string" ? { mode: opts.attended.mode.slice(0, 32) } : {}),
              },
              ...(opts.attended.claim === true ? { capabilities: ["native_ask"] } : {}),
            }
          : {}),
      }),
      signal: controller.signal,
    }, { env: process.env, dir: join(homedir(), ".acp"), budgetMs });

    clearTimeout(timeout);

    if (res.status === 401 || res.status === 403) {
      let code: string | undefined;
      try {
        const errBody = (await res.json()) as { code?: unknown } | null;
        if (typeof errBody?.code === "string") code = errBody.code;
      } catch {
        /* empty or non-JSON body — still a key rejection */
      }
      return keyRejected(res.status, code);
    }

    if (!res.ok) {
      // Below 500 something answered and declined (429, 402 ...): that is not
      // "never reached", so the ordinary posture applies.
      const detail = `ACP gateway returned HTTP ${res.status}`;
      return res.status >= 500 ? unreachable("acp-http-error", detail) : outage("acp-http-error", detail);
    }

    const data = (await res.json()) as {
      decision?: string;
      reason?: string;
    };

    // Only a verdict this client acts on counts as an answer from ACP.
    if (["allow", "deny", "ask", "step_up"].includes(data.decision)) {
      markFirstContact(join(homedir(), ".acp"), `openclaw-acp-plugin/${PLUGIN_VERSION}`);
    }

    switch (data.decision) {
      case "allow":
        return { allowed: true, decision: "allow", reason: data.reason || "allow" };

      case "deny":
        return { allowed: false, decision: "deny", reason: data.reason || "denied by policy" };

      case "ask":
      case "step_up":
        // Raw reason, no wording bolted on — plugin.ts composes the
        // human-facing message differently depending on whether it can
        // route this through requireApproval or has to fall back to a
        // hard block, and needs the unmodified string to detect when the
        // server already opened an ACP-side approval (reason prefixed
        // "approval-requested:" / "approval-pending:").
        return {
          allowed: false,
          decision: data.decision,
          reason: data.reason || "requires approval",
        };

      default:
        // Unrecognized or missing decision — never fall open on a verdict
        // this client doesn't understand.
        return {
          allowed: false,
          decision: data.decision ?? "undefined",
          reason: `unrecognized decision "${data.decision}" — update @agenticcontrolplane/openclaw to the latest version`,
        };
    }
  } catch (err) {
    clearTimeout(timeout);
    // Tunnel errors (src/net.ts) name the failed hop and never carry
    // credentials; anything else, the platform fetch included, stays generic.
    const detail =
      err instanceof Error && err.name === "AbortError"
        ? "timed out after 4s"
        : err instanceof AcpNetError
          ? err.message
          : "network error";
    return unreachable(
      "acp-network-error",
      `ACP gateway unreachable (${detail})`,
      `ACP gateway unreachable (${failureDetail(err, "timed out after 4s")})`,
    );
  } finally {
    clearTimeout(timeout);
  }
}
