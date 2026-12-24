# Agentic Control Plane: OpenClaw Plugin

Checks every OpenClaw tool call against your Agentic Control Plane rules before it runs, and logs it. That covers `read`, `write`, `exec`, `web_search` and all custom tools. Calls are logged to your ACP workspace, and the plugin needs a workspace key.

**Connected workspace required.** The shared installer skips OpenClaw in `--local` mode. If you already have the plugin, [verify a call](#verify-your-first-call) before reinstalling.

## One-command install

```bash
curl -sf https://agenticcontrolplane.com/install-openclaw.sh | bash
```

This installs the plugin, opens your browser to sign up or log in, provisions your workspace, and activates the hook. You land on your audit log dashboard.

Or install manually:

```bash
openclaw plugins install @agenticcontrolplane/openclaw
```

The main installer (`curl -sf https://agenticcontrolplane.com/install.sh | bash`) also installs this plugin when it finds `openclaw` on your machine.

## Verify your first call

Ask OpenClaw to use `read` on a non-sensitive project file. In [Activity → Calls](https://cloud.agenticcontrolplane.com/activity), look for the new call and its policy decision in the workspace you connected. If the file was read but no decision appears, check that the plugin is enabled and has its workspace key.

## How it works

The plugin registers a `before_tool_call` hook that fires before every tool execution:

1. The hook sends the tool name and input to ACP's governance API.
2. ACP evaluates the safety floor and your policies (agent tier, tool rules, rate limits, content scanning).
3. It returns `allow`, `ask` or `deny`.
4. All calls are logged to your workspace's audit trail.

## When you are asked

OpenClaw shows an approval prompt for an `ask` only when all three are true: you started the turn yourself (by typing a message), the call carries the agent id `main` (a call with no agent id is not asked), and your OpenClaw build supports plugin approvals. Subagent runs are never treated as a person, even when `main` started them. The prompt shows ACP's own text first and offers only "allow once" and "deny". If nobody answers within 2 minutes, the call is blocked.

In every other case the call is blocked, not asked. That includes scheduled turns (cron and heartbeat), memory turns, calls from named agents, and OpenClaw builds without approval prompts. The block message says why and includes ACP's text with its console link. Approve the call in the ACP console, then run it again.

If ACP is unreachable, calls from the `main` agent proceed with an UNGOVERNED warning. Calls from named agents (the subagent tier) are blocked until ACP answers. On a machine that has never had an answer from ACP, all calls proceed while ACP is unreachable, with a "not protected yet" notice (at most every 10 minutes), unless you chose to fail closed (`ACP_FAIL_MODE=closed`, or `closed` in `~/.acp/failmode`). If hooks are switched off, nothing is checked.

"Never had an answer" means that `~/.acp/first-contact` does not exist. The plugin writes that file on the first answer. If it is deleted, the machine counts as never connected again once OpenClaw restarts. If named agents must never run unchecked, for example on a fleet, set `ACP_FAIL_MODE=closed` in the environment that starts OpenClaw, and do not let agents write to `~/.acp`.

## What you get

- **Audit logs:** every tool call with identity, arguments, timestamps and decisions.
- **Policy enforcement:** allow, ask or deny by agent tier, tool name and argument patterns.
- **Rate limits and budgets:** cap tool calls per minute, per month, or by cost.
- **Content scanning:** detect PII in tool inputs, optionally block or redact.
- **Team management:** multiple members, roles and workspace-level controls.

## Dashboard

After setup, your dashboard is at:

- **Activity**: `https://cloud.agenticcontrolplane.com/activity`
- **Policies**: `https://cloud.agenticcontrolplane.com/policies`
- **Team**: `https://cloud.agenticcontrolplane.com/team`

## Agent tier mapping

OpenClaw agent IDs map to ACP governance tiers:

| Agent ID | ACP Tier | Default policy |
|---|---|---|
| `main` | Interactive | Permissive; the primary user agent |
| Named agents (e.g. `ops`, `dev`) | Subagent | Moderate; spawned for tasks |

## Pause / disable

```bash
# Pause governance (keep credentials)
mv ~/.acp/credentials ~/.acp/credentials.paused

# Resume
mv ~/.acp/credentials.paused ~/.acp/credentials

# Fully remove
rm -rf ~/.acp
openclaw plugins uninstall @agenticcontrolplane/openclaw
```

## Proxies and company certificates

If your network sends HTTPS through a proxy, ACP uses it. It reads `HTTPS_PROXY` (and `NO_PROXY`) first, then the proxy the installer saved in `~/.acp/network.json`. Only `http://` proxy addresses are supported; an `https://` proxy address is ignored, as if no proxy were set. If your company inspects HTTPS with its own certificate, set `NODE_EXTRA_CA_CERTS` to that certificate file, or let the installer save it. Node reads `NODE_EXTRA_CA_CERTS` itself when it starts; the hook reads that file itself only when the installer has also saved a certificate file in `~/.acp/network.json`, and then trusts both. If the proxy refuses the connection or cannot be reached, ACP tries once directly. With none of these set, nothing changes.

## Support

- Site: https://agenticcontrolplane.com
- Issues: https://github.com/agentic-control-plane/openclaw-acp-plugin/issues
