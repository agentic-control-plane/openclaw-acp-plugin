// Network route for calls to ACP.
//
// Default: the platform fetch, untouched. Only when a proxy or an extra CA
// file is configured does a request leave through the code below: an
// HTTPS-over-CONNECT tunnel built from node:http and node:tls (no
// dependencies), loaded lazily so the default path pays nothing for it.
//
// Sources, in order:
//   1. HTTPS_PROXY / https_proxy (NO_PROXY / no_proxy is honoured)
//   2. ~/.acp/network.json, written by the installer:
//      { "proxy": "http://host:port" | null, "caFile": "<abs path>" | null,
//        "source": "...", "writtenAt": "<ISO time>" }
// NODE_EXTRA_CA_CERTS is honoured by Node itself. When network.json names a
// caFile, its certificates are trusted in addition to Node's roots (and the
// NODE_EXTRA_CA_CERTS file, which Node drops once a custom list is passed).
import { readFileSync, lstatSync, statSync, openSync, fstatSync, closeSync, constants } from "fs";
import { homedir } from "os";
import { join, isAbsolute } from "path";
import type { Duplex } from "stream";

// How long the proxy gets to accept the CONNECT before the request goes
// direct instead (a laptop that left the office network still has the
// office proxy in network.json).
const NET_PROXY_CONNECT_MS = 1000;

export type NetProxy = { host: string; port: number; auth: string | null; label: string };
export type NetConfig = {
  proxy: NetProxy | null;
  noProxy: string;
  caFile: string | null;
  extraCaFile: string | null;
};
export type NetRoute = {
  proxy: NetProxy | null;
  caFile: string | null;
  extraCaFile: string | null;
  host: string;
  port: number;
  path: string;
};
type Env = Record<string, string | undefined>;
type HttpModule = typeof import("node:http");
type TlsModule = typeof import("node:tls");

// The error for a failed hop on the tunnel path. Its message names the hop
// (`label` or host, plus an error code) and never any credentials, so callers
// may show it as it is. Errors from the platform fetch are never this type.
export class AcpNetError extends Error {
  proxyUnreachable: boolean;
  proxyRefused: boolean;
  constructor(message: string, proxyUnreachable = false, proxyRefused = false) {
    super(message);
    this.name = "AcpNetError";
    this.proxyUnreachable = proxyUnreachable;
    this.proxyRefused = proxyRefused;
  }
}

// A CA file larger than this is not read: a certificate bundle is far
// smaller, and a synchronous read of a huge file would stall the hook.
const NET_CA_MAX_BYTES = 4 * 1024 * 1024;

// The file's text when it is a regular file of at most NET_CA_MAX_BYTES,
// else null. Never opens a FIFO or device, so it never blocks, never throws.
// The descriptor is opened non-blocking and checked with fstat, so the file
// that was checked is the file that is read.
function netReadCaFile(path: string): string | null {
  let fd: number | null = null;
  try {
    if (!statSync(path).isFile()) return null;
    fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > NET_CA_MAX_BYTES) return null;
    return readFileSync(fd, "utf8");
  } catch {
    return null;
  } finally {
    if (fd !== null) try { closeSync(fd); } catch { /* already closed */ }
  }
}

function netAbortError(): Error {
  const e = new Error("This operation was aborted");
  e.name = "AbortError";
  return e;
}

// Only a Node error code (e.g. ECONNREFUSED) goes into a message, never the
// error's free text.
function netErrCode(err: NodeJS.ErrnoException | undefined): string {
  const code = err?.code;
  return typeof code === "string" && /^[A-Z0-9_]+$/.test(code) ? code : "error";
}

function netBareHost(hostname: string): string {
  return String(hostname).toLowerCase().replace(/^\[|\]$/g, "");
}

// "http://user:pass@host:port" -> { host, port, auth, label }, or null when
// empty, malformed, or not an http:// proxy. `label` never carries credentials.
export function parseProxy(raw: unknown): NetProxy | null {
  if (typeof raw !== "string" || raw.trim() === "") return null;
  const text = raw.trim();
  try {
    const u = new URL(text.includes("://") ? text : `http://${text}`);
    if (u.protocol !== "http:" || !u.hostname) return null;
    const host = netBareHost(u.hostname);
    const port = Number(u.port) || 80;
    const auth = u.username
      ? "Basic " + Buffer.from(`${decodeURIComponent(u.username)}:${decodeURIComponent(u.password)}`).toString("base64")
      : null;
    return { host, port, auth, label: `${host}:${port}` };
  } catch {
    return null;
  }
}

// NO_PROXY: comma-separated; "*" matches everything; an entry matches the
// host itself and its subdomains; an optional ":port" must match too.
export function noProxyMatch(hostname: string, port: number | string, noProxy: unknown): boolean {
  if (typeof noProxy !== "string" || noProxy.trim() === "") return false;
  const host = netBareHost(hostname);
  for (const part of noProxy.split(",")) {
    let entry = part.trim().toLowerCase();
    if (!entry) continue;
    if (entry === "*") return true;
    let entryPort = "";
    const m = entry.match(/^([^:]*|\[.*\]):(\d+)$/);
    if (m) { entry = m[1]; entryPort = m[2]; }
    entry = netBareHost(entry).replace(/^\*?\./, "");
    if (!entry) continue;
    if (entryPort && entryPort !== String(port)) continue;
    if (host === entry || host.endsWith(`.${entry}`)) return true;
  }
  return false;
}

// ~/.acp/network.json -> { proxy, caFile }. Anything unexpected (missing,
// not a regular file, bad JSON, relative caFile) reads as "not configured".
export function readNetworkFile(dir: string): { proxy: string | null; caFile: string | null } {
  try {
    const p = join(dir, "network.json");
    if (!lstatSync(p).isFile()) return { proxy: null, caFile: null };
    const j = JSON.parse(readFileSync(p, "utf8"));
    if (!j || typeof j !== "object" || Array.isArray(j)) return { proxy: null, caFile: null };
    return {
      proxy: typeof j.proxy === "string" && j.proxy.trim() ? j.proxy.trim() : null,
      caFile: typeof j.caFile === "string" && isAbsolute(j.caFile) ? j.caFile : null,
    };
  } catch {
    return { proxy: null, caFile: null };
  }
}

function netPickEnv(env: Env | undefined, names: string[]): string {
  for (const n of names) {
    const v = env?.[n];
    if (typeof v === "string" && v.trim()) return v.trim();
  }
  return "";
}

// -> { proxy: {host,port,auth,label} | null, noProxy, caFile, extraCaFile }
export function resolveNetwork(env: Env = process.env, dir: string = join(homedir(), ".acp")): NetConfig {
  const file = readNetworkFile(dir);
  return {
    proxy: parseProxy(netPickEnv(env, ["HTTPS_PROXY", "https_proxy"])) ?? parseProxy(file.proxy ?? ""),
    noProxy: netPickEnv(env, ["NO_PROXY", "no_proxy"]),
    caFile: file.caFile,
    extraCaFile: netPickEnv(env, ["NODE_EXTRA_CA_CERTS"]) || null,
  };
}

// null = use the platform fetch exactly as before. Otherwise the route for
// this URL: { proxy | null, caFile | null, extraCaFile, host, port, path }.
export function routeFor(url: unknown, net: NetConfig | null | undefined): NetRoute | null {
  let u: URL;
  try { u = new URL(String(url)); } catch { return null; }
  if (u.protocol !== "https:" || !net) return null;
  const port = Number(u.port) || 443;
  const proxy = net.proxy && !noProxyMatch(u.hostname, port, net.noProxy) ? net.proxy : null;
  if (!proxy && !net.caFile) return null;
  return {
    proxy, caFile: net.caFile ?? null, extraCaFile: net.extraCaFile ?? null,
    host: netBareHost(u.hostname), port, path: `${u.pathname}${u.search}`,
  };
}

async function netLoadCa(route: NetRoute): Promise<string[] | undefined> {
  if (!route.caFile) return undefined; // Node's own trust list, NODE_EXTRA_CA_CERTS included
  const tls = await import("node:tls");
  const ca = [...tls.rootCertificates];
  for (const f of [route.extraCaFile, route.caFile]) {
    if (!f) continue;
    // Regular files of bundle size only; anything else adds nothing.
    const text = netReadCaFile(f);
    if (text !== null) ca.push(text);
  }
  return ca;
}

function netProxyConnect(http: HttpModule, route: NetRoute, signal: AbortSignal | undefined): Promise<Duplex> {
  return new Promise((resolve, reject) => {
    const target = `${route.host.includes(":") ? `[${route.host}]` : route.host}:${route.port}`;
    const req = http.request({
      host: route.proxy.host, port: route.proxy.port, method: "CONNECT", path: target, agent: false,
      headers: { Host: target, ...(route.proxy.auth ? { "Proxy-Authorization": route.proxy.auth } : {}) },
    });
    let done = false;
    const finish = (fn: (v: any) => void, v: unknown) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      fn(v);
    };
    const onAbort = () => { req.destroy(); finish(reject, netAbortError()); };
    const timer = setTimeout(() => {
      req.destroy();
      finish(reject, new AcpNetError(`proxy ${route.proxy.label} did not answer`, true));
    }, NET_PROXY_CONNECT_MS);
    signal?.addEventListener("abort", onAbort, { once: true });
    req.once("connect", (res, socket, head) => {
      if (res.statusCode < 200 || res.statusCode > 299) {
        socket.destroy();
        finish(reject, new AcpNetError(`proxy ${route.proxy.label} refused the connection (HTTP ${res.statusCode})`, false, true));
        return;
      }
      if (head && head.length) socket.unshift(head);
      finish(resolve, socket);
    });
    req.once("error", (err: NodeJS.ErrnoException) => {
      finish(reject, new AcpNetError(`proxy ${route.proxy.label} unreachable (${netErrCode(err)})`, true));
    });
    req.end();
  });
}

function netTlsConnect(
  tls: TlsModule,
  isIP: (input: string) => number,
  route: NetRoute,
  rawSocket: Duplex | null,
  ca: string[] | undefined,
  signal: AbortSignal | undefined,
): Promise<import("node:tls").TLSSocket> {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: route.host, port: route.port,
      ...(isIP(route.host) ? {} : { servername: route.host }),
      ...(rawSocket ? { socket: rawSocket } : {}),
      ...(ca ? { ca } : {}),
      ALPNProtocols: ["http/1.1"],
    });
    let done = false;
    const finish = (fn: (v: any) => void, v: unknown) => {
      if (done) return;
      done = true;
      signal?.removeEventListener("abort", onAbort);
      fn(v);
    };
    const onAbort = () => { socket.destroy(); finish(reject, netAbortError()); };
    signal?.addEventListener("abort", onAbort, { once: true });
    socket.once("secureConnect", () => finish(resolve, socket));
    socket.once("error", (err: NodeJS.ErrnoException) => {
      socket.destroy();
      finish(reject, new AcpNetError(`secure connection to ${route.host} failed (${netErrCode(err)})`));
    });
  });
}

function netRequest(
  http: HttpModule,
  socket: import("node:tls").TLSSocket,
  init: RequestInit,
  route: NetRoute,
  signal: AbortSignal | undefined,
): Promise<Response> {
  return new Promise((resolve, reject) => {
    const headers: Record<string, string> = {};
    const given: any = init.headers ?? {};
    const pairs: [string, unknown][] =
      typeof given.entries === "function" && typeof given.get === "function" ? [...given.entries()] : Object.entries(given);
    for (const [k, v] of pairs) headers[k] = String(v);
    const body = init.body == null ? null : Buffer.from(String(init.body), "utf8");
    if (body && !Object.keys(headers).some((k) => k.toLowerCase() === "content-length")) headers["Content-Length"] = String(body.length);
    const req = http.request({
      host: route.host, port: route.port, defaultPort: 443,
      method: init.method || "GET", path: route.path, headers,
      // No `agent` key here: Node uses createConnection only when no agent is
      // set (agent: false would make a new agent that dials the host itself).
      createConnection: () => socket,
    });
    let done = false;
    const finish = (fn: (v: any) => void, v: unknown) => {
      if (done) return;
      done = true;
      signal?.removeEventListener("abort", onAbort);
      socket.destroy();
      fn(v);
    };
    const onAbort = () => { req.destroy(); finish(reject, netAbortError()); };
    signal?.addEventListener("abort", onAbort, { once: true });
    req.once("error", (err: NodeJS.ErrnoException) => finish(reject, new AcpNetError(`request to ${route.host} failed (${netErrCode(err)})`)));
    req.once("response", (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.once("error", (err: NodeJS.ErrnoException) => finish(reject, new AcpNetError(`response from ${route.host} failed (${netErrCode(err)})`)));
      res.once("end", () => {
        const code = Number(res.statusCode);
        const status = code >= 200 && code <= 599 ? code : 502;
        const h = new Headers();
        for (const [k, v] of Object.entries(res.headers)) {
          try { if (v !== undefined) h.set(k, Array.isArray(v) ? v.join(", ") : String(v)); } catch { /* skip a header fetch would reject */ }
        }
        const payload: any = status === 204 || status === 205 || status === 304 ? null : Buffer.concat(chunks);
        let response: Response;
        try { response = new Response(payload, { status, statusText: res.statusMessage || "", headers: h }); }
        catch { response = new Response(payload, { status, headers: h }); }
        finish(resolve, response);
      });
    });
    req.end(body ?? undefined);
  });
}

// fetch-shaped: resolves to a real Response; rejects with an Error whose
// message says which hop failed, or with name "AbortError" when init.signal fires.
// Supports what the hook uses: method, headers, a string body, signal.
export async function tunnelFetch(url: string, init: RequestInit = {}, route: NetRoute): Promise<Response> {
  const signal = init.signal ?? undefined;
  if (signal?.aborted) throw netAbortError();
  const [http, tls, net] = await Promise.all([import("node:http"), import("node:tls"), import("node:net")]);
  const ca = await netLoadCa(route);
  // Aborted while the modules or the CA file loaded: no listener saw it.
  if (signal?.aborted) throw netAbortError();
  let rawSocket: Duplex | null = null;
  let proxyNote = "";
  if (route.proxy) {
    try {
      rawSocket = await netProxyConnect(http, route, signal);
    } catch (err) {
      // The caller gave up: report that. The proxy could not be reached (off
      // the office network) or refused the tunnel (e.g. 407/403): go direct,
      // once, on the same signal. If that fails too, the error names both.
      if (!err?.proxyUnreachable && !err?.proxyRefused) throw err;
      proxyNote = err.message;
      if (!route.caFile) {
        try { return await fetch(url, init); }
        catch (direct) {
          if (direct?.name === "AbortError" || direct?.name === "TimeoutError") throw direct;
          // Only an error code from the platform fetch, never its free text.
          throw new AcpNetError(`${proxyNote}; direct connection also failed (${netErrCode(direct?.cause?.code ? direct.cause : direct)})`);
        }
      }
    }
  }
  try {
    const socket = await netTlsConnect(tls, net.isIP, route, rawSocket, ca, signal);
    return await netRequest(http, socket, init, route, signal);
  } catch (err) {
    if (proxyNote && err?.name !== "AbortError") {
      const why = err instanceof AcpNetError ? err.message : "error";
      throw new AcpNetError(`${proxyNote}; direct connection also failed (${why})`);
    }
    throw err;
  }
}

// Drop-in for fetch(url, init) on every call to ACP. `opts.env` / `opts.dir`
// are for callers that carry their own environment or ~/.acp location, and tests.
let netCached: NetConfig | undefined;
export function acpFetch(url: string, init?: RequestInit, opts?: { env?: Env; dir?: string }): Promise<Response> {
  let route: NetRoute | null = null;
  try {
    const net = opts ? resolveNetwork(opts.env ?? process.env, opts.dir ?? join(homedir(), ".acp")) : (netCached ??= resolveNetwork());
    route = routeFor(url, net);
  } catch {
    route = null;
  }
  if (!route) return fetch(url, init);
  return tunnelFetch(url, init, route);
}
