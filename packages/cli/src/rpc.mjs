// Thin authenticated Web-RPC client for a running Kovo server.
//
// Transport contract (scripts/serve.ts + TanStack Start):
//   - Session: `Cookie: kovo_local=<64-hex owner session token>` (the `/data/local-session` value the
//     bootstrap / pairing handshake sets as an HttpOnly cookie).
//   - Mutations must carry `Origin: <exact server origin>`; we also send `Sec-Fetch-Site: same-origin`.
//   - RPC: `/_serverFn/<sha256 id>` with `x-tsr-serverFn: true`; GET uses `?payload=<seroval JSON>`,
//     POST sends the seroval JSON body. Responses are seroval cross-JSON `{ result | error }`.
//   - Health: unauthenticated `GET /health` -> 200 `ok`.
//   - Pairing: authenticated `POST /_kovo/auth/pairing-link` -> `{ url, expiresAt, ttlSeconds }`.
import { chmodSync, existsSync, mkdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { randomBytes, randomUUID } from 'node:crypto'
import { isAbsolute, join, resolve } from 'node:path'
import { httpRequest } from './http.mjs'
import { readPrivateFile, replaceFile } from './private-file.mjs'
import { SKIPPABLE_STEPS, STEP_COMMANDS, setupStatePath } from './setup-state.mjs'
import { redactText } from './fix-prompt.mjs'
import { kovoCommand, printedCommand } from './user-command.mjs'
import { CliError, isLoopbackHostname, readState, stackConnection } from './util.mjs'
import { SERVER_FNS, decodeNode, encodePayload, serverFnId } from './wire.mjs'

export const DEFAULT_URL = 'http://127.0.0.1:8000'
export const SESSION_FILE = 'session.json'
export const TOKEN_RE = /^[0-9a-f]{64}$/
const FRAMED_CONTENT_TYPE = 'application/x-tss-framed'

/** Kovo home: `--dir` > `KOVO_HOME` > `~/.kovo`. */
export function resolveHome(ctx, dirOption) {
  const raw = dirOption ?? ctx.env.KOVO_HOME ?? join(ctx.homedir, '.kovo')
  return isAbsolute(raw) ? raw : resolve(ctx.cwd, raw)
}

export function sessionPath(home) {
  return join(home, SESSION_FILE)
}

/** Read `<home>/session.json`, enforcing owner-only (0600) permissions. Returns `null` when absent. */
export function readSession(ctx, home) {
  const file = sessionPath(home)
  if (!existsSync(file)) return null
  if (ctx.platform !== 'win32') {
    const mode = statSync(file).mode & 0o777
    if ((mode & 0o077) !== 0) {
      throw new CliError(`${file} has insecure permissions (${mode.toString(8).padStart(4, '0')}); it holds a Kovo session secret.`, {
        hint: printedCommand('chmod', ['600', file], ctx),
      })
    }
  }
  let parsed
  try {
    parsed = JSON.parse(readPrivateFile(file))
  } catch {
    throw new CliError(`${file} is not valid JSON.`, { hint: 'Run `kovo login` to recreate it.' })
  }
  return parsed && typeof parsed === 'object' ? parsed : null
}

/** Atomically write `<home>/session.json` with mode 0600 (dir 0700). */
export function writeSession(home, session) {
  mkdirSync(home, { recursive: true, mode: 0o700 })
  const file = sessionPath(home)
  const tmp = join(home, `.${SESSION_FILE}.${randomBytes(6).toString('hex')}.tmp`)
  writeFileSync(tmp, `${JSON.stringify({ version: 1, ...session, savedAt: new Date().toISOString() }, null, 2)}\n`, { mode: 0o600, flag: 'wx' })
  try {
    chmodSync(tmp, 0o600)
    replaceFile(tmp, file)
    chmodSync(file, 0o600)
  } catch (error) {
    rmSync(tmp, { force: true })
    throw error
  }
  return file
}

/** Normalize a server URL to its origin (`http://host:port`), rejecting paths/credentials. */
export function normalizeServerUrl(raw) {
  let parsed
  try {
    parsed = new URL(String(raw))
  } catch {
    throw new CliError(`Invalid Kovo URL "${String(raw)}" (expected e.g. ${DEFAULT_URL}).`)
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') throw new CliError('Kovo URL must use http:// or https://.')
  if (parsed.username || parsed.password) throw new CliError('Kovo URL must not embed credentials.')
  return parsed.origin
}

/** The same server: equal origins, or two loopback names for one port. */
function sameServer(a, b) {
  if (a === b) return true
  const [x, y] = [new URL(a), new URL(b)]
  return x.protocol === y.protocol && x.port === y.port && isLoopbackHostname(x.hostname) && isLoopbackHostname(y.hostname)
}

/**
 * The Kovo home whose setup runs the server at `url` on this computer, else null (a remote or unknown server).
 * @param {string} home @param {string} url @param {string | undefined} stackUrl the stack's saved URL
 * @returns {string | null}
 */
function setupHomeOf(home, url, stackUrl) {
  if (!existsSync(setupStatePath(home))) return null
  return sameServer(url, normalizeServerUrl(stackUrl ?? DEFAULT_URL)) ? home : null
}

/** @type {Promise<[typeof import('./runtime/index.mjs'), typeof import('./sandbox-stop.mjs')]> | null} */
let offModules = null
/**
 * Load what {@link offAnswer} says it with. Both are built on this module, so it cannot import them at its top. A command loads
 * them before it starts: the server goes away while an upgrade replaces these files too.
 */
export const loadOffAnswer = () => (offModules ??= Promise.all([import('./runtime/index.mjs'), import('./sandbox-stop.mjs')]))

/**
 * The one answer of every command that needs the server while Kovo is off since `kovo down`: that it is, and what starts it. It
 * starts nothing. Null when Kovo is not off, or `conn` is not the server of a Kovo on this computer.
 * @param {object} ctx @param {{ setupHome?: string | null }} conn @returns {Promise<{ message: string, hint: string } | null>}
 */
export async function offAnswer(ctx, { setupHome = null }) {
  if (setupHome === null) return null
  const [{ offSinceDown }, { offText }] = await loadOffAnswer()
  if (!(await offSinceDown(ctx, setupHome))) return null
  const hint = setupHome === resolveHome(ctx) ? STEP_COMMANDS.start : kovoCommand(['up', '--dir', setupHome], ctx)
  return { message: offText(ctx), hint }
}

/** The error for a server that did not answer. @returns {Promise<RpcError>} */
async function unreachableError(ctx, conn, error) {
  const failure = { kind: /** @type {const} */ ('unreachable'), code: typeof error?.code === 'string' ? error.code : 'unknown' }
  const off = await offAnswer(ctx, conn)
  if (off !== null) return new RpcError(off.message, failure, off.hint)
  const detail = redactText(error?.code ?? error?.message ?? error, { max: 200 })
  return new RpcError(`Cannot reach Kovo at ${conn.url} (${detail}).`, failure, unreachableHint(ctx, conn))
}

/** What to do about an unreachable server. `kovo setup` has no `--dir`, so it is named only for the home it would use. */
function unreachableHint(ctx, conn) {
  // A hint that is exactly a `kovo …` command becomes the envelope's `remediation[].command`.
  if (conn.setupHome && conn.setupHome === resolveHome(ctx)) return STEP_COMMANDS.start
  return 'Is the stack running? Try `kovo status` or `kovo up`.'
}

/**
 * Resolve the server URL and session token for the Kovo home `home`.
 * URL: `--url` > `KOVO_URL` > session.json > the stack's saved bind/port (`kovo-cli.json`) > http://127.0.0.1:8000.
 * Token: `--token` > `KOVO_TOKEN` > session.json.
 * `setupHome`: the home whose `kovo setup` runs that server ({@link setupHomeOf}).
 */
export function resolveConnection(ctx, { url, token, home }) {
  const session = readSession(ctx, home)
  const state = readState(home)
  const fallback = state.port ? stackConnection({ bind: state.bind, port: state.port }) : undefined
  const pick = (...vals) => vals.find(v => typeof v === 'string' && v.trim() !== '')
  const urlSource = url ? '--url' : ctx.env.KOVO_URL ? 'KOVO_URL' : session?.url ? 'session' : fallback?.url ? 'stack' : 'default'
  const rawUrl = pick(url, ctx.env.KOVO_URL, session?.url, fallback?.url, DEFAULT_URL)
  const resolvedUrl = normalizeServerUrl(rawUrl)
  // A logical origin (Host/Origin headers) only differs from the connect URL for non-loopback binds.
  const origin = urlSource === 'session' && session?.origin
    ? normalizeServerUrl(session.origin)
    : urlSource === 'stack' && fallback?.origin ? normalizeServerUrl(fallback.origin) : resolvedUrl
  const rawToken = pick(token, ctx.env.KOVO_TOKEN, session && normalizeServerUrl(session.url ?? DEFAULT_URL) === resolvedUrl ? session.token : undefined)
  const tokenSource = token ? '--token' : ctx.env.KOVO_TOKEN ? 'KOVO_TOKEN' : rawToken ? 'session' : 'none'
  if (rawToken !== undefined && !TOKEN_RE.test(rawToken.trim())) {
    throw new CliError(`The Kovo session token from ${tokenSource} is malformed (expected 64 lowercase hex characters).`, {
      hint: 'Run `kovo login` to mint a fresh session.',
    })
  }
  return {
    url: resolvedUrl, origin, token: rawToken?.trim(), urlSource, tokenSource,
    setupHome: setupHomeOf(home, resolvedUrl, fallback?.url),
  }
}

function hostHeaders(conn) {
  const origin = new URL(conn.origin)
  return { host: origin.host, origin: conn.origin }
}

/** Why a `degraded` /health means docker-proxy cannot reach the engine, and how to point it at the live socket. */
export const DEGRADED_DOCKER_HINT = "Kovo's docker-proxy cannot reach the Docker engine. On rootless Docker the proxy must mount "
  + 'the rootless socket ($XDG_RUNTIME_DIR/docker.sock, or the unix:// path in DOCKER_HOST), not /var/run/docker.sock: '
  + 're-run `kovo up` (it detects DOCKER_HOST / XDG_RUNTIME_DIR) or set KOVO_DOCKER_SOCK=/path/to/docker.sock in the stack .env.'

/**
 * The exact copyable command for a degraded Docker engine: `kovo up` re-detects the engine socket and
 * `docker compose up -d` recreates docker-proxy whenever its socket mount changed.
 */
export function degradedDockerRemediation(dir) {
  return {
    title: 'Re-detect the Docker engine socket and recreate docker-proxy',
    command: kovoCommand(['up', ...(dir ? ['--dir', dir] : [])]),
  }
}

function parseHealthBody(text) {
  try {
    const body = JSON.parse(String(text ?? ''))
    return body && typeof body === 'object' ? body : null
  } catch {
    return null // legacy plain-text `ok`
  }
}

/**
 * `GET /health`. The server answers 200 `{status:'ok'}` or 503 `{status:'degraded', checks:{docker}}` when its
 * Docker engine (docker-proxy) answers non-2xx or is unreachable; a `degraded` body is never `ok`, whatever the status.
 */
/** Unauthenticated `GET /health`; resolves `{ ok, status, degraded, docker, error? }` and never throws. */
export async function checkHealth(ctx, conn, { timeoutMs = 5_000 } = {}) {
  const request = ctx.request ?? httpRequest
  try {
    const res = await request(`${conn.url}/health`, { method: 'GET', headers: { host: hostHeaders(conn).host }, timeoutMs })
    const body = parseHealthBody(res.text)
    const degraded = body?.status === 'degraded'
    const docker = body?.checks?.docker ?? null
    return { ok: res.status === 200 && !degraded, status: res.status, degraded, docker }
  } catch (error) {
    const detail = redactText(error?.code ?? error?.message ?? String(error), { max: 500 })
    return { ok: false, status: 0, degraded: false, docker: null, error: detail }
  }
}

/** One-line summary of a `checkHealth` result for tables and errors. */
export function describeHealth(health) {
  if (health.ok) return '200 ok'
  if (health.degraded) {
    const d = health.docker
    const engine = d?.kind === 'http_error'
      ? `docker engine ${d.endpoint} -> HTTP ${d.httpStatus}`
      : d?.kind === 'unreachable' ? `docker engine ${d.endpoint} unreachable (${d.error})` : 'docker engine unavailable'
    return redactText(`${health.status} degraded: ${engine}`, { max: 500 })
  }
  return String(health.status || health.error || 'unreachable')
}

function authHint(status) {
  if (status === 401) return 'Run `kovo login` (or pass --token / KOVO_TOKEN) to refresh the session.'
  if (status === 403) return 'The server rejected the request origin; pass --url with the exact origin Kovo serves.'
  if (status === 421) return 'Kovo only answers on its configured origin (e.g. http://127.0.0.1:8000 or KOVO_PUBLIC_ORIGIN).'
  return undefined
}

// Contexts already warned about a cleartext owner cookie (one warning per CLI invocation, GC'd with the ctx).
const warnedCleartextCookie = new WeakSet()

/**
 * The `kovo_local` owner-session cookie header for `conn`. The owner session is full control of Kovo, so sending
 * it over cleartext `http://` to a non-loopback host (e.g. `--bind 192.168.1.5`) warns once on stderr.
 */
function ownerCookie(ctx, conn) {
  if (!conn.token) {
    throw new RpcError(`Not signed in to ${conn.url}.`, { kind: 'signed_out' }, 'Run `kovo login` (or set KOVO_TOKEN) first.')
  }
  const target = new URL(conn.url)
  if (target.protocol === 'http:' && !isLoopbackHostname(target.hostname) && !warnedCleartextCookie.has(ctx)) {
    warnedCleartextCookie.add(ctx)
    ctx.err(`[kovo] warning: sending the Kovo owner session over cleartext http:// to non-loopback ${target.host}; `
      + 'anyone on that network path can capture it. Prefer https:// or an SSH tunnel to 127.0.0.1.')
  }
  return `kovo_local=${conn.token}`
}

/**
 * Authenticated `POST /_kovo/auth/pairing-link` -> a one-click, single-use browser link. The server says how long it works: longer for a
 * run, whose unused link it gives again.
 * @param {string | null} runId the run that the link is for
 */
export async function mintPairingLink(ctx, conn, runId) {
  const cookie = ownerCookie(ctx, conn)
  const request = ctx.request ?? httpRequest
  const body = JSON.stringify(runId === null ? { for: 'device' } : { for: 'run', runId })
  const options = {
    method: 'POST',
    headers: {
      ...hostHeaders(conn),
      accept: 'application/json',
      'sec-fetch-site': 'same-origin',
      cookie,
      'content-type': 'application/json',
      'content-length': String(Buffer.byteLength(body)),
    },
    body,
    timeoutMs: 10_000,
  }
  let res
  try {
    res = await request(`${conn.url}/_kovo/auth/pairing-link`, options)
  } catch (error) {
    if (error instanceof CliError) throw error
    throw await unreachableError(ctx, conn, error)
  }
  if (res.status !== 200) {
    throw new CliError(`Kovo refused to mint a pairing link (HTTP ${res.status}).`, { hint: authHint(res.status) })
  }
  let link
  try {
    link = JSON.parse(res.text)
  } catch {
    throw new CliError('Kovo returned an unreadable pairing-link response.')
  }
  if (typeof link?.url !== 'string') throw new CliError('Kovo returned no pairing link.')
  return { url: link.url, expiresAt: link.expiresAt, ttlSeconds: link.ttlSeconds }
}

/** Read-only view of the `SERVER_FNS` entries defined outside `src/actions.ts` (kept for the bundle/MCP tests). */
export const EXTRA_SERVER_FNS = Object.freeze(
  Object.fromEntries(Object.entries(SERVER_FNS).filter(([, entry]) => entry.module !== 'src/actions.ts')),
)

/** `{ id, method, module }` for a known Kovo server function (`SERVER_FNS`), or `null`. */
export function resolveServerFn(name) {
  if (!Object.hasOwn(SERVER_FNS, name)) return null
  const { module, method } = SERVER_FNS[name]
  return { id: serverFnId(name), method, module }
}

/**
 * An RPC that never got a server answer (`unreachable`: the transport error code) or that the session/origin gate
 * refused (`gate`), or that was never sent because this CLI has no session (`signed_out`). Callers that can recover
 * (retry a restarting server, re-mint the session) branch on `failure`.
 * @typedef {{ kind: 'unreachable', code: string } | { kind: 'gate', status: 401 | 403 | 421 } | { kind: 'signed_out' }} RpcFailure
 */
export class RpcError extends CliError {
  /** @param {string} message @param {RpcFailure} failure @param {string | undefined} hint */
  constructor(message, failure, hint) {
    super(message, { hint })
    this.name = 'RpcError'
    this.failure = failure
  }
}

/**
 * The server function ran and threw (never a transport or gate failure): the message is the server's sanitized
 * words alone, so a command that owns the user-facing verdict (e.g. `persona test`) can report it as its result. `code`:
 * the server's error code, null when it named none.
 */
export class RpcServerError extends CliError {
  /** @param {string} message @param {string | undefined} hint @param {string | null} code */
  constructor(message, hint, code) {
    super(message, { hint })
    this.name = 'RpcServerError'
    this.code = code
  }
}

/** Call a Kovo server function by name and return its decoded `result` (`timeoutMs`: how long the server may take). */
export async function rpcCall(ctx, conn, name, data, { timeoutMs = 60_000 } = {}) {
  const cookie = ownerCookie(ctx, conn)
  const fn = resolveServerFn(name)
  if (!fn) throw new CliError(`Unknown Kovo RPC method ${name}.`)
  const { method } = fn
  const request = ctx.request ?? httpRequest
  const payload = JSON.stringify(encodePayload({ data }))
  const base = `${conn.url}/_serverFn/${fn.id}`
  const headers = {
    ...hostHeaders(conn),
    accept: 'application/json',
    'x-tsr-serverfn': 'true',
    'sec-fetch-site': 'same-origin',
    cookie,
  }
  let res
  try {
    res = method === 'GET'
      ? await request(`${base}?payload=${encodeURIComponent(payload)}`, { method, headers, timeoutMs })
      : await request(base, {
        method,
        headers: { ...headers, 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(payload)) },
        body: payload,
        timeoutMs,
      })
  } catch (error) {
    if (error instanceof CliError) throw error
    throw await unreachableError(ctx, conn, error)
  }
  if (res.status === 401 || res.status === 403 || res.status === 421) {
    const failure = { kind: 'gate', status: res.status }
    throw new RpcError(`${name}: HTTP ${res.status} from Kovo (session/origin gate).`, failure, authHint(res.status))
  }
  const contentType = String(res.headers?.['content-type'] ?? '')
  if (contentType.includes(FRAMED_CONTENT_TYPE)) {
    throw new CliError(`${name}: streaming RPC responses are not supported by this CLI version.`)
  }
  let decoded
  try {
    decoded = decodeNode(JSON.parse(res.text))
  } catch (error) {
    throw new CliError(`${name}: undecodable Kovo response (HTTP ${res.status}): ${redactText(error?.message ?? error, { max: 200 })}`, {
      hint: res.status === 404 || res.status === 500 ? 'The server may run a different Kovo version; match the CLI to the image tag.' : undefined,
    })
  }
  if (decoded instanceof Error) throw serverError(decoded.message)
  if (decoded && typeof decoded === 'object' && 'error' in decoded && decoded.error) {
    throw serverError(decoded.error instanceof Error ? decoded.error.message : decoded.error?.message ?? String(decoded.error))
  }
  if (res.status >= 400) throw new CliError(`${name}: HTTP ${res.status} from Kovo.`)
  return decoded && typeof decoded === 'object' && 'result' in decoded ? decoded.result : decoded
}

/** Server error text -> one printable line through the full CLI redactor (headers, auth schemes, JWTs, tokens). */
function sanitizeMessage(message) {
  return redactText(message ?? 'unknown error', { max: 500 }).replace(/[^\x20-\x7e]/g, ' ')
}

/** A leading server error code (`MODEL_REQUIRED: `): internal, the agent-facing text starts at the sentence. */
const SERVER_CODE_PREFIX = /^[A-Z][A-Z0-9_]*: /

/** The command that a server message ends with (a refused scan start: `src/server/orchestration/run-own-addresses.ts`). */
const LAST_COMMAND = /`(kovo [^`]+)`$/

/**
 * A server function's thrown error -> the agent-facing CliError: the user-facing sentence without the RPC name or
 * the server's error-code prefix, and as its hint the command the message ends with, or for a missing model the exact
 * command setup itself offers to add the key.
 * @param {unknown} raw the server error message
 */
function serverError(raw) {
  const text = String(raw ?? '')
  const code = SERVER_CODE_PREFIX.exec(text)?.[0].slice(0, -2) ?? null
  const message = sanitizeMessage(code === null ? text : text.slice(code.length + 2)) || sanitizeMessage(text)
  return new RpcServerError(message, code === 'MODEL_REQUIRED' ? SKIPPABLE_STEPS.model_key : LAST_COMMAND.exec(text)?.[1], code)
}

// --- Findings Web-RPC helpers (used by `kovo mcp`) ------------------------------------------------
// Every helper is a thin wrapper over a real production server function; none invents a route.

/**
 * `workspaceData` -> `{ projects, recentRuns, openRuns }` (projects carry `latestRun`; recentRuns is newest-first). Both hold the
 * newest runs only; what is open is in `openRuns`, whole (`null`: an older server, which does not say).
 */
export async function listWorkspace(ctx, conn) {
  const ws = await rpcCall(ctx, conn, 'workspaceData', undefined)
  return {
    projects: Array.isArray(ws?.projects) ? ws.projects : [],
    recentRuns: Array.isArray(ws?.recentRuns) ? ws.recentRuns : [],
    openRuns: Array.isArray(ws?.openRuns) ? ws.openRuns : null,
  }
}

/** Every run of the workspace, newest first, not only the newest ones. @param {any[]} recentRuns of its `workspaceData` */
export async function everyRun(ctx, conn, recentRuns) {
  if (recentRuns.length === 0) return []
  const shell = await rpcCall(ctx, conn, 'runShellData', { runId: recentRuns[0].id })
  return Array.isArray(shell?.runs) && shell.runs.length > 0 ? shell.runs : recentRuns
}

/**
 * The server's plain title and steps for each finding of a run, or for the one named. `not_given`: an older server, or one that
 * cannot read them now; the finding itself is still good, so a caller goes on without them and says why.
 * @param {{ runId: string, findingId?: string }} which
 * @returns {Promise<import('./report-steps.mjs').ReproductionsRead>}
 */
export async function findingReproductions(ctx, conn, which) {
  try {
    const found = await rpcCall(ctx, conn, 'findingReproductionsAction', which)
    return Array.isArray(found) ? { kind: 'given', found } : { kind: 'not_given', reason: 'The server gave no list.' }
  } catch (error) {
    if (!(error instanceof CliError) || error instanceof RpcError) throw error
    return { kind: 'not_given', reason: error.message }
  }
}

/** `runData({ runId })` -> bounded run projection (run, findings, replaySpecs, retestRuns, assignments, ...). */
export function getRunData(ctx, conn, runId) {
  return rpcCall(ctx, conn, 'runData', { runId })
}

/** Queue a one-click Verify Fix replay retest: `commandRun({ action: 'retest_finding' })`. */
export function retestFinding(ctx, conn, { runId, findingId }) {
  return rpcCall(ctx, conn, 'commandRun', { requestId: randomUUID(), runId, action: 'retest_finding', findingId })
}

/** Operator triage: `triageFindingAction({ runId, findingId, status?, severityOverride?, notes? })` -> TriagedFinding. */
export function triageFinding(ctx, conn, { runId, findingId, status, severityOverride, notes }) {
  return rpcCall(ctx, conn, 'triageFindingAction', {
    runId,
    findingId,
    ...(status !== undefined ? { status } : {}),
    ...(severityOverride !== undefined ? { severityOverride } : {}),
    ...(notes !== undefined ? { notes } : {}),
  })
}
